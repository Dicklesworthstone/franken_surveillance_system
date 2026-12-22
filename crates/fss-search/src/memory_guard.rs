#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Operational memory confidence decay, asymmetric trauma guard, and immutable anti-pattern
//! inversion (`FSS-172`, `fss-x4a.23.22`, `WP-170`, `docs/deep-dives/EIDETIC_ENGINE_CLI.md` §4-§5).
//!
//! Composes [`crate::memory`] (`FSS-171`) and `FSS-109` ([`DurableFormat`]) with strict pure
//! integer arithmetic (zero float divergence across platforms) and zero authority escalation:
//!
//! - **Exact integer half-life decay ([`evaluate_decayed_confidence`]):** computes deterministic
//!   `2^(-elapsed / half_life)` decay in basis points (`0..=10_000`) with strict monotonicity,
//!   hard privacy-TTL zeroing, clock-skew refusal, and bounded helpful boost (preventing
//!   self-confirming folklore from inflating uncorroborated memory to 100%).
//! - **Asymmetric harmful-feedback trauma guard ([`TraumaGuardPolicy`], [`evaluate_trauma_guard`]):**
//!   harmful outcomes erode trust strictly faster than helpful outcomes increase it (`harmful_weight
//!   > helpful_weight`), escalating cleanly through `NormalAdvisory` -> `HeightenedReviewRequired`
//!   -> `SuggestRollbackAndBlockPromotion` -> `InvertToAntiPatternRequired`.
//! - **Immutable anti-pattern inversion ([`invert_memory_to_antipattern`]):** when trauma crosses
//!   the registered threshold, the rule is NEVER silently deleted; instead it is superseded by a
//!   high-visibility `MemoryKind::AntiPattern` row linked by `MemoryEdgeKind::Supersedes` and
//!   `MemoryEdgeKind::Harmed` edges, preserving the complete causal history and conflict markers.
//! - **Advisory-only guarantee (`INV-035`, `INV-080`):** trauma guard decisions and anti-pattern
//!   inversions NEVER grant capabilities, mutate canonical evidence, or rewrite active policy
//!   (`grants_effect_authority == false`, `mutates_policy_or_truth == false`).

use std::collections::{BTreeMap, BTreeSet};

use fss_core::durable::{DurableError, DurableFormat};
use fss_core::{
    CanonicalDecoder, CanonicalEncoder, ContentDigest, DigestAlgorithm, KnowledgeState,
    LedgerAnchor, ProvenanceClass, TimestampNs,
};

use crate::memory::{
    FreshnessSpec, MAX_MEMORY_ID_BYTES, MAX_MEMORY_STATEMENT_BYTES, MEMORY_FORMAT_VERSION,
    MemoryEdgeKind, MemoryError, MemoryEvidenceEdge, MemoryEvidenceEdgeDraft, MemoryKind,
    MemoryLifecycleState, MemoryRow, MemoryRowDraft, OperationalMemoryStore,
};

/// Durable binary magic for [`MemoryOutcomeFeedback`] (`FSS-109`).
pub const MEMORY_FEEDBACK_MAGIC: [u8; 8] = *b"FSSFBK01";
/// Durable binary magic for [`AntiPatternInversionReceipt`] (`FSS-109`).
pub const ANTIPATTERN_INVERSION_MAGIC: [u8; 8] = *b"FSSINV01";
/// Supported durable format version for anti-pattern inversion receipts.
pub const ANTIPATTERN_INVERSION_VERSION: u32 = 1;
/// Internal canonical digest domain for [`MemoryOutcomeFeedback`].
pub const MEMORY_FEEDBACK_DIGEST_DOMAIN: &str = "operational_memory_feedback.v1";
/// Internal canonical digest domain for [`AntiPatternInversionReceipt`].
pub const ANTIPATTERN_INVERSION_DIGEST_DOMAIN: &str = "operational_memory_antipattern_inversion.v1";
/// Maximum serialized byte size of an [`AntiPatternInversionReceipt`] payload (128 KiB).
pub const MAX_INVERSION_RECEIPT_WIRE_BYTES: usize = 128 * 1024;
/// Maximum feedback entries retained in one bounded trauma-guard ledger.
pub const MAX_FEEDBACK_ENTRIES: usize = 8192;
/// Nanoseconds in one canonical 24-hour day.
pub const NS_PER_DAY: i128 = 86_400_i128 * 1_000_000_000_i128;
/// Scale factor for basis points (`10_000 bps = 100.00%`).
pub const BPS_SCALE: u32 = 10_000;

/// Recorded operational outcome direction attributed to a memory row.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum FeedbackOutcome {
    /// Applying or consulting this memory helped an investigation or operator action.
    Helpful = 1,
    /// Applying or consulting this memory had no material positive or negative impact.
    Neutral = 2,
    /// Applying or consulting this memory caused or contributed to a harmful outcome.
    Harmful = 3,
}

impl FeedbackOutcome {
    /// Stable lowercase canonical label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Helpful => "helpful",
            Self::Neutral => "neutral",
            Self::Harmful => "harmful",
        }
    }

    fn from_tag(tag: u8) -> Result<Self, MemoryError> {
        match tag {
            1 => Ok(Self::Helpful),
            2 => Ok(Self::Neutral),
            3 => Ok(Self::Harmful),
            other => Err(MemoryError::MalformedWire(format!(
                "unknown FeedbackOutcome tag {other}"
            ))),
        }
    }
}

/// Graded severity of a harmful outcome (ignored for `Helpful`/`Neutral` outcomes).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum HarmSeverity {
    /// No harm (must pair with `Helpful` or `Neutral`).
    None = 0,
    /// Minor nuisance (e.g. noisy alert or wasted low-cost probe).
    Minor = 1,
    /// Moderate operational degradation (e.g. recurring false alerts or missed diagnostic step).
    Moderate = 2,
    /// Severe failure (e.g. missed real hazard, orphaned staging root, or alert fatigue spike).
    Severe = 3,
    /// Critical safety/custody failure triggering immediate anti-pattern inversion review.
    Critical = 4,
}

impl HarmSeverity {
    /// Stable lowercase canonical label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Minor => "minor",
            Self::Moderate => "moderate",
            Self::Severe => "severe",
            Self::Critical => "critical",
        }
    }

    /// Integer trauma multiplier in quarter-units (`Minor=1, Moderate=2, Severe=4, Critical=8`).
    #[must_use]
    pub const fn weight_multiplier(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Minor => 1,
            Self::Moderate => 2,
            Self::Severe => 4,
            Self::Critical => 8,
        }
    }

    fn from_tag(tag: u8) -> Result<Self, MemoryError> {
        match tag {
            0 => Ok(Self::None),
            1 => Ok(Self::Minor),
            2 => Ok(Self::Moderate),
            3 => Ok(Self::Severe),
            4 => Ok(Self::Critical),
            other => Err(MemoryError::MalformedWire(format!(
                "unknown HarmSeverity tag {other}"
            ))),
        }
    }
}

/// Immutable, evidence-backed outcome feedback record attributed to a [`MemoryRow`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryOutcomeFeedback {
    /// Stable, never-renumbered feedback identifier.
    pub feedback_id: String,
    /// Referenced operational memory identifier.
    pub memory_id: String,
    /// Site boundary matching the owning row.
    pub site_id: String,
    /// Direction of operational outcome.
    pub outcome: FeedbackOutcome,
    /// Severity of harm (`HarmSeverity::None` for `Helpful`/`Neutral`; `>= Minor` for `Harmful`).
    pub severity: HarmSeverity,
    /// Canonical evidence digest proving the episode/incident outcome.
    pub evidence_digest: ContentDigest,
    /// Ordered `EvidenceDeltaBatch` anchor sequence pinning the evidence.
    pub anchor_seq: u64,
    /// Optional shared failure domain (distinguishes correlated vs independent harms).
    pub shared_failure_domain: Option<String>,
    /// Bounded diagnostic rationale (data only; zero raw secrets).
    pub rationale: String,
    /// Caller timestamp when recorded (ns).
    pub recorded_at: TimestampNs,
    /// Canonical SHA-256 commitment over all fields above.
    pub feedback_digest: ContentDigest,
}

/// Draft input for sealing an immutable [`MemoryOutcomeFeedback`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryOutcomeFeedbackDraft {
    /// Stable feedback identifier.
    pub feedback_id: String,
    /// Target memory identifier.
    pub memory_id: String,
    /// Site boundary.
    pub site_id: String,
    /// Outcome direction.
    pub outcome: FeedbackOutcome,
    /// Harm severity.
    pub severity: HarmSeverity,
    /// Backing episode/incident evidence digest.
    pub evidence_digest: ContentDigest,
    /// Anchor sequence pinning the evidence.
    pub anchor_seq: u64,
    /// Optional shared failure domain.
    pub shared_failure_domain: Option<String>,
    /// Bounded rationale text.
    pub rationale: String,
    /// Recording timestamp (ns).
    pub recorded_at: TimestampNs,
}

fn validate_clean_id(field: &'static str, raw: &str) -> Result<(), MemoryError> {
    if raw.is_empty()
        || raw.len() > MAX_MEMORY_ID_BYTES
        || raw != raw.trim()
        || raw.bytes().any(|b| b < 0x21 || b == 0x7f)
    {
        return Err(MemoryError::InvalidInput(format!(
            "{field} must be 1..={MAX_MEMORY_ID_BYTES} printable non-whitespace bytes"
        )));
    }
    Ok(())
}

fn validate_clean_text(field: &'static str, raw: &str) -> Result<(), MemoryError> {
    if raw.trim().is_empty()
        || raw.len() > MAX_MEMORY_STATEMENT_BYTES
        || raw
            .bytes()
            .any(|b| (b < 0x20 && b != b'\n' && b != b'\t') || b == 0x7f)
    {
        return Err(MemoryError::InvalidInput(format!(
            "{field} must be 1..={MAX_MEMORY_STATEMENT_BYTES} clean UTF-8 bytes"
        )));
    }
    let lower = raw.to_ascii_lowercase();
    for forbidden in [
        "-----begin private key-----",
        "bearer ",
        "password=",
        "api_key=",
        "secret_key=",
    ] {
        if lower.contains(forbidden) {
            return Err(MemoryError::InvalidInput(format!(
                "{field} contains forbidden secret marker '{forbidden}'"
            )));
        }
    }
    Ok(())
}

fn validate_nonzero_sha256(field: &'static str, d: ContentDigest) -> Result<(), MemoryError> {
    if d.algorithm() != DigestAlgorithm::Sha256 || d.bytes() == [0_u8; 32] {
        return Err(MemoryError::InvalidInput(format!(
            "{field} must be a non-zero SHA-256 digest"
        )));
    }
    Ok(())
}

impl MemoryOutcomeFeedback {
    /// Validates and seals an immutable [`MemoryOutcomeFeedback`].
    pub fn seal(draft: MemoryOutcomeFeedbackDraft) -> Result<Self, MemoryError> {
        validate_clean_id("feedback_id", &draft.feedback_id)?;
        validate_clean_id("memory_id", &draft.memory_id)?;
        validate_clean_id("site_id", &draft.site_id)?;
        validate_nonzero_sha256("evidence_digest", draft.evidence_digest)?;
        validate_clean_text("rationale", &draft.rationale)?;
        if let Some(ref dom) = draft.shared_failure_domain {
            validate_clean_id("shared_failure_domain", dom)?;
        }
        match (draft.outcome, draft.severity) {
            (FeedbackOutcome::Harmful, HarmSeverity::None) => {
                return Err(MemoryError::InvalidInput(
                    "Harmful feedback MUST specify HarmSeverity >= Minor".to_owned(),
                ));
            }
            (FeedbackOutcome::Helpful | FeedbackOutcome::Neutral, sev)
                if sev != HarmSeverity::None =>
            {
                return Err(MemoryError::InvalidInput(
                    "Helpful/Neutral feedback MUST specify HarmSeverity::None".to_owned(),
                ));
            }
            _ => {}
        }

        let mut fb = Self {
            feedback_id: draft.feedback_id,
            memory_id: draft.memory_id,
            site_id: draft.site_id,
            outcome: draft.outcome,
            severity: draft.severity,
            evidence_digest: draft.evidence_digest,
            anchor_seq: draft.anchor_seq,
            shared_failure_domain: draft.shared_failure_domain,
            rationale: draft.rationale,
            recorded_at: draft.recorded_at,
            feedback_digest: ContentDigest::sha256(b"unsealed-feedback"),
        };
        fb.feedback_digest = fb.compute_digest()?;
        Ok(fb)
    }

    fn encode_body(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.feedback_id);
        enc.text(&self.memory_id);
        enc.text(&self.site_id);
        enc.u8(self.outcome as u8);
        enc.u8(self.severity as u8);
        enc.digest(self.evidence_digest);
        enc.u64(self.anchor_seq);
        match &self.shared_failure_domain {
            Some(d) => {
                enc.bool(true);
                enc.text(d);
            }
            None => enc.bool(false),
        }
        enc.text(&self.rationale);
        enc.i128(self.recorded_at.0);
    }

    fn decode_body(dec: &mut CanonicalDecoder<'_>) -> Result<Self, MemoryError> {
        let map_e = |e: fss_core::ContractError| MemoryError::MalformedWire(e.to_string());
        let feedback_id = dec.text().map_err(map_e)?.to_owned();
        validate_clean_id("feedback_id", &feedback_id)?;
        let memory_id = dec.text().map_err(map_e)?.to_owned();
        validate_clean_id("memory_id", &memory_id)?;
        let site_id = dec.text().map_err(map_e)?.to_owned();
        validate_clean_id("site_id", &site_id)?;
        let outcome = FeedbackOutcome::from_tag(dec.u8().map_err(map_e)?)?;
        let severity = HarmSeverity::from_tag(dec.u8().map_err(map_e)?)?;
        let evidence_digest = dec.digest().map_err(map_e)?;
        validate_nonzero_sha256("evidence_digest", evidence_digest)?;
        let anchor_seq = dec.u64().map_err(map_e)?;
        let shared_failure_domain = if dec.bool().map_err(map_e)? {
            let d = dec.text().map_err(map_e)?.to_owned();
            validate_clean_id("shared_failure_domain", &d)?;
            Some(d)
        } else {
            None
        };
        let rationale = dec.text().map_err(map_e)?.to_owned();
        validate_clean_text("rationale", &rationale)?;
        let recorded_at = TimestampNs(dec.i128().map_err(map_e)?);
        let feedback_digest = dec.digest().map_err(map_e)?;

        let fb = Self {
            feedback_id,
            memory_id,
            site_id,
            outcome,
            severity,
            evidence_digest,
            anchor_seq,
            shared_failure_domain,
            rationale,
            recorded_at,
            feedback_digest,
        };
        let recomputed = fb.compute_digest()?;
        if recomputed != fb.feedback_digest {
            return Err(MemoryError::Durable(DurableError::ChecksumMismatch {
                expected: fb.feedback_digest,
                actual: recomputed,
            }));
        }
        Ok(fb)
    }

    /// Recomputes the domain-separated SHA-256 commitment over this feedback entry.
    pub fn compute_digest(&self) -> Result<ContentDigest, MemoryError> {
        let mut enc = CanonicalEncoder::new();
        enc.text(MEMORY_FEEDBACK_DIGEST_DOMAIN);
        self.encode_body(&mut enc);
        let bytes = enc
            .finish_checked()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        Ok(ContentDigest::sha256(&bytes))
    }

    /// Returns the `FSS-109` durable format specification (`FSSFBK01` v1).
    #[must_use]
    pub fn durable_format() -> DurableFormat {
        DurableFormat::canonical(
            &MEMORY_FEEDBACK_MAGIC,
            ANTIPATTERN_INVERSION_VERSION,
            MAX_INVERSION_RECEIPT_WIRE_BYTES,
        )
    }

    /// Serializes this feedback record inside a canonical `FSS-109` `FSSFBK01` v1 envelope.
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, MemoryError> {
        let mut enc = CanonicalEncoder::new();
        self.encode_body(&mut enc);
        enc.digest(self.feedback_digest);
        let payload = enc
            .finish_checked()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        Ok(Self::durable_format().encode(&payload)?)
    }

    /// Decodes and verifies a canonical `FSS-109` `FSSFBK01` v1 envelope fail-closed.
    pub fn from_wire_bytes(raw: &[u8]) -> Result<Self, MemoryError> {
        let frame = Self::durable_format().decode(raw)?;
        let mut dec = CanonicalDecoder::new(frame.payload());
        let fb = Self::decode_body(&mut dec)?;
        dec.ensure_finished()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        Ok(fb)
    }
}

/// Registered policy parameters governing asymmetric confidence decay and trauma-guard escalation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraumaGuardPolicy {
    /// Positive confidence boost per helpful outcome in basis points (capped by `max_helpful_boost_bps`).
    pub helpful_bonus_bps: u16,
    /// Hard ceiling on total helpful confidence boost (prevents self-confirming folklore inflation!).
    pub max_helpful_boost_bps: u16,
    /// Base confidence erosion per Minor harmful outcome in basis points (multiplied by `HarmSeverity::weight_multiplier`).
    /// MUST strictly exceed `helpful_bonus_bps` to enforce asymmetric trauma discipline!
    pub harmful_unit_penalty_bps: u16,
    /// Weighted trauma score threshold triggering `HeightenedReviewRequired` (bps).
    pub review_threshold_bps: u16,
    /// Weighted trauma score threshold triggering `SuggestRollbackAndBlockPromotion` (bps).
    pub rollback_suggestion_threshold_bps: u16,
    /// Weighted trauma score threshold triggering `InvertToAntiPatternRequired` (bps).
    pub inversion_threshold_bps: u16,
    /// Minimum distinct harmful events required before non-Critical trauma triggers inversion.
    pub min_harmful_events_for_inversion: u32,
    /// Minimum importance basis points assigned to inverted anti-patterns (high agent visibility!).
    pub antipattern_importance_floor_bps: u16,
    /// Hard confidence floor below which stale unrefreshed memory is marked `decay_exhausted`.
    pub stale_confidence_floor_bps: u16,
}

impl Default for TraumaGuardPolicy {
    fn default() -> Self {
        Self {
            helpful_bonus_bps: 250,
            max_helpful_boost_bps: 1_500,
            harmful_unit_penalty_bps: 1_500, // 6x stronger than helpful even for Minor harm!
            review_threshold_bps: 1_500,
            rollback_suggestion_threshold_bps: 3_000,
            inversion_threshold_bps: 5_000,
            min_harmful_events_for_inversion: 2,
            antipattern_importance_floor_bps: 9_500,
            stale_confidence_floor_bps: 1_000,
        }
    }
}

impl TraumaGuardPolicy {
    /// Validates strict asymmetry (`harmful_unit_penalty_bps > helpful_bonus_bps`) and ordered
    /// escalation thresholds fail-closed.
    pub fn validate(&self) -> Result<(), MemoryError> {
        if self.harmful_unit_penalty_bps <= self.helpful_bonus_bps {
            return Err(MemoryError::InvalidInput(format!(
                "asymmetric trauma guard invariant violated: harmful_unit_penalty_bps ({}) must strictly exceed helpful_bonus_bps ({})",
                self.harmful_unit_penalty_bps, self.helpful_bonus_bps
            )));
        }
        if self.max_helpful_boost_bps > 5_000
            || self.antipattern_importance_floor_bps > BPS_SCALE as u16
            || self.stale_confidence_floor_bps > BPS_SCALE as u16
        {
            return Err(MemoryError::InvalidInput(
                "trauma guard basis-point bounds invalid".to_owned(),
            ));
        }
        if !(self.review_threshold_bps > 0
            && self.review_threshold_bps <= self.rollback_suggestion_threshold_bps
            && self.rollback_suggestion_threshold_bps <= self.inversion_threshold_bps
            && self.inversion_threshold_bps <= BPS_SCALE as u16)
        {
            return Err(MemoryError::InvalidInput(
                "trauma guard thresholds must satisfy 0 < review <= rollback <= inversion <= 10_000"
                    .to_owned(),
            ));
        }
        if self.min_harmful_events_for_inversion == 0 {
            return Err(MemoryError::InvalidInput(
                "min_harmful_events_for_inversion must be >= 1".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Exact integer lookup table for `round(10_000 * 2^(-k/16))` for `k = 0..=16`.
/// Monotonically decreasing from `10_000` (`k=0`) to `5_000` (`k=16`), yielding max error <= 2 bps
/// against IEEE-754 `f64::exp2(-r)` with 100% cross-platform integer determinism!
const EXP2_NEG_SIXTEENTHS_BPS: [u64; 17] = [
    10_000, 9_576, 9_170, 8_781, 8_409, 8_052, 7_711, 7_384, 7_071, 6_771, 6_484, 6_209, 5_946,
    5_694, 5_453, 5_221, 5_000,
];

/// Pure integer deterministic exponential half-life decay:
/// computes `floor(base_bps * 2^(-elapsed_ns / (half_life_days * NS_PER_DAY)))` using exact
/// binary shifts for whole half-lives and linear interpolation over `EXP2_NEG_SIXTEENTHS_BPS` for
/// the fractional half-life remainder.
#[must_use]
pub fn integer_half_life_decay_bps(
    base_bps: u16,
    elapsed_ns: u128,
    half_life_days: u32,
) -> u16 {
    if base_bps == 0 || half_life_days == 0 {
        return 0;
    }
    let half_life_ns = (half_life_days as u128).saturating_mul(NS_PER_DAY as u128);
    if half_life_ns == 0 || elapsed_ns == 0 {
        return base_bps.min(BPS_SCALE as u16);
    }
    let whole_halvings = elapsed_ns / half_life_ns;
    if whole_halvings >= 15 {
        return 0;
    }
    let rem_ns = elapsed_ns % half_life_ns;
    // Map remainder into [0, 16 * 1024] sub-steps for smooth monotonic piecewise linear lookup.
    let scaled = rem_ns.saturating_mul(16 * 1024) / half_life_ns;
    let idx = (scaled / 1024) as usize;
    let frac = (scaled % 1024) as u64;
    let factor_bps = if idx >= 16 {
        5_000_u64
    } else {
        let hi = EXP2_NEG_SIXTEENTHS_BPS[idx];
        let lo = EXP2_NEG_SIXTEENTHS_BPS[idx + 1];
        hi.saturating_sub(((hi - lo) * frac) / 1024)
    };
    let shifted = (u64::from(base_bps) * factor_bps) / (u64::from(BPS_SCALE));
    let decayed = shifted >> (whole_halvings as u32);
    u16::try_from(decayed.min(u64::from(BPS_SCALE))).unwrap_or(BPS_SCALE as u16)
}

/// Complete explainable confidence decay evaluation for one [`MemoryRow`] at `as_of_ns`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecayedConfidenceReport {
    /// Original recorded base confidence (`0..=10_000`).
    pub base_confidence_bps: u16,
    /// Confidence strictly after time-based half-life decay (before feedback adjustment).
    pub time_decayed_bps: u16,
    /// Bounded positive adjustment from helpful outcomes (`<= policy.max_helpful_boost_bps`).
    pub helpful_boost_bps: u16,
    /// Asymmetric negative penalty from harmful outcomes.
    pub harmful_penalty_bps: u16,
    /// Final effective advisory confidence (`0..=10_000`), zeroed if TTL-expired.
    pub effective_confidence_bps: u16,
    /// Whole elapsed days (`>= 0`).
    pub elapsed_days: u64,
    /// True iff `as_of_ns > row.scope.privacy_ttl_until_ns` (hard privacy cutoff!).
    pub expired_by_privacy_ttl: bool,
    /// True iff `effective_confidence_bps < policy.stale_confidence_floor_bps`.
    pub below_stale_floor: bool,
}

/// Evaluates deterministic integer half-life decay and asymmetric feedback penalty for `row` at
/// `as_of_ns`. Refuses negative elapsed time (clock regression) and `Indeterminate` rows.
pub fn evaluate_decayed_confidence(
    row: &MemoryRow,
    feedbacks: &[&MemoryOutcomeFeedback],
    as_of_ns: TimestampNs,
    policy: &TraumaGuardPolicy,
) -> Result<DecayedConfidenceReport, MemoryError> {
    policy.validate()?;
    row.validate_invariants()?;
    if row.state == MemoryLifecycleState::Indeterminate {
        return Err(MemoryError::IndeterminateState(format!(
            "memory '{}' is Indeterminate and cannot compute decayed confidence before reconciliation",
            row.memory_id
        )));
    }
    if as_of_ns.0 < row.recorded_at.0 {
        return Err(MemoryError::InvalidInput(format!(
            "clock regression: as_of_ns ({}) precedes memory '{}' recorded_at ({})",
            as_of_ns.0, row.memory_id, row.recorded_at.0
        )));
    }
    let elapsed_ns = (as_of_ns.0 - row.recorded_at.0) as u128;
    let elapsed_days = (elapsed_ns / (NS_PER_DAY as u128)) as u64;

    if as_of_ns.0 > row.scope.privacy_ttl_until_ns.0 {
        return Ok(DecayedConfidenceReport {
            base_confidence_bps: row.freshness.confidence_bps,
            time_decayed_bps: 0,
            helpful_boost_bps: 0,
            harmful_penalty_bps: 0,
            effective_confidence_bps: 0,
            elapsed_days,
            expired_by_privacy_ttl: true,
            below_stale_floor: true,
        });
    }

    let time_decayed_bps = integer_half_life_decay_bps(
        row.freshness.confidence_bps,
        elapsed_ns,
        row.freshness.decay_half_life_days,
    );

    // Combine row baseline counters plus explicit sealed feedback records!
    let mut helpful_events = row.freshness.helpful_count;
    let mut harmful_penalty_u32 = row
        .freshness
        .harmful_count
        .saturating_mul(u32::from(policy.harmful_unit_penalty_bps));

    for fb in feedbacks {
        if fb.memory_id != row.memory_id {
            continue;
        }
        match fb.outcome {
            FeedbackOutcome::Helpful => {
                helpful_events = helpful_events.saturating_add(1);
            }
            FeedbackOutcome::Neutral => {}
            FeedbackOutcome::Harmful => {
                let unit = u32::from(policy.harmful_unit_penalty_bps)
                    .saturating_mul(fb.severity.weight_multiplier());
                harmful_penalty_u32 = harmful_penalty_u32.saturating_add(unit);
            }
        }
    }

    // Helpful boost is hard-capped AND zeroed if any harmful trauma is present!
    let raw_boost = helpful_events.saturating_mul(u32::from(policy.helpful_bonus_bps));
    let helpful_boost_bps = if harmful_penalty_u32 > 0 {
        0
    } else {
        u16::try_from(raw_boost.min(u32::from(policy.max_helpful_boost_bps)))
            .unwrap_or(policy.max_helpful_boost_bps)
    };
    let harmful_penalty_bps =
        u16::try_from(harmful_penalty_u32.min(BPS_SCALE)).unwrap_or(BPS_SCALE as u16);

    // Effective confidence cannot exceed 10_000, and cannot exceed base + max_helpful_boost!
    let boosted = u32::from(time_decayed_bps)
        .saturating_add(u32::from(helpful_boost_bps))
        .min(BPS_SCALE);
    let effective = boosted.saturating_sub(u32::from(harmful_penalty_bps));
    let effective_confidence_bps = u16::try_from(effective).unwrap_or(0);

    Ok(DecayedConfidenceReport {
        base_confidence_bps: row.freshness.confidence_bps,
        time_decayed_bps,
        helpful_boost_bps,
        harmful_penalty_bps,
        effective_confidence_bps,
        elapsed_days,
        expired_by_privacy_ttl: false,
        below_stale_floor: effective_confidence_bps < policy.stale_confidence_floor_bps,
    })
}

/// Advisory disposition emitted by [`evaluate_trauma_guard`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TraumaGuardDisposition {
    /// Below review threshold; normal advisory posture.
    NormalAdvisory,
    /// Crossed review threshold; blocks automatic promotion and flags operator review.
    HeightenedReviewRequired {
        /// Human-readable reason.
        reason: String,
    },
    /// Crossed rollback threshold; blocks automatic promotion and recommends rollback review.
    SuggestRollbackAndBlockPromotion {
        /// Human-readable reason.
        reason: String,
    },
    /// Crossed inversion threshold or saw Critical harm; MUST invert into an explicit anti-pattern!
    InvertToAntiPatternRequired {
        /// Human-readable reason.
        reason: String,
        /// Exact feedback IDs that triggered anti-pattern inversion.
        trigger_feedback_ids: Vec<String>,
    },
}

/// Complete, auditable trauma-guard assessment for one [`MemoryRow`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TraumaGuardAssessment {
    /// Target memory identifier.
    pub memory_id: String,
    /// Decayed confidence breakdown.
    pub decay: DecayedConfidenceReport,
    /// Weighted harmful trauma score (`0..=10_000 bps`).
    pub trauma_score_bps: u16,
    /// Total harmful events counted (row + sealed feedback).
    pub total_harmful_events: u32,
    /// Distinct failure domains observed across harmful feedback entries.
    pub distinct_harm_domains: usize,
    /// Whether any `HarmSeverity::Critical` event occurred.
    pub saw_critical_harm: bool,
    /// Advisory disposition.
    pub disposition: TraumaGuardDisposition,
    /// True iff automatic promotion MUST be blocked.
    pub blocks_auto_promotion: bool,
    /// True iff operator rollback review is suggested (advisory only!).
    pub suggests_rollback: bool,
    /// Invariant: ALWAYS `false` (trauma guard NEVER grants effect authority!).
    pub grants_effect_authority: bool,
    /// Invariant: ALWAYS `false` (trauma guard NEVER rewrites policy or canonical evidence!).
    pub mutates_policy_or_truth: bool,
}

/// Evaluates the asymmetric trauma guard for `row` using `feedbacks` at `as_of_ns`.
pub fn evaluate_trauma_guard(
    row: &MemoryRow,
    feedbacks: &[&MemoryOutcomeFeedback],
    as_of_ns: TimestampNs,
    policy: &TraumaGuardPolicy,
) -> Result<TraumaGuardAssessment, MemoryError> {
    let decay = evaluate_decayed_confidence(row, feedbacks, as_of_ns, policy)?;

    let mut total_harmful_events = row.freshness.harmful_count;
    let mut trauma_score_u32 = row
        .freshness
        .harmful_count
        .saturating_mul(u32::from(policy.harmful_unit_penalty_bps));
    let mut harm_domains = BTreeSet::new();
    let mut saw_critical_harm = false;
    let mut trigger_feedback_ids = Vec::new();

    for fb in feedbacks {
        if fb.memory_id != row.memory_id {
            continue;
        }
        if fb.outcome == FeedbackOutcome::Harmful {
            total_harmful_events = total_harmful_events.saturating_add(1);
            let delta = u32::from(policy.harmful_unit_penalty_bps)
                .saturating_mul(fb.severity.weight_multiplier());
            trauma_score_u32 = trauma_score_u32.saturating_add(delta);
            if fb.severity == HarmSeverity::Critical {
                saw_critical_harm = true;
            }
            let dom = fb
                .shared_failure_domain
                .clone()
                .unwrap_or_else(|| format!("feedback:{}", fb.feedback_id));
            harm_domains.insert(dom);
            trigger_feedback_ids.push(fb.feedback_id.clone());
        }
    }
    trigger_feedback_ids.sort();
    let trauma_score_bps =
        u16::try_from(trauma_score_u32.min(BPS_SCALE)).unwrap_or(BPS_SCALE as u16);

    let (disposition, blocks_auto_promotion, suggests_rollback) = if saw_critical_harm
        || (trauma_score_bps >= policy.inversion_threshold_bps
            && total_harmful_events >= policy.min_harmful_events_for_inversion)
    {
        (
            TraumaGuardDisposition::InvertToAntiPatternRequired {
                reason: format!(
                    "trauma_score={trauma_score_bps}bps, harmful_events={total_harmful_events}, critical={saw_critical_harm}"
                ),
                trigger_feedback_ids,
            },
            true,
            true,
        )
    } else if trauma_score_bps >= policy.rollback_suggestion_threshold_bps {
        (
            TraumaGuardDisposition::SuggestRollbackAndBlockPromotion {
                reason: format!(
                    "trauma_score={trauma_score_bps}bps >= rollback_threshold={}bps",
                    policy.rollback_suggestion_threshold_bps
                ),
            },
            true,
            true,
        )
    } else if trauma_score_bps >= policy.review_threshold_bps {
        (
            TraumaGuardDisposition::HeightenedReviewRequired {
                reason: format!(
                    "trauma_score={trauma_score_bps}bps >= review_threshold={}bps",
                    policy.review_threshold_bps
                ),
            },
            true,
            false,
        )
    } else {
        (TraumaGuardDisposition::NormalAdvisory, false, false)
    };

    Ok(TraumaGuardAssessment {
        memory_id: row.memory_id.clone(),
        decay,
        trauma_score_bps,
        total_harmful_events,
        distinct_harm_domains: harm_domains.len(),
        saw_critical_harm,
        disposition,
        blocks_auto_promotion,
        suggests_rollback,
        grants_effect_authority: false,
        mutates_policy_or_truth: false,
    })
}

/// Sealed, durable (`FSSINV01` v1) audit receipt proving a harmful operational memory row was
/// inverted into an explicit high-visibility anti-pattern without silently deleting history.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AntiPatternInversionReceipt {
    /// Durable format version (`ANTIPATTERN_INVERSION_VERSION`).
    pub format_version: u32,
    /// Stable receipt identifier.
    pub inversion_id: String,
    /// Original superseded memory ID (preserved in history, never deleted!).
    pub source_memory_id: String,
    /// Canonical digest of the original source row.
    pub source_row_digest: ContentDigest,
    /// Newly sealed high-visibility `MemoryKind::AntiPattern` row.
    pub antipattern_row: MemoryRow,
    /// `Supersedes` edge linking `antipattern_row -> source_memory_id`.
    pub supersedes_edge: MemoryEvidenceEdge,
    /// `Harmed` evidence edges linking every triggering harmful outcome to `antipattern_row`.
    pub harmed_edges: Vec<MemoryEvidenceEdge>,
    /// Weighted trauma score that triggered inversion (bps).
    pub triggering_trauma_score_bps: u16,
    /// Triggering feedback IDs.
    pub trigger_feedback_ids: Vec<String>,
    /// Timestamp of inversion (ns).
    pub inverted_at: TimestampNs,
    /// Invariant: ALWAYS `false`.
    pub grants_effect_authority: bool,
    /// Invariant: ALWAYS `false`.
    pub mutates_policy_or_truth: bool,
    /// Canonical domain-separated SHA-256 commitment over all fields above.
    pub receipt_digest: ContentDigest,
}

impl AntiPatternInversionReceipt {
    /// Returns the `FSS-109` durable format specification (`FSSINV01` v1).
    #[must_use]
    pub fn durable_format() -> DurableFormat {
        DurableFormat::canonical(
            &ANTIPATTERN_INVERSION_MAGIC,
            ANTIPATTERN_INVERSION_VERSION,
            MAX_INVERSION_RECEIPT_WIRE_BYTES,
        )
    }

    fn encode_body(&self, enc: &mut CanonicalEncoder) -> Result<(), MemoryError> {
        enc.u32(self.format_version);
        enc.text(&self.inversion_id);
        enc.text(&self.source_memory_id);
        enc.digest(self.source_row_digest);
        let row_wire = self.antipattern_row.to_wire_bytes()?;
        enc.bytes(&row_wire);
        let sup_wire = self.supersedes_edge.to_wire_bytes()?;
        enc.bytes(&sup_wire);
        enc.u64(self.harmed_edges.len() as u64);
        for e in &self.harmed_edges {
            let ew = e.to_wire_bytes()?;
            enc.bytes(&ew);
        }
        enc.u32(u32::from(self.triggering_trauma_score_bps));
        enc.u64(self.trigger_feedback_ids.len() as u64);
        for fid in &self.trigger_feedback_ids {
            enc.text(fid);
        }
        enc.i128(self.inverted_at.0);
        enc.bool(self.grants_effect_authority);
        enc.bool(self.mutates_policy_or_truth);
        Ok(())
    }

    /// Recomputes the domain-separated SHA-256 digest of this inversion receipt.
    pub fn compute_digest(&self) -> Result<ContentDigest, MemoryError> {
        let mut enc = CanonicalEncoder::new();
        enc.text(ANTIPATTERN_INVERSION_DIGEST_DOMAIN);
        self.encode_body(&mut enc)?;
        let bytes = enc
            .finish_checked()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        Ok(ContentDigest::sha256(&bytes))
    }

    /// Serializes this inversion receipt inside an `FSS-109` `FSSINV01` v1 checksummed envelope.
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, MemoryError> {
        let mut enc = CanonicalEncoder::new();
        self.encode_body(&mut enc)?;
        enc.digest(self.receipt_digest);
        let payload = enc
            .finish_checked()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        Ok(Self::durable_format().encode(&payload)?)
    }

    /// Decodes and verifies an `FSS-109` `FSSINV01` v1 inversion receipt fail-closed.
    pub fn from_wire_bytes(raw: &[u8]) -> Result<Self, MemoryError> {
        let frame = Self::durable_format().decode(raw)?;
        let map_e = |e: fss_core::ContractError| MemoryError::MalformedWire(e.to_string());
        let mut dec = CanonicalDecoder::new(frame.payload());

        let format_version = dec.u32().map_err(map_e)?;
        if format_version != ANTIPATTERN_INVERSION_VERSION {
            return Err(MemoryError::Durable(DurableError::UnknownVersion {
                expected_min: ANTIPATTERN_INVERSION_VERSION,
                expected_max: ANTIPATTERN_INVERSION_VERSION,
                actual: format_version,
            }));
        }
        let inversion_id = dec.text().map_err(map_e)?.to_owned();
        validate_clean_id("inversion_id", &inversion_id)?;
        let source_memory_id = dec.text().map_err(map_e)?.to_owned();
        validate_clean_id("source_memory_id", &source_memory_id)?;
        let source_row_digest = dec.digest().map_err(map_e)?;
        let row_wire = dec.bytes().map_err(map_e)?;
        let antipattern_row = MemoryRow::from_wire_bytes(row_wire)?;
        if antipattern_row.kind != MemoryKind::AntiPattern
            || !antipattern_row.freshness.trauma_inverted
        {
            return Err(MemoryError::MalformedWire(
                "decoded inversion receipt row is not a trauma-inverted AntiPattern".to_owned(),
            ));
        }
        let sup_wire = dec.bytes().map_err(map_e)?;
        let supersedes_edge = MemoryEvidenceEdge::from_wire_bytes(sup_wire)?;
        let edge_len = usize::try_from(dec.u64().map_err(map_e)?)
            .map_err(|_| MemoryError::MalformedWire("harmed_edges len overflow".to_owned()))?;
        if edge_len > 256 {
            return Err(MemoryError::BudgetExceeded {
                bound: "harmed_edges",
                observed: edge_len,
                maximum: 256,
            });
        }
        let mut harmed_edges = Vec::with_capacity(edge_len);
        for _ in 0..edge_len {
            let ew = dec.bytes().map_err(map_e)?;
            harmed_edges.push(MemoryEvidenceEdge::from_wire_bytes(ew)?);
        }
        let triggering_trauma_score_bps = u16::try_from(dec.u32().map_err(map_e)?)
            .map_err(|_| MemoryError::MalformedWire("trauma score overflow".to_owned()))?;
        let fid_len = usize::try_from(dec.u64().map_err(map_e)?)
            .map_err(|_| MemoryError::MalformedWire("trigger_feedback_ids len overflow".to_owned()))?;
        if fid_len > 256 {
            return Err(MemoryError::BudgetExceeded {
                bound: "trigger_feedback_ids",
                observed: fid_len,
                maximum: 256,
            });
        }
        let mut trigger_feedback_ids = Vec::with_capacity(fid_len);
        for _ in 0..fid_len {
            let fid = dec.text().map_err(map_e)?.to_owned();
            validate_clean_id("trigger_feedback_id", &fid)?;
            trigger_feedback_ids.push(fid);
        }
        let inverted_at = TimestampNs(dec.i128().map_err(map_e)?);
        let grants_effect_authority = dec.bool().map_err(map_e)?;
        let mutates_policy_or_truth = dec.bool().map_err(map_e)?;
        if grants_effect_authority || mutates_policy_or_truth {
            return Err(MemoryError::AuthorityRefused(
                "INV-035/080: decoded anti-pattern inversion illegally claimed effect or policy authority"
                    .to_owned(),
            ));
        }
        let receipt_digest = dec.digest().map_err(map_e)?;
        dec.ensure_finished().map_err(map_e)?;

        let rec = Self {
            format_version,
            inversion_id,
            source_memory_id,
            source_row_digest,
            antipattern_row,
            supersedes_edge,
            harmed_edges,
            triggering_trauma_score_bps,
            trigger_feedback_ids,
            inverted_at,
            grants_effect_authority,
            mutates_policy_or_truth,
            receipt_digest,
        };
        let recomputed = rec.compute_digest()?;
        if recomputed != rec.receipt_digest {
            return Err(MemoryError::Durable(DurableError::ChecksumMismatch {
                expected: rec.receipt_digest,
                actual: recomputed,
            }));
        }
        Ok(rec)
    }
}

/// Bounded append-only outcome-feedback & trauma-guard engine bound to an [`OperationalMemoryStore`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TraumaGuardLedger {
    policy: TraumaGuardPolicy,
    feedbacks: BTreeMap<String, MemoryOutcomeFeedback>,
}

impl TraumaGuardLedger {
    /// Creates a new trauma-guard ledger validated against `policy`.
    pub fn new(policy: TraumaGuardPolicy) -> Result<Self, MemoryError> {
        policy.validate()?;
        Ok(Self {
            policy,
            feedbacks: BTreeMap::new(),
        })
    }

    /// Returns the active immutable [`TraumaGuardPolicy`].
    #[must_use]
    pub const fn policy(&self) -> TraumaGuardPolicy {
        self.policy
    }

    /// Records a sealed [`MemoryOutcomeFeedback`] entry idempotently (same ID + same digest is a
    /// no-op; conflicting digest fails closed). Enforces cancellation, anchor bounds, and site match.
    pub fn record_feedback(
        &mut self,
        anchor: &LedgerAnchor,
        row: &MemoryRow,
        feedback: MemoryOutcomeFeedback,
        authority_active: bool,
        cancelled: bool,
    ) -> Result<(), MemoryError> {
        if cancelled {
            return Err(MemoryError::Cancelled);
        }
        if !authority_active {
            return Err(MemoryError::AuthorityRefused(
                "trauma-guard feedback recording authority is revoked".to_owned(),
            ));
        }
        if feedback.memory_id != row.memory_id {
            return Err(MemoryError::InvalidInput(format!(
                "feedback memory_id '{}' != target row '{}'",
                feedback.memory_id, row.memory_id
            )));
        }
        if feedback.site_id != row.scope.site_id {
            return Err(MemoryError::AuthorityRefused(format!(
                "cross-site feedback refused ('{}' != '{}')",
                feedback.site_id, row.scope.site_id
            )));
        }
        if feedback.anchor_seq > anchor.commit_sequence {
            return Err(MemoryError::StaleAnchor(format!(
                "feedback anchor_seq {} exceeds head commit_sequence {}",
                feedback.anchor_seq, anchor.commit_sequence
            )));
        }
        if let Some(existing) = self.feedbacks.get(&feedback.feedback_id) {
            if existing.feedback_digest == feedback.feedback_digest {
                return Ok(());
            }
            return Err(MemoryError::DuplicateConflict(format!(
                "feedback_id '{}' already exists with conflicting digest",
                feedback.feedback_id
            )));
        }
        if self.feedbacks.len() >= MAX_FEEDBACK_ENTRIES {
            return Err(MemoryError::BudgetExceeded {
                bound: "MAX_FEEDBACK_ENTRIES",
                observed: self.feedbacks.len().saturating_add(1),
                maximum: MAX_FEEDBACK_ENTRIES,
            });
        }
        self.feedbacks.insert(feedback.feedback_id.clone(), feedback);
        Ok(())
    }

    /// Returns all sealed feedback records for `memory_id` in canonical `feedback_id` order.
    #[must_use]
    pub fn feedbacks_for(&self, memory_id: &str) -> Vec<&MemoryOutcomeFeedback> {
        self.feedbacks
            .values()
            .filter(|f| f.memory_id == memory_id)
            .collect()
    }

    /// Evaluates decay and trauma-guard escalation for `row` at `as_of_ns`.
    pub fn assess(
        &self,
        row: &MemoryRow,
        as_of_ns: TimestampNs,
    ) -> Result<TraumaGuardAssessment, MemoryError> {
        let fbs = self.feedbacks_for(&row.memory_id);
        evaluate_trauma_guard(row, &fbs, as_of_ns, &self.policy)
    }

    /// Executes immutable anti-pattern inversion when `assess(row, inverted_at)` reaches
    /// [`TraumaGuardDisposition::InvertToAntiPatternRequired`]:
    ///
    /// - Preserves the original row intact in `store` (never deletes historical evidence!);
    /// - Inserts a brand-new high-visibility `MemoryKind::AntiPattern` row with `supersedes = Some(old_id)`;
    /// - Inserts typed `Supersedes` + `Harmed` evidence edges linking the anti-pattern to the old
    ///   row and every triggering harmful outcome;
    /// - Emits a sealed, durable `FSSINV01` v1 [`AntiPatternInversionReceipt`] with
    ///   `grants_effect_authority == false` and `mutates_policy_or_truth == false`.
    #[allow(clippy::too_many_arguments)]
    pub fn invert_memory_to_antipattern(
        &self,
        store: &mut OperationalMemoryStore,
        source_row: &MemoryRow,
        inversion_id: impl Into<String>,
        antipattern_memory_id: impl Into<String>,
        avoidance_warning: impl Into<String>,
        inverted_at: TimestampNs,
        authority_active: bool,
        cancelled: bool,
    ) -> Result<AntiPatternInversionReceipt, MemoryError> {
        if cancelled {
            return Err(MemoryError::Cancelled);
        }
        if !authority_active {
            return Err(MemoryError::AuthorityRefused(
                "anti-pattern inversion authority is revoked".to_owned(),
            ));
        }
        let inversion_id = inversion_id.into();
        let antipattern_memory_id = antipattern_memory_id.into();
        let avoidance_warning = avoidance_warning.into();
        validate_clean_id("inversion_id", &inversion_id)?;
        validate_clean_id("antipattern_memory_id", &antipattern_memory_id)?;
        validate_clean_text("avoidance_warning", &avoidance_warning)?;

        let assessment = self.assess(source_row, inverted_at)?;
        let TraumaGuardDisposition::InvertToAntiPatternRequired {
            trigger_feedback_ids,
            ..
        } = assessment.disposition
        else {
            return Err(MemoryError::InvalidInput(format!(
                "memory '{}' has not crossed anti-pattern inversion threshold (trauma={}bps, harmful={})",
                source_row.memory_id,
                assessment.trauma_score_bps,
                assessment.total_harmful_events
            )));
        };

        let anchor = store.anchor().clone();
        let full_statement = format!(
            "AVOID [inverted from {}]: {}",
            source_row.memory_id, avoidance_warning
        );
        let statement = if full_statement.len() > MAX_MEMORY_STATEMENT_BYTES {
            full_statement[..MAX_MEMORY_STATEMENT_BYTES].to_owned()
        } else {
            full_statement
        };

        let mut scope = source_row.scope.clone();
        scope.policy_epoch = anchor.policy_epoch;
        scope.privacy_epoch = anchor.privacy_epoch;
        if scope.privacy_ttl_until_ns.0 < inverted_at.0 {
            scope.privacy_ttl_until_ns = TimestampNs(inverted_at.0.saturating_add(30 * NS_PER_DAY));
        }

        let mut invalidators = source_row.invalidators.clone();
        if !invalidators.iter().any(|s| s == "trauma_revalidated") && invalidators.len() < 32 {
            invalidators.push("trauma_revalidated".to_owned());
        }

        let antipattern_row = MemoryRow::seal(MemoryRowDraft {
            memory_id: antipattern_memory_id.clone(),
            level: source_row.level,
            kind: MemoryKind::AntiPattern,
            state: MemoryLifecycleState::Accepted,
            statement,
            provenance: ProvenanceClass::Remembered,
            knowledge_state: if source_row.freshness.helpful_count > 0 {
                KnowledgeState::Conflicted
            } else {
                KnowledgeState::Known
            },
            scope,
            recorded_at_anchor_seq: anchor.commit_sequence,
            recorded_at_anchor_digest: anchor.state_root,
            recorded_at: inverted_at,
            freshness: FreshnessSpec {
                confidence_bps: assessment.trauma_score_bps.max(8_000),
                importance_bps: source_row
                    .freshness
                    .importance_bps
                    .max(self.policy.antipattern_importance_floor_bps),
                decay_half_life_days: source_row.freshness.decay_half_life_days.max(90),
                helpful_count: 0,
                harmful_count: assessment.total_harmful_events,
                trauma_inverted: true,
            },
            required_capability: source_row.required_capability.clone(),
            privacy_class: source_row.privacy_class,
            redacted: false,
            tainted: source_row.tainted,
            supersedes: Some(source_row.memory_id.clone()),
            revival_conditions: vec!["root_cause_remediated_and_revalidated".to_owned()],
            invalidators,
            grants_capability: false,
            mutates_policy_or_truth: false,
        })?;

        let supersedes_edge = MemoryEvidenceEdge::seal(MemoryEvidenceEdgeDraft {
            edge_id: format!("edge:inv-sup:{inversion_id}"),
            memory_id: antipattern_memory_id.clone(),
            relation: MemoryEdgeKind::Supersedes,
            target_id: source_row.memory_id.clone(),
            target_digest: source_row.row_digest,
            target_anchor_seq: anchor.commit_sequence,
            shared_failure_domain: Some("domain:trauma-guard-inversion".to_owned()),
            site_id: source_row.scope.site_id.clone(),
            required_capability: source_row.required_capability.clone(),
            privacy_class: source_row.privacy_class,
            redacted: false,
            invalidated: false,
            recorded_at: inverted_at,
        })?;

        let mut harmed_edges = Vec::new();
        for fid in &trigger_feedback_ids {
            if let Some(fb) = self.feedbacks.get(fid) {
                let edge = MemoryEvidenceEdge::seal(MemoryEvidenceEdgeDraft {
                    edge_id: format!("edge:inv-harm:{inversion_id}:{fid}"),
                    memory_id: antipattern_memory_id.clone(),
                    relation: MemoryEdgeKind::Harmed,
                    target_id: fb.feedback_id.clone(),
                    target_digest: fb.evidence_digest,
                    target_anchor_seq: fb.anchor_seq,
                    shared_failure_domain: fb.shared_failure_domain.clone(),
                    site_id: source_row.scope.site_id.clone(),
                    required_capability: source_row.required_capability.clone(),
                    privacy_class: source_row.privacy_class,
                    redacted: false,
                    invalidated: false,
                    recorded_at: inverted_at,
                })?;
                harmed_edges.push(edge);
            }
        }

        // Insert into store cleanly (original row remains intact for complete audit provenance!).
        store.insert_row(antipattern_row.clone(), false)?;
        store.insert_edge(supersedes_edge.clone(), false)?;
        for edge in &harmed_edges {
            store.insert_edge(edge.clone(), false)?;
        }

        let mut receipt = AntiPatternInversionReceipt {
            format_version: MEMORY_FORMAT_VERSION,
            inversion_id,
            source_memory_id: source_row.memory_id.clone(),
            source_row_digest: source_row.row_digest,
            antipattern_row,
            supersedes_edge,
            harmed_edges,
            triggering_trauma_score_bps: assessment.trauma_score_bps,
            trigger_feedback_ids,
            inverted_at,
            grants_effect_authority: false,
            mutates_policy_or_truth: false,
            receipt_digest: ContentDigest::sha256(b"unsealed-inversion-receipt"),
        };
        receipt.receipt_digest = receipt.compute_digest()?;
        Ok(receipt)
    }
}
