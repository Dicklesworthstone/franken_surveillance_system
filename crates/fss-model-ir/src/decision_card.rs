#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Shadow, Canary, Promotion, and Emergency Rollback Decision Cards for immutable model
//! generations (`FSS-148`, `fss-x4a.14.19`, registered family `DEC-MODEL-ROUTE-001`).
//!
//! Composes [`fss_core::decision_card::DecisionCardEvaluator`] (`FSS-197`),
//! [`crate::lifecycle::ModelLifecycleManager`] (`FSS-074`), and [`crate::quotas::MemoryAdmission`]
//! (`FSS-073`) into auditable, hard-clamp-filtered, Pareto-nondominated model rollout Decision
//! Cards with ZERO opaque scoring, ZERO cross-generation score mixing (`MODEL-INV-006`), ZERO
//! foreign production runtime paths (`INV-045`), and ZERO hidden effect authority (`INV-002`):
//!
//! - **Hard clamps first:** foreign runtimes, unverified privacy masks, revoked/retired/quarantined
//!   generations, anti-rollback floor violations (`DOC-045`), cross-generation score-space mixing
//!   (`MODEL-INV-006`), failed quantization gates (`FSS-146`), denied memory admission (except
//!   emergency rollback under `ResourcePressure::Critical`), missing rollback roots, and unmet
//!   shadow/canary stage gates are transparently routed to `clamped_rejections` BEFORE Pareto
//!   ranking.
//! - **Shadow-first framework integration:** every candidate is evaluated through
//!   [`DecisionCardEvaluator::evaluate`], preserving the exact card-agnostic `Blocked`,
//!   `Unavailable`, `Shadow`, and `Allowed` contracts.
//! - **Exact integer Pareto frontier:** evaluates `(divergence_ppm, abstention_ppm,
//!   estimated_latency_us, estimated_memory_bytes)` with explicit dominating-option witnesses.
//! - **Canary auto-rollback state machine:** [`evaluate_canary_health`] detects quarantines,
//!   divergence/abstention/latency/memory breaches, or all-baseline-unavailable `Indeterminate`
//!   windows without ever turning failure or abstention into negative evidence or silent promotion.
//! - **Bounded checksummed binary codec (`FSSMDC01` v1):** fail-closed magic, version, byte-bound,
//!   canonical decoding, and SHA-256 checksum verification.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use fss_core::decision_card::{
    Candidate, CardDefinition, CardEvaluation, CardStatus, DecisionCardEvaluator,
};
use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    ContractError, ModelGeneration, ResourcePressure, TimestampNs,
};

use crate::lifecycle::{
    ActiveModelSnapshot, ModelGenerationDescriptor, ModelGenerationStage, ModelLifecycleManager,
    PPM_SCALE, ShadowDecisionEvidence,
};
use crate::quotas::MemoryAdmission;

/// Registered decision-card family identifier (`architecture/decision_cards.json`).
pub const MODEL_DECISION_CARD_FAMILY_ID: &str = "DEC-MODEL-ROUTE-001";
/// Registered safe fallback declared by `DEC-MODEL-ROUTE-001`.
pub const MODEL_DECISION_CARD_SAFE_FALLBACK: &str = "CPU scalar/reference path";
/// Canonical internal digest domain tag for sealed [`ModelDecisionCard`] commitments (`FSS-148`).
pub const MODEL_DECISION_CARD_DOMAIN: &str = "model_generation_decision_card.v1";
/// Canonical internal digest domain tag for [`CanaryEvidence`] commitments.
pub const CANARY_EVIDENCE_DOMAIN: &str = "model_canary_evidence.v1";
/// Binary wire header magic for serialized model decision cards.
pub const MODEL_CARD_MAGIC: [u8; 8] = *b"FSSMDC01";
/// Supported durable format version for [`ModelDecisionCard`].
pub const MODEL_CARD_VERSION: u32 = 1;
/// Hard ceiling on candidate rollout options evaluated in one decision card.
pub const MAX_MODEL_CARD_OPTIONS: usize = 32;
/// Hard ceiling on sensitivity invalidators attached to one card.
pub const MAX_MODEL_CARD_INVALIDATORS: usize = 32;
/// Hard ceiling on label/reason UTF-8 bytes.
pub const MAX_MODEL_CARD_TEXT_BYTES: usize = 256;
/// Hard ceiling on serialized card wire bytes (512 KiB).
pub const MAX_MODEL_CARD_WIRE_BYTES: usize = 512 * 1024;
/// Maximum canary traffic fraction (`500_000 ppm` = 50% of traffic; full promotion is a separate phase).
pub const MAX_CANARY_TRAFFIC_PPM: u32 = 500_000;

/// Rollout phase evaluated by one candidate option in a [`ModelDecisionCard`].
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ModelRolloutPhase {
    /// Observational shadow rollout (`0%` production authority; never serves production).
    Shadow = 1,
    /// Bounded canary slice (`1..=500_000 ppm`) requiring satisfied shadow evidence and rollback root.
    Canary = 2,
    /// Full generation promotion candidate requiring satisfied shadow + canary + rollback root.
    FullPromotion = 3,
    /// Immediate emergency rollback to an immutable `RetainedRollback` generation.
    EmergencyRollback = 4,
}

impl ModelRolloutPhase {
    /// Stable lowercase machine label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Shadow => "shadow",
            Self::Canary => "canary",
            Self::FullPromotion => "full_promotion",
            Self::EmergencyRollback => "emergency_rollback",
        }
    }

    const fn tag(self) -> u8 {
        self as u8
    }

    fn from_tag(tag: u8) -> Result<Self, ContractError> {
        match tag {
            1 => Ok(Self::Shadow),
            2 => Ok(Self::Canary),
            3 => Ok(Self::FullPromotion),
            4 => Ok(Self::EmergencyRollback),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

impl CanonicalEncode for ModelRolloutPhase {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u8(self.tag());
    }
}

impl CanonicalDecode for ModelRolloutPhase {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::from_tag(decoder.u8()?)
    }
}

/// Safe operator/agent recovery guidance for a refused [`ModelDecisionCard`] operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ModelCardGuidance {
    /// Fix invalid candidate descriptors, duplicate option IDs, or out-of-range canary bounds.
    RepairDecisionInputs,
    /// Re-authorize revoked planning/privacy authority or remove forbidden effect-authority flags.
    ReauthorizePlanningContext,
    /// Rebase onto the current head snapshot/anchor before re-evaluating rollout candidates.
    RebaseStaleAnchor,
    /// Reconcile the pending indeterminate lifecycle transition before evaluating new promotions.
    ReconcileIndeterminateTransition,
    /// Keep the safe fallback (`CPU scalar/reference path`) until a policy-compliant option exists.
    RetainSafeFallback,
    /// Cooperative cancellation observed; retry when ready.
    RetryWhenReady,
    /// Reject corrupt, truncated, or unsupported binary card wire bytes.
    RejectCorruptCard,
}

/// Typed fail-closed error returned by [`ModelDecisionCardBuilder`] or [`ModelDecisionCard`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ModelCardError {
    /// Invalid descriptor, canary traffic fraction, duplicate option ID, or label bound.
    InvalidInput(String),
    /// Revoked authority/privacy or illegal `grants_effect_authority = true` (`INV-002`).
    AuthorityRefused(String),
    /// Stale anchor or mismatched active snapshot basis.
    StaleAnchor(String),
    /// An unresolved indeterminate lifecycle transition blocks new promotion evaluation (`INV-013`).
    IndeterminateTransitionPending(String),
    /// Every candidate option failed hard clamps; caller MUST retain `safe_fallback`.
    AllOptionsClamped {
        /// Number of candidates rejected by hard clamps.
        clamped_count: usize,
        /// Registered safe fallback to retain (`DEC-MODEL-ROUTE-001`).
        safe_fallback: &'static str,
    },
    /// Cooperative cancellation observed before card emission.
    Cancelled,
    /// Candidate count or wire length exceeded hard ceilings.
    BoundsExceeded {
        /// Observed size or count.
        observed: usize,
        /// Hard upper bound.
        maximum: usize,
    },
    /// Binary card lacked [`MODEL_CARD_MAGIC`].
    InvalidMagic,
    /// Binary card declared an unsupported format version.
    UnsupportedVersion {
        /// Observed format version.
        version: u32,
    },
    /// Binary card was truncated, trailing-garbage, or structurally invalid.
    MalformedWire(String),
    /// Binary card SHA-256 checksum failed verification.
    ChecksumMismatch,
    /// Canonical encoder failure.
    Encoding(String),
}

impl ModelCardError {
    /// Stable canonical machine error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "ERR-MODEL-DECISION-CARD-INVALID-INPUT-001",
            Self::AuthorityRefused(_) => "ERR-MODEL-DECISION-CARD-AUTHORITY-001",
            Self::StaleAnchor(_) => "ERR-MODEL-DECISION-CARD-STALE-ANCHOR-001",
            Self::IndeterminateTransitionPending(_) => "ERR-MODEL-DECISION-CARD-INDETERMINATE-001",
            Self::AllOptionsClamped { .. } => "ERR-MODEL-DECISION-CARD-ALL-CLAMPED-001",
            Self::Cancelled => "ERR-MODEL-DECISION-CARD-CANCELLED-001",
            Self::BoundsExceeded { .. } => "ERR-MODEL-DECISION-CARD-BOUNDS-001",
            Self::InvalidMagic => "ERR-MODEL-DECISION-CARD-INVALID-MAGIC-001",
            Self::UnsupportedVersion { .. } => "ERR-MODEL-DECISION-CARD-UNSUPPORTED-VERSION-001",
            Self::MalformedWire(_) => "ERR-MODEL-DECISION-CARD-MALFORMED-WIRE-001",
            Self::ChecksumMismatch => "ERR-MODEL-DECISION-CARD-CHECKSUM-MISMATCH-001",
            Self::Encoding(_) => "ERR-MODEL-DECISION-CARD-ENCODING-001",
        }
    }

    /// Safe recovery guidance paired with this error.
    #[must_use]
    pub const fn guidance(&self) -> ModelCardGuidance {
        match self {
            Self::InvalidInput(_) | Self::BoundsExceeded { .. } | Self::Encoding(_) => {
                ModelCardGuidance::RepairDecisionInputs
            }
            Self::AuthorityRefused(_) => ModelCardGuidance::ReauthorizePlanningContext,
            Self::StaleAnchor(_) => ModelCardGuidance::RebaseStaleAnchor,
            Self::IndeterminateTransitionPending(_) => {
                ModelCardGuidance::ReconcileIndeterminateTransition
            }
            Self::AllOptionsClamped { .. } => ModelCardGuidance::RetainSafeFallback,
            Self::Cancelled => ModelCardGuidance::RetryWhenReady,
            Self::InvalidMagic
            | Self::UnsupportedVersion { .. }
            | Self::MalformedWire(_)
            | Self::ChecksumMismatch => ModelCardGuidance::RejectCorruptCard,
        }
    }
}

impl fmt::Display for ModelCardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg) => write!(f, "{}: {msg}", self.code()),
            Self::AuthorityRefused(msg) => write!(f, "{}: {msg}", self.code()),
            Self::StaleAnchor(msg) => write!(f, "{}: {msg}", self.code()),
            Self::IndeterminateTransitionPending(msg) => write!(f, "{}: {msg}", self.code()),
            Self::AllOptionsClamped {
                clamped_count,
                safe_fallback,
            } => write!(
                f,
                "{}: all {clamped_count} candidate option(s) failed hard clamps; retain safe fallback '{safe_fallback}'",
                self.code()
            ),
            Self::Cancelled => write!(f, "{}: cooperative cancellation requested", self.code()),
            Self::BoundsExceeded { observed, maximum } => write!(
                f,
                "{}: observed {observed} exceeds hard ceiling {maximum}",
                self.code()
            ),
            Self::InvalidMagic => write!(f, "{}: invalid binary card magic", self.code()),
            Self::UnsupportedVersion { version } => {
                write!(
                    f,
                    "{}: unsupported binary card version {version}",
                    self.code()
                )
            }
            Self::MalformedWire(msg) => write!(f, "{}: malformed wire bytes: {msg}", self.code()),
            Self::ChecksumMismatch => {
                write!(f, "{}: binary card SHA-256 checksum mismatch", self.code())
            }
            Self::Encoding(msg) => write!(f, "{}: canonical encoding error: {msg}", self.code()),
        }
    }
}

impl Error for ModelCardError {}

fn validate_card_text(field: &'static str, text: &str) -> Result<(), ModelCardError> {
    if text.is_empty() || text.len() > MAX_MODEL_CARD_TEXT_BYTES {
        return Err(ModelCardError::InvalidInput(format!(
            "{field} length {} must be in 1..={MAX_MODEL_CARD_TEXT_BYTES}",
            text.len()
        )));
    }
    if text.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ModelCardError::InvalidInput(format!(
            "{field} contains forbidden control characters"
        )));
    }
    Ok(())
}

const fn ceil_ppm(numerator: u64, denominator: u64) -> u32 {
    if numerator == 0 || denominator == 0 {
        return 0;
    }
    let scaled = (numerator as u128).saturating_mul(PPM_SCALE as u128);
    let q = scaled.div_ceil(denominator as u128);
    if q > PPM_SCALE as u128 {
        PPM_SCALE as u32
    } else {
        q as u32
    }
}

/// Observed paired telemetry from a bounded canary slice rollout.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanaryEvidence {
    /// Candidate generation evaluated in canary.
    pub generation: ModelGeneration,
    /// Traffic share allocated to the canary slice (`1..=500_000 ppm`).
    pub traffic_ppm: u32,
    /// Total canary invocations observed.
    pub total_runs: u64,
    /// Runs matching the paired baseline generation.
    pub matched_runs: u64,
    /// Runs diverging from the paired baseline generation.
    pub diverged_runs: u64,
    /// Runs where baseline was unavailable (counted honestly; never treated as matched or failed).
    pub baseline_unavailable_runs: u64,
    /// Runs where candidate abstained.
    pub abstained_runs: u64,
    /// Runs where candidate quarantined / panicked / tripped safety bounds.
    pub quarantined_runs: u64,
    /// Observed 95th-percentile canary latency in microseconds.
    pub p95_latency_us: u64,
    /// Observed peak canary working-set memory in bytes.
    pub peak_memory_bytes: u64,
}

impl CanaryEvidence {
    /// Validates internal count consistency (`matched + diverged + unavailable + abstained + quarantined == total`).
    ///
    /// # Errors
    ///
    /// Returns [`ModelCardError::InvalidInput`] if traffic share is outside `1..=MAX_CANARY_TRAFFIC_PPM`
    /// or outcome counts do not sum to `total_runs`.
    pub fn validate(&self) -> Result<(), ModelCardError> {
        if self.traffic_ppm == 0 || self.traffic_ppm > MAX_CANARY_TRAFFIC_PPM {
            return Err(ModelCardError::InvalidInput(format!(
                "canary traffic_ppm {} must be in 1..={MAX_CANARY_TRAFFIC_PPM}",
                self.traffic_ppm
            )));
        }
        let sum = self
            .matched_runs
            .saturating_add(self.diverged_runs)
            .saturating_add(self.baseline_unavailable_runs)
            .saturating_add(self.abstained_runs)
            .saturating_add(self.quarantined_runs);
        if sum != self.total_runs {
            return Err(ModelCardError::InvalidInput(format!(
                "canary outcome counts sum {sum} != total_runs {}",
                self.total_runs
            )));
        }
        Ok(())
    }

    /// Ceiling-rounded divergence rate in ppm over paired runs (`total - baseline_unavailable`).
    #[must_use]
    pub const fn divergence_ppm(&self) -> u32 {
        let paired = self
            .total_runs
            .saturating_sub(self.baseline_unavailable_runs);
        ceil_ppm(self.diverged_runs, paired)
    }

    /// Ceiling-rounded abstention rate in ppm over all canary runs.
    #[must_use]
    pub const fn abstention_ppm(&self) -> u32 {
        ceil_ppm(self.abstained_runs, self.total_runs)
    }

    /// Canonical SHA-256 commitment digest over this canary evidence window.
    #[must_use]
    pub fn evidence_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(CANARY_EVIDENCE_DOMAIN);
        enc.text(self.generation.as_str());
        enc.u32(self.traffic_ppm);
        enc.u64(self.total_runs);
        enc.u64(self.matched_runs);
        enc.u64(self.diverged_runs);
        enc.u64(self.baseline_unavailable_runs);
        enc.u64(self.abstained_runs);
        enc.u64(self.quarantined_runs);
        enc.u64(self.p95_latency_us);
        enc.u64(self.peak_memory_bytes);
        ContentDigest::sha256(&enc.finish())
    }
}

/// Hard policy thresholds governing canary continuation, promotion eligibility, and auto-rollback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CanaryRollbackThresholds {
    /// Minimum total paired canary runs before promotion eligibility (`>= 1`).
    pub min_paired_runs: u64,
    /// Maximum allowed divergence rate in ppm (`0..=1_000_000`).
    pub max_divergence_ppm: u32,
    /// Maximum allowed abstention rate in ppm (`0..=1_000_000`).
    pub max_abstention_ppm: u32,
    /// Hard upper ceiling on 95th-percentile latency in microseconds.
    pub max_p95_latency_us: u64,
    /// Hard upper ceiling on peak memory in bytes.
    pub max_peak_memory_bytes: u64,
}

impl Default for CanaryRollbackThresholds {
    fn default() -> Self {
        Self {
            min_paired_runs: 100,
            max_divergence_ppm: 25_000,  // 2.5%
            max_abstention_ppm: 50_000,  // 5.0%
            max_p95_latency_us: 100_000, // 100 ms
            max_peak_memory_bytes: 256 * 1024 * 1024,
        }
    }
}

/// Deterministic disposition emitted by [`evaluate_canary_health`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CanaryDisposition {
    /// Healthy so far, but fewer than `min_paired_runs` observed; keep running canary.
    ContinueCanary {
        /// Observed paired runs.
        paired_runs: u64,
        /// Minimum paired runs required before promotion card admission.
        required_runs: u64,
    },
    /// Canary gates satisfied; eligible to appear in a promotion Decision Card (grants zero effect authority).
    EligibleForPromotionCard {
        /// Canonical digest of the verified canary evidence window.
        evidence_digest: ContentDigest,
        /// Observed divergence rate in ppm.
        divergence_ppm: u32,
        /// Observed abstention rate in ppm.
        abstention_ppm: u32,
    },
    /// Canary breached safety, quarantine, divergence, abstention, latency, or memory bounds:
    /// recommend immediate rollback to `rollback_target` (or safe fallback).
    TriggerRollback {
        /// Concrete threshold breach reason(s).
        reasons: Vec<String>,
        /// Retained rollback target generation, if present.
        recommended_target: Option<ModelGeneration>,
        /// Registered safe fallback (`DEC-MODEL-ROUTE-001`).
        safe_fallback: &'static str,
    },
    /// Baseline was unavailable for every observed run; cannot claim agreement or divergence.
    Indeterminate {
        /// Explicit explanation of missing baseline observability.
        reason: String,
    },
}

/// Evaluates live canary telemetry against [`CanaryRollbackThresholds`] deterministically.
///
/// Zero tolerance on any quarantine (`quarantined_runs > 0` triggers immediate rollback).
/// When `total_runs > 0` and every run had `baseline_unavailable`, returns
/// [`CanaryDisposition::Indeterminate`] rather than treating missing baseline comparisons as
/// agreement or failure (`INV-006`).
///
/// # Errors
///
/// Returns [`ModelCardError::InvalidInput`] if `evidence` fails internal consistency validation.
pub fn evaluate_canary_health(
    evidence: &CanaryEvidence,
    thresholds: CanaryRollbackThresholds,
    rollback_target: Option<ModelGeneration>,
) -> Result<CanaryDisposition, ModelCardError> {
    evidence.validate()?;
    let mut rollback_reasons = Vec::new();
    if evidence.quarantined_runs > 0 {
        rollback_reasons.push(format!(
            "quarantined_runs={} > 0 (zero-tolerance quarantine rollback)",
            evidence.quarantined_runs
        ));
    }
    if evidence.p95_latency_us > thresholds.max_p95_latency_us {
        rollback_reasons.push(format!(
            "p95_latency_us={} exceeds max_p95_latency_us={}",
            evidence.p95_latency_us, thresholds.max_p95_latency_us
        ));
    }
    if evidence.peak_memory_bytes > thresholds.max_peak_memory_bytes {
        rollback_reasons.push(format!(
            "peak_memory_bytes={} exceeds max_peak_memory_bytes={}",
            evidence.peak_memory_bytes, thresholds.max_peak_memory_bytes
        ));
    }

    let paired_runs = evidence
        .total_runs
        .saturating_sub(evidence.baseline_unavailable_runs);
    let div_ppm = evidence.divergence_ppm();
    let abs_ppm = evidence.abstention_ppm();
    if paired_runs > 0 && div_ppm > thresholds.max_divergence_ppm {
        rollback_reasons.push(format!(
            "divergence_ppm={div_ppm} exceeds max_divergence_ppm={}",
            thresholds.max_divergence_ppm
        ));
    }
    if evidence.total_runs > 0 && abs_ppm > thresholds.max_abstention_ppm {
        rollback_reasons.push(format!(
            "abstention_ppm={abs_ppm} exceeds max_abstention_ppm={}",
            thresholds.max_abstention_ppm
        ));
    }

    if !rollback_reasons.is_empty() {
        return Ok(CanaryDisposition::TriggerRollback {
            reasons: rollback_reasons,
            recommended_target: rollback_target,
            safe_fallback: MODEL_DECISION_CARD_SAFE_FALLBACK,
        });
    }

    if evidence.total_runs > 0 && paired_runs == 0 {
        return Ok(CanaryDisposition::Indeterminate {
            reason: format!(
                "all {} canary run(s) lacked baseline availability; cannot certify parity",
                evidence.total_runs
            ),
        });
    }

    if paired_runs < thresholds.min_paired_runs {
        return Ok(CanaryDisposition::ContinueCanary {
            paired_runs,
            required_runs: thresholds.min_paired_runs,
        });
    }

    Ok(CanaryDisposition::EligibleForPromotionCard {
        evidence_digest: evidence.evidence_digest(),
        divergence_ppm: div_ppm,
        abstention_ppm: abs_ppm,
    })
}

/// Caller-supplied authority, pressure, and anchor context for constructing a [`ModelDecisionCard`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelDecisionContext {
    /// Stable card identifier (e.g. `"card:model:yolox-v2:canary"`).
    pub card_id: String,
    /// Exact pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Planning principal (advisory cognition only).
    pub authority_principal: String,
    /// True iff planning read authority is currently active (false -> fail closed).
    pub authority_active: bool,
    /// True iff privacy projection is authorized (false -> fail closed).
    pub privacy_authorized: bool,
    /// Registry execution status for `DEC-MODEL-ROUTE-001` (`Admitted` or `Planned`).
    pub card_status: CardStatus,
    /// Current host resource pressure.
    pub pressure: ResourcePressure,
    /// Minimum admissible monotonic `sequence_order` (`DOC-045` anti-rollback floor).
    pub anti_rollback_floor_seq: u64,
    /// Current atomic active model snapshot, if a generation is already active (`FORMAL-007`).
    pub active_snapshot: Option<ActiveModelSnapshot>,
    /// Active score-space generation identifier (prevents silent cross-generation mixing `MODEL-INV-006`).
    pub active_score_space: Option<String>,
    /// Canary thresholds enforced when evaluating `Canary` or `FullPromotion` candidates.
    pub canary_thresholds: CanaryRollbackThresholds,
    /// True if the caller's anchor is stale relative to head (fails closed with `StaleAnchor`).
    pub stale_anchor: bool,
    /// True if an indeterminate lifecycle transition is still unresolved (`INV-013`).
    pub pending_indeterminate_transition: bool,
    /// True if cooperative cancellation has been requested.
    pub cancelled: bool,
    /// MUST ALWAYS be `false`; any `true` fails closed (`INV-002`).
    pub grants_effect_authority: bool,
    /// Caller timestamp when this card is evaluated.
    pub evaluated_at: TimestampNs,
}

/// One candidate model rollout action offered to [`ModelDecisionCardBuilder`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelRolloutCandidate {
    /// Unique option identifier within this card.
    pub option_id: String,
    /// Rollout phase proposed for this generation.
    pub phase: ModelRolloutPhase,
    /// Full immutable model generation descriptor (`INV-044`, `INV-045`).
    pub descriptor: ModelGenerationDescriptor,
    /// Current lifecycle stage of this generation.
    pub stage: ModelGenerationStage,
    /// Canary traffic share in ppm (`0` for Shadow/Rollback, `1..=500_000` for Canary, `1_000_000` for FullPromotion).
    pub traffic_ppm: u32,
    /// Observational shadow readiness evidence from `ModelLifecycleManager`.
    pub shadow_evidence: Option<ShadowDecisionEvidence>,
    /// Optional canary window evidence (required for `FullPromotion`).
    pub canary_evidence: Option<CanaryEvidence>,
    /// Optional `FSS-146` quantization quality gate result (`Some(false)` trips hard clamp).
    pub quant_gate_passed: Option<bool>,
    /// Retained rollback snapshot/root digest (required for `Canary` & `FullPromotion`).
    pub rollback_root: Option<ContentDigest>,
    /// Score-space generation identifier emitted by this model generation.
    pub score_space_generation: String,
    /// Whether the caller claims this generation reuses the active score space (`MODEL-INV-006`).
    pub claims_shared_score_space: bool,
    /// Memory-pressure admission posture (`FSS-073`).
    pub memory_admission: MemoryAdmission,
    /// Estimated p95 inference latency in microseconds.
    pub estimated_latency_us: u64,
    /// Estimated peak memory footprint in bytes.
    pub estimated_memory_bytes: u64,
    /// MUST be `false` in production (`INV-045` pure-Rust production enforcement).
    pub uses_foreign_runtime: bool,
    /// MUST be `true` (`INV-017` privacy-mask dominance before model consumption).
    pub privacy_mask_verified: bool,
}

/// Exact integer multi-objective cost/quality vector for Pareto dominance comparison (minimize all 4).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ModelObjectiveVector {
    /// Ceiling-rounded divergence rate in ppm (`0..=1_000_000`).
    pub divergence_ppm: u32,
    /// Ceiling-rounded abstention rate in ppm (`0..=1_000_000`).
    pub abstention_ppm: u32,
    /// Estimated p95 latency in microseconds.
    pub estimated_latency_us: u64,
    /// Estimated peak working-set memory in bytes.
    pub estimated_memory_bytes: u64,
}

impl ModelObjectiveVector {
    /// Returns `true` iff `self` weakly dominates `other` on every axis and strictly improves at
    /// least one axis.
    #[must_use]
    pub const fn strictly_dominates(&self, other: &Self) -> bool {
        let le_all = self.divergence_ppm <= other.divergence_ppm
            && self.abstention_ppm <= other.abstention_ppm
            && self.estimated_latency_us <= other.estimated_latency_us
            && self.estimated_memory_bytes <= other.estimated_memory_bytes;
        let lt_any = self.divergence_ppm < other.divergence_ppm
            || self.abstention_ppm < other.abstention_ppm
            || self.estimated_latency_us < other.estimated_latency_us
            || self.estimated_memory_bytes < other.estimated_memory_bytes;
        le_all && lt_any
    }
}

impl CanonicalEncode for ModelObjectiveVector {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u32(self.divergence_ppm);
        encoder.u32(self.abstention_ppm);
        encoder.u64(self.estimated_latency_us);
        encoder.u64(self.estimated_memory_bytes);
    }
}

impl CanonicalDecode for ModelObjectiveVector {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Ok(Self {
            divergence_ppm: decoder.u32()?,
            abstention_ppm: decoder.u32()?,
            estimated_latency_us: decoder.u64()?,
            estimated_memory_bytes: decoder.u64()?,
        })
    }
}

/// One candidate option rejected by one or more hard clamps BEFORE Pareto ranking.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClampedModelOption {
    /// Rejected option identifier.
    pub option_id: String,
    /// Target model generation.
    pub generation: ModelGeneration,
    /// Proposed rollout phase.
    pub phase: ModelRolloutPhase,
    /// Non-empty list of hard clamp identifiers tripped.
    pub tripped_clamps: Vec<String>,
    /// Safe fallback carried by `DecisionCardEvaluator`.
    pub safe_fallback: String,
}

impl CanonicalEncode for ClampedModelOption {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.option_id);
        encoder.text(self.generation.as_str());
        self.phase.encode_canonical(encoder);
        encoder.u64(self.tripped_clamps.len() as u64);
        for clamp in &self.tripped_clamps {
            encoder.text(clamp);
        }
        encoder.text(&self.safe_fallback);
    }
}

impl CanonicalDecode for ClampedModelOption {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let option_id = decoder.text()?.to_owned();
        let gen_raw = decoder.text()?;
        let generation = ModelGeneration::parse(gen_raw)?;
        let phase = ModelRolloutPhase::decode_canonical(decoder)?;
        let clamp_len =
            usize::try_from(decoder.u64()?).map_err(|_| ContractError::InvalidIdentifier)?;
        if clamp_len == 0 || clamp_len > 32 {
            return Err(ContractError::InvalidIdentifier);
        }
        let mut tripped_clamps = Vec::with_capacity(clamp_len);
        for _ in 0..clamp_len {
            tripped_clamps.push(decoder.text()?.to_owned());
        }
        let safe_fallback = decoder.text()?.to_owned();
        Ok(Self {
            option_id,
            generation,
            phase,
            tripped_clamps,
            safe_fallback,
        })
    }
}

/// One admissible option surviving hard clamps on the Pareto frontier.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelFrontierOption {
    /// Option identifier.
    pub option_id: String,
    /// Immutable model generation.
    pub generation: ModelGeneration,
    /// Canonical digest of the full [`ModelGenerationDescriptor`].
    pub descriptor_digest: ContentDigest,
    /// Proposed rollout phase.
    pub phase: ModelRolloutPhase,
    /// Canary / rollout traffic share in ppm.
    pub traffic_ppm: u32,
    /// Card-agnostic [`DecisionCardEvaluator`] disposition (`"shadow"` or `"allowed"`).
    pub framework_disposition: String,
    /// Whether paired shadow/canary outcome evidence backed this option.
    pub paired_evidence: bool,
    /// Exact retained rollback root digest bound to this option, if present.
    pub rollback_root: Option<ContentDigest>,
    /// Exact integer multi-objective cost/quality vector.
    pub objectives: ModelObjectiveVector,
}

impl CanonicalEncode for ModelFrontierOption {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.option_id);
        encoder.text(self.generation.as_str());
        encoder.digest(self.descriptor_digest);
        self.phase.encode_canonical(encoder);
        encoder.u32(self.traffic_ppm);
        encoder.text(&self.framework_disposition);
        encoder.bool(self.paired_evidence);
        match self.rollback_root {
            Some(d) => {
                encoder.bool(true);
                encoder.digest(d);
            }
            None => encoder.bool(false),
        }
        self.objectives.encode_canonical(encoder);
    }
}

impl CanonicalDecode for ModelFrontierOption {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let option_id = decoder.text()?.to_owned();
        let generation = ModelGeneration::parse(decoder.text()?)?;
        let descriptor_digest = decoder.digest()?;
        let phase = ModelRolloutPhase::decode_canonical(decoder)?;
        let traffic_ppm = decoder.u32()?;
        let framework_disposition = decoder.text()?.to_owned();
        let paired_evidence = decoder.bool()?;
        let rollback_root = if decoder.bool()? {
            Some(decoder.digest()?)
        } else {
            None
        };
        let objectives = ModelObjectiveVector::decode_canonical(decoder)?;
        Ok(Self {
            option_id,
            generation,
            descriptor_digest,
            phase,
            traffic_ppm,
            framework_disposition,
            paired_evidence,
            rollback_root,
            objectives,
        })
    }
}

/// One admissible option dominated on every objective axis by another frontier option.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DominatedModelOption {
    /// Dominated option details.
    pub option: ModelFrontierOption,
    /// Exact identifier of a nondominated option that strictly dominates `option`.
    pub dominated_by: String,
}

impl CanonicalEncode for DominatedModelOption {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        self.option.encode_canonical(encoder);
        encoder.text(&self.dominated_by);
    }
}

impl CanonicalDecode for DominatedModelOption {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let option = ModelFrontierOption::decode_canonical(decoder)?;
        let dominated_by = decoder.text()?.to_owned();
        Ok(Self {
            option,
            dominated_by,
        })
    }
}

/// Sealed, deterministic Shadow / Canary / Promotion / Rollback Decision Card for model
/// generations (`FSS-148`, `DEC-MODEL-ROUTE-001`). Strictly derived cognition; never grants
/// effect authority (`grants_effect_authority == false`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelDecisionCard {
    /// Durable format version (`MODEL_CARD_VERSION`).
    pub format_version: u32,
    /// Stable card identifier.
    pub card_id: String,
    /// Registered decision family (`DEC-MODEL-ROUTE-001`).
    pub family_id: String,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Planning principal (advisory only).
    pub authority_principal: String,
    /// Active atomic model snapshot digest at card construction (`FORMAL-007`), if any.
    pub active_snapshot_digest: Option<ContentDigest>,
    /// Active model generation at card construction, if any.
    pub active_generation: Option<ModelGeneration>,
    /// Host resource pressure at evaluation.
    pub pressure: ResourcePressure,
    /// Anti-rollback sequence floor enforced (`DOC-045`).
    pub anti_rollback_floor_seq: u64,
    /// Registered safe fallback (`"CPU scalar/reference path"`).
    pub safe_fallback: String,
    /// True iff `card_status == CardStatus::Planned` (all candidates unavailable).
    pub family_unavailable: bool,
    /// Candidates rejected by hard clamps BEFORE Pareto ranking.
    pub clamped_rejections: Vec<ClampedModelOption>,
    /// Mutually nondominated Pareto frontier options.
    pub pareto_frontier: Vec<ModelFrontierOption>,
    /// Admissible options strictly dominated by a frontier option, with explicit witnesses.
    pub dominated_options: Vec<DominatedModelOption>,
    /// Explicit invalidators that require recomputing this card.
    pub invalidators: Vec<String>,
    /// Expected post-action proof required if an operator separately authorizes activation.
    pub expected_proof: String,
    /// Always `false`: a Decision Card never grants activation or rollback effect authority.
    pub grants_effect_authority: bool,
    /// Caller timestamp when sealed.
    pub evaluated_at: TimestampNs,
    /// Canonical domain-separated SHA-256 commitment digest over every field above.
    pub card_digest: ContentDigest,
}

impl ModelDecisionCard {
    fn compute_digest(&self) -> Result<ContentDigest, ModelCardError> {
        let mut enc = CanonicalEncoder::new();
        enc.text(MODEL_DECISION_CARD_DOMAIN);
        self.encode_body(&mut enc);
        let bytes = enc
            .finish_checked()
            .map_err(|e| ModelCardError::Encoding(e.to_string()))?;
        Ok(ContentDigest::sha256(&bytes))
    }

    fn encode_body(&self, enc: &mut CanonicalEncoder) {
        enc.u32(self.format_version);
        enc.text(&self.card_id);
        enc.text(&self.family_id);
        enc.digest(self.contract_basis_digest);
        enc.text(&self.authority_principal);
        match self.active_snapshot_digest {
            Some(d) => {
                enc.bool(true);
                enc.digest(d);
            }
            None => enc.bool(false),
        }
        match &self.active_generation {
            Some(g) => {
                enc.bool(true);
                enc.text(g.as_str());
            }
            None => enc.bool(false),
        }
        enc.u8(pressure_tag(self.pressure));
        enc.u64(self.anti_rollback_floor_seq);
        enc.text(&self.safe_fallback);
        enc.bool(self.family_unavailable);
        enc.u64(self.clamped_rejections.len() as u64);
        for c in &self.clamped_rejections {
            c.encode_canonical(enc);
        }
        enc.u64(self.pareto_frontier.len() as u64);
        for f in &self.pareto_frontier {
            f.encode_canonical(enc);
        }
        enc.u64(self.dominated_options.len() as u64);
        for d in &self.dominated_options {
            d.encode_canonical(enc);
        }
        enc.u64(self.invalidators.len() as u64);
        for inv in &self.invalidators {
            enc.text(inv);
        }
        enc.text(&self.expected_proof);
        enc.bool(self.grants_effect_authority);
        enc.i128(self.evaluated_at.0);
    }

    /// Serializes this sealed Decision Card into a bounded, checksummed binary wire frame
    /// (`FSSMDC01` v1 + body + 32-byte SHA-256 trailer).
    ///
    /// # Errors
    ///
    /// Returns [`ModelCardError::BoundsExceeded`] or [`ModelCardError::Encoding`] if serialization
    /// fails or exceeds [`MAX_MODEL_CARD_WIRE_BYTES`].
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, ModelCardError> {
        let mut body_enc = CanonicalEncoder::new();
        self.encode_body(&mut body_enc);
        body_enc.digest(self.card_digest);
        let body = body_enc
            .finish_checked()
            .map_err(|e| ModelCardError::Encoding(e.to_string()))?;

        let total_len = 8 + 4 + 4 + body.len() + 32;
        if total_len > MAX_MODEL_CARD_WIRE_BYTES {
            return Err(ModelCardError::BoundsExceeded {
                observed: total_len,
                maximum: MAX_MODEL_CARD_WIRE_BYTES,
            });
        }
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&MODEL_CARD_MAGIC);
        out.extend_from_slice(&self.format_version.to_be_bytes());
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(&body);
        let checksum = ContentDigest::sha256(&out);
        out.extend_from_slice(&checksum.bytes());
        Ok(out)
    }

    /// Decodes and verifies a checksummed `FSSMDC01` v1 binary wire frame fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`ModelCardError::InvalidMagic`], [`ModelCardError::UnsupportedVersion`],
    /// [`ModelCardError::ChecksumMismatch`], [`ModelCardError::MalformedWire`], or
    /// [`ModelCardError::AuthorityRefused`] if any integrity or invariant check fails.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, ModelCardError> {
        if bytes.len() > MAX_MODEL_CARD_WIRE_BYTES {
            return Err(ModelCardError::BoundsExceeded {
                observed: bytes.len(),
                maximum: MAX_MODEL_CARD_WIRE_BYTES,
            });
        }
        if bytes.len() < 8 + 4 + 4 + 32 {
            return Err(ModelCardError::MalformedWire(
                "truncated wire header/trailer".to_owned(),
            ));
        }
        if bytes[..8] != MODEL_CARD_MAGIC {
            return Err(ModelCardError::InvalidMagic);
        }
        let version = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if version != MODEL_CARD_VERSION {
            return Err(ModelCardError::UnsupportedVersion { version });
        }
        let payload_end = bytes.len() - 32;
        let expected_trailer = ContentDigest::sha256(&bytes[..payload_end]);
        if expected_trailer.bytes().as_slice() != &bytes[payload_end..] {
            return Err(ModelCardError::ChecksumMismatch);
        }
        let body_len = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
        if 16 + body_len != payload_end {
            return Err(ModelCardError::MalformedWire(format!(
                "body length mismatch: header={body_len}, actual={}",
                payload_end.saturating_sub(16)
            )));
        }
        let mut dec = CanonicalDecoder::new(&bytes[16..payload_end]);
        let format_version = dec
            .u32()
            .map_err(|e| ModelCardError::MalformedWire(e.to_string()))?;
        if format_version != MODEL_CARD_VERSION {
            return Err(ModelCardError::UnsupportedVersion {
                version: format_version,
            });
        }
        let card_id = dec
            .text()
            .map_err(|e| ModelCardError::MalformedWire(e.to_string()))?
            .to_owned();
        validate_card_text("card_id", &card_id)?;
        let family_id = dec
            .text()
            .map_err(|e| ModelCardError::MalformedWire(e.to_string()))?
            .to_owned();
        if family_id != MODEL_DECISION_CARD_FAMILY_ID {
            return Err(ModelCardError::MalformedWire(format!(
                "unexpected family_id '{family_id}'"
            )));
        }
        let contract_basis_digest = dec
            .digest()
            .map_err(|e| ModelCardError::MalformedWire(e.to_string()))?;
        let authority_principal = dec
            .text()
            .map_err(|e| ModelCardError::MalformedWire(e.to_string()))?
            .to_owned();
        validate_card_text("authority_principal", &authority_principal)?;
        let active_snapshot_digest = if dec
            .bool()
            .map_err(|e| ModelCardError::MalformedWire(e.to_string()))?
        {
            Some(
                dec.digest()
                    .map_err(|e| ModelCardError::MalformedWire(e.to_string()))?,
            )
        } else {
            None
        };
        let active_generation = if dec
            .bool()
            .map_err(|e| ModelCardError::MalformedWire(e.to_string()))?
        {
            let raw = dec
                .text()
                .map_err(|e| ModelCardError::MalformedWire(e.to_string()))?;
            Some(
                ModelGeneration::parse(raw)
                    .map_err(|e| ModelCardError::MalformedWire(e.to_string()))?,
            )
        } else {
            None
        };
        let pressure = pressure_from_tag(
            dec.u8()
                .map_err(|e| ModelCardError::MalformedWire(e.to_string()))?,
        )
        .map_err(|e| ModelCardError::MalformedWire(e.to_string()))?;
        let anti_rollback_floor_seq = dec
            .u64()
            .map_err(|e| ModelCardError::MalformedWire(e.to_string()))?;
        let safe_fallback = dec
            .text()
            .map_err(|e| ModelCardError::MalformedWire(e.to_string()))?
            .to_owned();
        if safe_fallback != MODEL_DECISION_CARD_SAFE_FALLBACK {
            return Err(ModelCardError::MalformedWire(format!(
                "unexpected safe_fallback '{safe_fallback}'"
            )));
        }
        let family_unavailable = dec
            .bool()
            .map_err(|e| ModelCardError::MalformedWire(e.to_string()))?;

        let clamped_len = usize::try_from(
            dec.u64()
                .map_err(|e| ModelCardError::MalformedWire(e.to_string()))?,
        )
        .map_err(|_| ModelCardError::MalformedWire("clamped_len overflow".to_owned()))?;
        if clamped_len > MAX_MODEL_CARD_OPTIONS {
            return Err(ModelCardError::BoundsExceeded {
                observed: clamped_len,
                maximum: MAX_MODEL_CARD_OPTIONS,
            });
        }
        let mut clamped_rejections = Vec::with_capacity(clamped_len);
        for _ in 0..clamped_len {
            clamped_rejections.push(
                ClampedModelOption::decode_canonical(&mut dec)
                    .map_err(|e| ModelCardError::MalformedWire(e.to_string()))?,
            );
        }

        let frontier_len = usize::try_from(
            dec.u64()
                .map_err(|e| ModelCardError::MalformedWire(e.to_string()))?,
        )
        .map_err(|_| ModelCardError::MalformedWire("frontier_len overflow".to_owned()))?;
        if frontier_len > MAX_MODEL_CARD_OPTIONS {
            return Err(ModelCardError::BoundsExceeded {
                observed: frontier_len,
                maximum: MAX_MODEL_CARD_OPTIONS,
            });
        }
        let mut pareto_frontier = Vec::with_capacity(frontier_len);
        for _ in 0..frontier_len {
            pareto_frontier.push(
                ModelFrontierOption::decode_canonical(&mut dec)
                    .map_err(|e| ModelCardError::MalformedWire(e.to_string()))?,
            );
        }

        let dom_len = usize::try_from(
            dec.u64()
                .map_err(|e| ModelCardError::MalformedWire(e.to_string()))?,
        )
        .map_err(|_| ModelCardError::MalformedWire("dom_len overflow".to_owned()))?;
        if dom_len > MAX_MODEL_CARD_OPTIONS {
            return Err(ModelCardError::BoundsExceeded {
                observed: dom_len,
                maximum: MAX_MODEL_CARD_OPTIONS,
            });
        }
        let mut dominated_options = Vec::with_capacity(dom_len);
        for _ in 0..dom_len {
            dominated_options.push(
                DominatedModelOption::decode_canonical(&mut dec)
                    .map_err(|e| ModelCardError::MalformedWire(e.to_string()))?,
            );
        }

        let inv_len = usize::try_from(
            dec.u64()
                .map_err(|e| ModelCardError::MalformedWire(e.to_string()))?,
        )
        .map_err(|_| ModelCardError::MalformedWire("inv_len overflow".to_owned()))?;
        if inv_len > MAX_MODEL_CARD_INVALIDATORS {
            return Err(ModelCardError::BoundsExceeded {
                observed: inv_len,
                maximum: MAX_MODEL_CARD_INVALIDATORS,
            });
        }
        let mut invalidators = Vec::with_capacity(inv_len);
        for _ in 0..inv_len {
            let inv = dec
                .text()
                .map_err(|e| ModelCardError::MalformedWire(e.to_string()))?
                .to_owned();
            validate_card_text("invalidator", &inv)?;
            invalidators.push(inv);
        }

        let expected_proof = dec
            .text()
            .map_err(|e| ModelCardError::MalformedWire(e.to_string()))?
            .to_owned();
        validate_card_text("expected_proof", &expected_proof)?;
        let grants_effect_authority = dec
            .bool()
            .map_err(|e| ModelCardError::MalformedWire(e.to_string()))?;
        if grants_effect_authority {
            return Err(ModelCardError::AuthorityRefused(
                "INV-002: decoded decision card illegally claimed grants_effect_authority=true"
                    .to_owned(),
            ));
        }
        let evaluated_at = TimestampNs(
            dec.i128()
                .map_err(|e| ModelCardError::MalformedWire(e.to_string()))?,
        );
        let card_digest = dec
            .digest()
            .map_err(|e| ModelCardError::MalformedWire(e.to_string()))?;
        dec.ensure_finished()
            .map_err(|e| ModelCardError::MalformedWire(e.to_string()))?;

        let card = Self {
            format_version,
            card_id,
            family_id,
            contract_basis_digest,
            authority_principal,
            active_snapshot_digest,
            active_generation,
            pressure,
            anti_rollback_floor_seq,
            safe_fallback,
            family_unavailable,
            clamped_rejections,
            pareto_frontier,
            dominated_options,
            invalidators,
            expected_proof,
            grants_effect_authority,
            evaluated_at,
            card_digest,
        };
        let recomputed = card.compute_digest()?;
        if recomputed != card.card_digest {
            return Err(ModelCardError::ChecksumMismatch);
        }
        Ok(card)
    }
}

const fn pressure_tag(p: ResourcePressure) -> u8 {
    match p {
        ResourcePressure::Nominal => 1,
        ResourcePressure::Elevated => 2,
        ResourcePressure::Constrained => 3,
        ResourcePressure::Critical => 4,
    }
}

fn pressure_from_tag(tag: u8) -> Result<ResourcePressure, ContractError> {
    match tag {
        1 => Ok(ResourcePressure::Nominal),
        2 => Ok(ResourcePressure::Elevated),
        3 => Ok(ResourcePressure::Constrained),
        4 => Ok(ResourcePressure::Critical),
        _ => Err(ContractError::InvalidIdentifier),
    }
}

/// Deterministic builder producing hard-clamp-filtered, Pareto-nondominated [`ModelDecisionCard`]s.
pub struct ModelDecisionCardBuilder;

impl ModelDecisionCardBuilder {
    /// Evaluates `candidates` under `ctx`, enforcing all hard clamps first via
    /// [`DecisionCardEvaluator`], computing the exact integer Pareto frontier, and sealing a
    /// canonical [`ModelDecisionCard`].
    ///
    /// # Errors
    ///
    /// Fails closed on cancellation, revoked authority/privacy, illegal `grants_effect_authority`,
    /// stale anchor, pending indeterminate transition, invalid inputs, or when all candidates are
    /// hard-clamped out (unless `card_status == CardStatus::Planned`, which returns an explicit
    /// `family_unavailable = true` card pointing to `safe_fallback`).
    pub fn build(
        ctx: &ModelDecisionContext,
        candidates: &[ModelRolloutCandidate],
        invalidators: Vec<String>,
        expected_proof: impl Into<String>,
    ) -> Result<ModelDecisionCard, ModelCardError> {
        if ctx.cancelled {
            return Err(ModelCardError::Cancelled);
        }
        if ctx.grants_effect_authority {
            return Err(ModelCardError::AuthorityRefused(
                "INV-002: Decision Cards are derived cognition and may NEVER grant effect authority"
                    .to_owned(),
            ));
        }
        if !ctx.authority_active {
            return Err(ModelCardError::AuthorityRefused(
                "planning read authority is revoked or inactive".to_owned(),
            ));
        }
        if !ctx.privacy_authorized {
            return Err(ModelCardError::AuthorityRefused(
                "privacy projection authority is revoked or unauthorized".to_owned(),
            ));
        }
        if ctx.stale_anchor {
            return Err(ModelCardError::StaleAnchor(
                "caller anchor is stale relative to active model head; rebase required".to_owned(),
            ));
        }
        if ctx.pending_indeterminate_transition {
            return Err(ModelCardError::IndeterminateTransitionPending(
                "INV-013: unresolved indeterminate model lifecycle transition must be reconciled before new rollout cards"
                    .to_owned(),
            ));
        }
        validate_card_text("card_id", &ctx.card_id)?;
        validate_card_text("authority_principal", &ctx.authority_principal)?;
        let expected_proof = expected_proof.into();
        validate_card_text("expected_proof", &expected_proof)?;
        if candidates.is_empty() {
            return Err(ModelCardError::InvalidInput(
                "at least one candidate rollout option is required".to_owned(),
            ));
        }
        if candidates.len() > MAX_MODEL_CARD_OPTIONS {
            return Err(ModelCardError::BoundsExceeded {
                observed: candidates.len(),
                maximum: MAX_MODEL_CARD_OPTIONS,
            });
        }
        if invalidators.len() > MAX_MODEL_CARD_INVALIDATORS {
            return Err(ModelCardError::BoundsExceeded {
                observed: invalidators.len(),
                maximum: MAX_MODEL_CARD_INVALIDATORS,
            });
        }
        for inv in &invalidators {
            validate_card_text("invalidator", inv)?;
        }

        let card_def = CardDefinition {
            card_id: MODEL_DECISION_CARD_FAMILY_ID.to_owned(),
            status: ctx.card_status,
            shadow_first: true,
            safe_fallback: MODEL_DECISION_CARD_SAFE_FALLBACK.to_owned(),
        };

        let mut seen_option_ids = BTreeSet::new();
        let mut clamped_rejections = Vec::new();
        let mut admissible = Vec::new();
        let mut saw_unavailable = false;

        for cand in candidates {
            validate_card_text("option_id", &cand.option_id)?;
            validate_card_text("score_space_generation", &cand.score_space_generation)?;
            if !seen_option_ids.insert(cand.option_id.clone()) {
                return Err(ModelCardError::InvalidInput(format!(
                    "duplicate option_id '{}'",
                    cand.option_id
                )));
            }
            cand.descriptor
                .validate()
                .map_err(|e| ModelCardError::InvalidInput(e.to_string()))?;

            // Validate traffic share geometry per rollout phase.
            match cand.phase {
                ModelRolloutPhase::Shadow | ModelRolloutPhase::EmergencyRollback => {
                    if cand.traffic_ppm != 0 {
                        return Err(ModelCardError::InvalidInput(format!(
                            "option '{}' phase {} must declare traffic_ppm=0, got {}",
                            cand.option_id,
                            cand.phase.as_str(),
                            cand.traffic_ppm
                        )));
                    }
                }
                ModelRolloutPhase::Canary => {
                    if cand.traffic_ppm == 0 || cand.traffic_ppm > MAX_CANARY_TRAFFIC_PPM {
                        return Err(ModelCardError::InvalidInput(format!(
                            "canary option '{}' traffic_ppm {} must be in 1..={MAX_CANARY_TRAFFIC_PPM}",
                            cand.option_id, cand.traffic_ppm
                        )));
                    }
                }
                ModelRolloutPhase::FullPromotion => {
                    if cand.traffic_ppm != PPM_SCALE as u32 {
                        return Err(ModelCardError::InvalidInput(format!(
                            "full_promotion option '{}' must declare traffic_ppm={PPM_SCALE}, got {}",
                            cand.option_id, cand.traffic_ppm
                        )));
                    }
                }
            }

            // Collect hard clamps strictly BEFORE frontier ranking!
            let mut clamps = Vec::new();
            if cand.uses_foreign_runtime {
                clamps.push("CLAMP-FOREIGN-RUNTIME-FORBIDDEN".to_owned());
            }
            if !cand.privacy_mask_verified {
                clamps.push("CLAMP-PRIVACY-MASK-UNVERIFIED".to_owned());
            }
            if matches!(
                cand.stage,
                ModelGenerationStage::Revoked
                    | ModelGenerationStage::Retired
                    | ModelGenerationStage::Quarantined
            ) {
                clamps.push(format!(
                    "CLAMP-TERMINAL-OR-QUARANTINED-STAGE:{}",
                    cand.stage.as_str()
                ));
            }
            if cand.descriptor.sequence_order < ctx.anti_rollback_floor_seq {
                clamps.push(format!(
                    "CLAMP-ANTI-ROLLBACK-FLOOR:seq={} < floor={}",
                    cand.descriptor.sequence_order, ctx.anti_rollback_floor_seq
                ));
            }
            if cand.claims_shared_score_space
                && let Some(active_space) = &ctx.active_score_space
                && active_space != &cand.score_space_generation
            {
                clamps.push(format!(
                    "CLAMP-MODEL-INV-006-SCORE-SPACE-MIX:active={active_space}!=candidate={}",
                    cand.score_space_generation
                ));
            }
            if cand.quant_gate_passed == Some(false) {
                clamps.push("CLAMP-QUANT-CALIBRATION-GATE-FAILED".to_owned());
            }
            // Memory pressure admission applies to all phases EXCEPT EmergencyRollback (DOC-029/DOC-045).
            if cand.phase != ModelRolloutPhase::EmergencyRollback
                && !cand.memory_admission.admits(ctx.pressure)
            {
                clamps.push(format!("CLAMP-MEMORY-PRESSURE-DENIED:{:?}", ctx.pressure));
            }
            if matches!(
                cand.phase,
                ModelRolloutPhase::Canary | ModelRolloutPhase::FullPromotion
            ) && cand.rollback_root.is_none()
            {
                clamps.push("CLAMP-MISSING-ROLLBACK-ROOT".to_owned());
            }

            // Phase-specific lifecycle & paired-evidence hard clamps.
            let mut paired_evidence = false;
            let mut div_ppm = 0_u32;
            let mut abs_ppm = 0_u32;
            match cand.phase {
                ModelRolloutPhase::Shadow => {
                    if !matches!(
                        cand.stage,
                        ModelGenerationStage::Qualified | ModelGenerationStage::Shadowing
                    ) {
                        clamps.push(format!(
                            "CLAMP-SHADOW-STAGE-INELIGIBLE:{}",
                            cand.stage.as_str()
                        ));
                    }
                    if let Some(sh) = &cand.shadow_evidence {
                        div_ppm = sh.divergence_ppm;
                        abs_ppm = sh.abstention_ppm;
                        paired_evidence = sh.shadow_gate_satisfied;
                    }
                }
                ModelRolloutPhase::Canary => {
                    if cand.stage != ModelGenerationStage::Shadowing {
                        clamps.push(format!(
                            "CLAMP-CANARY-REQUIRES-SHADOWING:{}",
                            cand.stage.as_str()
                        ));
                    }
                    match &cand.shadow_evidence {
                        Some(sh)
                            if sh.shadow_gate_satisfied
                                && sh.generation == cand.descriptor.generation =>
                        {
                            div_ppm = sh.divergence_ppm;
                            abs_ppm = sh.abstention_ppm;
                            paired_evidence = true;
                        }
                        Some(_) => {
                            clamps.push("CLAMP-SHADOW-GATE-UNSATISFIED".to_owned());
                        }
                        None => {
                            clamps.push("CLAMP-MISSING-SHADOW-EVIDENCE".to_owned());
                        }
                    }
                }
                ModelRolloutPhase::FullPromotion => {
                    if cand.stage != ModelGenerationStage::Shadowing {
                        clamps.push(format!(
                            "CLAMP-PROMOTION-STAGE-INELIGIBLE:{}",
                            cand.stage.as_str()
                        ));
                    }
                    match &cand.shadow_evidence {
                        Some(sh)
                            if sh.shadow_gate_satisfied
                                && sh.generation == cand.descriptor.generation => {}
                        _ => clamps.push("CLAMP-SHADOW-GATE-UNSATISFIED".to_owned()),
                    }
                    match &cand.canary_evidence {
                        Some(ce) if ce.generation == cand.descriptor.generation => {
                            match evaluate_canary_health(ce, ctx.canary_thresholds, None)? {
                                CanaryDisposition::EligibleForPromotionCard {
                                    divergence_ppm,
                                    abstention_ppm,
                                    ..
                                } => {
                                    div_ppm = divergence_ppm;
                                    abs_ppm = abstention_ppm;
                                    paired_evidence = true;
                                }
                                CanaryDisposition::ContinueCanary {
                                    paired_runs,
                                    required_runs,
                                } => {
                                    clamps.push(format!(
                                        "CLAMP-CANARY-INSUFFICIENT-RUNS:{paired_runs}/{required_runs}"
                                    ));
                                }
                                CanaryDisposition::TriggerRollback { reasons, .. } => {
                                    clamps.push(format!(
                                        "CLAMP-CANARY-ROLLBACK-TRIGGERED:{}",
                                        reasons.join("; ")
                                    ));
                                }
                                CanaryDisposition::Indeterminate { reason } => {
                                    clamps.push(format!("CLAMP-CANARY-INDETERMINATE:{reason}"));
                                }
                            }
                        }
                        _ => clamps.push("CLAMP-MISSING-CANARY-EVIDENCE".to_owned()),
                    }
                }
                ModelRolloutPhase::EmergencyRollback => {
                    if cand.stage != ModelGenerationStage::RetainedRollback {
                        clamps.push(format!(
                            "CLAMP-ROLLBACK-REQUIRES-RETAINED-TARGET:{}",
                            cand.stage.as_str()
                        ));
                    } else {
                        // Retained previously-active generation already passed prior qualification.
                        paired_evidence = true;
                    }
                }
            }

            // Evaluate strictly through the card-agnostic DecisionCardEvaluator (`FSS-197`)!
            let core_eval = DecisionCardEvaluator::evaluate(
                &card_def,
                &Candidate {
                    tripped_clamps: clamps,
                    paired_evidence,
                },
            );
            match core_eval {
                CardEvaluation::Blocked {
                    clamps,
                    safe_fallback,
                } => {
                    clamped_rejections.push(ClampedModelOption {
                        option_id: cand.option_id.clone(),
                        generation: cand.descriptor.generation.clone(),
                        phase: cand.phase,
                        tripped_clamps: clamps,
                        safe_fallback,
                    });
                }
                CardEvaluation::Unavailable { .. } => {
                    saw_unavailable = true;
                }
                CardEvaluation::Shadow | CardEvaluation::Allowed { .. } => {
                    let framework_disposition = core_eval.as_str().to_owned();
                    admissible.push(ModelFrontierOption {
                        option_id: cand.option_id.clone(),
                        generation: cand.descriptor.generation.clone(),
                        descriptor_digest: cand.descriptor.descriptor_digest(),
                        phase: cand.phase,
                        traffic_ppm: cand.traffic_ppm,
                        framework_disposition,
                        paired_evidence,
                        rollback_root: cand.rollback_root,
                        objectives: ModelObjectiveVector {
                            divergence_ppm: div_ppm,
                            abstention_ppm: abs_ppm,
                            estimated_latency_us: cand.estimated_latency_us,
                            estimated_memory_bytes: cand.estimated_memory_bytes,
                        },
                    });
                }
            }
        }

        if admissible.is_empty() && !saw_unavailable {
            return Err(ModelCardError::AllOptionsClamped {
                clamped_count: clamped_rejections.len(),
                safe_fallback: MODEL_DECISION_CARD_SAFE_FALLBACK,
            });
        }

        // Canonical CGSE tie-break ordering by option_id guarantees permutation invariance!
        clamped_rejections.sort_by(|a, b| a.option_id.cmp(&b.option_id));
        admissible.sort_by(|a, b| a.option_id.cmp(&b.option_id));

        // Exact integer Pareto dominance partition (no opaque scalar weights!):
        // First collect all mutually nondominated frontier options, then bind every dominated
        // option strictly to a nondominated frontier witness (guaranteed by transitivity of strict
        // dominance on finite sets).
        let mut pareto_frontier = Vec::new();
        let mut dominated_candidates = Vec::new();
        for (i, opt) in admissible.iter().enumerate() {
            let is_dominated = admissible
                .iter()
                .enumerate()
                .any(|(j, other)| j != i && other.objectives.strictly_dominates(&opt.objectives));
            if is_dominated {
                dominated_candidates.push(opt.clone());
            } else {
                pareto_frontier.push(opt.clone());
            }
        }
        let mut dominated_options = Vec::with_capacity(dominated_candidates.len());
        for opt in dominated_candidates {
            let Some(witness) = pareto_frontier
                .iter()
                .find(|front| front.objectives.strictly_dominates(&opt.objectives))
            else {
                return Err(ModelCardError::InvalidInput(format!(
                    "internal Pareto witness missing for dominated option '{}'",
                    opt.option_id
                )));
            };
            dominated_options.push(DominatedModelOption {
                option: opt,
                dominated_by: witness.option_id.clone(),
            });
        }

        let mut card = ModelDecisionCard {
            format_version: MODEL_CARD_VERSION,
            card_id: ctx.card_id.clone(),
            family_id: MODEL_DECISION_CARD_FAMILY_ID.to_owned(),
            contract_basis_digest: ctx.contract_basis_digest,
            authority_principal: ctx.authority_principal.clone(),
            active_snapshot_digest: ctx.active_snapshot.as_ref().map(|s| s.snapshot_digest),
            active_generation: ctx
                .active_snapshot
                .as_ref()
                .map(|s| s.active.generation.clone()),
            pressure: ctx.pressure,
            anti_rollback_floor_seq: ctx.anti_rollback_floor_seq,
            safe_fallback: MODEL_DECISION_CARD_SAFE_FALLBACK.to_owned(),
            family_unavailable: saw_unavailable,
            clamped_rejections,
            pareto_frontier,
            dominated_options,
            invalidators,
            expected_proof,
            grants_effect_authority: false,
            evaluated_at: ctx.evaluated_at,
            card_digest: ContentDigest::sha256(b"unsealed-model-decision-card"),
        };
        card.card_digest = card.compute_digest()?;
        Ok(card)
    }

    /// Direct bridge from a live [`ModelLifecycleManager`] (`FSS-074`) into a sealed
    /// [`ModelDecisionCard`] pinned to the manager's atomic [`ActiveModelSnapshot`] (`FORMAL-007`)
    /// and observational [`ShadowDecisionEvidence`].
    ///
    /// # Errors
    ///
    /// Returns [`ModelCardError`] if any referenced generation is unknown or fails validation/clamps.
    pub fn build_from_lifecycle(
        manager: &ModelLifecycleManager,
        mut ctx: ModelDecisionContext,
        mut candidates: Vec<ModelRolloutCandidate>,
        invalidators: Vec<String>,
        expected_proof: impl Into<String>,
    ) -> Result<ModelDecisionCard, ModelCardError> {
        let active_snap = manager.reader_snapshot();
        if let Some(snap) = &active_snap {
            ctx.active_snapshot = Some(snap.clone());
            if ctx.active_score_space.is_none() {
                ctx.active_score_space = Some(snap.active.generation.as_str().to_owned());
            }
        }
        for cand in &mut candidates {
            if let Ok(sh) = manager.shadow_decision_evidence(&cand.descriptor.generation) {
                cand.stage = sh.stage;
                cand.shadow_evidence = Some(sh);
            }
            if cand.rollback_root.is_none()
                && matches!(
                    cand.phase,
                    ModelRolloutPhase::Canary | ModelRolloutPhase::FullPromotion
                )
            {
                cand.rollback_root = active_snap.as_ref().map(|s| s.snapshot_digest);
            }
        }
        Self::build(&ctx, &candidates, invalidators, expected_proof)
    }
}
