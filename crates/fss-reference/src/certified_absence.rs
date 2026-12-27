#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Certified-absence objects with domain, continuity, authorization, coverage, model-floor,
//! exclusions, validity, and invalidation witnesses (`FSS-244`, `INV-083..116`).
//!
//! Constitutional guarantees:
//! - Absence of an observation is NEVER treated as evidence of physical absence unless backed by
//!   intact, anchor-aligned domain, continuity, authorization, coverage, model-floor, exclusion,
//!   validity, and invalidation witnesses.
//! - Any coverage gap, missing sensor, clock uncertainty exceedance, revoked/redacted authority,
//!   stale policy/privacy/calibration/model generation, model abstention or recall/optical floor
//!   breach, material exclusion, expiry, or explicit invalidation deterministically produces
//!   [`AbsenceCompleteness::Uncertified`] with explicit typed refusal reasons.
//! - Non-material exclusions (e.g., disclosed out-of-corridor privacy mask) cap completeness at
//!   [`AbsenceCompleteness::BoundedComplete`] and remain explicitly attached so nothing vanishes.
//! - Certified-absence objects belong strictly to cognition (`grants_effect_authority() == false`)
//!   and never grant effect execution authority.

use std::collections::BTreeSet;
use std::fmt;

use fss_core::durable::{DurableError, DurableFormat};
use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    ContractError, CoverageContinuity, CoverageWitness, LedgerAnchor,
};

/// Durable wire format magic for serialized [`CertifiedAbsenceObject`] snapshots (`FSS-109`).
pub const CERTIFIED_ABSENCE_WIRE_MAGIC: [u8; 8] = *b"FSSABS01";
/// Wire format version for [`CERTIFIED_ABSENCE_WIRE_MAGIC`].
pub const CERTIFIED_ABSENCE_WIRE_VERSION: u32 = 1;
/// Hard ceiling on serialized wire bytes for one [`CertifiedAbsenceObject`].
pub const MAX_CERTIFIED_ABSENCE_WIRE_BYTES: usize = 1024 * 1024;
/// Hard ceiling on coverage witnesses attached to one absence object.
pub const MAX_ABSENCE_COVERAGE_WITNESSES: usize = 256;
/// Hard ceiling on exclusions attached to one absence object.
pub const MAX_ABSENCE_EXCLUSIONS: usize = 256;

/// Internal canonical digest domain for [`CertifiedAbsenceObject`] identity derivation.
const CERTIFIED_ABSENCE_DIGEST_DOMAIN: &str = "certified_absence.v1";

/// Schema-aligned absence completeness classification matching
/// `schemas/agent_world_envelope.v1.json#/properties/certifiedAbsences/items/properties/completeness`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum AbsenceCompleteness {
    /// Complete continuous coverage with zero material or non-material exclusions.
    CertifiedComplete,
    /// Complete over the declared predicate with explicitly disclosed non-material exclusions
    /// or bounded sub-threshold discontinuities.
    BoundedComplete,
    /// Absence cannot be certified; callers MUST retain an unobserved-activity residual.
    Uncertified,
}

impl AbsenceCompleteness {
    /// Stable lowercase JSON enum label matching `schemas/agent_world_envelope.v1.json`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CertifiedComplete => "certified_complete",
            Self::BoundedComplete => "bounded_complete",
            Self::Uncertified => "uncertified",
        }
    }

    const fn wire_tag(self) -> u8 {
        match self {
            Self::CertifiedComplete => 1,
            Self::BoundedComplete => 2,
            Self::Uncertified => 3,
        }
    }

    fn from_wire_tag(tag: u8) -> Result<Self, CertifiedAbsenceError> {
        match tag {
            1 => Ok(Self::CertifiedComplete),
            2 => Ok(Self::BoundedComplete),
            3 => Ok(Self::Uncertified),
            other => Err(CertifiedAbsenceError::Durable(format!(
                "invalid AbsenceCompleteness wire tag: {other}"
            ))),
        }
    }
}

/// Typed classification for an explicit coverage/observability exclusion.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum AbsenceExclusionKind {
    /// Configured privacy mask covering a region.
    PrivacyMask,
    /// Geometric blind spot outside sensor frustum.
    BlindSpot,
    /// Physical occlusion blocking line of sight.
    Occlusion,
    /// Severe lighting/weather degradation (glare, darkness, fog).
    LightingDegradation,
    /// Sensor outage or capture loss.
    SensorOutage,
    /// Domain redacted for the requesting principal.
    RedactedScope,
    /// Scheduled maintenance / pause window.
    ScheduledMaintenance,
}

impl AbsenceExclusionKind {
    /// Stable lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PrivacyMask => "privacy_mask",
            Self::BlindSpot => "blind_spot",
            Self::Occlusion => "occlusion",
            Self::LightingDegradation => "lighting_degradation",
            Self::SensorOutage => "sensor_outage",
            Self::RedactedScope => "redacted_scope",
            Self::ScheduledMaintenance => "scheduled_maintenance",
        }
    }

    const fn wire_tag(self) -> u8 {
        match self {
            Self::PrivacyMask => 1,
            Self::BlindSpot => 2,
            Self::Occlusion => 3,
            Self::LightingDegradation => 4,
            Self::SensorOutage => 5,
            Self::RedactedScope => 6,
            Self::ScheduledMaintenance => 7,
        }
    }

    fn from_wire_tag(tag: u8) -> Result<Self, CertifiedAbsenceError> {
        match tag {
            1 => Ok(Self::PrivacyMask),
            2 => Ok(Self::BlindSpot),
            3 => Ok(Self::Occlusion),
            4 => Ok(Self::LightingDegradation),
            5 => Ok(Self::SensorOutage),
            6 => Ok(Self::RedactedScope),
            7 => Ok(Self::ScheduledMaintenance),
            other => Err(CertifiedAbsenceError::Durable(format!(
                "invalid AbsenceExclusionKind wire tag: {other}"
            ))),
        }
    }
}

/// Witness 1 (Domain): declares the exact predicate, spatial/semantic domain, interval, and
/// required sensors over which absence is evaluated.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AbsenceDomainSpec {
    /// Stable identifier (`^[A-Za-z0-9][A-Za-z0-9:._+/-]*$`, max 256 bytes).
    pub absence_id: String,
    /// Exact negative predicate evaluated (e.g. `"no_unauthorized_entry_in_zone"`).
    pub predicate: String,
    /// Declared spatial/semantic domain label (e.g. `"zone:driveway:north"`).
    pub domain: String,
    /// Site lineage that must match the pinned [`LedgerAnchor::site_lineage`].
    pub site_lineage: String,
    /// Inclusive start timestamp in nanoseconds.
    pub interval_start_ns: u64,
    /// Exclusive end timestamp in nanoseconds (must satisfy `interval_start_ns < interval_end_ns`).
    pub interval_end_ns: u64,
    /// Non-empty set of sensors required to observe this domain.
    pub required_sensor_ids: BTreeSet<String>,
}

/// 2. Continuity witness recording stream continuity, observed frame count, gaps, and clock error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AbsenceContinuityWitness {
    /// Observed continuity classification (`Continuous`, `Gapped`, `Unknown`).
    pub continuity: CoverageContinuity,
    /// Explicit observed gap intervals `(start_ns, end_ns)` within the query window.
    pub gap_intervals_ns: Vec<(u64, u64)>,
    /// Maximum single-gap duration tolerated for [`AbsenceCompleteness::BoundedComplete`].
    pub max_allowable_gap_ns: u64,
    /// Number of retained frames actually inspected across the window (must be `> 0`).
    pub observed_frame_count: u64,
    /// Upper bound on observed clock uncertainty in nanoseconds.
    pub clock_uncertainty_ns: u64,
    /// Maximum permissible clock uncertainty in nanoseconds for this predicate.
    pub max_clock_uncertainty_ns: u64,
    /// Number of transport/decoder discontinuities encountered across the window.
    pub stream_discontinuities: u32,
}

/// 3. Authorization witness recording exact principal, capabilities, epochs, and redactions.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AbsenceAuthorizationWitness {
    /// Requesting principal identity.
    pub principal_id: String,
    /// Exact `ContractBasis` digest pinned for this authorization projection.
    pub contract_basis_digest: ContentDigest,
    /// Non-empty granted capability identifiers.
    pub capability_ids: BTreeSet<String>,
    /// Domains authorized for observation by this principal.
    pub authorized_domains: BTreeSet<String>,
    /// Domains redacted under privacy projection for this principal.
    pub redacted_domains: BTreeSet<String>,
    /// Active policy epoch at authorization time (must be `> 0`).
    pub policy_epoch: u64,
    /// Active privacy epoch at authorization time (must be `> 0`).
    pub privacy_epoch: u64,
    /// True if this principal's authorization was revoked before or during evaluation.
    pub revoked: bool,
}

/// 4. Coverage witness bundle referencing the underlying [`CoverageWitness`] proofs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AbsenceCoverageWitnessRef {
    /// Retained `fss_core::CoverageWitness` proofs bound to the exact evaluation anchor.
    pub witnesses: Vec<CoverageWitness>,
}

/// 5. Model-floor witness recording immutable model/calibration pins, recall floor, and optical floor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AbsenceModelFloorWitness {
    /// Immutable model generation identifier (mutable `"latest"` is forbidden).
    pub model_generation_id: String,
    /// Immutable calibration generation identifier (mutable `"latest"` is forbidden).
    pub calibration_generation_id: String,
    /// Verified recall floor in basis points (`0..=10_000`) at the active operating point.
    pub recall_floor_bps: u16,
    /// Minimum recall floor in basis points (`0..=10_000`) required to certify absence.
    pub required_recall_floor_bps: u16,
    /// Minimum target pixel span required by optical geometry.
    pub min_target_pixels: u32,
    /// Effective observed target pixel span under current camera calibration.
    pub observed_effective_pixels: u32,
    /// False if the model runtime or package was unavailable during evaluation.
    pub model_available: bool,
    /// True if the model abstained (out-of-distribution, severe blur, calibration drift).
    pub abstained: bool,
}

/// 6. Explicit exclusion record retained alongside the absence object.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct AbsenceExclusionRecord {
    /// Stable exclusion identifier.
    pub exclusion_id: String,
    /// Typed exclusion class.
    pub kind: AbsenceExclusionKind,
    /// Domain affected by this exclusion.
    pub affected_domain: String,
    /// Exclusion interval start in nanoseconds.
    pub interval_start_ns: u64,
    /// Exclusion interval end in nanoseconds.
    pub interval_end_ns: u64,
    /// True if this exclusion can hide an instance of the negated predicate.
    pub material_to_predicate: bool,
}

/// 7. Validity witness pinning expiry and expected policy/privacy/calibration/model generations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AbsenceValidityWindow {
    /// Issuance timestamp in nanoseconds.
    pub issued_at_ns: u64,
    /// Optional validity deadline in nanoseconds (`validUntilNs` in `agent_world_envelope.v1.json`).
    pub valid_until_ns: Option<u64>,
    /// Expected active policy epoch.
    pub expected_policy_epoch: u64,
    /// Expected active privacy epoch.
    pub expected_privacy_epoch: u64,
    /// Expected active calibration generation identifier.
    pub expected_calibration_generation_id: String,
    /// Expected active model generation identifier.
    pub expected_model_generation_id: String,
}

/// 8. Invalidation witness enumerating trigger conditions and recording any observed invalidation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AbsenceInvalidationWitness {
    /// Registered trigger names that invalidate this absence object on occurrence.
    pub triggers: BTreeSet<String>,
    /// True once any invalidation event has fired.
    pub invalidated: bool,
    /// Exact trigger that invalidated this object, when `invalidated == true`.
    pub invalidated_by_trigger: Option<String>,
    /// Timestamp in nanoseconds when invalidation occurred.
    pub invalidated_at_ns: Option<u64>,
    /// Optional content digest of the invalidating evidence or delta batch.
    pub invalidating_evidence_digest: Option<ContentDigest>,
}

/// Complete 8-witness input bundle supplied to [`CertifiedAbsenceObject::evaluate`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertifiedAbsenceInput {
    /// Exact ledger anchor at which this absence evaluation is pinned.
    pub anchor: LedgerAnchor,
    /// Domain witness.
    pub domain_spec: AbsenceDomainSpec,
    /// Continuity witness.
    pub continuity: AbsenceContinuityWitness,
    /// Authorization witness.
    pub authorization: AbsenceAuthorizationWitness,
    /// Coverage witness bundle.
    pub coverage: AbsenceCoverageWitnessRef,
    /// Model-floor witness.
    pub model_floor: AbsenceModelFloorWitness,
    /// Explicit exclusions observed over the domain/window.
    pub exclusions: Vec<AbsenceExclusionRecord>,
    /// Validity window and expected generation pins.
    pub validity: AbsenceValidityWindow,
    /// Invalidation trigger set and current invalidation state.
    pub invalidation: AbsenceInvalidationWitness,
}

/// Immutable, content-addressed certified-absence object carrying all 8 witnesses (`FSS-244`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertifiedAbsenceObject {
    /// Exact pinned ledger anchor.
    pub anchor: LedgerAnchor,
    /// Domain witness.
    pub domain_spec: AbsenceDomainSpec,
    /// Continuity witness.
    pub continuity: AbsenceContinuityWitness,
    /// Authorization witness.
    pub authorization: AbsenceAuthorizationWitness,
    /// Coverage witness bundle (canonically sorted by witness digest).
    pub coverage: AbsenceCoverageWitnessRef,
    /// Model-floor witness.
    pub model_floor: AbsenceModelFloorWitness,
    /// Canonically sorted explicit exclusions.
    pub exclusions: Vec<AbsenceExclusionRecord>,
    /// Validity window witness.
    pub validity: AbsenceValidityWindow,
    /// Invalidation witness.
    pub invalidation: AbsenceInvalidationWitness,
    /// Computed completeness verdict (`CertifiedComplete`, `BoundedComplete`, `Uncertified`).
    pub completeness: AbsenceCompleteness,
    /// Schema-formatted backing coverage witness identifiers (`cw:<hex>`).
    pub coverage_witness_ids: Vec<String>,
    /// Explicit typed refusal reasons whenever `completeness == AbsenceCompleteness::Uncertified`.
    pub refusal_reasons: Vec<String>,
    /// Evaluation timestamp in nanoseconds used to evaluate validity.
    pub evaluated_at_ns: u64,
    /// Canonical SHA-256 digest covering all 8 witnesses, completeness, and refusals.
    pub absence_digest: ContentDigest,
}

/// Fail-closed errors returned by [`CertifiedAbsenceObject`] construction, invalidation, or wire I/O.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CertifiedAbsenceError {
    /// Empty, overlong, or malformed identifier/field.
    InvalidField(String),
    /// Mutable `"latest"` generation pin is constitutionally forbidden.
    MutableGenerationForbidden(String),
    /// `interval_start_ns >= interval_end_ns` or invalid gap interval.
    InvalidInterval(String),
    /// `domain_spec.site_lineage` did not match `anchor.site_lineage`.
    SiteLineageMismatch {
        /// Lineage declared on the domain spec.
        declared: String,
        /// Lineage pinned on the anchor.
        anchor: String,
    },
    /// Attached coverage witnesses or exclusions exceeded hard deterministic bounds.
    BoundExceeded {
        /// Field name.
        field: String,
        /// Actual count.
        count: usize,
        /// Maximum allowed.
        maximum: usize,
    },
    /// Underlying `fss_core` canonical contract error.
    Contract(ContractError),
    /// Durable wire encoding/decoding or digest verification failure (`FSS-109`).
    Durable(String),
}

impl fmt::Display for CertifiedAbsenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidField(msg) => write!(f, "invalid certified-absence field: {msg}"),
            Self::MutableGenerationForbidden(gen_id) => {
                write!(
                    f,
                    "mutable generation pin forbidden in certified absence: {gen_id}"
                )
            }
            Self::InvalidInterval(msg) => write!(f, "invalid certified-absence interval: {msg}"),
            Self::SiteLineageMismatch { declared, anchor } => write!(
                f,
                "certified-absence site_lineage {declared} does not match anchor {anchor}"
            ),
            Self::BoundExceeded {
                field,
                count,
                maximum,
            } => write!(
                f,
                "certified-absence {field} count {count} exceeds maximum {maximum}"
            ),
            Self::Contract(err) => write!(f, "certified-absence contract error: {err}"),
            Self::Durable(msg) => write!(f, "certified-absence durable codec error: {msg}"),
        }
    }
}

impl std::error::Error for CertifiedAbsenceError {}

impl From<ContractError> for CertifiedAbsenceError {
    fn from(value: ContractError) -> Self {
        Self::Contract(value)
    }
}

impl From<DurableError> for CertifiedAbsenceError {
    fn from(value: DurableError) -> Self {
        Self::Durable(value.to_string())
    }
}

fn is_valid_schema_id(value: &str) -> bool {
    if value.is_empty() || value.len() > 256 {
        return false;
    }
    let mut bytes = value.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'+' | b'/' | b'-'))
}

fn is_mutable_latest(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    lower == "latest" || lower.ends_with(":latest") || lower.ends_with("/latest")
}

fn validate_non_empty_text(
    name: &str,
    value: &str,
    max_len: usize,
) -> Result<(), CertifiedAbsenceError> {
    if value.trim().is_empty()
        || value.len() > max_len
        || value.bytes().any(|b| b.is_ascii_control())
    {
        return Err(CertifiedAbsenceError::InvalidField(name.to_owned()));
    }
    Ok(())
}

impl CertifiedAbsenceObject {
    /// Evaluates all 8 witnesses fail-closed at `eval_now_ns` and constructs an immutable,
    /// content-addressed [`CertifiedAbsenceObject`].
    ///
    /// Order-invariant: permuting input coverage witnesses, exclusions, gap intervals, or
    /// invalidation triggers produces a bit-identical [`CertifiedAbsenceObject`] and `absence_digest`.
    pub fn evaluate(
        mut input: CertifiedAbsenceInput,
        eval_now_ns: u64,
    ) -> Result<Self, CertifiedAbsenceError> {
        if !is_valid_schema_id(&input.domain_spec.absence_id) {
            return Err(CertifiedAbsenceError::InvalidField(
                "domain_spec.absence_id".to_owned(),
            ));
        }
        validate_non_empty_text("domain_spec.predicate", &input.domain_spec.predicate, 8192)?;
        validate_non_empty_text("domain_spec.domain", &input.domain_spec.domain, 8192)?;
        validate_non_empty_text(
            "domain_spec.site_lineage",
            &input.domain_spec.site_lineage,
            256,
        )?;
        if input.domain_spec.site_lineage != input.anchor.site_lineage {
            return Err(CertifiedAbsenceError::SiteLineageMismatch {
                declared: input.domain_spec.site_lineage,
                anchor: input.anchor.site_lineage,
            });
        }
        if input.domain_spec.interval_start_ns >= input.domain_spec.interval_end_ns {
            return Err(CertifiedAbsenceError::InvalidInterval(
                "domain_spec interval_start_ns must be < interval_end_ns".to_owned(),
            ));
        }
        if input.domain_spec.required_sensor_ids.is_empty() {
            return Err(CertifiedAbsenceError::InvalidField(
                "domain_spec.required_sensor_ids must be non-empty".to_owned(),
            ));
        }
        validate_non_empty_text(
            "authorization.principal_id",
            &input.authorization.principal_id,
            256,
        )?;
        validate_non_empty_text(
            "model_floor.model_generation_id",
            &input.model_floor.model_generation_id,
            256,
        )?;
        validate_non_empty_text(
            "model_floor.calibration_generation_id",
            &input.model_floor.calibration_generation_id,
            256,
        )?;
        if is_mutable_latest(&input.model_floor.model_generation_id) {
            return Err(CertifiedAbsenceError::MutableGenerationForbidden(
                input.model_floor.model_generation_id,
            ));
        }
        if is_mutable_latest(&input.model_floor.calibration_generation_id) {
            return Err(CertifiedAbsenceError::MutableGenerationForbidden(
                input.model_floor.calibration_generation_id,
            ));
        }
        if input.model_floor.recall_floor_bps > 10_000
            || input.model_floor.required_recall_floor_bps > 10_000
        {
            return Err(CertifiedAbsenceError::InvalidField(
                "model_floor recall basis points must be <= 10000".to_owned(),
            ));
        }
        if input.coverage.witnesses.len() > MAX_ABSENCE_COVERAGE_WITNESSES {
            return Err(CertifiedAbsenceError::BoundExceeded {
                field: "coverage.witnesses".to_owned(),
                count: input.coverage.witnesses.len(),
                maximum: MAX_ABSENCE_COVERAGE_WITNESSES,
            });
        }
        if input.exclusions.len() > MAX_ABSENCE_EXCLUSIONS {
            return Err(CertifiedAbsenceError::BoundExceeded {
                field: "exclusions".to_owned(),
                count: input.exclusions.len(),
                maximum: MAX_ABSENCE_EXCLUSIONS,
            });
        }
        for &(gs, ge) in &input.continuity.gap_intervals_ns {
            if gs >= ge {
                return Err(CertifiedAbsenceError::InvalidInterval(
                    "continuity gap interval must have start_ns < end_ns".to_owned(),
                ));
            }
        }
        for ex in &input.exclusions {
            validate_non_empty_text("exclusion.exclusion_id", &ex.exclusion_id, 256)?;
            validate_non_empty_text("exclusion.affected_domain", &ex.affected_domain, 256)?;
            if ex.interval_start_ns >= ex.interval_end_ns {
                return Err(CertifiedAbsenceError::InvalidInterval(format!(
                    "exclusion {} has start_ns >= end_ns",
                    ex.exclusion_id
                )));
            }
        }
        if let Some(until) = input.validity.valid_until_ns
            && until <= input.validity.issued_at_ns
        {
            return Err(CertifiedAbsenceError::InvalidInterval(
                "validity.valid_until_ns must be > issued_at_ns".to_owned(),
            ));
        }

        // Canonicalize order-sensitive collections before evaluation & hashing.
        input.continuity.gap_intervals_ns.sort_unstable();
        input.continuity.gap_intervals_ns.dedup();
        input.exclusions.sort();
        input.exclusions.dedup();
        input
            .coverage
            .witnesses
            .sort_by_key(CoverageWitness::witness_digest);

        let mut refusal_reasons: BTreeSet<String> = BTreeSet::new();
        let mut bounded_qualifiers = false;

        // 1 & 2. Continuity witness checks.
        if input.continuity.observed_frame_count == 0 {
            refusal_reasons.insert("zero_observed_frames".to_owned());
        }
        if input.continuity.clock_uncertainty_ns > input.continuity.max_clock_uncertainty_ns {
            refusal_reasons.insert("clock_uncertainty_exceeded".to_owned());
        }
        match input.continuity.continuity {
            CoverageContinuity::Unknown => {
                refusal_reasons.insert("continuity_unknown".to_owned());
            }
            CoverageContinuity::Gapped => {
                if input.continuity.gap_intervals_ns.is_empty() {
                    refusal_reasons.insert("continuity_gapped_without_intervals".to_owned());
                } else {
                    let max_gap = input
                        .continuity
                        .gap_intervals_ns
                        .iter()
                        .map(|(s, e)| e.saturating_sub(*s))
                        .max()
                        .unwrap_or(0);
                    if max_gap > input.continuity.max_allowable_gap_ns {
                        refusal_reasons.insert("continuity_gap_exceeds_bound".to_owned());
                    } else {
                        bounded_qualifiers = true;
                    }
                }
            }
            CoverageContinuity::Continuous => {
                if !input.continuity.gap_intervals_ns.is_empty() {
                    let max_gap = input
                        .continuity
                        .gap_intervals_ns
                        .iter()
                        .map(|(s, e)| e.saturating_sub(*s))
                        .max()
                        .unwrap_or(0);
                    if max_gap > input.continuity.max_allowable_gap_ns {
                        refusal_reasons.insert("continuity_gap_exceeds_bound".to_owned());
                    } else {
                        bounded_qualifiers = true;
                    }
                }
            }
        }
        if input.continuity.stream_discontinuities > 0 {
            bounded_qualifiers = true;
        }

        // 3. Authorization witness checks.
        if input.authorization.revoked {
            refusal_reasons.insert("authorization_revoked".to_owned());
        }
        if input.authorization.capability_ids.is_empty() {
            refusal_reasons.insert("capability_set_empty".to_owned());
        }
        if !input
            .authorization
            .authorized_domains
            .contains(&input.domain_spec.domain)
        {
            refusal_reasons.insert("domain_unauthorized".to_owned());
        }
        if input
            .authorization
            .redacted_domains
            .contains(&input.domain_spec.domain)
        {
            refusal_reasons.insert("domain_redacted_not_observable".to_owned());
        }
        if input.authorization.policy_epoch == 0
            || input.authorization.policy_epoch != input.validity.expected_policy_epoch
        {
            refusal_reasons.insert("policy_epoch_stale".to_owned());
        }
        if input.authorization.privacy_epoch == 0
            || input.authorization.privacy_epoch != input.validity.expected_privacy_epoch
        {
            refusal_reasons.insert("privacy_epoch_stale".to_owned());
        }

        // 4. Coverage witness checks.
        let mut coverage_witness_ids: Vec<String> =
            Vec::with_capacity(input.coverage.witnesses.len());
        let mut observed_domain_union: BTreeSet<String> = BTreeSet::new();
        if input.coverage.witnesses.is_empty() {
            refusal_reasons.insert("coverage_witness_missing".to_owned());
        } else {
            let mut any_certifying = false;
            for w in &input.coverage.witnesses {
                let digest = w.witness_digest();
                let hex = digest.to_text();
                let short = hex.strip_prefix("sha256:").unwrap_or(&hex);
                coverage_witness_ids.push(format!("cw:{short}"));
                if w.anchor != input.anchor {
                    refusal_reasons.insert("coverage_witness_anchor_mismatch".to_owned());
                    continue;
                }
                if w.certifies_absence() {
                    any_certifying = true;
                    for d in &w.observed_domain {
                        observed_domain_union.insert(d.clone());
                    }
                } else {
                    refusal_reasons.insert("coverage_witness_not_certifying".to_owned());
                }
            }
            if !any_certifying {
                refusal_reasons.insert("coverage_witness_not_certifying".to_owned());
            }
            if !observed_domain_union.contains(&input.domain_spec.domain) {
                refusal_reasons.insert("target_domain_unobserved".to_owned());
            }
            for sensor in &input.domain_spec.required_sensor_ids {
                if !observed_domain_union.contains(sensor) {
                    refusal_reasons.insert(format!("required_sensor_unobserved:{sensor}"));
                }
            }
        }

        // 5. Model-floor witness checks.
        if !input.model_floor.model_available {
            refusal_reasons.insert("model_unavailable".to_owned());
        }
        if input.model_floor.abstained {
            refusal_reasons.insert("model_abstained".to_owned());
        }
        if input.model_floor.recall_floor_bps < input.model_floor.required_recall_floor_bps {
            refusal_reasons.insert("model_recall_below_floor".to_owned());
        }
        if input.model_floor.observed_effective_pixels < input.model_floor.min_target_pixels {
            refusal_reasons.insert("below_optical_resolution_floor".to_owned());
        }

        // 6. Exclusions witness checks.
        for ex in &input.exclusions {
            if ex.material_to_predicate {
                refusal_reasons.insert(format!("material_exclusion:{}", ex.exclusion_id));
            } else {
                bounded_qualifiers = true;
            }
        }

        // 7. Validity window & generation pin checks.
        if input
            .validity
            .valid_until_ns
            .is_some_and(|until| eval_now_ns >= until)
        {
            refusal_reasons.insert("validity_window_expired".to_owned());
        }
        if input.model_floor.calibration_generation_id
            != input.validity.expected_calibration_generation_id
        {
            refusal_reasons.insert("calibration_generation_mismatch".to_owned());
        }
        if input.model_floor.model_generation_id != input.validity.expected_model_generation_id {
            refusal_reasons.insert("model_generation_mismatch".to_owned());
        }

        // 8. Invalidation witness checks.
        if input.invalidation.triggers.is_empty() {
            refusal_reasons.insert("invalidation_triggers_undeclared".to_owned());
        }
        if input.invalidation.invalidated {
            let trig = input
                .invalidation
                .invalidated_by_trigger
                .as_deref()
                .unwrap_or("unspecified_trigger");
            refusal_reasons.insert(format!("invalidated:{trig}"));
        }

        let completeness = if !refusal_reasons.is_empty() {
            AbsenceCompleteness::Uncertified
        } else if bounded_qualifiers {
            AbsenceCompleteness::BoundedComplete
        } else {
            AbsenceCompleteness::CertifiedComplete
        };

        let mut obj = Self {
            anchor: input.anchor,
            domain_spec: input.domain_spec,
            continuity: input.continuity,
            authorization: input.authorization,
            coverage: input.coverage,
            model_floor: input.model_floor,
            exclusions: input.exclusions,
            validity: input.validity,
            invalidation: input.invalidation,
            completeness,
            coverage_witness_ids,
            refusal_reasons: refusal_reasons.into_iter().collect(),
            evaluated_at_ns: eval_now_ns,
            absence_digest: ContentDigest::sha256(b""),
        };
        obj.absence_digest = obj.recompute_digest();
        Ok(obj)
    }

    /// Constitutional non-authority invariant: certified-absence objects are pure cognition
    /// and NEVER grant effect execution authority.
    #[must_use]
    pub const fn grants_effect_authority(&self) -> bool {
        false
    }

    /// Returns true iff completeness is `CertifiedComplete` or `BoundedComplete` (never `Uncertified`).
    #[must_use]
    pub const fn is_certified(&self) -> bool {
        !matches!(self.completeness, AbsenceCompleteness::Uncertified)
    }

    /// Returns a new immutable invalidated revision with `completeness == Uncertified` and
    /// recomputed `absence_digest`, retaining all prior witness provenance.
    pub fn invalidate(
        &self,
        trigger: impl Into<String>,
        at_ns: u64,
        evidence_digest: Option<ContentDigest>,
    ) -> Result<Self, CertifiedAbsenceError> {
        let trigger = trigger.into();
        validate_non_empty_text("invalidation.trigger", &trigger, 256)?;
        let mut next = self.clone();
        next.invalidation.triggers.insert(trigger.clone());
        next.invalidation.invalidated = true;
        next.invalidation.invalidated_by_trigger = Some(trigger.clone());
        next.invalidation.invalidated_at_ns = Some(at_ns);
        next.invalidation.invalidating_evidence_digest = evidence_digest;
        let reason = format!("invalidated:{trigger}");
        if !next.refusal_reasons.contains(&reason) {
            next.refusal_reasons.push(reason);
            next.refusal_reasons.sort();
            next.refusal_reasons.dedup();
        }
        next.completeness = AbsenceCompleteness::Uncertified;
        next.evaluated_at_ns = next.evaluated_at_ns.max(at_ns);
        next.absence_digest = next.recompute_digest();
        Ok(next)
    }

    /// Revalidates this absence object against current runtime anchor, time, epochs, and
    /// generation pins. Any drift returns an immutable invalidated (`Uncertified`) revision;
    /// if everything still matches and is valid, returns an identical clone with the same digest.
    #[must_use]
    pub fn revalidate(
        &self,
        now_ns: u64,
        current_anchor: &LedgerAnchor,
        current_policy_epoch: u64,
        current_privacy_epoch: u64,
        current_calibration_generation_id: &str,
        current_model_generation_id: &str,
    ) -> Self {
        let mut drift_triggers: Vec<String> = Vec::new();
        if current_anchor != &self.anchor {
            drift_triggers.push("anchor_superseded".to_owned());
        }
        if self.validity.valid_until_ns.is_some_and(|u| now_ns >= u) {
            drift_triggers.push("ttl_expired".to_owned());
        }
        if current_policy_epoch != self.authorization.policy_epoch {
            drift_triggers.push("policy_epoch_changed".to_owned());
        }
        if current_privacy_epoch != self.authorization.privacy_epoch {
            drift_triggers.push("privacy_epoch_changed".to_owned());
        }
        if current_calibration_generation_id != self.model_floor.calibration_generation_id {
            drift_triggers.push("calibration_generation_changed".to_owned());
        }
        if current_model_generation_id != self.model_floor.model_generation_id {
            drift_triggers.push("model_generation_changed".to_owned());
        }
        if drift_triggers.is_empty() {
            return self.clone();
        }
        let mut next = self.clone();
        let primary = drift_triggers[0].clone();
        for trig in drift_triggers {
            next.invalidation.triggers.insert(trig.clone());
            let reason = format!("invalidated:{trig}");
            if !next.refusal_reasons.contains(&reason) {
                next.refusal_reasons.push(reason);
            }
        }
        next.refusal_reasons.sort();
        next.refusal_reasons.dedup();
        next.invalidation.invalidated = true;
        if next.invalidation.invalidated_by_trigger.is_none() {
            next.invalidation.invalidated_by_trigger = Some(primary);
            next.invalidation.invalidated_at_ns = Some(now_ns);
        }
        next.completeness = AbsenceCompleteness::Uncertified;
        next.evaluated_at_ns = next.evaluated_at_ns.max(now_ns);
        next.absence_digest = next.recompute_digest();
        next
    }

    /// Recomputes the canonical SHA-256 content digest across all 8 witnesses and verdict fields.
    #[must_use]
    pub fn recompute_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(CERTIFIED_ABSENCE_DIGEST_DOMAIN);
        self.encode_body(&mut enc);
        ContentDigest::sha256(&enc.finish())
    }

    /// Projects this object to a canonical JSON string conforming to
    /// `schemas/agent_world_envelope.v1.json#/properties/certifiedAbsences/items`.
    #[must_use]
    pub fn to_world_envelope_json(&self) -> String {
        let mut out = String::from("{");
        out.push_str("\"absenceId\":");
        push_json_string(&mut out, &self.domain_spec.absence_id);
        out.push_str(",\"predicate\":");
        push_json_string(&mut out, &self.domain_spec.predicate);
        out.push_str(",\"domain\":");
        push_json_string(&mut out, &self.domain_spec.domain);
        out.push_str(",\"interval\":{\"startNs\":");
        out.push_str(&self.domain_spec.interval_start_ns.to_string());
        out.push_str(",\"endNs\":");
        out.push_str(&self.domain_spec.interval_end_ns.to_string());
        out.push_str("},\"coverageWitnessIds\":[");
        for (idx, wid) in self.coverage_witness_ids.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_json_string(&mut out, wid);
        }
        out.push_str("],\"validUntilNs\":");
        match self.validity.valid_until_ns {
            Some(ts) => out.push_str(&ts.to_string()),
            None => out.push_str("null"),
        }
        out.push_str(",\"completeness\":");
        push_json_string(&mut out, self.completeness.as_str());
        out.push('}');
        out
    }

    /// Encodes this object into checksummed `FSS-109` durable wire bytes (`FSSABS01` v1).
    pub fn encode_durable(&self) -> Result<Vec<u8>, CertifiedAbsenceError> {
        let expected = self.recompute_digest();
        if self.absence_digest != expected {
            return Err(CertifiedAbsenceError::Durable(
                "refusing to encode certified absence with mismatched absence_digest".to_owned(),
            ));
        }
        let mut enc = CanonicalEncoder::new();
        self.encode_body(&mut enc);
        enc.digest(self.absence_digest);
        Ok(durable_certified_absence_format().encode(&enc.finish())?)
    }

    /// Decodes and cryptographically verifies a [`CertifiedAbsenceObject`] from `FSSABS01` v1 bytes.
    pub fn decode_durable(bytes: &[u8]) -> Result<Self, CertifiedAbsenceError> {
        let frame = durable_certified_absence_format().decode(bytes)?;
        let mut dec = CanonicalDecoder::new(frame.payload());
        let mut obj = Self::decode_body(&mut dec)?;
        let stored_digest = dec.digest()?;
        dec.ensure_finished()?;
        let recomputed = obj.recompute_digest();
        if recomputed != stored_digest {
            return Err(CertifiedAbsenceError::Durable(
                "certified-absence digest mismatch on decode".to_owned(),
            ));
        }
        obj.absence_digest = stored_digest;
        Ok(obj)
    }

    fn encode_body(&self, enc: &mut CanonicalEncoder) {
        self.anchor.encode_canonical(enc);

        // 1. Domain
        enc.text(&self.domain_spec.absence_id);
        enc.text(&self.domain_spec.predicate);
        enc.text(&self.domain_spec.domain);
        enc.text(&self.domain_spec.site_lineage);
        enc.u64(self.domain_spec.interval_start_ns);
        enc.u64(self.domain_spec.interval_end_ns);
        encode_string_set(&self.domain_spec.required_sensor_ids, enc);

        // 2. Continuity
        enc.u8(match self.continuity.continuity {
            CoverageContinuity::Continuous => 1,
            CoverageContinuity::Gapped => 2,
            CoverageContinuity::Unknown => 3,
        });
        enc.u64(self.continuity.gap_intervals_ns.len() as u64);
        for &(s, e) in &self.continuity.gap_intervals_ns {
            enc.u64(s);
            enc.u64(e);
        }
        enc.u64(self.continuity.max_allowable_gap_ns);
        enc.u64(self.continuity.observed_frame_count);
        enc.u64(self.continuity.clock_uncertainty_ns);
        enc.u64(self.continuity.max_clock_uncertainty_ns);
        enc.u64(u64::from(self.continuity.stream_discontinuities));

        // 3. Authorization
        enc.text(&self.authorization.principal_id);
        enc.digest(self.authorization.contract_basis_digest);
        encode_string_set(&self.authorization.capability_ids, enc);
        encode_string_set(&self.authorization.authorized_domains, enc);
        encode_string_set(&self.authorization.redacted_domains, enc);
        enc.u64(self.authorization.policy_epoch);
        enc.u64(self.authorization.privacy_epoch);
        enc.bool(self.authorization.revoked);

        // 4. Coverage
        enc.u64(self.coverage.witnesses.len() as u64);
        for w in &self.coverage.witnesses {
            w.encode_canonical(enc);
        }

        // 5. Model floor
        enc.text(&self.model_floor.model_generation_id);
        enc.text(&self.model_floor.calibration_generation_id);
        enc.u64(u64::from(self.model_floor.recall_floor_bps));
        enc.u64(u64::from(self.model_floor.required_recall_floor_bps));
        enc.u64(u64::from(self.model_floor.min_target_pixels));
        enc.u64(u64::from(self.model_floor.observed_effective_pixels));
        enc.bool(self.model_floor.model_available);
        enc.bool(self.model_floor.abstained);

        // 6. Exclusions
        enc.u64(self.exclusions.len() as u64);
        for ex in &self.exclusions {
            enc.text(&ex.exclusion_id);
            enc.u8(ex.kind.wire_tag());
            enc.text(&ex.affected_domain);
            enc.u64(ex.interval_start_ns);
            enc.u64(ex.interval_end_ns);
            enc.bool(ex.material_to_predicate);
        }

        // 7. Validity
        enc.u64(self.validity.issued_at_ns);
        match self.validity.valid_until_ns {
            Some(ts) => {
                enc.bool(true);
                enc.u64(ts);
            }
            None => enc.bool(false),
        }
        enc.u64(self.validity.expected_policy_epoch);
        enc.u64(self.validity.expected_privacy_epoch);
        enc.text(&self.validity.expected_calibration_generation_id);
        enc.text(&self.validity.expected_model_generation_id);

        // 8. Invalidation
        encode_string_set(&self.invalidation.triggers, enc);
        enc.bool(self.invalidation.invalidated);
        match &self.invalidation.invalidated_by_trigger {
            Some(trig) => {
                enc.bool(true);
                enc.text(trig);
            }
            None => enc.bool(false),
        }
        match self.invalidation.invalidated_at_ns {
            Some(ts) => {
                enc.bool(true);
                enc.u64(ts);
            }
            None => enc.bool(false),
        }
        match self.invalidation.invalidating_evidence_digest {
            Some(dig) => {
                enc.bool(true);
                enc.digest(dig);
            }
            None => enc.bool(false),
        }

        // Verdict & projections
        enc.u8(self.completeness.wire_tag());
        encode_string_vec(&self.coverage_witness_ids, enc);
        encode_string_vec(&self.refusal_reasons, enc);
        enc.u64(self.evaluated_at_ns);
    }

    fn decode_body(dec: &mut CanonicalDecoder<'_>) -> Result<Self, CertifiedAbsenceError> {
        let anchor = LedgerAnchor::decode_canonical(dec)?;

        // 1. Domain
        let absence_id = dec.text()?.to_owned();
        let predicate = dec.text()?.to_owned();
        let domain = dec.text()?.to_owned();
        let site_lineage = dec.text()?.to_owned();
        let interval_start_ns = dec.u64()?;
        let interval_end_ns = dec.u64()?;
        let required_sensor_ids = decode_string_set(dec)?;
        let domain_spec = AbsenceDomainSpec {
            absence_id,
            predicate,
            domain,
            site_lineage,
            interval_start_ns,
            interval_end_ns,
            required_sensor_ids,
        };

        // 2. Continuity
        let continuity_kind = match dec.u8()? {
            1 => CoverageContinuity::Continuous,
            2 => CoverageContinuity::Gapped,
            3 => CoverageContinuity::Unknown,
            other => {
                return Err(CertifiedAbsenceError::Durable(format!(
                    "invalid CoverageContinuity tag: {other}"
                )));
            }
        };
        let gap_len = usize::try_from(dec.u64()?)
            .map_err(|_| CertifiedAbsenceError::Durable("gap_intervals overflow".to_owned()))?;
        if gap_len > 4096 {
            return Err(CertifiedAbsenceError::BoundExceeded {
                field: "continuity.gap_intervals_ns".to_owned(),
                count: gap_len,
                maximum: 4096,
            });
        }
        let mut gap_intervals_ns = Vec::with_capacity(gap_len);
        for _ in 0..gap_len {
            let s = dec.u64()?;
            let e = dec.u64()?;
            gap_intervals_ns.push((s, e));
        }
        let max_allowable_gap_ns = dec.u64()?;
        let observed_frame_count = dec.u64()?;
        let clock_uncertainty_ns = dec.u64()?;
        let max_clock_uncertainty_ns = dec.u64()?;
        let stream_discontinuities = u32::try_from(dec.u64()?).map_err(|_| {
            CertifiedAbsenceError::Durable("stream_discontinuities overflow".to_owned())
        })?;
        let continuity = AbsenceContinuityWitness {
            continuity: continuity_kind,
            gap_intervals_ns,
            max_allowable_gap_ns,
            observed_frame_count,
            clock_uncertainty_ns,
            max_clock_uncertainty_ns,
            stream_discontinuities,
        };

        // 3. Authorization
        let principal_id = dec.text()?.to_owned();
        let contract_basis_digest = dec.digest()?;
        let capability_ids = decode_string_set(dec)?;
        let authorized_domains = decode_string_set(dec)?;
        let redacted_domains = decode_string_set(dec)?;
        let policy_epoch = dec.u64()?;
        let privacy_epoch = dec.u64()?;
        let revoked = dec.bool()?;
        let authorization = AbsenceAuthorizationWitness {
            principal_id,
            contract_basis_digest,
            capability_ids,
            authorized_domains,
            redacted_domains,
            policy_epoch,
            privacy_epoch,
            revoked,
        };

        // 4. Coverage
        let cov_len = usize::try_from(dec.u64()?)
            .map_err(|_| CertifiedAbsenceError::Durable("coverage length overflow".to_owned()))?;
        if cov_len > MAX_ABSENCE_COVERAGE_WITNESSES {
            return Err(CertifiedAbsenceError::BoundExceeded {
                field: "coverage.witnesses".to_owned(),
                count: cov_len,
                maximum: MAX_ABSENCE_COVERAGE_WITNESSES,
            });
        }
        let mut witnesses = Vec::with_capacity(cov_len);
        for _ in 0..cov_len {
            witnesses.push(CoverageWitness::decode_canonical(dec)?);
        }
        let coverage = AbsenceCoverageWitnessRef { witnesses };

        // 5. Model floor
        let model_generation_id = dec.text()?.to_owned();
        let calibration_generation_id = dec.text()?.to_owned();
        let recall_floor_bps = u16::try_from(dec.u64()?)
            .map_err(|_| CertifiedAbsenceError::Durable("recall_floor_bps overflow".to_owned()))?;
        let required_recall_floor_bps = u16::try_from(dec.u64()?).map_err(|_| {
            CertifiedAbsenceError::Durable("required_recall_floor_bps overflow".to_owned())
        })?;
        let min_target_pixels = u32::try_from(dec.u64()?)
            .map_err(|_| CertifiedAbsenceError::Durable("min_target_pixels overflow".to_owned()))?;
        let observed_effective_pixels = u32::try_from(dec.u64()?).map_err(|_| {
            CertifiedAbsenceError::Durable("observed_effective_pixels overflow".to_owned())
        })?;
        let model_available = dec.bool()?;
        let abstained = dec.bool()?;
        let model_floor = AbsenceModelFloorWitness {
            model_generation_id,
            calibration_generation_id,
            recall_floor_bps,
            required_recall_floor_bps,
            min_target_pixels,
            observed_effective_pixels,
            model_available,
            abstained,
        };

        // 6. Exclusions
        let ex_len = usize::try_from(dec.u64()?)
            .map_err(|_| CertifiedAbsenceError::Durable("exclusions length overflow".to_owned()))?;
        if ex_len > MAX_ABSENCE_EXCLUSIONS {
            return Err(CertifiedAbsenceError::BoundExceeded {
                field: "exclusions".to_owned(),
                count: ex_len,
                maximum: MAX_ABSENCE_EXCLUSIONS,
            });
        }
        let mut exclusions = Vec::with_capacity(ex_len);
        for _ in 0..ex_len {
            let exclusion_id = dec.text()?.to_owned();
            let kind = AbsenceExclusionKind::from_wire_tag(dec.u8()?)?;
            let affected_domain = dec.text()?.to_owned();
            let interval_start_ns = dec.u64()?;
            let interval_end_ns = dec.u64()?;
            let material_to_predicate = dec.bool()?;
            exclusions.push(AbsenceExclusionRecord {
                exclusion_id,
                kind,
                affected_domain,
                interval_start_ns,
                interval_end_ns,
                material_to_predicate,
            });
        }

        // 7. Validity
        let issued_at_ns = dec.u64()?;
        let valid_until_ns = if dec.bool()? { Some(dec.u64()?) } else { None };
        let expected_policy_epoch = dec.u64()?;
        let expected_privacy_epoch = dec.u64()?;
        let expected_calibration_generation_id = dec.text()?.to_owned();
        let expected_model_generation_id = dec.text()?.to_owned();
        let validity = AbsenceValidityWindow {
            issued_at_ns,
            valid_until_ns,
            expected_policy_epoch,
            expected_privacy_epoch,
            expected_calibration_generation_id,
            expected_model_generation_id,
        };

        // 8. Invalidation
        let triggers = decode_string_set(dec)?;
        let invalidated = dec.bool()?;
        let invalidated_by_trigger = if dec.bool()? {
            Some(dec.text()?.to_owned())
        } else {
            None
        };
        let invalidated_at_ns = if dec.bool()? { Some(dec.u64()?) } else { None };
        let invalidating_evidence_digest = if dec.bool()? {
            Some(dec.digest()?)
        } else {
            None
        };
        let invalidation = AbsenceInvalidationWitness {
            triggers,
            invalidated,
            invalidated_by_trigger,
            invalidated_at_ns,
            invalidating_evidence_digest,
        };

        let completeness = AbsenceCompleteness::from_wire_tag(dec.u8()?)?;
        let coverage_witness_ids = decode_string_vec(dec)?;
        let refusal_reasons = decode_string_vec(dec)?;
        let evaluated_at_ns = dec.u64()?;

        Ok(Self {
            anchor,
            domain_spec,
            continuity,
            authorization,
            coverage,
            model_floor,
            exclusions,
            validity,
            invalidation,
            completeness,
            coverage_witness_ids,
            refusal_reasons,
            evaluated_at_ns,
            absence_digest: ContentDigest::sha256(b""),
        })
    }
}

fn durable_certified_absence_format() -> DurableFormat {
    DurableFormat::canonical(
        &CERTIFIED_ABSENCE_WIRE_MAGIC,
        CERTIFIED_ABSENCE_WIRE_VERSION,
        MAX_CERTIFIED_ABSENCE_WIRE_BYTES,
    )
}

fn encode_string_set(set: &BTreeSet<String>, enc: &mut CanonicalEncoder) {
    enc.u64(set.len() as u64);
    for item in set {
        enc.text(item);
    }
}

fn decode_string_set(
    dec: &mut CanonicalDecoder<'_>,
) -> Result<BTreeSet<String>, CertifiedAbsenceError> {
    let count = usize::try_from(dec.u64()?)
        .map_err(|_| CertifiedAbsenceError::Durable("string set length overflow".to_owned()))?;
    if count > 4096 {
        return Err(CertifiedAbsenceError::BoundExceeded {
            field: "string_set".to_owned(),
            count,
            maximum: 4096,
        });
    }
    let mut out = BTreeSet::new();
    for _ in 0..count {
        out.insert(dec.text()?.to_owned());
    }
    Ok(out)
}

fn encode_string_vec(items: &[String], enc: &mut CanonicalEncoder) {
    enc.u64(items.len() as u64);
    for item in items {
        enc.text(item);
    }
}

fn decode_string_vec(dec: &mut CanonicalDecoder<'_>) -> Result<Vec<String>, CertifiedAbsenceError> {
    let count = usize::try_from(dec.u64()?)
        .map_err(|_| CertifiedAbsenceError::Durable("string vec length overflow".to_owned()))?;
    if count > 4096 {
        return Err(CertifiedAbsenceError::BoundExceeded {
            field: "string_vec".to_owned(),
            count,
            maximum: 4096,
        });
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(dec.text()?.to_owned());
    }
    Ok(out)
}

fn push_json_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}
