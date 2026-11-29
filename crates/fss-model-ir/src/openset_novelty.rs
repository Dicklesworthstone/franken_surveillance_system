#![forbid(unsafe_code)]
//! Open-set novelty escalation without threat laundering (`OPENSET-NOVELTY-001` / `fss-x4a.15.7`, `WP-090`).
//!
//! Provides property-, mode-, environment-, and model-generation-specific open-set/embedding
//! novelty as a **candidate and investigation routing signal only** under `#![forbid(unsafe_code)]`:
//!
//! 1. **Exact generation, property, mode, environment, and privacy-TTL binding (`MODEL-INV-006`, `INV-054`):**
//!    Binds non-`"latest"` `embedding_model_id`, `embedding_model_generation`, `index_generation`,
//!    `baseline_generation`, `property_id`, `privacy_domain`, `deployment_mode`, `environment_bucket`,
//!    `embedding_dim`, `privacy_ttl_expires_at_ns`, and `calibration_validity`. Cross-generation
//!    embedding comparisons, invalidated baselines, expired privacy TTLs, and cross-property/domain
//!    reads fail closed unconditionally.
//! 2. **Six distinct, non-collapsed novelty/uncertainty signal classes:**
//!    Preserves [`NoveltySignalClass::UnusualObject`], [`NoveltySignalClass::UnusualBehavior`],
//!    [`NoveltySignalClass::OutOfDistributionInput`], [`NoveltySignalClass::LowObservability`],
//!    [`NoveltySignalClass::ModelDisagreement`], and [`NoveltySignalClass::RareButBenign`] as
//!    explicit orthogonal signals — never collapsed into one opaque "anomaly/threat" score.
//! 3. **Strict anti-threat-laundering & memory-non-authority locks:**
//!    Novelty may ONLY emit [`NoveltyEscalationAction`] (`RaiseInspectionPriority`,
//!    `RequestVerifier`, `RetrieveHardNegatives`, `CreateUnknownObjectHypothesis`,
//!    `AbstainLowObservability`, or `NoEscalationFamiliar`). Hard-negative memory (e.g.,
//!    `"usually a raccoon"`) may influence retrieval or verifier requests ONLY — never current
//!    canonical truth and never effect suppression. Every receipt enforces:
//!    - `threat_classification_permitted == false`
//!    - `grants_effect_authority == false`
//!    - `may_suppress_effect == false`
//!    - `can_mutate_canonical_evidence == false`
//!    - `establishes_person_identity == false`
//!    - `certifies_object_absence == false`
//!    - `production_pure_rust_only == true`
//! 4. **Zero raw identity-bearing embeddings in structured logs:**
//!    Structured JSONL logs retain component distances, drift status, nearest opaque evidence
//!    handles, and routing actions while emitting ZERO raw embedding vector values.

use core::fmt;
use std::collections::BTreeMap;
use std::error::Error;

use fss_core::media_pressure::{MediaDegradationRung, MediaSchedulingLane};
use fss_core::{
    CanonicalDecoder, CanonicalEncoder, Completeness, ContentDigest, Generation, KnowledgeState,
    ProvenanceClass, ResourcePressure, TimestampNs,
};

use crate::detector_segmenter::SCORE_PPM_SCALE;

/// Canonical digest domain for open-set novelty policies (`OPENSET-NOVELTY-001`).
pub const OPENSET_NOVELTY_POLICY_DOMAIN: &str = "fss.openset_novelty_policy.v1";

/// Canonical digest domain for per-candidate open-set novelty receipts (`OPENSET-NOVELTY-001`).
pub const OPENSET_NOVELTY_RECEIPT_DOMAIN: &str = "fss.openset_novelty_receipt.v1";

/// Canonical digest domain for terminal open-set novelty drain audits (`OPENSET-NOVELTY-001`).
pub const OPENSET_NOVELTY_AUDIT_DOMAIN: &str = "fss.openset_novelty_audit.v1";

/// Immutable integration kernel generation label (`OPENSET-NOVELTY-001`).
pub const OPENSET_NOVELTY_INTEGRATION_GENERATION: &str = "fss-model-ir:openset-novelty-ref:v1";

/// Binary checkpoint wire magic (`OPENSET-NOVELTY-001`).
pub const NOVELTY_CHECKPOINT_MAGIC: [u8; 4] = *b"NOVC";

/// Supported checkpoint wire version.
pub const NOVELTY_CHECKPOINT_VERSION: u16 = 1;

/// Maximum UTF-8 bytes allowed for bounded identifiers.
pub const MAX_NOVELTY_ID_BYTES: usize = 128;

/// Maximum fixed-point embedding vector dimension (`1..=256`).
pub const MAX_NOVELTY_EMBEDDING_DIM: usize = 256;

/// Maximum baseline prototypes or hard-negative entries in one bounded baseline index.
pub const MAX_BASELINE_PROTOTYPES: usize = 128;

/// Maximum nearest evidence handles emitted in one novelty receipt.
pub const MAX_NEAREST_HANDLES: usize = 8;

/// Maximum idempotency entries cached in one novelty engine session.
pub const MAX_NOVELTY_IDEMPOTENCY_ENTRIES: usize = 512;

/// Maximum cosine distance in parts-per-million (`1.0 - cos_sim` in `0..=2_000_000`).
pub const MAX_COSINE_DISTANCE_PPM: u32 = 2_000_000;

fn is_valid_non_latest_id(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() || s.len() > MAX_NOVELTY_ID_BYTES || s.chars().any(char::is_control) {
        return false;
    }
    !trimmed
        .split(|c: char| matches!(c, ':' | '/' | '-' | '_' | '.' | '@' | '+') || c.is_whitespace())
        .any(|token| token.eq_ignore_ascii_case("latest"))
}

/// Property- and mode-scoped embedding/baseline generation identity (`MODEL-INV-006`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NoveltyBaselineIdentity {
    /// Registered embedding model ID (e.g., `"MOD-EMBED-APPEARANCE-001"`).
    pub embedding_model_id: String,
    /// Immutable embedding model generation (never `"latest"`).
    pub embedding_model_generation: String,
    /// Immutable nearest-neighbor index generation (never `"latest"`).
    pub index_generation: String,
    /// Immutable baseline snapshot generation (never `"latest"`).
    pub baseline_generation: String,
    /// Owner property scope identifier (no cross-property mixing!).
    pub property_id: String,
    /// Privacy domain scope identifier (`INV-054`).
    pub privacy_domain: String,
    /// Deployment operating mode (e.g., `"armed_night"`, `"home_day"`, `"perimeter_watch"`).
    pub deployment_mode: String,
    /// Environment bucket (e.g., `"night_ir"`, `"day_clear"`, `"rain_foliage"`).
    pub environment_bucket: String,
    /// Exact embedding vector dimensionality (`1..=MAX_NOVELTY_EMBEDDING_DIM`).
    pub embedding_dim: u16,
    /// Optional calibration generation (`None` => `calibration_valid == false`).
    pub calibration_generation: Option<String>,
    /// Deployment configuration digest whose mutation invalidates this baseline.
    pub deployment_config_digest: ContentDigest,
    /// Privacy TTL expiry timestamp (ns); baseline reuse after expiry fails closed!
    pub privacy_ttl_expires_at_ns: TimestampNs,
}

impl NoveltyBaselineIdentity {
    /// Validates immutability, non-`"latest"`, non-lab digests, and bounded dimensionality.
    ///
    /// # Errors
    /// Returns [`NoveltyError::InvalidPolicy`] or [`NoveltyError::LabDigestRefused`].
    pub fn validate(&self) -> Result<(), NoveltyError> {
        if self.deployment_config_digest.is_laboratory() {
            return Err(NoveltyError::LabDigestRefused);
        }
        if !is_valid_non_latest_id(&self.embedding_model_id)
            || !is_valid_non_latest_id(&self.embedding_model_generation)
            || !is_valid_non_latest_id(&self.index_generation)
            || !is_valid_non_latest_id(&self.baseline_generation)
            || !is_valid_non_latest_id(&self.property_id)
            || !is_valid_non_latest_id(&self.privacy_domain)
            || !is_valid_non_latest_id(&self.deployment_mode)
            || !is_valid_non_latest_id(&self.environment_bucket)
        {
            return Err(NoveltyError::InvalidPolicy(
                "all baseline identifiers/generations must be non-empty, bounded, and never 'latest'",
            ));
        }
        if let Some(cal) = &self.calibration_generation
            && !is_valid_non_latest_id(cal)
        {
            return Err(NoveltyError::InvalidPolicy(
                "calibration_generation must be non-empty, bounded, and never 'latest'",
            ));
        }
        if self.embedding_dim == 0 || usize::from(self.embedding_dim) > MAX_NOVELTY_EMBEDDING_DIM {
            return Err(NoveltyError::InvalidPolicy(
                "embedding_dim must lie in 1..=MAX_NOVELTY_EMBEDDING_DIM",
            ));
        }
        if self.privacy_ttl_expires_at_ns.0 <= 0 {
            return Err(NoveltyError::InvalidPolicy(
                "privacy_ttl_expires_at_ns must be positive",
            ));
        }
        Ok(())
    }

    /// Exact `MODEL-INV-006` embedding-space identity digest preventing cross-generation comparison.
    #[must_use]
    pub fn embedding_space_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.openset_novelty_embedding_space.v1");
        enc.text(&self.embedding_model_id);
        enc.text(&self.embedding_model_generation);
        enc.text(&self.index_generation);
        enc.text(&self.baseline_generation);
        enc.text(&self.property_id);
        enc.text(&self.privacy_domain);
        enc.text(&self.deployment_mode);
        enc.text(&self.environment_bucket);
        enc.u32(u32::from(self.embedding_dim));
        enc.digest(self.deployment_config_digest);
        ContentDigest::sha256(&enc.finish())
    }

    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.embedding_model_id);
        enc.text(&self.embedding_model_generation);
        enc.text(&self.index_generation);
        enc.text(&self.baseline_generation);
        enc.text(&self.property_id);
        enc.text(&self.privacy_domain);
        enc.text(&self.deployment_mode);
        enc.text(&self.environment_bucket);
        enc.u32(u32::from(self.embedding_dim));
        match &self.calibration_generation {
            Some(c) => {
                enc.bool(true);
                enc.text(c);
            }
            None => enc.bool(false),
        }
        enc.digest(self.deployment_config_digest);
        enc.bytes(&self.privacy_ttl_expires_at_ns.0.to_be_bytes());
    }
}

/// One privacy-scoped baseline prototype or hard-negative exemplar stored inside the baseline index.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BaselineExemplar {
    /// Opaque retained evidence handle digest (zero raw PII/media bytes!).
    pub evidence_handle_digest: ContentDigest,
    /// Non-authoritative exemplar role (`false` = normal property baseline, `true` = hard-negative memory such as raccoon/foliage/spider-web).
    pub is_hard_negative: bool,
    /// Bounded non-authoritative hint tag (e.g., `"hard_negative:raccoon"`, `"baseline:delivery_van"`).
    pub category_hint: String,
    /// Fixed-point integer embedding vector (`len == identity.embedding_dim`, non-zero norm).
    pub embedding: Vec<i32>,
}

/// Drift and validity state of the bound novelty baseline.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BaselineDriftStatus {
    /// Baseline is fresh, within TTL, and within drift ceiling.
    Nominal = 1,
    /// Elevated drift observed; outputs stay advisory/uncertain and request recalibration.
    DriftWarning = 2,
    /// Baseline exceeded drift threshold or was explicitly invalidated; reuse refused!
    DriftInvalidated = 3,
    /// Privacy TTL expired; reuse refused!
    TtlExpired = 4,
    /// Deployment configuration or mode changed; reuse refused!
    DeploymentChanged = 5,
}

impl BaselineDriftStatus {
    /// Numeric tag for canonical encoding.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Stable canonical schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "nominal",
            Self::DriftWarning => "drift_warning",
            Self::DriftInvalidated => "drift_invalidated",
            Self::TtlExpired => "ttl_expired",
            Self::DeploymentChanged => "deployment_changed",
        }
    }
}

/// Complete digest-pinned open-set novelty policy (`SCHEMA-DOMAIN-OPENSET-NOVELTY-POLICY-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenSetNoveltyPolicy {
    /// Bound immutable baseline/model/property/privacy identity.
    pub baseline: NoveltyBaselineIdentity,
    /// Minimum cosine distance (`1..=2_000_000` ppm) to classify an object embedding as `UnusualObject`.
    pub object_novelty_threshold_ppm: u32,
    /// Maximum cosine distance (`1..=2_000_000` ppm) to match a property hard-negative memory handle.
    pub hard_negative_match_threshold_ppm: u32,
    /// Minimum behavior/trajectory novelty score (`1..=1_000_000` ppm) to classify `UnusualBehavior`.
    pub behavior_novelty_threshold_ppm: u32,
    /// Minimum OOD environment score (`1..=1_000_000` ppm) to classify `OutOfDistributionInput`.
    pub ood_input_threshold_ppm: u32,
    /// Minimum image/sensor observability quality (`1..=1_000_000` ppm); below this emits `LowObservability`.
    pub min_observability_quality_ppm: u32,
    /// Minimum cross-model disagreement score (`1..=1_000_000` ppm) to classify `ModelDisagreement`.
    pub model_disagreement_threshold_ppm: u32,
    /// Drift warning ceiling on rolling mean cosine distance (ppm).
    pub drift_warning_ppm: u32,
    /// Hard drift invalidation ceiling on rolling mean cosine distance (ppm).
    pub drift_invalidation_ppm: u32,
    /// Maximum nearest evidence handles returned per candidate (`1..=MAX_NEAREST_HANDLES`).
    pub max_nearest_handles: usize,
    /// Hard per-candidate work budget.
    pub per_candidate_work_budget: u64,
    /// Scheduling lane for `FSS-121` pressure integration.
    pub scheduling_lane: MediaSchedulingLane,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Pinned privacy policy digest (`INV-054`).
    pub privacy_policy_digest: ContentDigest,
    /// Maximum tolerated backward clock skew (ns).
    pub max_clock_skew_ns: i128,
}

impl OpenSetNoveltyPolicy {
    /// Validates baseline identity, thresholds, ceilings, and non-laboratory digests.
    ///
    /// # Errors
    /// Returns [`NoveltyError::InvalidPolicy`] or [`NoveltyError::LabDigestRefused`].
    pub fn validate(&self) -> Result<(), NoveltyError> {
        if self.contract_basis_digest.is_laboratory() || self.privacy_policy_digest.is_laboratory()
        {
            return Err(NoveltyError::LabDigestRefused);
        }
        self.baseline.validate()?;
        if self.object_novelty_threshold_ppm == 0
            || self.object_novelty_threshold_ppm > MAX_COSINE_DISTANCE_PPM
            || self.hard_negative_match_threshold_ppm == 0
            || self.hard_negative_match_threshold_ppm > MAX_COSINE_DISTANCE_PPM
        {
            return Err(NoveltyError::InvalidPolicy(
                "cosine distance thresholds must lie in 1..=2_000_000 ppm",
            ));
        }
        if self.behavior_novelty_threshold_ppm == 0
            || self.behavior_novelty_threshold_ppm > SCORE_PPM_SCALE
            || self.ood_input_threshold_ppm == 0
            || self.ood_input_threshold_ppm > SCORE_PPM_SCALE
            || self.min_observability_quality_ppm == 0
            || self.min_observability_quality_ppm > SCORE_PPM_SCALE
            || self.model_disagreement_threshold_ppm == 0
            || self.model_disagreement_threshold_ppm > SCORE_PPM_SCALE
        {
            return Err(NoveltyError::InvalidPolicy(
                "quality/behavior/OOD/disagreement thresholds must lie in 1..=1_000_000 ppm",
            ));
        }
        if self.drift_warning_ppm == 0
            || self.drift_invalidation_ppm <= self.drift_warning_ppm
            || self.drift_invalidation_ppm > MAX_COSINE_DISTANCE_PPM
        {
            return Err(NoveltyError::InvalidPolicy(
                "require 0 < drift_warning_ppm < drift_invalidation_ppm <= 2_000_000",
            ));
        }
        if self.max_nearest_handles == 0 || self.max_nearest_handles > MAX_NEAREST_HANDLES {
            return Err(NoveltyError::InvalidPolicy(
                "max_nearest_handles must lie in 1..=MAX_NEAREST_HANDLES",
            ));
        }
        if self.per_candidate_work_budget == 0 {
            return Err(NoveltyError::InvalidPolicy(
                "per_candidate_work_budget must be positive",
            ));
        }
        if self.max_clock_skew_ns < 0 {
            return Err(NoveltyError::InvalidPolicy(
                "max_clock_skew_ns must be non-negative",
            ));
        }
        Ok(())
    }

    /// Canonical SHA-256 policy digest (`SCHEMA-DOMAIN-OPENSET-NOVELTY-POLICY-001`).
    #[must_use]
    pub fn policy_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(OPENSET_NOVELTY_POLICY_DOMAIN);
        enc.text(OPENSET_NOVELTY_INTEGRATION_GENERATION);
        self.baseline.encode_into(&mut enc);
        enc.u32(self.object_novelty_threshold_ppm);
        enc.u32(self.hard_negative_match_threshold_ppm);
        enc.u32(self.behavior_novelty_threshold_ppm);
        enc.u32(self.ood_input_threshold_ppm);
        enc.u32(self.min_observability_quality_ppm);
        enc.u32(self.model_disagreement_threshold_ppm);
        enc.u32(self.drift_warning_ppm);
        enc.u32(self.drift_invalidation_ppm);
        enc.u32(self.max_nearest_handles as u32);
        enc.u64(self.per_candidate_work_budget);
        enc.text(self.scheduling_lane.as_str());
        enc.digest(self.contract_basis_digest);
        enc.digest(self.privacy_policy_digest);
        enc.bytes(&self.max_clock_skew_ns.to_be_bytes());
        // Mandatory anti-threat-laundering & non-authority locks.
        enc.bool(false); // threat_classification_permitted
        enc.bool(false); // grants_effect_authority
        enc.bool(false); // may_suppress_effect
        enc.bool(false); // can_mutate_canonical_evidence
        enc.bool(false); // establishes_person_identity
        ContentDigest::sha256(&enc.finish())
    }
}

/// Explicit per-call capability & privacy-projection authority (`INV-054`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NoveltyAuthority {
    /// Explicit evaluation authorization bit.
    pub authorized: bool,
    /// Bounded principal identity.
    pub principal: String,
    /// Must match `policy.baseline.property_id` (no cross-property memory leakage!).
    pub property_id: String,
    /// Must match `policy.baseline.privacy_domain` (`INV-054`).
    pub privacy_domain: String,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Pinned privacy policy digest.
    pub privacy_policy_digest: ContentDigest,
}

impl NoveltyAuthority {
    /// Validates authority, property/privacy isolation, and pinned digests against policy.
    ///
    /// # Errors
    /// Returns [`NoveltyError::Unauthorized`], [`NoveltyError::PrivacyDomainMismatch`],
    /// [`NoveltyError::ContractBasisMismatch`], or [`NoveltyError::LabDigestRefused`].
    pub fn validate_against(&self, policy: &OpenSetNoveltyPolicy) -> Result<(), NoveltyError> {
        if !self.authorized
            || self.principal.trim().is_empty()
            || self.principal.len() > MAX_NOVELTY_ID_BYTES
        {
            return Err(NoveltyError::Unauthorized);
        }
        if self.contract_basis_digest.is_laboratory() || self.privacy_policy_digest.is_laboratory()
        {
            return Err(NoveltyError::LabDigestRefused);
        }
        if self.contract_basis_digest != policy.contract_basis_digest {
            return Err(NoveltyError::ContractBasisMismatch);
        }
        if self.property_id != policy.baseline.property_id
            || self.privacy_domain != policy.baseline.privacy_domain
            || self.privacy_policy_digest != policy.privacy_policy_digest
        {
            return Err(NoveltyError::PrivacyDomainMismatch);
        }
        Ok(())
    }
}

/// The six required, non-collapsed open-set novelty / uncertainty signal classes.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum NoveltySignalClass {
    /// High object embedding distance from property baseline under healthy observability (NEVER threat!).
    UnusualObject = 1,
    /// Familiar object embedding exhibiting unusual trajectory, posture, or timing behavior.
    UnusualBehavior = 2,
    /// Out-of-distribution sensor/environment input (darkness, IR, weather, foliage, display replay).
    OutOfDistributionInput = 3,
    /// Severe blur, darkness, partial occlusion, or critical pressure preventing reliable judgment.
    LowObservability = 4,
    /// Competing detectors/embedders/classifiers disagree (`KnowledgeState::Conflicted`).
    ModelDisagreement = 5,
    /// Uncommon object matching a privacy-scoped property hard-negative memory (e.g., raccoon/deer/cat) — retrieval/verification hint ONLY, NEVER current truth!
    RareButBenign = 6,
}

impl NoveltySignalClass {
    /// Numeric tag for canonical encoding.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Stable canonical schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnusualObject => "unusual_object",
            Self::UnusualBehavior => "unusual_behavior",
            Self::OutOfDistributionInput => "out_of_distribution_input",
            Self::LowObservability => "low_observability",
            Self::ModelDisagreement => "model_disagreement",
            Self::RareButBenign => "rare_but_benign",
        }
    }
}

/// Strict closed set of legal investigation/candidate escalation actions (NEVER threat or effect!).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum NoveltyEscalationAction {
    /// Candidate is familiar under current property/mode baseline; no escalation requested.
    NoEscalationFamiliar = 1,
    /// Raise inspection priority in the investigation queue (no effect authority).
    RaiseInspectionPriority = 2,
    /// Request downstream independent verification (e.g., `FSS-079` open-vocabulary verifier).
    RequestVerifier = 3,
    /// Retrieve similar privacy-scoped hard-negative evidence handles for context (never truth!).
    RetrieveHardNegatives = 4,
    /// Emit an explicit typed unknown-object hypothesis for investigation.
    CreateUnknownObjectHypothesis = 5,
    /// Abstain honestly because observability is degraded (`KnowledgeState::NotObservable`).
    AbstainLowObservability = 6,
}

impl NoveltyEscalationAction {
    /// Numeric tag for canonical encoding.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Stable canonical schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoEscalationFamiliar => "no_escalation_familiar",
            Self::RaiseInspectionPriority => "raise_inspection_priority",
            Self::RequestVerifier => "request_verifier",
            Self::RetrieveHardNegatives => "retrieve_hard_negatives",
            Self::CreateUnknownObjectHypothesis => "create_unknown_object_hypothesis",
            Self::AbstainLowObservability => "abstain_low_observability",
        }
    }
}

/// Typed unknown-object disposition emitted by open-set novelty evaluation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnknownDisposition {
    /// Matches nominal property baseline closely.
    FamiliarWithinBaseline = 1,
    /// Explicit unknown-object hypothesis opened for further verification (NOT threat!).
    ExplicitUnknownObjectHypothesis = 2,
    /// Ambiguous rare/hard-negative candidate (e.g. crawling subject vs raccoon); verification required, memory does NOT resolve truth!
    AmbiguousMemoryHintRequiresVerification = 3,
    /// Conflicting model signals; verification required.
    ConflictedRequiresVerification = 4,
    /// Insufficient observability or pressure-shed; `NotObservable`.
    NotObservableAbstained = 5,
}

impl UnknownDisposition {
    /// Numeric tag for canonical encoding.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Stable canonical schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FamiliarWithinBaseline => "familiar_within_baseline",
            Self::ExplicitUnknownObjectHypothesis => "explicit_unknown_object_hypothesis",
            Self::AmbiguousMemoryHintRequiresVerification => {
                "ambiguous_memory_hint_requires_verification"
            }
            Self::ConflictedRequiresVerification => "conflicted_requires_verification",
            Self::NotObservableAbstained => "not_observable_abstained",
        }
    }
}

/// Nearest evidence handle summary (carries ZERO raw embedding vector bytes!).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NearestEvidenceHandle {
    /// Opaque retained evidence handle digest.
    pub evidence_handle_digest: ContentDigest,
    /// Whether this handle came from hard-negative memory (`true`) or normal property baseline (`false`).
    pub is_hard_negative: bool,
    /// Non-authoritative category hint (advisory retrieval hint ONLY!).
    pub category_hint: String,
    /// Exact deterministic integer cosine distance in ppm (`0..=2_000_000`).
    pub cosine_distance_ppm: u32,
}

/// Lifecycle state of [`OpenSetNoveltyEngine`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NoveltyEngineState {
    /// Active and accepting bounded candidate evaluations.
    Active = 1,
    /// Baseline invalidated by drift, deployment change, or privacy TTL; refuses evaluations!
    BaselineInvalidated = 2,
    /// Cooperatively cancelled; awaiting drain.
    Cancelled = 3,
    /// Cleanly drained and terminal.
    Drained = 4,
    /// Permanently quarantined fail-closed.
    Quarantined = 5,
}

impl NoveltyEngineState {
    /// Numeric tag for canonical encoding.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Stable canonical schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::BaselineInvalidated => "baseline_invalidated",
            Self::Cancelled => "cancelled",
            Self::Drained => "drained",
            Self::Quarantined => "quarantined",
        }
    }
}

/// Non-collapsed execution outcome of one open-set novelty evaluation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NoveltyEvalOutcome {
    /// Full component evaluation completed cleanly.
    Evaluated,
    /// Non-incident evaluation abstained under `FSS-121` critical pressure (`NotObservable`).
    PressureShedNotObservable {
        /// Active pressure rung.
        rung: MediaDegradationRung,
    },
    /// Exact duplicate candidate replayed idempotently without re-evaluating or updating drift state.
    IdempotentReplay,
}

impl NoveltyEvalOutcome {
    /// Stable canonical schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Evaluated => "evaluated",
            Self::PressureShedNotObservable { .. } => "pressure_shed_not_observable",
            Self::IdempotentReplay => "idempotent_replay",
        }
    }

    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        enc.text(self.as_str());
        if let Self::PressureShedNotObservable { rung } = self {
            enc.u8(rung.level());
        }
    }
}

/// One candidate observation submitted to [`OpenSetNoveltyEngine`].
#[derive(Clone, Debug)]
pub struct NoveltyCandidateInput<'a> {
    /// Strictly increasing per-session evaluation sequence (1-based).
    pub sequence: u64,
    /// Caller idempotency key.
    pub idempotency_key: u64,
    /// Monotonic observation timestamp (ns).
    pub observed_at_ns: TimestampNs,
    /// Non-lab SHA-256 digest of the source media custody root.
    pub source_custody_root: ContentDigest,
    /// Exact `MODEL-INV-006` embedding-space digest of the supplied embedding (must match baseline!).
    pub embedding_space_digest: ContentDigest,
    /// Current deployment config digest (must match baseline; drift invalidates baseline!).
    pub current_deployment_config_digest: ContentDigest,
    /// Current operating mode (must match baseline!).
    pub current_deployment_mode: &'a str,
    /// Current environment bucket (must match baseline!).
    pub current_environment_bucket: &'a str,
    /// Fixed-point integer embedding vector (`len == policy.baseline.embedding_dim`, non-zero norm).
    pub embedding: &'a [i32],
    /// Behavior/trajectory novelty score (`0..=1_000_000` ppm).
    pub behavior_novelty_ppm: u32,
    /// Out-of-distribution environment/input score (`0..=1_000_000` ppm; darkness/IR/weather/replay).
    pub ood_input_ppm: u32,
    /// Observability/image quality score (`0..=1_000_000` ppm; low for severe blur/occlusion/darkness).
    pub observability_quality_ppm: u32,
    /// Cross-model disagreement score (`0..=1_000_000` ppm).
    pub model_disagreement_ppm: u32,
    /// Active `FSS-121` pressure rung.
    pub pressure_rung: MediaDegradationRung,
    /// Coarse resource pressure signal.
    pub resource_pressure: ResourcePressure,
    /// Whether this candidate belongs to an incident-critical path (`INV-003`/`INV-040`).
    pub is_incident_critical: bool,
}

/// Sealed canonical open-set novelty receipt (`SCHEMA-DOMAIN-OPENSET-NOVELTY-RECEIPT-001`).
///
/// Notice: NEVER stores or logs raw identity-bearing embedding vectors!
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenSetNoveltyReceipt {
    /// Monotonic sequence number.
    pub sequence: u64,
    /// Caller idempotency key.
    pub idempotency_key: u64,
    /// Bound stream identity.
    pub stream_id: u64,
    /// Bound generation lease.
    pub leased_generation: Generation,
    /// Authorized principal identity.
    pub principal: String,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Pinned [`OpenSetNoveltyPolicy`] digest.
    pub policy_digest: ContentDigest,
    /// Pinned privacy policy digest (`INV-054`).
    pub privacy_policy_digest: ContentDigest,
    /// Bound `MODEL-INV-006` embedding-space digest.
    pub embedding_space_digest: ContentDigest,
    /// Bound property scope ID.
    pub property_id: String,
    /// Bound privacy domain scope ID.
    pub privacy_domain: String,
    /// Verified source custody root (referenced only; never claimed).
    pub source_custody_root: ContentDigest,
    /// Observed timestamp (ns).
    pub observed_at_ns: TimestampNs,
    /// Non-collapsed execution outcome.
    pub outcome: NoveltyEvalOutcome,
    /// Exact component scores retained without raw embeddings.
    pub nearest_baseline_distance_ppm: u32,
    /// Distance to nearest hard-negative memory handle (if any).
    pub nearest_hard_negative_distance_ppm: Option<u32>,
    /// Behavior novelty component score (ppm).
    pub behavior_novelty_ppm: u32,
    /// Out-of-distribution input component score (ppm).
    pub ood_input_ppm: u32,
    /// Observability quality component score (ppm).
    pub observability_quality_ppm: u32,
    /// Model disagreement component score (ppm).
    pub model_disagreement_ppm: u32,
    /// Active drift status at evaluation time.
    pub drift_status: BaselineDriftStatus,
    /// Whether calibration generation was pinned and valid.
    pub calibration_valid: bool,
    /// Distinct triggered signal classes (sorted deterministically, never collapsed!).
    pub signals: Vec<NoveltySignalClass>,
    /// Legal investigation/verification routing actions (sorted deterministically, never threat/effect!).
    pub escalation_actions: Vec<NoveltyEscalationAction>,
    /// Typed unknown disposition.
    pub unknown_disposition: UnknownDisposition,
    /// Nearest opaque evidence handles (zero raw embedding values!).
    pub nearest_evidence_handles: Vec<NearestEvidenceHandle>,
    /// Work units charged.
    pub work_units_charged: u64,
    /// Active `FSS-121` pressure rung.
    pub pressure_rung: MediaDegradationRung,
    /// Coarse resource pressure signal.
    pub resource_pressure: ResourcePressure,
    /// Orthogonal knowledge state.
    pub knowledge_state: KnowledgeState,
    /// Orthogonal provenance class (always [`ProvenanceClass::Derived`]).
    pub provenance_class: ProvenanceClass,
    /// Orthogonal completeness indicator.
    pub completeness: Completeness,
    /// Mandatory anti-threat-laundering & non-authority locks:
    /// Always `false`: novelty can NEVER classify a candidate as a threat.
    pub threat_classification_permitted: bool,
    /// Always `false`: novelty NEVER grants effect authority.
    pub grants_effect_authority: bool,
    /// Always `false`: novelty/memory NEVER suppresses an alert or effect.
    pub may_suppress_effect: bool,
    /// Always `false`: novelty NEVER rewrites canonical evidence.
    pub can_mutate_canonical_evidence: bool,
    /// Always `false`: novelty NEVER establishes person identity.
    pub establishes_person_identity: bool,
    /// Always `false`: low novelty / abstention NEVER certifies object absence.
    pub certifies_object_absence: bool,
    /// Always `false`: hard-negative memory ("usually a raccoon") NEVER overrides current truth.
    pub memory_overrides_current_truth: bool,
    /// Always `true`: pure-Rust production closure.
    pub production_pure_rust_only: bool,
}

impl OpenSetNoveltyReceipt {
    /// Canonical SHA-256 receipt digest (`SCHEMA-DOMAIN-OPENSET-NOVELTY-RECEIPT-001`).
    #[must_use]
    pub fn receipt_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(OPENSET_NOVELTY_RECEIPT_DOMAIN);
        enc.text(OPENSET_NOVELTY_INTEGRATION_GENERATION);
        enc.u64(self.sequence);
        enc.u64(self.idempotency_key);
        enc.u64(self.stream_id);
        enc.u64(self.leased_generation.0);
        enc.text(&self.principal);
        enc.digest(self.contract_basis_digest);
        enc.digest(self.policy_digest);
        enc.digest(self.privacy_policy_digest);
        enc.digest(self.embedding_space_digest);
        enc.text(&self.property_id);
        enc.text(&self.privacy_domain);
        enc.digest(self.source_custody_root);
        enc.bytes(&self.observed_at_ns.0.to_be_bytes());
        self.outcome.encode_into(&mut enc);
        enc.u32(self.nearest_baseline_distance_ppm);
        match self.nearest_hard_negative_distance_ppm {
            Some(d) => {
                enc.bool(true);
                enc.u32(d);
            }
            None => enc.bool(false),
        }
        enc.u32(self.behavior_novelty_ppm);
        enc.u32(self.ood_input_ppm);
        enc.u32(self.observability_quality_ppm);
        enc.u32(self.model_disagreement_ppm);
        enc.u8(self.drift_status.code());
        enc.bool(self.calibration_valid);
        enc.u32(self.signals.len() as u32);
        for s in &self.signals {
            enc.u8(s.code());
        }
        enc.u32(self.escalation_actions.len() as u32);
        for a in &self.escalation_actions {
            enc.u8(a.code());
        }
        enc.u8(self.unknown_disposition.code());
        enc.u32(self.nearest_evidence_handles.len() as u32);
        for h in &self.nearest_evidence_handles {
            enc.digest(h.evidence_handle_digest);
            enc.bool(h.is_hard_negative);
            enc.text(&h.category_hint);
            enc.u32(h.cosine_distance_ppm);
        }
        enc.u64(self.work_units_charged);
        enc.u8(self.pressure_rung.level());
        enc.text(self.resource_pressure.as_str());
        enc.text(self.knowledge_state.as_str());
        enc.text(self.provenance_class.as_str());
        enc.text(self.completeness.as_str());
        enc.bool(self.threat_classification_permitted);
        enc.bool(self.grants_effect_authority);
        enc.bool(self.may_suppress_effect);
        enc.bool(self.can_mutate_canonical_evidence);
        enc.bool(self.establishes_person_identity);
        enc.bool(self.certifies_object_absence);
        enc.bool(self.memory_overrides_current_truth);
        enc.bool(self.production_pure_rust_only);
        ContentDigest::sha256(&enc.finish())
    }

    /// Secret-free, raw-embedding-free structured JSONL log line containing component scores,
    /// signals, and routing actions only (`OPENSET-NOVELTY-001`).
    #[must_use]
    pub fn to_jsonl_line(&self, scenario: &str, repro_cmd: &str) -> String {
        let signals_json: Vec<String> = self
            .signals
            .iter()
            .map(|s| format!("\"{}\"", s.as_str()))
            .collect();
        let actions_json: Vec<String> = self
            .escalation_actions
            .iter()
            .map(|a| format!("\"{}\"", a.as_str()))
            .collect();
        format!(
            concat!(
                "{{\"schema_version\":\"1.0\",",
                "\"requirement\":\"OPENSET-NOVELTY-001\",",
                "\"scenario\":\"{}\",",
                "\"sequence\":{},",
                "\"stream_id\":{},",
                "\"generation\":{},",
                "\"outcome\":\"{}\",",
                "\"nearest_baseline_distance_ppm\":{},",
                "\"behavior_novelty_ppm\":{},",
                "\"ood_input_ppm\":{},",
                "\"observability_quality_ppm\":{},",
                "\"model_disagreement_ppm\":{},",
                "\"drift_status\":\"{}\",",
                "\"calibration_valid\":{},",
                "\"signals\":[{}],",
                "\"escalation_actions\":[{}],",
                "\"unknown_disposition\":\"{}\",",
                "\"knowledge_state\":\"{}\",",
                "\"threat_classification_permitted\":{},",
                "\"grants_effect_authority\":{},",
                "\"may_suppress_effect\":{},",
                "\"memory_overrides_current_truth\":{},",
                "\"raw_embedding_logged\":false,",
                "\"receipt_digest\":\"{}\",",
                "\"repro\":\"{}\"}}"
            ),
            escape_json(scenario),
            self.sequence,
            self.stream_id,
            self.leased_generation.0,
            self.outcome.as_str(),
            self.nearest_baseline_distance_ppm,
            self.behavior_novelty_ppm,
            self.ood_input_ppm,
            self.observability_quality_ppm,
            self.model_disagreement_ppm,
            self.drift_status.as_str(),
            self.calibration_valid,
            signals_json.join(","),
            actions_json.join(","),
            self.unknown_disposition.as_str(),
            self.knowledge_state.as_str(),
            self.threat_classification_permitted,
            self.grants_effect_authority,
            self.may_suppress_effect,
            self.memory_overrides_current_truth,
            self.receipt_digest().to_text(),
            escape_json(repro_cmd),
        )
    }
}

/// Terminal drain/cancel/quarantine audit receipt (`SCHEMA-DOMAIN-OPENSET-NOVELTY-AUDIT-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenSetNoveltyDrainAudit {
    /// Bound stream identity.
    pub stream_id: u64,
    /// Bound generation lease.
    pub leased_generation: Generation,
    /// Pinned policy digest.
    pub policy_digest: ContentDigest,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Bound `MODEL-INV-006` embedding-space digest.
    pub embedding_space_digest: ContentDigest,
    /// Terminal engine state.
    pub terminal_state: NoveltyEngineState,
    /// Final drift status.
    pub final_drift_status: BaselineDriftStatus,
    /// Total candidates evaluated.
    pub candidates_evaluated: u64,
    /// Candidates abstained under critical pressure.
    pub candidates_pressure_abstained: u64,
    /// Idempotent replays served.
    pub candidates_replayed: u64,
    /// Unknown-object hypotheses created.
    pub unknown_hypotheses_created: u64,
    /// Verifier escalations requested.
    pub verifier_requests_emitted: u64,
    /// Hard-negative retrievals requested.
    pub hard_negative_retrievals_emitted: u64,
    /// Total work units charged.
    pub total_work_units: u64,
    /// Last accepted sequence.
    pub last_sequence: u64,
    /// Final receipt digest.
    pub last_receipt_digest: ContentDigest,
    /// Mandatory anti-laundering & non-authority locks.
    pub threat_classification_permitted: bool,
    /// Always `false`.
    pub grants_effect_authority: bool,
    /// Always `false`.
    pub may_suppress_effect: bool,
    /// Always `true`.
    pub production_pure_rust_only: bool,
}

impl OpenSetNoveltyDrainAudit {
    /// Canonical SHA-256 audit digest (`SCHEMA-DOMAIN-OPENSET-NOVELTY-AUDIT-001`).
    #[must_use]
    pub fn audit_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(OPENSET_NOVELTY_AUDIT_DOMAIN);
        enc.text(OPENSET_NOVELTY_INTEGRATION_GENERATION);
        enc.u64(self.stream_id);
        enc.u64(self.leased_generation.0);
        enc.digest(self.policy_digest);
        enc.digest(self.contract_basis_digest);
        enc.digest(self.embedding_space_digest);
        enc.u8(self.terminal_state.code());
        enc.u8(self.final_drift_status.code());
        enc.u64(self.candidates_evaluated);
        enc.u64(self.candidates_pressure_abstained);
        enc.u64(self.candidates_replayed);
        enc.u64(self.unknown_hypotheses_created);
        enc.u64(self.verifier_requests_emitted);
        enc.u64(self.hard_negative_retrievals_emitted);
        enc.u64(self.total_work_units);
        enc.u64(self.last_sequence);
        enc.digest(self.last_receipt_digest);
        enc.bool(self.threat_classification_permitted);
        enc.bool(self.grants_effect_authority);
        enc.bool(self.may_suppress_effect);
        enc.bool(self.production_pure_rust_only);
        ContentDigest::sha256(&enc.finish())
    }
}

/// Canonical SHA-256-sealed crash/restart checkpoint (`OPENSET-NOVELTY-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenSetNoveltyCheckpoint {
    /// Wire version (`NOVELTY_CHECKPOINT_VERSION`).
    pub version: u16,
    /// Bound stream identity.
    pub stream_id: u64,
    /// Bound generation lease.
    pub leased_generation: Generation,
    /// Pinned policy digest.
    pub policy_digest: ContentDigest,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Current drift status.
    pub drift_status: BaselineDriftStatus,
    /// Cumulative sum of baseline distances (for rolling drift mean).
    pub drift_distance_sum_ppm: u64,
    /// Count of drift-monitored samples.
    pub drift_sample_count: u64,
    /// Last accepted sequence.
    pub last_sequence: u64,
    /// Last accepted timestamp.
    pub last_observed_at_ns: TimestampNs,
    /// Counters preserved across crash/restart.
    pub candidates_evaluated: u64,
    /// Pressure-abstained count.
    pub candidates_pressure_abstained: u64,
    /// Replayed count.
    pub candidates_replayed: u64,
    /// Hypotheses created count.
    pub unknown_hypotheses_created: u64,
    /// Verifier requests count.
    pub verifier_requests_emitted: u64,
    /// Hard-negative retrieval count.
    pub hard_negative_retrievals_emitted: u64,
    /// Total work units charged.
    pub total_work_units: u64,
    /// Last receipt digest.
    pub last_receipt_digest: ContentDigest,
}

impl OpenSetNoveltyCheckpoint {
    fn encode_body(&self, enc: &mut CanonicalEncoder) {
        enc.bytes(&NOVELTY_CHECKPOINT_MAGIC);
        enc.u32(u32::from(self.version));
        enc.u64(self.stream_id);
        enc.u64(self.leased_generation.0);
        enc.digest(self.policy_digest);
        enc.digest(self.contract_basis_digest);
        enc.u8(self.drift_status.code());
        enc.u64(self.drift_distance_sum_ppm);
        enc.u64(self.drift_sample_count);
        enc.u64(self.last_sequence);
        enc.bytes(&self.last_observed_at_ns.0.to_be_bytes());
        enc.u64(self.candidates_evaluated);
        enc.u64(self.candidates_pressure_abstained);
        enc.u64(self.candidates_replayed);
        enc.u64(self.unknown_hypotheses_created);
        enc.u64(self.verifier_requests_emitted);
        enc.u64(self.hard_negative_retrievals_emitted);
        enc.u64(self.total_work_units);
        enc.digest(self.last_receipt_digest);
    }

    /// Canonical SHA-256 integrity seal.
    #[must_use]
    pub fn integrity_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        self.encode_body(&mut enc);
        ContentDigest::sha256(&enc.finish())
    }

    /// Serialize checkpoint with trailing SHA-256 integrity seal.
    #[must_use]
    pub fn encode_canonical(&self) -> Vec<u8> {
        let mut enc = CanonicalEncoder::new();
        self.encode_body(&mut enc);
        enc.digest(self.integrity_digest());
        enc.finish()
    }

    /// Decode and verify canonical checkpoint bytes fail-closed.
    ///
    /// # Errors
    /// Returns [`NoveltyError::IncompatibleCheckpointVersion`] or [`NoveltyError::CorruptCheckpoint`].
    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, NoveltyError> {
        let mut dec = CanonicalDecoder::new(bytes);
        let magic = dec.bytes().map_err(|_| NoveltyError::CorruptCheckpoint)?;
        if magic != NOVELTY_CHECKPOINT_MAGIC {
            return Err(NoveltyError::CorruptCheckpoint);
        }
        let ver_u32 = dec.u32().map_err(|_| NoveltyError::CorruptCheckpoint)?;
        let version = u16::try_from(ver_u32).map_err(|_| NoveltyError::CorruptCheckpoint)?;
        if version != NOVELTY_CHECKPOINT_VERSION {
            return Err(NoveltyError::IncompatibleCheckpointVersion {
                found: version,
                expected: NOVELTY_CHECKPOINT_VERSION,
            });
        }
        let stream_id = dec.u64().map_err(|_| NoveltyError::CorruptCheckpoint)?;
        let leased_generation = Generation(dec.u64().map_err(|_| NoveltyError::CorruptCheckpoint)?);
        let policy_digest = dec.digest().map_err(|_| NoveltyError::CorruptCheckpoint)?;
        let contract_basis_digest = dec.digest().map_err(|_| NoveltyError::CorruptCheckpoint)?;
        let drift_status = match dec.u8().map_err(|_| NoveltyError::CorruptCheckpoint)? {
            1 => BaselineDriftStatus::Nominal,
            2 => BaselineDriftStatus::DriftWarning,
            3 => BaselineDriftStatus::DriftInvalidated,
            4 => BaselineDriftStatus::TtlExpired,
            5 => BaselineDriftStatus::DeploymentChanged,
            _ => return Err(NoveltyError::CorruptCheckpoint),
        };
        let drift_distance_sum_ppm = dec.u64().map_err(|_| NoveltyError::CorruptCheckpoint)?;
        let drift_sample_count = dec.u64().map_err(|_| NoveltyError::CorruptCheckpoint)?;
        let last_sequence = dec.u64().map_err(|_| NoveltyError::CorruptCheckpoint)?;
        let ts_bytes = dec.bytes().map_err(|_| NoveltyError::CorruptCheckpoint)?;
        let ts_arr: [u8; 16] = ts_bytes
            .try_into()
            .map_err(|_| NoveltyError::CorruptCheckpoint)?;
        let last_observed_at_ns = TimestampNs(i128::from_be_bytes(ts_arr));
        let candidates_evaluated = dec.u64().map_err(|_| NoveltyError::CorruptCheckpoint)?;
        let candidates_pressure_abstained =
            dec.u64().map_err(|_| NoveltyError::CorruptCheckpoint)?;
        let candidates_replayed = dec.u64().map_err(|_| NoveltyError::CorruptCheckpoint)?;
        let unknown_hypotheses_created = dec.u64().map_err(|_| NoveltyError::CorruptCheckpoint)?;
        let verifier_requests_emitted = dec.u64().map_err(|_| NoveltyError::CorruptCheckpoint)?;
        let hard_negative_retrievals_emitted =
            dec.u64().map_err(|_| NoveltyError::CorruptCheckpoint)?;
        let total_work_units = dec.u64().map_err(|_| NoveltyError::CorruptCheckpoint)?;
        let last_receipt_digest = dec.digest().map_err(|_| NoveltyError::CorruptCheckpoint)?;
        let expected_seal = dec.digest().map_err(|_| NoveltyError::CorruptCheckpoint)?;
        dec.ensure_finished()
            .map_err(|_| NoveltyError::CorruptCheckpoint)?;

        if stream_id == 0
            || leased_generation.get() == 0
            || last_observed_at_ns.0 < 0
            || policy_digest.is_laboratory()
            || contract_basis_digest.is_laboratory()
            || last_receipt_digest.is_laboratory()
            || expected_seal.is_laboratory()
            || drift_distance_sum_ppm
                > drift_sample_count.saturating_mul(u64::from(MAX_COSINE_DISTANCE_PPM))
        {
            return Err(NoveltyError::CorruptCheckpoint);
        }

        let cp = Self {
            version,
            stream_id,
            leased_generation,
            policy_digest,
            contract_basis_digest,
            drift_status,
            drift_distance_sum_ppm,
            drift_sample_count,
            last_sequence,
            last_observed_at_ns,
            candidates_evaluated,
            candidates_pressure_abstained,
            candidates_replayed,
            unknown_hypotheses_created,
            verifier_requests_emitted,
            hard_negative_retrievals_emitted,
            total_work_units,
            last_receipt_digest,
        };
        if cp.integrity_digest() != expected_seal {
            return Err(NoveltyError::CorruptCheckpoint);
        }
        Ok(cp)
    }
}

/// Typed fail-closed errors returned by [`OpenSetNoveltyEngine`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NoveltyError {
    /// Invalid policy or baseline identity.
    InvalidPolicy(&'static str),
    /// Malformed baseline exemplars (empty baseline, wrong dimension, zero-norm vector).
    InvalidBaseline(&'static str),
    /// Laboratory digest refused in production novelty engine.
    LabDigestRefused,
    /// Caller lacks explicit authorization.
    Unauthorized,
    /// Property ID, privacy domain, or privacy policy mismatch (`INV-054`).
    PrivacyDomainMismatch,
    /// `ContractBasis` mismatch.
    ContractBasisMismatch,
    /// Cross-generation embedding comparison attempted (`MODEL-INV-006`).
    EmbeddingGenerationMismatch,
    /// Baseline invalidated by deployment/mode/environment change or excessive drift!
    BaselineInvalidated(BaselineDriftStatus),
    /// Baseline privacy TTL expired; reuse unconditionally refused!
    BaselineExpired,
    /// Malformed candidate embedding or out-of-range component score.
    MalformedInput(&'static str),
    /// Out-of-order sequence number.
    OutOfOrderSequence {
        /// Last accepted sequence.
        last: u64,
        /// Supplied sequence.
        found: u64,
    },
    /// Clock regressed past `max_clock_skew_ns`.
    ClockRegression {
        /// Last accepted timestamp.
        last_ns: i128,
        /// Supplied timestamp.
        found_ns: i128,
    },
    /// Same idempotency key submitted with different candidate payload.
    IdempotencyConflict {
        /// Conflicting idempotency key.
        idempotency_key: u64,
    },
    /// Evaluation exceeded `per_candidate_work_budget`.
    WorkBudgetExceeded {
        /// Required work units.
        required: u64,
        /// Configured budget.
        budget: u64,
    },
    /// Engine is not `Active`.
    InvalidLifecycleState(NoveltyEngineState),
    /// Checkpoint wire version incompatible.
    IncompatibleCheckpointVersion {
        /// Found version.
        found: u16,
        /// Expected version.
        expected: u16,
    },
    /// Corrupt or tampered checkpoint bytes.
    CorruptCheckpoint,
    /// Checkpoint stream/generation/policy/contract mismatch.
    CheckpointMismatch,
}

impl fmt::Display for NoveltyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl Error for NoveltyError {}

/// Exact integer square root for `u128` (monotonic floor `isqrt`, zero floating-point variance!).
#[must_use]
fn isqrt_u128(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let mut x0 = 1u128 << ((128 - n.leading_zeros()).div_ceil(2));
    loop {
        let x1 = (x0 + n / x0) >> 1;
        if x1 >= x0 {
            return x0;
        }
        x0 = x1;
    }
}

fn mul_u128_wide(a: u128, b: u128) -> (u128, u128) {
    const LO_MASK: u128 = u64::MAX as u128;
    let (ah, al) = (a >> 64, a & LO_MASK);
    let (bh, bl) = (b >> 64, b & LO_MASK);
    let p0 = al * bl;
    let p1 = al * bh;
    let p2 = ah * bl;
    let p3 = ah * bh;
    let mid = (p0 >> 64) + (p1 & LO_MASK) + (p2 & LO_MASK);
    let lo = (p0 & LO_MASK) | (mid << 64);
    let hi = p3 + (p1 >> 64) + (p2 >> 64) + (mid >> 64);
    (hi, lo)
}

fn isqrt_u256(hi: u128, lo: u128) -> u128 {
    if hi == 0 {
        return isqrt_u128(lo);
    }
    let mut root = 0_u128;
    for bit in (0..128).rev() {
        let cand = root | (1_u128 << bit);
        if mul_u128_wide(cand, cand) <= (hi, lo) {
            root = cand;
        }
    }
    root
}

fn mul_div_u128_clamped(a: u128, b: u128, d: u128, cap: u128) -> u128 {
    if let Some(prod) = a.checked_mul(b) {
        return (prod / d).min(cap);
    }
    let (hi, lo) = mul_u128_wide(a, b);
    if hi >= d {
        return cap;
    }
    let mut rem = hi;
    let mut quot = 0_u128;
    for bit in (0..128).rev() {
        let top = rem >> 127;
        rem = (rem << 1) | ((lo >> bit) & 1);
        if top != 0 || rem >= d {
            rem = rem.wrapping_sub(d);
            quot |= 1_u128 << bit;
        }
    }
    quot.min(cap)
}

/// Deterministic integer cosine distance (`(1 - cos_sim) * 1_000_000`) in `0..=2_000_000` ppm.
///
/// Uses exact 256-bit norm-product `isqrt_u256` and exact wide division — bit-identical across all
/// CPUs with zero saturation distortion even for `i32::MIN`/`i32::MAX` embeddings!
///
/// # Errors
/// Returns [`NoveltyError::MalformedInput`] on length mismatch or zero-norm vectors.
pub fn exact_cosine_distance_ppm(a: &[i32], b: &[i32]) -> Result<u32, NoveltyError> {
    if a.is_empty() || a.len() != b.len() {
        return Err(NoveltyError::MalformedInput(
            "embedding dimension mismatch or empty vector",
        ));
    }
    let mut dot: i128 = 0;
    let mut norm_a_sq: u128 = 0;
    let mut norm_b_sq: u128 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        let xi = i128::from(x);
        let yi = i128::from(y);
        dot = dot
            .checked_add(xi * yi)
            .ok_or(NoveltyError::MalformedInput("dot product overflow"))?;
        let ax = xi.unsigned_abs();
        let ay = yi.unsigned_abs();
        norm_a_sq = norm_a_sq
            .checked_add(ax * ax)
            .ok_or(NoveltyError::MalformedInput("norm_a_sq overflow"))?;
        norm_b_sq = norm_b_sq
            .checked_add(ay * ay)
            .ok_or(NoveltyError::MalformedInput("norm_b_sq overflow"))?;
    }
    if norm_a_sq == 0 || norm_b_sq == 0 {
        return Err(NoveltyError::MalformedInput(
            "zero-norm embedding vector refused",
        ));
    }
    let scale: u128 = 1_000_000;
    let (prod_hi, prod_lo) = mul_u128_wide(norm_a_sq, norm_b_sq);
    let denom = isqrt_u256(prod_hi, prod_lo);
    if denom == 0 {
        return Err(NoveltyError::MalformedInput(
            "degenerate embedding norm denominator",
        ));
    }
    let cos_ppm: i128 = if dot >= 0 {
        mul_div_u128_clamped(dot as u128, scale, denom, scale) as i128
    } else {
        -(mul_div_u128_clamped(dot.unsigned_abs(), scale, denom, scale) as i128)
    };
    let dist = (1_000_000_i128 - cos_ppm).clamp(0, i128::from(MAX_COSINE_DISTANCE_PPM));
    Ok(dist as u32)
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Deterministic, generation-pinned, drift-monitored open-set novelty engine (`OPENSET-NOVELTY-001`).
#[derive(Clone, Debug)]
pub struct OpenSetNoveltyEngine {
    stream_id: u64,
    leased_generation: Generation,
    policy: OpenSetNoveltyPolicy,
    policy_digest: ContentDigest,
    embedding_space_digest: ContentDigest,
    exemplars: Vec<BaselineExemplar>,
    state: NoveltyEngineState,
    drift_status: BaselineDriftStatus,
    drift_distance_sum_ppm: u64,
    drift_sample_count: u64,
    last_sequence: u64,
    last_observed_at_ns: TimestampNs,
    candidates_evaluated: u64,
    candidates_pressure_abstained: u64,
    candidates_replayed: u64,
    unknown_hypotheses_created: u64,
    verifier_requests_emitted: u64,
    hard_negative_retrievals_emitted: u64,
    total_work_units: u64,
    last_receipt_digest: ContentDigest,
    idempotency: BTreeMap<u64, (ContentDigest, OpenSetNoveltyReceipt)>,
    idempotency_order: Vec<u64>,
}

impl OpenSetNoveltyEngine {
    /// Creates an active open-set novelty engine over a validated property-scoped baseline.
    ///
    /// # Errors
    /// Returns [`NoveltyError`] if policy, authority, or baseline exemplars fail validation.
    pub fn new(
        stream_id: u64,
        leased_generation: Generation,
        policy: OpenSetNoveltyPolicy,
        exemplars: Vec<BaselineExemplar>,
        authority: &NoveltyAuthority,
    ) -> Result<Self, NoveltyError> {
        policy.validate()?;
        authority.validate_against(&policy)?;
        if exemplars.is_empty() || exemplars.len() > MAX_BASELINE_PROTOTYPES {
            return Err(NoveltyError::InvalidBaseline(
                "exemplars must be non-empty and <= MAX_BASELINE_PROTOTYPES",
            ));
        }
        let dim = usize::from(policy.baseline.embedding_dim);
        let mut has_normal_baseline = false;
        for ex in &exemplars {
            if ex.evidence_handle_digest.is_laboratory() {
                return Err(NoveltyError::LabDigestRefused);
            }
            if ex.category_hint.trim().is_empty() || ex.category_hint.len() > MAX_NOVELTY_ID_BYTES {
                return Err(NoveltyError::InvalidBaseline(
                    "exemplar category_hint must be non-empty and bounded",
                ));
            }
            if ex.embedding.len() != dim || ex.embedding.iter().all(|&v| v == 0) {
                return Err(NoveltyError::InvalidBaseline(
                    "exemplar embedding must match embedding_dim and have non-zero norm",
                ));
            }
            if !ex.is_hard_negative {
                has_normal_baseline = true;
            }
        }
        if !has_normal_baseline {
            return Err(NoveltyError::InvalidBaseline(
                "at least one nominal property baseline exemplar is required",
            ));
        }
        let policy_digest = policy.policy_digest();
        let embedding_space_digest = policy.baseline.embedding_space_digest();
        Ok(Self {
            stream_id,
            leased_generation,
            policy,
            policy_digest,
            embedding_space_digest,
            exemplars,
            state: NoveltyEngineState::Active,
            drift_status: BaselineDriftStatus::Nominal,
            drift_distance_sum_ppm: 0,
            drift_sample_count: 0,
            last_sequence: 0,
            last_observed_at_ns: TimestampNs(0),
            candidates_evaluated: 0,
            candidates_pressure_abstained: 0,
            candidates_replayed: 0,
            unknown_hypotheses_created: 0,
            verifier_requests_emitted: 0,
            hard_negative_retrievals_emitted: 0,
            total_work_units: 0,
            last_receipt_digest: ContentDigest::sha256(b"fss.openset_novelty.genesis.v1"),
            idempotency: BTreeMap::new(),
            idempotency_order: Vec::new(),
        })
    }

    /// Current engine lifecycle state.
    #[must_use]
    pub const fn state(&self) -> NoveltyEngineState {
        self.state
    }

    /// Current baseline drift status.
    #[must_use]
    pub const fn drift_status(&self) -> BaselineDriftStatus {
        self.drift_status
    }

    /// Bound `MODEL-INV-006` embedding-space digest.
    #[must_use]
    pub const fn embedding_space_digest(&self) -> ContentDigest {
        self.embedding_space_digest
    }

    /// Explicitly invalidate the baseline (e.g., on model/deployment/privacy reconfiguration).
    /// Subsequent evaluations fail closed until a freshly qualified baseline is loaded.
    ///
    /// # Errors
    /// Returns [`NoveltyError`] if authority check fails.
    pub fn invalidate_baseline(
        &mut self,
        reason: BaselineDriftStatus,
        authority: &NoveltyAuthority,
    ) -> Result<(), NoveltyError> {
        authority.validate_against(&self.policy)?;
        self.drift_status = reason;
        self.state = NoveltyEngineState::BaselineInvalidated;
        Ok(())
    }

    /// Evaluate one candidate observation and emit a sealed investigation/routing receipt.
    ///
    /// # Errors
    /// Returns [`NoveltyError`] fail-closed on generation mixing, baseline invalidation, TTL expiry,
    /// privacy/property drift, malformed embeddings, sequence/clock/idempotency violations, or
    /// work budget exhaustion.
    pub fn evaluate_candidate(
        &mut self,
        input: &NoveltyCandidateInput<'_>,
        authority: &NoveltyAuthority,
    ) -> Result<OpenSetNoveltyReceipt, NoveltyError> {
        authority.validate_against(&self.policy)?;
        if self.state == NoveltyEngineState::BaselineInvalidated {
            return Err(NoveltyError::BaselineInvalidated(self.drift_status));
        }
        if self.state != NoveltyEngineState::Active {
            return Err(NoveltyError::InvalidLifecycleState(self.state));
        }
        if input.source_custody_root.is_laboratory()
            || input.current_deployment_config_digest.is_laboratory()
        {
            return Err(NoveltyError::LabDigestRefused);
        }
        // 1. Refuse cross-generation embedding comparison unconditionally (MODEL-INV-006)!
        if input.embedding_space_digest != self.embedding_space_digest {
            return Err(NoveltyError::EmbeddingGenerationMismatch);
        }
        // 2. Refuse baseline reuse after privacy TTL expiry!
        if input.observed_at_ns >= self.policy.baseline.privacy_ttl_expires_at_ns {
            self.drift_status = BaselineDriftStatus::TtlExpired;
            self.state = NoveltyEngineState::BaselineInvalidated;
            return Err(NoveltyError::BaselineExpired);
        }
        // 3. Refuse baseline reuse after deployment/mode/environment drift!
        if input.current_deployment_config_digest != self.policy.baseline.deployment_config_digest
            || input.current_deployment_mode != self.policy.baseline.deployment_mode
            || input.current_environment_bucket != self.policy.baseline.environment_bucket
        {
            self.drift_status = BaselineDriftStatus::DeploymentChanged;
            self.state = NoveltyEngineState::BaselineInvalidated;
            return Err(NoveltyError::BaselineInvalidated(
                BaselineDriftStatus::DeploymentChanged,
            ));
        }
        // 4. Validate component score bounds and embedding vector dimensions.
        if input.behavior_novelty_ppm > SCORE_PPM_SCALE
            || input.ood_input_ppm > SCORE_PPM_SCALE
            || input.observability_quality_ppm > SCORE_PPM_SCALE
            || input.model_disagreement_ppm > SCORE_PPM_SCALE
        {
            return Err(NoveltyError::MalformedInput(
                "component scores must lie in 0..=1_000_000 ppm",
            ));
        }
        if input.embedding.len() != usize::from(self.policy.baseline.embedding_dim)
            || input.embedding.iter().all(|&v| v == 0)
        {
            return Err(NoveltyError::MalformedInput(
                "embedding vector must match embedding_dim and have non-zero norm",
            ));
        }

        let input_digest = Self::compute_input_digest(input);
        if let Some((prev_inp, prev_rcpt)) = self.idempotency.get(&input.idempotency_key) {
            if *prev_inp == input_digest {
                self.candidates_replayed = self.candidates_replayed.saturating_add(1);
                let mut replayed = prev_rcpt.clone();
                replayed.outcome = NoveltyEvalOutcome::IdempotentReplay;
                return Ok(replayed);
            }
            return Err(NoveltyError::IdempotencyConflict {
                idempotency_key: input.idempotency_key,
            });
        }

        if input.sequence == 0 || input.sequence <= self.last_sequence {
            return Err(NoveltyError::OutOfOrderSequence {
                last: self.last_sequence,
                found: input.sequence,
            });
        }
        if input.observed_at_ns.0 < 0 {
            return Err(NoveltyError::ClockRegression {
                last_ns: self.last_observed_at_ns.0,
                found_ns: input.observed_at_ns.0,
            });
        }
        if self.last_sequence > 0
            && input.observed_at_ns.0
                < self
                    .last_observed_at_ns
                    .0
                    .saturating_sub(self.policy.max_clock_skew_ns)
        {
            return Err(NoveltyError::ClockRegression {
                last_ns: self.last_observed_at_ns.0,
                found_ns: input.observed_at_ns.0,
            });
        }

        // 5. FSS-121 critical pressure shedding on non-incident candidates -> NotObservable abstention!
        let critical_shed = !input.is_incident_critical
            && matches!(
                input.pressure_rung,
                MediaDegradationRung::Rung5RejectNewOptionalWork
                    | MediaDegradationRung::Rung6MarkObservabilityDegraded
            );
        if critical_shed {
            self.last_sequence = input.sequence;
            self.last_observed_at_ns = self.last_observed_at_ns.max(input.observed_at_ns);
            self.candidates_pressure_abstained =
                self.candidates_pressure_abstained.saturating_add(1);
            let work = 1;
            self.total_work_units = self.total_work_units.saturating_add(work);
            let rcpt = self.seal_receipt(
                input,
                authority,
                NoveltyEvalOutcome::PressureShedNotObservable {
                    rung: input.pressure_rung,
                },
                0,
                None,
                vec![NoveltySignalClass::LowObservability],
                vec![NoveltyEscalationAction::AbstainLowObservability],
                UnknownDisposition::NotObservableAbstained,
                Vec::new(),
                work,
                KnowledgeState::NotObservable,
                Completeness::Partial,
            );
            self.record_idempotency(input.idempotency_key, input_digest, rcpt.clone());
            return Ok(rcpt);
        }

        let work_required = (self.exemplars.len() as u64)
            .saturating_mul(u64::from(self.policy.baseline.embedding_dim))
            .max(1);
        if work_required > self.policy.per_candidate_work_budget {
            return Err(NoveltyError::WorkBudgetExceeded {
                required: work_required,
                budget: self.policy.per_candidate_work_budget,
            });
        }

        // 6. Compute deterministic integer cosine distances against all property-scoped exemplars.
        let mut ranked: Vec<NearestEvidenceHandle> = Vec::with_capacity(self.exemplars.len());
        let mut nearest_baseline_dist = MAX_COSINE_DISTANCE_PPM;
        let mut nearest_hn_dist: Option<u32> = None;

        for ex in &self.exemplars {
            let dist = exact_cosine_distance_ppm(input.embedding, &ex.embedding)?;
            if ex.is_hard_negative {
                nearest_hn_dist = Some(match nearest_hn_dist {
                    Some(cur) => cur.min(dist),
                    None => dist,
                });
            } else if dist < nearest_baseline_dist {
                nearest_baseline_dist = dist;
            }
            ranked.push(NearestEvidenceHandle {
                evidence_handle_digest: ex.evidence_handle_digest,
                is_hard_negative: ex.is_hard_negative,
                category_hint: ex.category_hint.clone(),
                cosine_distance_ppm: dist,
            });
        }
        // Canonical tie-break on distance -> handle digest -> category hint!
        ranked.sort_by(|a, b| {
            a.cosine_distance_ppm
                .cmp(&b.cosine_distance_ppm)
                .then_with(|| {
                    a.evidence_handle_digest
                        .bytes()
                        .cmp(&b.evidence_handle_digest.bytes())
                })
                .then_with(|| a.category_hint.cmp(&b.category_hint))
        });
        ranked.truncate(self.policy.max_nearest_handles);

        // 7. Update rolling baseline drift monitor (when observability is healthy).
        if input.observability_quality_ppm >= self.policy.min_observability_quality_ppm {
            self.drift_distance_sum_ppm = self
                .drift_distance_sum_ppm
                .saturating_add(u64::from(nearest_baseline_dist));
            self.drift_sample_count = self.drift_sample_count.saturating_add(1);
            if self.drift_sample_count >= 5 {
                let rolling_mean =
                    u32::try_from(self.drift_distance_sum_ppm / self.drift_sample_count)
                        .unwrap_or(u32::MAX);
                if rolling_mean >= self.policy.drift_invalidation_ppm {
                    self.drift_status = BaselineDriftStatus::DriftInvalidated;
                    self.state = NoveltyEngineState::BaselineInvalidated;
                    return Err(NoveltyError::BaselineInvalidated(
                        BaselineDriftStatus::DriftInvalidated,
                    ));
                } else if rolling_mean >= self.policy.drift_warning_ppm {
                    self.drift_status = BaselineDriftStatus::DriftWarning;
                }
            }
        }

        // 8. Classify all six orthogonal signals cleanly without collapsing or threat laundering!
        let mut signals = Vec::new();
        let mut actions = Vec::new();

        let is_low_obs =
            input.observability_quality_ppm < self.policy.min_observability_quality_ppm;
        let is_ood = input.ood_input_ppm >= self.policy.ood_input_threshold_ppm;
        let is_disagreement =
            input.model_disagreement_ppm >= self.policy.model_disagreement_threshold_ppm;
        let is_unusual_behavior =
            input.behavior_novelty_ppm >= self.policy.behavior_novelty_threshold_ppm;
        let is_far_from_baseline =
            nearest_baseline_dist >= self.policy.object_novelty_threshold_ppm;
        let matches_hard_negative =
            nearest_hn_dist.is_some_and(|d| d <= self.policy.hard_negative_match_threshold_ppm);

        if is_low_obs {
            signals.push(NoveltySignalClass::LowObservability);
            actions.push(NoveltyEscalationAction::AbstainLowObservability);
        }
        if is_ood {
            signals.push(NoveltySignalClass::OutOfDistributionInput);
            actions.push(NoveltyEscalationAction::RequestVerifier);
        }
        if is_disagreement {
            signals.push(NoveltySignalClass::ModelDisagreement);
            actions.push(NoveltyEscalationAction::RequestVerifier);
        }
        if !is_low_obs && is_unusual_behavior {
            signals.push(NoveltySignalClass::UnusualBehavior);
            actions.push(NoveltyEscalationAction::RaiseInspectionPriority);
            actions.push(NoveltyEscalationAction::RequestVerifier);
        }
        if !is_low_obs && is_far_from_baseline {
            if matches_hard_negative {
                // "Usually a raccoon" memory: retrieves hard negatives and requests verification,
                // NEVER suppresses verification or overwrites current canonical truth!
                signals.push(NoveltySignalClass::RareButBenign);
                actions.push(NoveltyEscalationAction::RetrieveHardNegatives);
                actions.push(NoveltyEscalationAction::RequestVerifier);
            } else {
                signals.push(NoveltySignalClass::UnusualObject);
                actions.push(NoveltyEscalationAction::RaiseInspectionPriority);
                actions.push(NoveltyEscalationAction::RequestVerifier);
                actions.push(NoveltyEscalationAction::CreateUnknownObjectHypothesis);
            }
        }
        if actions.is_empty() {
            actions.push(NoveltyEscalationAction::NoEscalationFamiliar);
        }

        signals.sort();
        signals.dedup();
        actions.sort();
        actions.dedup();

        let (unknown_disposition, knowledge_state) = if is_low_obs {
            (
                UnknownDisposition::NotObservableAbstained,
                KnowledgeState::NotObservable,
            )
        } else if is_disagreement {
            (
                UnknownDisposition::ConflictedRequiresVerification,
                KnowledgeState::Conflicted,
            )
        } else if signals.contains(&NoveltySignalClass::UnusualObject) {
            (
                UnknownDisposition::ExplicitUnknownObjectHypothesis,
                KnowledgeState::Unknown,
            )
        } else if signals.contains(&NoveltySignalClass::RareButBenign) {
            (
                UnknownDisposition::AmbiguousMemoryHintRequiresVerification,
                KnowledgeState::Estimated,
            )
        } else if is_ood
            || is_unusual_behavior
            || self.drift_status == BaselineDriftStatus::DriftWarning
        {
            (
                UnknownDisposition::ExplicitUnknownObjectHypothesis,
                KnowledgeState::Estimated,
            )
        } else if self.policy.baseline.calibration_generation.is_some() {
            (
                UnknownDisposition::FamiliarWithinBaseline,
                KnowledgeState::Known,
            )
        } else {
            (
                UnknownDisposition::FamiliarWithinBaseline,
                KnowledgeState::Estimated,
            )
        };

        self.last_sequence = input.sequence;
        self.last_observed_at_ns = self.last_observed_at_ns.max(input.observed_at_ns);
        self.candidates_evaluated = self.candidates_evaluated.saturating_add(1);
        self.total_work_units = self.total_work_units.saturating_add(work_required);
        if actions.contains(&NoveltyEscalationAction::CreateUnknownObjectHypothesis) {
            self.unknown_hypotheses_created = self.unknown_hypotheses_created.saturating_add(1);
        }
        if actions.contains(&NoveltyEscalationAction::RequestVerifier) {
            self.verifier_requests_emitted = self.verifier_requests_emitted.saturating_add(1);
        }
        if actions.contains(&NoveltyEscalationAction::RetrieveHardNegatives) {
            self.hard_negative_retrievals_emitted =
                self.hard_negative_retrievals_emitted.saturating_add(1);
        }

        let completeness = if is_low_obs {
            Completeness::Partial
        } else {
            Completeness::Complete
        };

        let rcpt = self.seal_receipt(
            input,
            authority,
            NoveltyEvalOutcome::Evaluated,
            nearest_baseline_dist,
            nearest_hn_dist,
            signals,
            actions,
            unknown_disposition,
            ranked,
            work_required,
            knowledge_state,
            completeness,
        );
        self.record_idempotency(input.idempotency_key, input_digest, rcpt.clone());
        Ok(rcpt)
    }

    fn compute_input_digest(input: &NoveltyCandidateInput<'_>) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.openset_novelty_input.v1");
        enc.u64(input.sequence);
        enc.bytes(&input.observed_at_ns.0.to_be_bytes());
        enc.digest(input.source_custody_root);
        enc.digest(input.embedding_space_digest);
        enc.u32(input.embedding.len() as u32);
        for &v in input.embedding {
            enc.bytes(&v.to_be_bytes());
        }
        enc.u32(input.behavior_novelty_ppm);
        enc.u32(input.ood_input_ppm);
        enc.u32(input.observability_quality_ppm);
        enc.u32(input.model_disagreement_ppm);
        ContentDigest::sha256(&enc.finish())
    }

    #[allow(clippy::too_many_arguments)]
    fn seal_receipt(
        &mut self,
        input: &NoveltyCandidateInput<'_>,
        authority: &NoveltyAuthority,
        outcome: NoveltyEvalOutcome,
        nearest_baseline_distance_ppm: u32,
        nearest_hard_negative_distance_ppm: Option<u32>,
        signals: Vec<NoveltySignalClass>,
        escalation_actions: Vec<NoveltyEscalationAction>,
        unknown_disposition: UnknownDisposition,
        nearest_evidence_handles: Vec<NearestEvidenceHandle>,
        work_units_charged: u64,
        knowledge_state: KnowledgeState,
        completeness: Completeness,
    ) -> OpenSetNoveltyReceipt {
        let rcpt = OpenSetNoveltyReceipt {
            sequence: input.sequence,
            idempotency_key: input.idempotency_key,
            stream_id: self.stream_id,
            leased_generation: self.leased_generation,
            principal: authority.principal.clone(),
            contract_basis_digest: self.policy.contract_basis_digest,
            policy_digest: self.policy_digest,
            privacy_policy_digest: self.policy.privacy_policy_digest,
            embedding_space_digest: self.embedding_space_digest,
            property_id: self.policy.baseline.property_id.clone(),
            privacy_domain: self.policy.baseline.privacy_domain.clone(),
            source_custody_root: input.source_custody_root,
            observed_at_ns: input.observed_at_ns,
            outcome,
            nearest_baseline_distance_ppm,
            nearest_hard_negative_distance_ppm,
            behavior_novelty_ppm: input.behavior_novelty_ppm,
            ood_input_ppm: input.ood_input_ppm,
            observability_quality_ppm: input.observability_quality_ppm,
            model_disagreement_ppm: input.model_disagreement_ppm,
            drift_status: self.drift_status,
            calibration_valid: self.policy.baseline.calibration_generation.is_some()
                && self.drift_status == BaselineDriftStatus::Nominal,
            signals,
            escalation_actions,
            unknown_disposition,
            nearest_evidence_handles,
            work_units_charged,
            pressure_rung: input.pressure_rung,
            resource_pressure: input.resource_pressure,
            knowledge_state,
            provenance_class: ProvenanceClass::Derived,
            completeness,
            threat_classification_permitted: false,
            grants_effect_authority: false,
            may_suppress_effect: false,
            can_mutate_canonical_evidence: false,
            establishes_person_identity: false,
            certifies_object_absence: false,
            memory_overrides_current_truth: false,
            production_pure_rust_only: true,
        };
        self.last_receipt_digest = rcpt.receipt_digest();
        rcpt
    }

    fn record_idempotency(
        &mut self,
        key: u64,
        input_digest: ContentDigest,
        rcpt: OpenSetNoveltyReceipt,
    ) {
        if self.idempotency_order.len() >= MAX_NOVELTY_IDEMPOTENCY_ENTRIES {
            let oldest = self.idempotency_order.remove(0);
            self.idempotency.remove(&oldest);
        }
        self.idempotency.insert(key, (input_digest, rcpt));
        self.idempotency_order.push(key);
    }

    /// Cooperative cancellation (`request -> drain -> finalize`).
    ///
    /// # Errors
    /// Returns [`NoveltyError`] if authority fails or engine is already terminal.
    pub fn request_cancel(&mut self, authority: &NoveltyAuthority) -> Result<(), NoveltyError> {
        authority.validate_against(&self.policy)?;
        match self.state {
            NoveltyEngineState::Active | NoveltyEngineState::BaselineInvalidated => {
                self.state = NoveltyEngineState::Cancelled;
                Ok(())
            }
            NoveltyEngineState::Cancelled => Ok(()),
            other => Err(NoveltyError::InvalidLifecycleState(other)),
        }
    }

    /// Permanently quarantine fail-closed.
    ///
    /// # Errors
    /// Returns [`NoveltyError`] if authority validation fails.
    pub fn quarantine(
        &mut self,
        authority: &NoveltyAuthority,
    ) -> Result<OpenSetNoveltyDrainAudit, NoveltyError> {
        authority.validate_against(&self.policy)?;
        self.state = NoveltyEngineState::Quarantined;
        Ok(self.build_audit(NoveltyEngineState::Quarantined))
    }

    /// Cleanly drain and seal terminal [`OpenSetNoveltyDrainAudit`].
    ///
    /// # Errors
    /// Returns [`NoveltyError`] if authority validation fails or engine is quarantined.
    pub fn drain(
        &mut self,
        authority: &NoveltyAuthority,
    ) -> Result<OpenSetNoveltyDrainAudit, NoveltyError> {
        authority.validate_against(&self.policy)?;
        match self.state {
            NoveltyEngineState::Active
            | NoveltyEngineState::BaselineInvalidated
            | NoveltyEngineState::Cancelled => {
                self.state = NoveltyEngineState::Drained;
                Ok(self.build_audit(NoveltyEngineState::Drained))
            }
            NoveltyEngineState::Drained => Ok(self.build_audit(NoveltyEngineState::Drained)),
            other => Err(NoveltyError::InvalidLifecycleState(other)),
        }
    }

    fn build_audit(&self, terminal_state: NoveltyEngineState) -> OpenSetNoveltyDrainAudit {
        OpenSetNoveltyDrainAudit {
            stream_id: self.stream_id,
            leased_generation: self.leased_generation,
            policy_digest: self.policy_digest,
            contract_basis_digest: self.policy.contract_basis_digest,
            embedding_space_digest: self.embedding_space_digest,
            terminal_state,
            final_drift_status: self.drift_status,
            candidates_evaluated: self.candidates_evaluated,
            candidates_pressure_abstained: self.candidates_pressure_abstained,
            candidates_replayed: self.candidates_replayed,
            unknown_hypotheses_created: self.unknown_hypotheses_created,
            verifier_requests_emitted: self.verifier_requests_emitted,
            hard_negative_retrievals_emitted: self.hard_negative_retrievals_emitted,
            total_work_units: self.total_work_units,
            last_sequence: self.last_sequence,
            last_receipt_digest: self.last_receipt_digest,
            threat_classification_permitted: false,
            grants_effect_authority: false,
            may_suppress_effect: false,
            production_pure_rust_only: true,
        }
    }

    /// Export a sealed canonical crash/restart checkpoint.
    #[must_use]
    pub fn export_checkpoint(&self) -> OpenSetNoveltyCheckpoint {
        OpenSetNoveltyCheckpoint {
            version: NOVELTY_CHECKPOINT_VERSION,
            stream_id: self.stream_id,
            leased_generation: self.leased_generation,
            policy_digest: self.policy_digest,
            contract_basis_digest: self.policy.contract_basis_digest,
            drift_status: self.drift_status,
            drift_distance_sum_ppm: self.drift_distance_sum_ppm,
            drift_sample_count: self.drift_sample_count,
            last_sequence: self.last_sequence,
            last_observed_at_ns: self.last_observed_at_ns,
            candidates_evaluated: self.candidates_evaluated,
            candidates_pressure_abstained: self.candidates_pressure_abstained,
            candidates_replayed: self.candidates_replayed,
            unknown_hypotheses_created: self.unknown_hypotheses_created,
            verifier_requests_emitted: self.verifier_requests_emitted,
            hard_negative_retrievals_emitted: self.hard_negative_retrievals_emitted,
            total_work_units: self.total_work_units,
            last_receipt_digest: self.last_receipt_digest,
        }
    }

    /// Restore an active engine from a verified canonical checkpoint.
    ///
    /// # Errors
    /// Returns [`NoveltyError`] if policy, authority, exemplars, or checkpoint pins disagree.
    pub fn restore_from_checkpoint(
        stream_id: u64,
        leased_generation: Generation,
        policy: OpenSetNoveltyPolicy,
        exemplars: Vec<BaselineExemplar>,
        authority: &NoveltyAuthority,
        checkpoint: &OpenSetNoveltyCheckpoint,
    ) -> Result<Self, NoveltyError> {
        let mut engine = Self::new(stream_id, leased_generation, policy, exemplars, authority)?;
        if checkpoint.version != NOVELTY_CHECKPOINT_VERSION
            || checkpoint.stream_id != stream_id
            || checkpoint.leased_generation != leased_generation
            || checkpoint.policy_digest != engine.policy_digest
            || checkpoint.contract_basis_digest != engine.policy.contract_basis_digest
            || checkpoint.last_observed_at_ns.0 < 0
            || checkpoint.last_receipt_digest.is_laboratory()
            || checkpoint.drift_distance_sum_ppm
                > checkpoint
                    .drift_sample_count
                    .saturating_mul(u64::from(MAX_COSINE_DISTANCE_PPM))
        {
            return Err(NoveltyError::CheckpointMismatch);
        }
        engine.drift_status = checkpoint.drift_status;
        if matches!(
            checkpoint.drift_status,
            BaselineDriftStatus::DriftInvalidated
                | BaselineDriftStatus::TtlExpired
                | BaselineDriftStatus::DeploymentChanged
        ) {
            engine.state = NoveltyEngineState::BaselineInvalidated;
        }
        engine.drift_distance_sum_ppm = checkpoint.drift_distance_sum_ppm;
        engine.drift_sample_count = checkpoint.drift_sample_count;
        engine.last_sequence = checkpoint.last_sequence;
        engine.last_observed_at_ns = checkpoint.last_observed_at_ns;
        engine.candidates_evaluated = checkpoint.candidates_evaluated;
        engine.candidates_pressure_abstained = checkpoint.candidates_pressure_abstained;
        engine.candidates_replayed = checkpoint.candidates_replayed;
        engine.unknown_hypotheses_created = checkpoint.unknown_hypotheses_created;
        engine.verifier_requests_emitted = checkpoint.verifier_requests_emitted;
        engine.hard_negative_retrievals_emitted = checkpoint.hard_negative_retrievals_emitted;
        engine.total_work_units = checkpoint.total_work_units;
        engine.last_receipt_digest = checkpoint.last_receipt_digest;
        Ok(engine)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_cosine_distance_ppm_symmetry_identity_and_orthogonality()
    -> Result<(), Box<dyn std::error::Error>> {
        let a = [1000, 0, 0, 0];
        let b = [0, 1000, 0, 0];
        let neg_a = [-1000, 0, 0, 0];
        assert_eq!(exact_cosine_distance_ppm(&a, &a)?, 0);
        assert_eq!(exact_cosine_distance_ppm(&a, &b)?, 1_000_000);
        assert_eq!(
            exact_cosine_distance_ppm(&a, &b)?,
            exact_cosine_distance_ppm(&b, &a)?
        );
        assert_eq!(exact_cosine_distance_ppm(&a, &neg_a)?, 2_000_000);
        assert!(exact_cosine_distance_ppm(&[0, 0], &[1, 0]).is_err());

        // Regression: large i32::MAX vectors whose norm_a_sq * norm_b_sq exceeds u128::MAX
        // must compute exact cosine distance without saturation distortion.
        let mut big_a = [i32::MAX; 16];
        let mut big_b = [i32::MAX; 16];
        for slot in &mut big_b[8..] {
            *slot = 0;
        }
        // cos(theta) = 8 / sqrt(16 * 8) = 1 / sqrt(2) ~= 0.707107 -> dist ~= 292_893 ppm.
        let dist = exact_cosine_distance_ppm(&big_a, &big_b)?;
        assert!(
            dist.abs_diff(292_893) <= 2,
            "expected ~292_893 ppm, got {dist}"
        );
        big_a[0] = i32::MIN;
        assert_eq!(exact_cosine_distance_ppm(&big_a, &big_a)?, 0);
        Ok(())
    }

    #[test]
    fn novelty_engine_refuses_negative_initial_timestamp_and_chained_clock_skew()
    -> Result<(), Box<dyn std::error::Error>> {
        let basis = ContentDigest::sha256(b"nov-unit-basis");
        let privacy = ContentDigest::sha256(b"nov-unit-privacy");
        let dep_cfg = ContentDigest::sha256(b"nov-unit-dep");
        let policy = OpenSetNoveltyPolicy {
            baseline: NoveltyBaselineIdentity {
                embedding_model_id: "MOD-EMB-UNIT-001".to_owned(),
                embedding_model_generation: "emb-v1.0.0".to_owned(),
                index_generation: "idx-v1.0.0".to_owned(),
                baseline_generation: "base-v1.0.0".to_owned(),
                property_id: "prop-unit".to_owned(),
                privacy_domain: "priv-unit".to_owned(),
                deployment_mode: "armed_night".to_owned(),
                environment_bucket: "night_ir".to_owned(),
                embedding_dim: 4,
                calibration_generation: None,
                deployment_config_digest: dep_cfg,
                privacy_ttl_expires_at_ns: TimestampNs(1_000_000_000),
            },
            object_novelty_threshold_ppm: 500_000,
            hard_negative_match_threshold_ppm: 250_000,
            behavior_novelty_threshold_ppm: 600_000,
            ood_input_threshold_ppm: 600_000,
            min_observability_quality_ppm: 300_000,
            model_disagreement_threshold_ppm: 600_000,
            drift_warning_ppm: 700_000,
            drift_invalidation_ppm: 900_000,
            max_nearest_handles: 4,
            per_candidate_work_budget: 10_000,
            scheduling_lane: MediaSchedulingLane::Interactive,
            contract_basis_digest: basis,
            privacy_policy_digest: privacy,
            max_clock_skew_ns: 5_000_000,
        };
        let space = policy.baseline.embedding_space_digest();
        let auth = NoveltyAuthority {
            authorized: true,
            principal: "principal:nov-unit".to_owned(),
            property_id: "prop-unit".to_owned(),
            privacy_domain: "priv-unit".to_owned(),
            contract_basis_digest: basis,
            privacy_policy_digest: privacy,
        };
        let exemplars = vec![BaselineExemplar {
            evidence_handle_digest: ContentDigest::sha256(b"nov-unit-ex1"),
            is_hard_negative: false,
            category_hint: "baseline:porch".to_owned(),
            embedding: vec![1000, 0, 0, 0],
        }];
        let mut engine = OpenSetNoveltyEngine::new(1, Generation(1), policy, exemplars, &auth)?;
        let make_input = |seq: u64, key: u64, ts: i128| NoveltyCandidateInput {
            sequence: seq,
            idempotency_key: key,
            observed_at_ns: TimestampNs(ts),
            source_custody_root: ContentDigest::sha256(b"src:nov"),
            embedding_space_digest: space,
            current_deployment_config_digest: dep_cfg,
            current_deployment_mode: "armed_night",
            current_environment_bucket: "night_ir",
            embedding: &[1000, 0, 0, 0],
            behavior_novelty_ppm: 100_000,
            ood_input_ppm: 100_000,
            observability_quality_ppm: 900_000,
            model_disagreement_ppm: 100_000,
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_incident_critical: false,
        };

        // Negative timestamp on sequence 1 must be refused immediately.
        assert!(matches!(
            engine.evaluate_candidate(&make_input(1, 1, -1), &auth),
            Err(NoveltyError::ClockRegression { .. })
        ));
        // Sequence 1 at 20ms sets high-water mark; sequence 2 at 16ms (-4ms) succeeds;
        // sequence 3 at 12ms (-8ms behind high-water 20ms) must be refused!
        let _ = engine.evaluate_candidate(&make_input(1, 2, 20_000_000), &auth)?;
        let _ = engine.evaluate_candidate(&make_input(2, 3, 16_000_000), &auth)?;
        assert!(matches!(
            engine.evaluate_candidate(&make_input(3, 4, 12_000_000), &auth),
            Err(NoveltyError::ClockRegression { .. })
        ));
        assert!(!is_valid_non_latest_id("emb-latest-v1"));
        Ok(())
    }
}
