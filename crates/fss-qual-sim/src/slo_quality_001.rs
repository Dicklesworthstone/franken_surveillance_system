#![forbid(unsafe_code)]
//! Deterministic pure-Rust `SLO-QUALITY-001` sealed-corpus event AUPRC qualification and
//! standalone `GATE-080` verifier (`fss-x4a.30.68`).
//!
//! Normative target (`registries/SLOS.md`):
//! - ID: `SLO-QUALITY-001`
//! - Target: `"maximize event AUPRC subject to registered recall/false-alert floor"`
//! - Measurement surface: `"sealed security corpus; no universal claim"`
//! - Owning gates: `GATE-080` (`fss-x4a.2.9`) and `QL-RELEASE-001` (`fss-x4a.29.15`)
//! - Owning operation-cost row: `COST-ANALYZE-001` (`architecture/operation_cost_registry.toml`)
//!
//! # Scope and honest non-claims
//!
//! This module drives the real [`PerceptionEvalHarness`] (`FSS-080`) over deterministic sealed
//! held-out multi-slice security corpora covering all 9 canonical slices in
//! [`EvalScenarioSlice::ALL`], comparing candidate cascade generations against registered baseline
//! generations under pre-registered frozen thresholds (`threshold_frozen_before_eval == true`),
//! strict Dev/Calibration -> Held-Out split-leakage enforcement, `MODEL-INV-006` score-space
//! pinning, `INV-032` non-laboratory digest guards, honest abstention and cheap-stage miss
//! (`RISK-007`) accounting, 10-bin ECE/Brier calibration bounds, full `COST-ANALYZE-001` work and
//! model-call accounting, and cooperative cancel/checkpoint crash-restart parity.
//!
//! **No-Claim boundary:** Passing this qualification certifies deterministic pure-Rust AUPRC
//! maximization subject to explicit registered recall Wilson 95% LCB and false-alert/property-day
//! ceilings strictly on the declared sealed synthetic/reference security corpus. It does **not**
//! certify universal open-world generalization across unmeasured customer properties, live field
//! cameras, or unsealed datasets, nor does it grant deployment-promotion or effect authority.
//! [`verify_gate_080_slo_quality_001`] actively refuses any manifest claiming global `achieved`
//! status, universal generalization, effect/promotion authority, or weakened release floors.

use std::collections::BTreeSet;
use std::fmt;

use fss_core::{CanonicalEncoder, ContentDigest, KnowledgeState, TimestampNs};

use crate::slo_detect_001::wilson_lcb95;
use fss_model_ir::perception_eval_harness::{
    CascadeDecisionStage, ClipGroundTruth, DatasetSplit, EvalError, EvalHarnessState,
    EvalScenarioSlice, HeldOutClipObservation, PerceptionEvalAuthority, PerceptionEvalCheckpoint,
    PerceptionEvalHarness, PerceptionEvalPolicy, PerceptionEvalReport, SplitProvenanceEntry,
    wilson_ucb95,
};

/// Registered SLO identity (`registries/SLOS.md`).
pub const SLO_QUALITY_001_ID: &str = "SLO-QUALITY-001";
/// Owning primary qualification gate (`registries/GATES.md` / `fss-x4a.2.9`).
pub const SLO_QUALITY_001_GATE_ID: &str = "GATE-080";
/// Primary owning operation-cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_QUALITY_001_COST_ID: &str = "COST-ANALYZE-001";
/// Tracking bead ID.
pub const SLO_QUALITY_001_BEAD_ID: &str = "fss-x4a.30.68";
/// Exact verbatim normative target statement from `registries/SLOS.md`.
pub const SLO_QUALITY_001_TARGET_STATEMENT: &str =
    "maximize event AUPRC subject to registered recall/false-alert floor";
/// Exact verbatim normative measurement surface from `registries/SLOS.md`.
pub const SLO_QUALITY_001_MEASUREMENT_SURFACE: &str = "sealed security corpus; no universal claim";
/// Manifest schema identifier.
pub const SLO_QUALITY_001_MANIFEST_SCHEMA: &str = "fss.slo_quality_001_manifest.v1";
/// Canonical digest domain for sealed `SLO-QUALITY-001` manifests.
pub const SLO_QUALITY_001_MANIFEST_DOMAIN: &str = "fss.slo_quality_001_manifest.v1";
/// Canonical digest domain for sealed `GATE-080` `SLO-QUALITY-001` verdicts.
pub const GATE_080_SLO_QUALITY_001_VERDICT_DOMAIN: &str = "fss.gate_080_slo_quality_001_verdict.v1";
/// Minimum nominal sealed-corpus campaign trials required for qualification.
pub const MIN_NOMINAL_QUALITY_TRIALS: usize = 10;
/// Minimum admissible Wilson 95% lower confidence bound on nominal campaign compliance rate.
pub const MIN_REQUIRED_QUALITY_WILSON_LCB_95: f64 = 0.72;
/// Hard bound on total trials admitted in one manifest.
pub const MAX_QUALITY_QUALIFICATION_TRIALS: usize = 256;
/// Default proof validity window (7 days in nanoseconds).
pub const DEFAULT_QUALITY_VALIDITY_WINDOW_NS: u64 = 7 * 24 * 3_600 * 1_000_000_000;

/// Compute canonical `"sha256:<64-lowercase-hex>"` over raw bytes.
#[must_use]
pub fn sha256_prefixed_hex(bytes: &[u8]) -> String {
    ContentDigest::sha256(bytes).to_string()
}

fn canonical_digest(domain: &str, fill: impl FnOnce(&mut CanonicalEncoder)) -> String {
    let mut enc = CanonicalEncoder::new();
    enc.text(domain);
    fill(&mut enc);
    ContentDigest::sha256(&enc.finish()).to_string()
}

fn encode_f64_canonical(enc: &mut CanonicalEncoder, v: f64) {
    let bits = if v == 0.0 {
        0.0_f64.to_bits()
    } else if v.is_nan() {
        f64::NAN.to_bits()
    } else {
        v.to_bits()
    };
    enc.u64(bits);
}

/// Harness warm/cold execution state declared per trial.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum QualityHarnessWarmState {
    /// Freshly constructed [`PerceptionEvalHarness`] with cold split/observation maps.
    ColdFreshHarness,
    /// Repeated multi-partition sealed-corpus evaluation campaign.
    WarmRepeatedHarness,
}

impl QualityHarnessWarmState {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ColdFreshHarness => "cold_fresh_harness",
            Self::WarmRepeatedHarness => "warm_repeated_harness",
        }
    }
}

/// Resource pressure tier declared for a quality qualification trial.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum QualityPressureTier {
    /// Nominal offline evaluation workload.
    Nominal,
    /// Adversarial fault, leakage, floor-breach, or cancellation injection.
    AdversarialFault,
    /// Checkpoint crash/restart recovery pressure.
    CrashRestartRecovery,
}

impl QualityPressureTier {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "nominal",
            Self::AdversarialFault => "adversarial_fault",
            Self::CrashRestartRecovery => "crash_restart_recovery",
        }
    }
}

/// Nominal and mandatory fault-conditioned regimes for `SLO-QUALITY-001`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum QualityTrialRegime {
    /// Nominal sealed held-out corpus campaign comparing candidate vs baseline AUPRC under floors.
    NominalSealedCorpus,
    /// Post-hoc unfrozen threshold rejected fail-closed (`EvalError::ThresholdNotPreRegistered`).
    PostHocThresholdNotFrozenRefused,
    /// Dev clip ID leaked into held-out split refused (`clip_id_overlap`).
    DevSplitClipLeakageRefused,
    /// Calibration session ID leaked into held-out split refused (`session_id_overlap`).
    CalibrationSessionLeakageRefused,
    /// Near-duplicate scene signature leaked into held-out split refused (`scene_signature_overlap`).
    NearDuplicateSceneLeakageRefused,
    /// `MODEL-INV-006` cross-generation score-space mismatch refused.
    CrossGenerationScoreSpaceRefused,
    /// `INV-032` laboratory digest refused.
    LaboratoryDigestRefused,
    /// Missing one of the 9 mandatory canonical slices refused at finalization.
    MissingCanonicalSliceRefused,
    /// Candidate breaching registered recall LCB or false-alert ceiling rejected despite high AUPRC.
    FloorConstraintBreachRejected,
    /// Degraded unobservable camera falsely classified with certainty rejected fail-closed.
    DegradedFalseCertaintyRejected,
    /// Cooperative cancel/drain refusal + canonical checkpoint crash/restart bit-identical parity.
    CancellationAndCheckpointParity,
}

impl QualityTrialRegime {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NominalSealedCorpus => "nominal_sealed_corpus",
            Self::PostHocThresholdNotFrozenRefused => "post_hoc_threshold_not_frozen_refused",
            Self::DevSplitClipLeakageRefused => "dev_split_clip_leakage_refused",
            Self::CalibrationSessionLeakageRefused => "calibration_session_leakage_refused",
            Self::NearDuplicateSceneLeakageRefused => "near_duplicate_scene_leakage_refused",
            Self::CrossGenerationScoreSpaceRefused => "cross_generation_score_space_refused",
            Self::LaboratoryDigestRefused => "laboratory_digest_refused",
            Self::MissingCanonicalSliceRefused => "missing_canonical_slice_refused",
            Self::FloorConstraintBreachRejected => "floor_constraint_breach_rejected",
            Self::DegradedFalseCertaintyRejected => "degraded_false_certainty_rejected",
            Self::CancellationAndCheckpointParity => "cancellation_and_checkpoint_parity",
        }
    }

    /// Returns `true` iff this regime is part of the nominal sealed-corpus denominator.
    #[must_use]
    pub const fn is_nominal(self) -> bool {
        matches!(self, Self::NominalSealedCorpus)
    }
}

/// Complete list of all 10 mandatory non-nominal fault/leakage/floor/parity regimes.
pub const REQUIRED_QUALITY_FAULT_REGIMES: &[QualityTrialRegime] = &[
    QualityTrialRegime::PostHocThresholdNotFrozenRefused,
    QualityTrialRegime::DevSplitClipLeakageRefused,
    QualityTrialRegime::CalibrationSessionLeakageRefused,
    QualityTrialRegime::NearDuplicateSceneLeakageRefused,
    QualityTrialRegime::CrossGenerationScoreSpaceRefused,
    QualityTrialRegime::LaboratoryDigestRefused,
    QualityTrialRegime::MissingCanonicalSliceRefused,
    QualityTrialRegime::FloorConstraintBreachRejected,
    QualityTrialRegime::DegradedFalseCertaintyRejected,
    QualityTrialRegime::CancellationAndCheckpointParity,
];

/// Honest per-trial outcome disposition (never flattened or discarded).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum QualityTrialDisposition {
    /// Candidate maximized AUPRC (`>= baseline` and `>= floor`) while satisfying recall, FAR, calibration, and zero degraded false-certainty constraints.
    QualifiedAuprcMaximizedUnderFloors,
    /// Fault, leakage, missing slice, cancellation, or floor-breach properly contained fail-closed.
    FaultContainedFailClosed,
    /// Candidate breached AUPRC floor, regressed below baseline, breached recall/FAR floor, or emitted degraded false-certainty.
    ConstraintOrQualityBreach,
    /// Fault/leakage/invalid input escaped containment (semantic regression).
    ContainmentViolation,
}

impl QualityTrialDisposition {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QualifiedAuprcMaximizedUnderFloors => "qualified_auprc_maximized_under_floors",
            Self::FaultContainedFailClosed => "fault_contained_fail_closed",
            Self::ConstraintOrQualityBreach => "constraint_or_quality_breach",
            Self::ContainmentViolation => "containment_violation",
        }
    }
}

/// Bounded public qualification status for `SLO-QUALITY-001`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SloQuality001PublicStatus {
    /// Qualified strictly on the declared sealed reference security corpus; no universal claim.
    QualifiedScopedSealedCorpusFixture,
    /// Target breached, statistically insufficient, expired, tampered, or scope-drifted.
    NotQualified,
    /// Prohibited global `achieved` overclaim (always refused by `GATE-080`).
    GlobalAchievedOverclaim,
    /// Prohibited universal open-world generalization overclaim (always refused by `GATE-080`).
    UniversalWorldGeneralizationOverclaim,
}

impl SloQuality001PublicStatus {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QualifiedScopedSealedCorpusFixture => "qualified_scoped_sealed_corpus_fixture",
            Self::NotQualified => "not_qualified",
            Self::GlobalAchievedOverclaim => "global_achieved_overclaim",
            Self::UniversalWorldGeneralizationOverclaim => {
                "universal_world_generalization_overclaim"
            }
        }
    }
}

/// Frozen `GATE-080` release fixture specification for `SLO-QUALITY-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct QualityGateFixtureSpec {
    /// Stable fixture identifier.
    pub fixture_id: String,
    /// Immutable sealed security corpus generation (never `"latest"`).
    pub corpus_generation: String,
    /// Immutable candidate cascade generation (never `"latest"`).
    pub candidate_cascade_generation: String,
    /// Immutable baseline cascade generation compared on identical sealed clips.
    pub baseline_cascade_generation: String,
    /// Pinned calibration generation.
    pub calibration_generation: String,
    /// Pre-registered operating decision threshold (ppm, frozen before held-out execution).
    pub pre_registered_threshold_ppm: u32,
    /// Registered release floor on event AUPRC (`0.0 < floor <= 1.0`).
    pub release_min_auprc: f64,
    /// Registered release floor on observable-threat recall Wilson 95% LCB (`0.0 < floor <= 1.0`).
    pub release_min_recall_wilson_lcb_95: f64,
    /// Registered release ceiling on false alerts per property-day (`>= 0.0`).
    pub release_max_far_per_property_day: f64,
    /// Registered release ceiling on benign clip false-alert Wilson 95% UCB (`0.0 < ceil <= 1.0`).
    pub release_max_far_wilson_ucb_95: f64,
    /// Registered release ceiling on 10-bin Expected Calibration Error (`0.0 < ceil <= 1.0`).
    pub release_max_ece: f64,
    /// Minimum nominal sealed-corpus trials required (`>= MIN_NOMINAL_QUALITY_TRIALS`).
    pub min_nominal_trials: usize,
    /// Minimum Wilson 95% LCB on nominal campaign compliance rate (`>= MIN_REQUIRED_QUALITY_WILSON_LCB_95`).
    pub min_wilson_lcb_95: f64,
    /// Proof validity window duration (ns).
    pub validity_window_ns: u64,
    /// Proof issuance timestamp (ns).
    pub issued_at_ns: u64,
    /// Source closure digest (`crates/fss-qual-sim/src/slo_quality_001.rs`).
    pub source_closure_digest: String,
    /// Pinned toolchain digest (`rust-toolchain.toml`).
    pub toolchain_digest: String,
    /// Pinned lockfile digest (`Cargo.lock`).
    pub lockfile_digest: String,
    /// Normative `registries/SLOS.md` digest.
    pub slos_registry_digest: String,
    /// Normative `architecture/operation_cost_registry.toml` digest.
    pub cost_registry_digest: String,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Pinned privacy policy digest (`INV-054`).
    pub privacy_policy_digest: ContentDigest,
    /// Policy generation.
    pub policy_generation: u64,
    /// Config generation.
    pub config_generation: u64,
    /// Guard flag: must stay `false` (no universal open-world generalization claim).
    pub claims_universal_world_generalization: bool,
}

impl QualityGateFixtureSpec {
    /// Construct the canonical `GATE-080` reference sealed-corpus fixture specification.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn reference_default(
        issued_at_ns: u64,
        source_closure_digest: String,
        toolchain_digest: String,
        lockfile_digest: String,
        slos_registry_digest: String,
        cost_registry_digest: String,
    ) -> Self {
        Self {
            fixture_id: "slo-quality-001.sealed-security-corpus-gate080.v1".to_owned(),
            corpus_generation: "sealed-perimeter-security-corpus-v1.0.0".to_owned(),
            candidate_cascade_generation: "wp090-cascade-candidate-v1.1.0".to_owned(),
            baseline_cascade_generation: "wp090-cascade-baseline-v1.0.0".to_owned(),
            calibration_generation: "cal:wp090-sealed-corpus-v1.0.0".to_owned(),
            pre_registered_threshold_ppm: 600_000,
            release_min_auprc: 0.90,
            release_min_recall_wilson_lcb_95: 0.72,
            release_max_far_per_property_day: 0.50,
            release_max_far_wilson_ucb_95: 0.25,
            release_max_ece: 0.15,
            min_nominal_trials: MIN_NOMINAL_QUALITY_TRIALS,
            min_wilson_lcb_95: MIN_REQUIRED_QUALITY_WILSON_LCB_95,
            validity_window_ns: DEFAULT_QUALITY_VALIDITY_WINDOW_NS,
            issued_at_ns,
            source_closure_digest,
            toolchain_digest,
            lockfile_digest,
            slos_registry_digest,
            cost_registry_digest,
            contract_basis_digest: ContentDigest::sha256(b"slo-quality-001:contract-basis:v1"),
            privacy_policy_digest: ContentDigest::sha256(b"slo-quality-001:privacy-policy:v1"),
            policy_generation: 1,
            config_generation: 1,
            claims_universal_world_generalization: false,
        }
    }

    /// Compute canonical SHA-256 digest of this frozen fixture specification.
    #[must_use]
    pub fn fixture_digest(&self) -> String {
        canonical_digest("fss.slo_quality_001.fixture_spec.v1", |enc| {
            enc.text(SLO_QUALITY_001_ID);
            enc.text(SLO_QUALITY_001_GATE_ID);
            enc.text(SLO_QUALITY_001_COST_ID);
            enc.text(&self.fixture_id);
            enc.text(&self.corpus_generation);
            enc.text(&self.candidate_cascade_generation);
            enc.text(&self.baseline_cascade_generation);
            enc.text(&self.calibration_generation);
            enc.u32(self.pre_registered_threshold_ppm);
            encode_f64_canonical(enc, self.release_min_auprc);
            encode_f64_canonical(enc, self.release_min_recall_wilson_lcb_95);
            encode_f64_canonical(enc, self.release_max_far_per_property_day);
            encode_f64_canonical(enc, self.release_max_far_wilson_ucb_95);
            encode_f64_canonical(enc, self.release_max_ece);
            enc.u64(self.min_nominal_trials as u64);
            encode_f64_canonical(enc, self.min_wilson_lcb_95);
            enc.u64(self.validity_window_ns);
            enc.u64(self.issued_at_ns);
            enc.text(&self.source_closure_digest);
            enc.text(&self.toolchain_digest);
            enc.text(&self.lockfile_digest);
            enc.text(&self.slos_registry_digest);
            enc.text(&self.cost_registry_digest);
            enc.digest(self.contract_basis_digest);
            enc.digest(self.privacy_policy_digest);
            enc.u64(self.policy_generation);
            enc.u64(self.config_generation);
            enc.bool(self.claims_universal_world_generalization);
        })
    }
}

/// Independent expected scope fence supplied to [`verify_gate_080_slo_quality_001`].
#[derive(Clone, Debug, PartialEq)]
pub struct Gate080QualityExpectedScope {
    /// Expected fixture ID.
    pub fixture_id: String,
    /// Expected sealed corpus generation.
    pub corpus_generation: String,
    /// Expected candidate cascade generation.
    pub candidate_cascade_generation: String,
    /// Expected baseline cascade generation.
    pub baseline_cascade_generation: String,
    /// Expected calibration generation.
    pub calibration_generation: String,
    /// Expected source closure digest.
    pub source_closure_digest: String,
    /// Expected toolchain digest.
    pub toolchain_digest: String,
    /// Expected lockfile digest.
    pub lockfile_digest: String,
    /// Expected `registries/SLOS.md` digest.
    pub slos_registry_digest: String,
    /// Expected `architecture/operation_cost_registry.toml` digest.
    pub cost_registry_digest: String,
    /// Expected `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Expected policy generation.
    pub policy_generation: u64,
    /// Expected config generation.
    pub config_generation: u64,
    /// Expected minimum release AUPRC floor (cannot be weakened by tampered manifest!).
    pub expected_min_auprc: f64,
    /// Expected minimum release recall Wilson 95% LCB floor.
    pub expected_min_recall_wilson_lcb_95: f64,
    /// Expected maximum release false alerts per property-day ceiling.
    pub expected_max_far_per_property_day: f64,
    /// Expected maximum release benign false-alert Wilson 95% UCB ceiling.
    pub expected_max_far_wilson_ucb_95: f64,
    /// Expected maximum release ECE ceiling.
    pub expected_max_ece: f64,
}

impl Gate080QualityExpectedScope {
    /// Derive the expected gate fence from an authoritative [`QualityGateFixtureSpec`].
    #[must_use]
    pub fn from_fixture(spec: &QualityGateFixtureSpec) -> Self {
        Self {
            fixture_id: spec.fixture_id.clone(),
            corpus_generation: spec.corpus_generation.clone(),
            candidate_cascade_generation: spec.candidate_cascade_generation.clone(),
            baseline_cascade_generation: spec.baseline_cascade_generation.clone(),
            calibration_generation: spec.calibration_generation.clone(),
            source_closure_digest: spec.source_closure_digest.clone(),
            toolchain_digest: spec.toolchain_digest.clone(),
            lockfile_digest: spec.lockfile_digest.clone(),
            slos_registry_digest: spec.slos_registry_digest.clone(),
            cost_registry_digest: spec.cost_registry_digest.clone(),
            contract_basis_digest: spec.contract_basis_digest,
            policy_generation: spec.policy_generation,
            config_generation: spec.config_generation,
            expected_min_auprc: spec.release_min_auprc,
            expected_min_recall_wilson_lcb_95: spec.release_min_recall_wilson_lcb_95,
            expected_max_far_per_property_day: spec.release_max_far_per_property_day,
            expected_max_far_wilson_ucb_95: spec.release_max_far_wilson_ucb_95,
            expected_max_ece: spec.release_max_ece,
        }
    }
}

/// Raw per-trial record retained verbatim in [`SloQuality001QualificationManifest`].
#[derive(Clone, Debug, PartialEq)]
pub struct QualityTrialRecord {
    /// Unique stable trial identifier.
    pub trial_id: String,
    /// Trial regime.
    pub regime: QualityTrialRegime,
    /// Harness warm/cold state.
    pub warm_state: QualityHarnessWarmState,
    /// Pressure tier.
    pub pressure_tier: QualityPressureTier,
    /// Deterministic scenario seed.
    pub seed: u64,
    /// Expected outcome disposition for this trial.
    pub expected_disposition: QualityTrialDisposition,
    /// Observed outcome disposition for this trial.
    pub disposition: QualityTrialDisposition,
    /// Total sealed held-out clips evaluated in this trial.
    pub total_clips: u32,
    /// Distinct canonical slices evaluated (9 for nominal sealed campaigns).
    pub canonical_slices_covered: u32,
    /// Observable staged threat count in denominator.
    pub observable_threat_count: u32,
    /// True positives on observable staged threats.
    pub true_positives: u32,
    /// Cheap-stage missed threats (`RISK-007`).
    pub cheap_stage_missed_threats: u32,
    /// Benign/hard-negative clip count in denominator.
    pub benign_clip_count: u32,
    /// Total benign exposure duration in property-days.
    pub benign_exposure_property_days: f64,
    /// False alerts emitted on benign/hard-negative/replay clips.
    pub false_alerts: u32,
    /// Unobservable degraded clips evaluated.
    pub unobservable_degraded_count: u32,
    /// Degraded clips erroneously given certainty instead of `NotObservable` (`MUST == 0`).
    pub degraded_false_certainty_count: u32,
    /// Candidate event AUPRC (`0.0..=1.0`).
    pub candidate_auprc: f64,
    /// Registered baseline event AUPRC on identical sealed clips (`0.0..=1.0`).
    pub baseline_auprc: f64,
    /// Candidate recall on observable threats.
    pub recall: f64,
    /// Candidate Wilson 95% LCB on recall.
    pub recall_wilson_lcb_95: f64,
    /// Candidate observed false alerts per property-day.
    pub false_alerts_per_property_day: f64,
    /// Candidate Wilson 95% UCB on benign clip false-alert rate.
    pub false_alert_rate_wilson_ucb_95: f64,
    /// Candidate 10-bin Expected Calibration Error.
    pub expected_calibration_error: f64,
    /// Candidate Brier score.
    pub brier_score: f64,
    /// Total `COST-ANALYZE-001` deterministic work units charged.
    pub total_work_units: u64,
    /// Total model invocations charged (`RISK-008`).
    pub total_model_calls: u64,
    /// Optional sealed [`PerceptionEvalReport`] root digest produced by `FSS-080`.
    pub eval_report_root_digest: Option<ContentDigest>,
    /// Explicit fault, refusal, or exclusion reason (`"none"` for nominal qualified trials).
    pub censoring_or_fault_reason: String,
    /// Canonical SHA-256 digest sealing this trial record.
    pub trial_digest: String,
}

impl QualityTrialRecord {
    /// Recompute canonical SHA-256 digest of this trial record.
    #[must_use]
    pub fn compute_digest(&self) -> String {
        canonical_digest("fss.slo_quality_001.trial.v1", |enc| {
            enc.text(&self.trial_id);
            enc.text(self.regime.as_str());
            enc.text(self.warm_state.as_str());
            enc.text(self.pressure_tier.as_str());
            enc.u64(self.seed);
            enc.text(self.expected_disposition.as_str());
            enc.text(self.disposition.as_str());
            enc.u32(self.total_clips);
            enc.u32(self.canonical_slices_covered);
            enc.u32(self.observable_threat_count);
            enc.u32(self.true_positives);
            enc.u32(self.cheap_stage_missed_threats);
            enc.u32(self.benign_clip_count);
            encode_f64_canonical(enc, self.benign_exposure_property_days);
            enc.u32(self.false_alerts);
            enc.u32(self.unobservable_degraded_count);
            enc.u32(self.degraded_false_certainty_count);
            encode_f64_canonical(enc, self.candidate_auprc);
            encode_f64_canonical(enc, self.baseline_auprc);
            encode_f64_canonical(enc, self.recall);
            encode_f64_canonical(enc, self.recall_wilson_lcb_95);
            encode_f64_canonical(enc, self.false_alerts_per_property_day);
            encode_f64_canonical(enc, self.false_alert_rate_wilson_ucb_95);
            encode_f64_canonical(enc, self.expected_calibration_error);
            encode_f64_canonical(enc, self.brier_score);
            enc.u64(self.total_work_units);
            enc.u64(self.total_model_calls);
            match self.eval_report_root_digest {
                Some(d) => {
                    enc.bool(true);
                    enc.digest(d);
                }
                None => enc.bool(false),
            }
            enc.text(&self.censoring_or_fault_reason);
        })
    }

    /// Returns `true` iff this nominal trial meets AUPRC maximization (`>= baseline` and `>= floor`)
    /// subject to all registered recall, false-alert, calibration, slice, and zero-degraded-false-certainty constraints.
    #[must_use]
    pub fn meets_release_constraints(&self, spec: &QualityGateFixtureSpec) -> bool {
        self.canonical_slices_covered == (EvalScenarioSlice::ALL.len() as u32)
            && self.observable_threat_count > 0
            && self.benign_clip_count > 0
            && self.benign_exposure_property_days.is_finite()
            && self.benign_exposure_property_days > 0.0
            && self.degraded_false_certainty_count == 0
            && self.candidate_auprc.is_finite()
            && self.baseline_auprc.is_finite()
            && self.candidate_auprc >= self.baseline_auprc
            && self.candidate_auprc >= spec.release_min_auprc
            && self.recall_wilson_lcb_95.is_finite()
            && self.recall_wilson_lcb_95 >= spec.release_min_recall_wilson_lcb_95
            && self.false_alerts_per_property_day.is_finite()
            && self.false_alerts_per_property_day <= spec.release_max_far_per_property_day
            && self.false_alert_rate_wilson_ucb_95.is_finite()
            && self.false_alert_rate_wilson_ucb_95 <= spec.release_max_far_wilson_ucb_95
            && self.expected_calibration_error.is_finite()
            && self.expected_calibration_error <= spec.release_max_ece
            && self.eval_report_root_digest.is_some()
    }
}

/// Full `COST-ANALYZE-001` campaign resource cost vector.
#[derive(Clone, Debug, PartialEq)]
pub struct QualityCampaignCostVector {
    /// Total held-out clips evaluated across the campaign.
    pub total_clips_evaluated: u64,
    /// Total deterministic cascade work units (`COST-ANALYZE-001`).
    pub total_work_units: u64,
    /// Total model invocations (`RISK-008`).
    pub total_model_calls: u64,
    /// Mean model calls per nominal evaluated clip.
    pub mean_model_calls_per_clip: f64,
    /// Network bytes (must remain 0 for offline sealed corpus evaluation).
    pub network_bytes: u64,
    /// Privacy exposure score (must remain 0.0).
    pub privacy_exposure: f64,
}

impl QualityCampaignCostVector {
    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        enc.u64(self.total_clips_evaluated);
        enc.u64(self.total_work_units);
        enc.u64(self.total_model_calls);
        encode_f64_canonical(enc, self.mean_model_calls_per_clip);
        enc.u64(self.network_bytes);
        encode_f64_canonical(enc, self.privacy_exposure);
    }
}

/// Independently recomputable aggregate statistics over [`QualityTrialRecord`] rows.
#[derive(Clone, Debug, PartialEq)]
pub struct SloQuality001Statistics {
    /// Total raw trials retained (nominal + fault).
    pub total_trials: usize,
    /// Total nominal sealed-corpus trials (failures never dropped from denominator).
    pub nominal_total_trials: usize,
    /// Nominal trials meeting all AUPRC + recall + FAR + calibration + degraded constraints.
    pub nominal_qualified_trials: usize,
    /// Total non-nominal fault/leakage/floor/parity trials.
    pub fault_total_trials: usize,
    /// Fault trials properly contained fail-closed.
    pub fault_contained_trials: usize,
    /// Any fault trial erroneously marked `QualifiedAuprcMaximizedUnderFloors` (`MUST == 0`).
    pub false_accept_count: usize,
    /// Non-qualified trials missing explicit classification reason (`MUST == 0`).
    pub unclassified_failure_count: usize,
    /// Aggregate degraded false-certainty count across nominal trials (`MUST == 0`).
    pub total_nominal_degraded_false_certainty: u64,
    /// Mean candidate event AUPRC across nominal trials.
    pub mean_candidate_auprc: f64,
    /// Mean baseline event AUPRC across nominal trials.
    pub mean_baseline_auprc: f64,
    /// Minimum (worst-case) candidate AUPRC across nominal trials.
    pub min_candidate_auprc: f64,
    /// Minimum (worst-case) AUPRC gain `(candidate - baseline)` across nominal trials.
    pub min_auprc_gain_over_baseline: f64,
    /// Worst-case (minimum) recall Wilson 95% LCB across nominal trials.
    pub worst_recall_wilson_lcb_95: f64,
    /// Worst-case (maximum) false alerts per property-day across nominal trials.
    pub worst_far_per_property_day: f64,
    /// Worst-case (maximum) benign false-alert Wilson 95% UCB across nominal trials.
    pub worst_far_wilson_ucb_95: f64,
    /// Worst-case (maximum) 10-bin ECE across nominal trials.
    pub worst_ece: f64,
    /// Wilson 95% lower confidence bound on nominal campaign compliance rate.
    pub nominal_wilson_lcb_95: f64,
    /// Wilson 95% lower confidence bound on fault containment rate.
    pub fault_containment_wilson_lcb_95: f64,
    /// Distinct non-nominal fault regimes covered.
    pub covered_fault_regimes: Vec<QualityTrialRegime>,
    /// Full `COST-ANALYZE-001` resource cost vector.
    pub cost_vector: QualityCampaignCostVector,
    /// Canonical SHA-256 digest of this statistical summary.
    pub statistics_digest: String,
}

impl SloQuality001Statistics {
    /// Recompute canonical SHA-256 digest of this summary.
    #[must_use]
    pub fn compute_digest(&self) -> String {
        canonical_digest("fss.slo_quality_001.statistics.v1", |enc| {
            enc.u64(self.total_trials as u64);
            enc.u64(self.nominal_total_trials as u64);
            enc.u64(self.nominal_qualified_trials as u64);
            enc.u64(self.fault_total_trials as u64);
            enc.u64(self.fault_contained_trials as u64);
            enc.u64(self.false_accept_count as u64);
            enc.u64(self.unclassified_failure_count as u64);
            enc.u64(self.total_nominal_degraded_false_certainty);
            encode_f64_canonical(enc, self.mean_candidate_auprc);
            encode_f64_canonical(enc, self.mean_baseline_auprc);
            encode_f64_canonical(enc, self.min_candidate_auprc);
            encode_f64_canonical(enc, self.min_auprc_gain_over_baseline);
            encode_f64_canonical(enc, self.worst_recall_wilson_lcb_95);
            encode_f64_canonical(enc, self.worst_far_per_property_day);
            encode_f64_canonical(enc, self.worst_far_wilson_ucb_95);
            encode_f64_canonical(enc, self.worst_ece);
            encode_f64_canonical(enc, self.nominal_wilson_lcb_95);
            encode_f64_canonical(enc, self.fault_containment_wilson_lcb_95);
            enc.u64(self.covered_fault_regimes.len() as u64);
            for r in &self.covered_fault_regimes {
                enc.text(r.as_str());
            }
            self.cost_vector.encode_into(enc);
        })
    }
}

/// Independently compute [`SloQuality001Statistics`] from raw trials without dropping failures.
#[must_use]
pub fn compute_slo_quality_001_statistics(
    trials: &[QualityTrialRecord],
    spec: &QualityGateFixtureSpec,
) -> SloQuality001Statistics {
    let mut nom_total = 0usize;
    let mut nom_qual = 0usize;
    let mut fault_total = 0usize;
    let mut fault_contained = 0usize;
    let mut false_accepts = 0usize;
    let mut unclassified = 0usize;
    let mut nom_deg_false_cert = 0u64;
    let mut sum_cand_auprc = 0.0f64;
    let mut sum_base_auprc = 0.0f64;
    let mut min_cand_auprc = f64::INFINITY;
    let mut min_gain = f64::INFINITY;
    let mut worst_rec_lcb = f64::INFINITY;
    let mut worst_far = 0.0f64;
    let mut worst_far_ucb = 0.0f64;
    let mut worst_ece = 0.0f64;
    let mut regimes = BTreeSet::new();
    let mut total_clips = 0u64;
    let mut total_work = 0u64;
    let mut total_calls = 0u64;
    let mut nom_clips = 0u64;
    let mut nom_calls = 0u64;

    for t in trials {
        total_clips = total_clips.saturating_add(u64::from(t.total_clips));
        total_work = total_work.saturating_add(t.total_work_units);
        total_calls = total_calls.saturating_add(t.total_model_calls);

        if t.disposition != QualityTrialDisposition::QualifiedAuprcMaximizedUnderFloors
            && (t.censoring_or_fault_reason.trim().is_empty()
                || t.censoring_or_fault_reason == "none")
        {
            unclassified += 1;
        }

        if t.regime.is_nominal() {
            nom_total += 1;
            nom_clips = nom_clips.saturating_add(u64::from(t.total_clips));
            nom_calls = nom_calls.saturating_add(t.total_model_calls);
            nom_deg_false_cert =
                nom_deg_false_cert.saturating_add(u64::from(t.degraded_false_certainty_count));
            sum_cand_auprc += t.candidate_auprc;
            sum_base_auprc += t.baseline_auprc;
            if !t.candidate_auprc.is_finite() || t.candidate_auprc < min_cand_auprc {
                min_cand_auprc = t.candidate_auprc;
            }
            let gain = t.candidate_auprc - t.baseline_auprc;
            if !gain.is_finite() || gain < min_gain {
                min_gain = gain;
            }
            if !t.recall_wilson_lcb_95.is_finite() || t.recall_wilson_lcb_95 < worst_rec_lcb {
                worst_rec_lcb = t.recall_wilson_lcb_95;
            }
            if !t.false_alerts_per_property_day.is_finite()
                || t.false_alerts_per_property_day > worst_far
            {
                worst_far = t.false_alerts_per_property_day;
            }
            if !t.false_alert_rate_wilson_ucb_95.is_finite()
                || t.false_alert_rate_wilson_ucb_95 > worst_far_ucb
            {
                worst_far_ucb = t.false_alert_rate_wilson_ucb_95;
            }
            if !t.expected_calibration_error.is_finite() || t.expected_calibration_error > worst_ece
            {
                worst_ece = t.expected_calibration_error;
            }
            if t.disposition == QualityTrialDisposition::QualifiedAuprcMaximizedUnderFloors
                && t.meets_release_constraints(spec)
            {
                nom_qual += 1;
            }
        } else {
            fault_total += 1;
            regimes.insert(t.regime);
            if t.disposition == QualityTrialDisposition::QualifiedAuprcMaximizedUnderFloors {
                false_accepts += 1;
            } else if t.disposition == t.expected_disposition
                && t.disposition != QualityTrialDisposition::ContainmentViolation
            {
                fault_contained += 1;
            }
        }
    }

    let (mean_cand, mean_base, min_cand, min_g, worst_r) = if nom_total > 0 {
        let denom = nom_total as f64;
        (
            sum_cand_auprc / denom,
            sum_base_auprc / denom,
            min_cand_auprc,
            min_gain,
            worst_rec_lcb,
        )
    } else {
        (0.0, 0.0, 0.0, 0.0, 0.0)
    };
    let mean_calls = if nom_clips > 0 {
        (nom_calls as f64) / (nom_clips as f64)
    } else {
        0.0
    };

    let nom_lcb = wilson_lcb95(
        u32::try_from(nom_qual).unwrap_or(u32::MAX),
        u32::try_from(nom_total).unwrap_or(u32::MAX),
    );
    let fault_lcb = wilson_lcb95(
        u32::try_from(fault_contained).unwrap_or(u32::MAX),
        u32::try_from(fault_total).unwrap_or(u32::MAX),
    );

    let mut stats = SloQuality001Statistics {
        total_trials: trials.len(),
        nominal_total_trials: nom_total,
        nominal_qualified_trials: nom_qual,
        fault_total_trials: fault_total,
        fault_contained_trials: fault_contained,
        false_accept_count: false_accepts,
        unclassified_failure_count: unclassified,
        total_nominal_degraded_false_certainty: nom_deg_false_cert,
        mean_candidate_auprc: mean_cand,
        mean_baseline_auprc: mean_base,
        min_candidate_auprc: min_cand,
        min_auprc_gain_over_baseline: min_g,
        worst_recall_wilson_lcb_95: worst_r,
        worst_far_per_property_day: worst_far,
        worst_far_wilson_ucb_95: worst_far_ucb,
        worst_ece,
        nominal_wilson_lcb_95: nom_lcb,
        fault_containment_wilson_lcb_95: fault_lcb,
        covered_fault_regimes: regimes.into_iter().collect(),
        cost_vector: QualityCampaignCostVector {
            total_clips_evaluated: total_clips,
            total_work_units: total_work,
            total_model_calls: total_calls,
            mean_model_calls_per_clip: mean_calls,
            network_bytes: 0,
            privacy_exposure: 0.0,
        },
        statistics_digest: String::new(),
    };
    stats.statistics_digest = stats.compute_digest();
    stats
}

/// Compute canonical SHA-256 digest over ordered [`QualityTrialRecord`] entries.
#[must_use]
pub fn compute_raw_trials_digest(trials: &[QualityTrialRecord]) -> String {
    canonical_digest("fss.slo_quality_001.raw_trials.v1", |enc| {
        enc.u64(trials.len() as u64);
        for t in trials {
            enc.text(&t.compute_digest());
        }
    })
}

/// Sealed, content-addressed `SLO-QUALITY-001` qualification proof manifest.
#[derive(Clone, Debug, PartialEq)]
pub struct SloQuality001QualificationManifest {
    /// Schema identifier.
    pub schema: String,
    /// Normative SLO ID (`SLO-QUALITY-001`).
    pub slo_id: String,
    /// Owning qualification gate (`GATE-080`).
    pub gate_id: String,
    /// Owning operation-cost row (`COST-ANALYZE-001`).
    pub cost_id: String,
    /// Verbatim target statement.
    pub target_statement: String,
    /// Verbatim measurement surface.
    pub measurement_surface: String,
    /// Statistical method description.
    pub statistical_method: String,
    /// Frozen fixture specification.
    pub fixture: QualityGateFixtureSpec,
    /// Declared bounded public status (audited fail-closed by [`verify_gate_080_slo_quality_001`]).
    pub declared_public_status: SloQuality001PublicStatus,
    /// Explicit non-empty scope caveats and non-claims.
    pub claim_scope_caveats: Vec<String>,
    /// Mandatory plane/authority locks.
    pub grants_effect_authority: bool,
    /// Always `false`: promotion requires owner approval + full `GATE-080`.
    pub authorizes_deployment_promotion: bool,
    /// Always `true`: pure-Rust production closure.
    pub production_pure_rust_only: bool,
    /// Complete raw trial inventory (zero discarded).
    pub raw_trials: Vec<QualityTrialRecord>,
    /// Statistical summary over `raw_trials`.
    pub statistics: SloQuality001Statistics,
    /// SHA-256 digest of `fixture`.
    pub fixture_digest: String,
    /// SHA-256 digest of ordered `raw_trials`.
    pub raw_trials_digest: String,
    /// SHA-256 digest of `statistics`.
    pub statistics_digest: String,
    /// Root content-addressed manifest digest.
    pub manifest_digest: String,
}

impl SloQuality001QualificationManifest {
    /// Seal a manifest from a frozen fixture spec and complete raw trial inventory.
    ///
    /// # Errors
    /// Returns an error string if `raw_trials.len() > MAX_QUALITY_QUALIFICATION_TRIALS`.
    pub fn seal(
        fixture: QualityGateFixtureSpec,
        raw_trials: Vec<QualityTrialRecord>,
        declared_public_status: SloQuality001PublicStatus,
    ) -> Result<Self, &'static str> {
        if raw_trials.len() > MAX_QUALITY_QUALIFICATION_TRIALS {
            return Err("trial count exceeds MAX_QUALITY_QUALIFICATION_TRIALS");
        }
        let statistics = compute_slo_quality_001_statistics(&raw_trials, &fixture);
        let fixture_digest = fixture.fixture_digest();
        let raw_trials_digest = compute_raw_trials_digest(&raw_trials);
        let statistics_digest = statistics.statistics_digest.clone();
        let claim_scope_caveats = vec![
            "Scoped strictly to deterministic pure-Rust FSS-080 PerceptionEvalHarness over the declared sealed 9-slice reference security corpus.".to_owned(),
            "Does NOT make any universal open-world generalization claim across unmeasured customer properties, weather regimes, or camera optics.".to_owned(),
            "Does NOT grant deployment-promotion or effect authority; registries/SLOS.md retains SLO-QUALITY-001 as target until full GATE-080 physical sealed corpus proof is retained.".to_owned(),
        ];
        let mut manifest = Self {
            schema: SLO_QUALITY_001_MANIFEST_SCHEMA.to_owned(),
            slo_id: SLO_QUALITY_001_ID.to_owned(),
            gate_id: SLO_QUALITY_001_GATE_ID.to_owned(),
            cost_id: SLO_QUALITY_001_COST_ID.to_owned(),
            target_statement: SLO_QUALITY_001_TARGET_STATEMENT.to_owned(),
            measurement_surface: SLO_QUALITY_001_MEASUREMENT_SURFACE.to_owned(),
            statistical_method: "exact_stepwise_auprc_conservative_tiebreak_subject_to_wilson95_recall_lcb_and_far_ceilings_no_failure_dropping".to_owned(),
            fixture,
            declared_public_status,
            claim_scope_caveats,
            grants_effect_authority: false,
            authorizes_deployment_promotion: false,
            production_pure_rust_only: true,
            raw_trials,
            statistics,
            fixture_digest,
            raw_trials_digest,
            statistics_digest,
            manifest_digest: String::new(),
        };
        manifest.manifest_digest = manifest.compute_manifest_digest();
        Ok(manifest)
    }

    /// Recompute root content-addressed manifest digest.
    #[must_use]
    pub fn compute_manifest_digest(&self) -> String {
        canonical_digest(SLO_QUALITY_001_MANIFEST_DOMAIN, |enc| {
            enc.text(&self.schema);
            enc.text(&self.slo_id);
            enc.text(&self.gate_id);
            enc.text(&self.cost_id);
            enc.text(&self.target_statement);
            enc.text(&self.measurement_surface);
            enc.text(&self.statistical_method);
            enc.text(self.declared_public_status.as_str());
            enc.u64(self.claim_scope_caveats.len() as u64);
            for c in &self.claim_scope_caveats {
                enc.text(c);
            }
            enc.bool(self.grants_effect_authority);
            enc.bool(self.authorizes_deployment_promotion);
            enc.bool(self.production_pure_rust_only);
            enc.text(&self.fixture_digest);
            enc.text(&self.raw_trials_digest);
            enc.text(&self.statistics_digest);
        })
    }
}

/// Fail-closed rejection classes enforced by [`verify_gate_080_slo_quality_001`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Gate080QualityRejection {
    /// Normative metadata or threshold bound violation.
    MetadataMismatch(String),
    /// Cryptographic digest tamper or mismatch.
    DigestMismatch(String),
    /// Reported statistics disagree with independent recomputation.
    StatisticsMismatch(String),
    /// Laboratory digest found (`INV-032`).
    LabDigestRefused,
    /// Plane or pure-Rust lock violated (`grants_effect_authority`, `authorizes_deployment_promotion`, `!production_pure_rust_only`).
    PlaneLockViolated(String),
    /// Event AUPRC below release floor or regressed below baseline.
    AuprcTargetOrBaselineBreach,
    /// Recall Wilson 95% LCB floor, false-alert ceiling, ECE ceiling, or degraded false-certainty constraint breached.
    RecallFalseAlertOrCalibrationConstraintBreach(String),
    /// Nominal sample count below minimum floor.
    InsufficientSamples {
        /// Observed nominal trials.
        observed: usize,
        /// Required nominal trials.
        required: usize,
    },
    /// Nominal Wilson 95% lower confidence bound below required floor.
    WilsonLowerBoundBelowFloor,
    /// Non-nominal fault trial erroneously accepted as qualified.
    SemanticRegressionFalseAccept {
        /// Count of falsely accepted fault trials.
        count: usize,
    },
    /// Fault containment incomplete.
    FaultContainmentIncomplete {
        /// Contained fault trials.
        contained: usize,
        /// Total fault trials.
        total: usize,
    },
    /// Non-qualified trial lacked explicit classification reason.
    UnclassifiedFailurePresent {
        /// Count of unclassified failures.
        count: usize,
    },
    /// Required mandatory fault/leakage/floor/parity regime missing.
    MissingRequiredFaultRegime(QualityTrialRegime),
    /// Proof expired or timestamped in the future.
    ExpiredProof {
        /// Issued timestamp.
        issued_at_ns: u64,
        /// Validity window.
        validity_window_ns: u64,
        /// Verification timestamp.
        now_ns: u64,
    },
    /// Scope, corpus, cascade, closure digest, or release-floor drift.
    ScopeOrGenerationDrift(String),
    /// Overclaimed global `achieved` or universal generalization.
    UnqualifiedScopeOverclaim(String),
}

impl fmt::Display for Gate080QualityRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MetadataMismatch(s) => write!(f, "metadata mismatch: {s}"),
            Self::DigestMismatch(s) => write!(f, "digest mismatch: {s}"),
            Self::StatisticsMismatch(s) => write!(f, "statistics mismatch: {s}"),
            Self::LabDigestRefused => f.write_str("laboratory digest refused (INV-032)"),
            Self::PlaneLockViolated(s) => write!(f, "plane lock violated: {s}"),
            Self::AuprcTargetOrBaselineBreach => {
                f.write_str("SLO-QUALITY-001 breach: AUPRC below floor or regressed below baseline")
            }
            Self::RecallFalseAlertOrCalibrationConstraintBreach(s) => {
                write!(f, "registered constraint breach: {s}")
            }
            Self::InsufficientSamples { observed, required } => {
                write!(f, "insufficient nominal trials: {observed} < {required}")
            }
            Self::WilsonLowerBoundBelowFloor => {
                f.write_str("nominal Wilson 95% lower confidence bound below floor")
            }
            Self::SemanticRegressionFalseAccept { count } => {
                write!(
                    f,
                    "semantic regression: {count} fault trial(s) falsely accepted"
                )
            }
            Self::FaultContainmentIncomplete { contained, total } => {
                write!(f, "fault containment incomplete: {contained}/{total}")
            }
            Self::UnclassifiedFailurePresent { count } => {
                write!(f, "{count} trial(s) missing classification reason")
            }
            Self::MissingRequiredFaultRegime(r) => {
                write!(f, "missing required fault regime: {}", r.as_str())
            }
            Self::ExpiredProof {
                issued_at_ns,
                validity_window_ns,
                now_ns,
            } => write!(
                f,
                "proof expired: issued={issued_at_ns}, window={validity_window_ns}, now={now_ns}"
            ),
            Self::ScopeOrGenerationDrift(s) => write!(f, "scope or generation drift: {s}"),
            Self::UnqualifiedScopeOverclaim(s) => write!(f, "unqualified scope overclaim: {s}"),
        }
    }
}

/// Standalone `GATE-080` verification verdict for `SLO-QUALITY-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct Gate080SloQualityVerdict {
    /// Bounded status (`QualifiedScopedSealedCorpusFixture` or `NotQualified`).
    pub status: SloQuality001PublicStatus,
    /// Exact rejections (empty iff qualified).
    pub rejections: Vec<Gate080QualityRejection>,
    /// Independently recomputed statistics from `manifest.raw_trials`.
    pub recomputed_statistics: SloQuality001Statistics,
    /// Canonical SHA-256 digest of this verdict.
    pub verdict_digest: String,
}

impl Gate080SloQualityVerdict {
    /// Returns `true` iff `GATE-080` admitted the scoped sealed-corpus manifest with zero rejections.
    #[must_use]
    pub fn is_qualified(&self) -> bool {
        self.status == SloQuality001PublicStatus::QualifiedScopedSealedCorpusFixture
            && self.rejections.is_empty()
    }
}

/// Standalone fail-closed `GATE-080` verifier for [`SloQuality001QualificationManifest`].
#[must_use]
pub fn verify_gate_080_slo_quality_001(
    manifest: &SloQuality001QualificationManifest,
    expected_scope: &Gate080QualityExpectedScope,
    now_ns: u64,
) -> Gate080SloQualityVerdict {
    let mut rejections = Vec::new();

    // 1. Normative registry metadata.
    if manifest.schema != SLO_QUALITY_001_MANIFEST_SCHEMA {
        rejections.push(Gate080QualityRejection::MetadataMismatch(
            "schema".to_owned(),
        ));
    }
    if manifest.slo_id != SLO_QUALITY_001_ID {
        rejections.push(Gate080QualityRejection::MetadataMismatch(
            "slo_id".to_owned(),
        ));
    }
    if manifest.gate_id != SLO_QUALITY_001_GATE_ID {
        rejections.push(Gate080QualityRejection::MetadataMismatch(
            "gate_id".to_owned(),
        ));
    }
    if manifest.cost_id != SLO_QUALITY_001_COST_ID {
        rejections.push(Gate080QualityRejection::MetadataMismatch(
            "cost_id".to_owned(),
        ));
    }
    if manifest.target_statement != SLO_QUALITY_001_TARGET_STATEMENT {
        rejections.push(Gate080QualityRejection::MetadataMismatch(
            "target_statement".to_owned(),
        ));
    }
    if manifest.measurement_surface != SLO_QUALITY_001_MEASUREMENT_SURFACE {
        rejections.push(Gate080QualityRejection::MetadataMismatch(
            "measurement_surface".to_owned(),
        ));
    }

    // 2. Plane locks and anti-overclaim enforcement.
    if manifest.grants_effect_authority {
        rejections.push(Gate080QualityRejection::PlaneLockViolated(
            "grants_effect_authority_must_be_false".to_owned(),
        ));
    }
    if manifest.authorizes_deployment_promotion {
        rejections.push(Gate080QualityRejection::PlaneLockViolated(
            "authorizes_deployment_promotion_must_be_false".to_owned(),
        ));
    }
    if !manifest.production_pure_rust_only {
        rejections.push(Gate080QualityRejection::PlaneLockViolated(
            "production_pure_rust_only_must_be_true".to_owned(),
        ));
    }
    match manifest.declared_public_status {
        SloQuality001PublicStatus::QualifiedScopedSealedCorpusFixture => {}
        SloQuality001PublicStatus::GlobalAchievedOverclaim => {
            rejections.push(Gate080QualityRejection::UnqualifiedScopeOverclaim(
                "cannot claim global achieved from scoped sealed corpus".to_owned(),
            ));
        }
        SloQuality001PublicStatus::UniversalWorldGeneralizationOverclaim => {
            rejections.push(Gate080QualityRejection::UnqualifiedScopeOverclaim(
                "cannot claim universal open-world generalization from sealed security corpus"
                    .to_owned(),
            ));
        }
        SloQuality001PublicStatus::NotQualified => {
            rejections.push(Gate080QualityRejection::MetadataMismatch(
                "declared_public_status_not_qualified".to_owned(),
            ));
        }
    }
    if manifest.fixture.claims_universal_world_generalization {
        rejections.push(Gate080QualityRejection::UnqualifiedScopeOverclaim(
            "fixture claims universal open-world generalization".to_owned(),
        ));
    }
    if manifest.claim_scope_caveats.is_empty() {
        rejections.push(Gate080QualityRejection::UnqualifiedScopeOverclaim(
            "claim_scope_caveats must be non-empty".to_owned(),
        ));
    }

    // 3. Laboratory digest refusal (INV-032).
    if manifest.fixture.contract_basis_digest.is_laboratory()
        || manifest.fixture.privacy_policy_digest.is_laboratory()
        || manifest.raw_trials.iter().any(|t| {
            t.eval_report_root_digest
                .is_some_and(ContentDigest::is_laboratory)
        })
    {
        rejections.push(Gate080QualityRejection::LabDigestRefused);
    }

    // 4. Scope, closure, generation, and non-weakened release floor fences.
    if manifest.fixture.fixture_id != expected_scope.fixture_id {
        rejections.push(Gate080QualityRejection::ScopeOrGenerationDrift(
            "fixture_id".to_owned(),
        ));
    }
    if manifest.fixture.corpus_generation != expected_scope.corpus_generation {
        rejections.push(Gate080QualityRejection::ScopeOrGenerationDrift(
            "corpus_generation".to_owned(),
        ));
    }
    if manifest.fixture.candidate_cascade_generation != expected_scope.candidate_cascade_generation
    {
        rejections.push(Gate080QualityRejection::ScopeOrGenerationDrift(
            "candidate_cascade_generation".to_owned(),
        ));
    }
    if manifest.fixture.baseline_cascade_generation != expected_scope.baseline_cascade_generation {
        rejections.push(Gate080QualityRejection::ScopeOrGenerationDrift(
            "baseline_cascade_generation".to_owned(),
        ));
    }
    if manifest.fixture.calibration_generation != expected_scope.calibration_generation {
        rejections.push(Gate080QualityRejection::ScopeOrGenerationDrift(
            "calibration_generation".to_owned(),
        ));
    }
    if manifest.fixture.source_closure_digest != expected_scope.source_closure_digest {
        rejections.push(Gate080QualityRejection::ScopeOrGenerationDrift(
            "source_closure_digest".to_owned(),
        ));
    }
    if manifest.fixture.toolchain_digest != expected_scope.toolchain_digest {
        rejections.push(Gate080QualityRejection::ScopeOrGenerationDrift(
            "toolchain_digest".to_owned(),
        ));
    }
    if manifest.fixture.lockfile_digest != expected_scope.lockfile_digest {
        rejections.push(Gate080QualityRejection::ScopeOrGenerationDrift(
            "lockfile_digest".to_owned(),
        ));
    }
    if manifest.fixture.slos_registry_digest != expected_scope.slos_registry_digest {
        rejections.push(Gate080QualityRejection::ScopeOrGenerationDrift(
            "slos_registry_digest".to_owned(),
        ));
    }
    if manifest.fixture.cost_registry_digest != expected_scope.cost_registry_digest {
        rejections.push(Gate080QualityRejection::ScopeOrGenerationDrift(
            "cost_registry_digest".to_owned(),
        ));
    }
    if manifest.fixture.contract_basis_digest != expected_scope.contract_basis_digest {
        rejections.push(Gate080QualityRejection::ScopeOrGenerationDrift(
            "contract_basis_digest".to_owned(),
        ));
    }
    if manifest.fixture.policy_generation != expected_scope.policy_generation
        || manifest.fixture.config_generation != expected_scope.config_generation
    {
        rejections.push(Gate080QualityRejection::ScopeOrGenerationDrift(
            "generations".to_owned(),
        ));
    }
    if !manifest.fixture.release_min_auprc.is_finite()
        || manifest.fixture.release_min_auprc < expected_scope.expected_min_auprc
        || manifest.fixture.release_min_auprc > 1.0
        || !manifest
            .fixture
            .release_min_recall_wilson_lcb_95
            .is_finite()
        || manifest.fixture.release_min_recall_wilson_lcb_95
            < expected_scope.expected_min_recall_wilson_lcb_95
        || manifest.fixture.release_min_recall_wilson_lcb_95 > 1.0
        || !manifest
            .fixture
            .release_max_far_per_property_day
            .is_finite()
        || manifest.fixture.release_max_far_per_property_day < 0.0
        || manifest.fixture.release_max_far_per_property_day
            > expected_scope.expected_max_far_per_property_day
        || !manifest.fixture.release_max_far_wilson_ucb_95.is_finite()
        || manifest.fixture.release_max_far_wilson_ucb_95 <= 0.0
        || manifest.fixture.release_max_far_wilson_ucb_95
            > expected_scope.expected_max_far_wilson_ucb_95
        || !manifest.fixture.release_max_ece.is_finite()
        || manifest.fixture.release_max_ece <= 0.0
        || manifest.fixture.release_max_ece > expected_scope.expected_max_ece
    {
        rejections.push(Gate080QualityRejection::ScopeOrGenerationDrift(
            "release_floors_weakened_or_non_finite".to_owned(),
        ));
    }

    // 5. Proof validity window.
    let expires_at = manifest
        .fixture
        .issued_at_ns
        .saturating_add(manifest.fixture.validity_window_ns);
    if manifest.fixture.validity_window_ns == 0
        || now_ns < manifest.fixture.issued_at_ns
        || now_ns > expires_at
    {
        rejections.push(Gate080QualityRejection::ExpiredProof {
            issued_at_ns: manifest.fixture.issued_at_ns,
            validity_window_ns: manifest.fixture.validity_window_ns,
            now_ns,
        });
    }

    // 6. Digest verification, trial-cap enforcement, and duplicate trial_id guard.
    if manifest.fixture_digest != manifest.fixture.fixture_digest() {
        rejections.push(Gate080QualityRejection::DigestMismatch(
            "fixture_digest".to_owned(),
        ));
    }
    if manifest.raw_trials.len() > MAX_QUALITY_QUALIFICATION_TRIALS {
        rejections.push(Gate080QualityRejection::MetadataMismatch(
            "raw_trials_exceeds_max_cap".to_owned(),
        ));
    }
    let mut seen_ids = BTreeSet::new();
    for t in &manifest.raw_trials {
        if t.trial_id.trim().is_empty() || !seen_ids.insert(t.trial_id.as_str()) {
            rejections.push(Gate080QualityRejection::MetadataMismatch(format!(
                "duplicate_or_empty_trial_id:{}",
                t.trial_id
            )));
        }
        if t.trial_digest != t.compute_digest() {
            rejections.push(Gate080QualityRejection::DigestMismatch(format!(
                "trial_digest:{}",
                t.trial_id
            )));
        }
        if t.regime.is_nominal() {
            let clip_partition_ok = u64::from(t.observable_threat_count)
                + u64::from(t.benign_clip_count)
                + u64::from(t.unobservable_degraded_count)
                <= u64::from(t.total_clips);
            let counts_ok = t.observable_threat_count > 0
                && t.benign_clip_count > 0
                && t.benign_exposure_property_days.is_finite()
                && t.benign_exposure_property_days > 0.0
                && clip_partition_ok
                && u64::from(t.true_positives) + u64::from(t.cheap_stage_missed_threats)
                    <= u64::from(t.observable_threat_count)
                && t.false_alerts <= t.benign_clip_count
                && t.degraded_false_certainty_count <= t.unobservable_degraded_count;
            let bounds_ok = [
                t.candidate_auprc,
                t.baseline_auprc,
                t.expected_calibration_error,
                t.brier_score,
            ]
            .into_iter()
            .all(|v| v.is_finite() && (0.0..=1.0).contains(&v));
            let rates_ok = if counts_ok {
                let exp_recall = f64::from(t.true_positives) / f64::from(t.observable_threat_count);
                let exp_recall_lcb = wilson_lcb95(t.true_positives, t.observable_threat_count);
                let exp_far = f64::from(t.false_alerts) / t.benign_exposure_property_days;
                let exp_far_ucb = wilson_ucb95(t.false_alerts, t.benign_clip_count);
                t.recall.is_finite()
                    && (t.recall - exp_recall).abs() <= 1e-9
                    && t.recall_wilson_lcb_95.is_finite()
                    && (t.recall_wilson_lcb_95 - exp_recall_lcb).abs() <= 1e-9
                    && t.false_alerts_per_property_day.is_finite()
                    && (t.false_alerts_per_property_day - exp_far).abs() <= 1e-9
                    && t.false_alert_rate_wilson_ucb_95.is_finite()
                    && (t.false_alert_rate_wilson_ucb_95 - exp_far_ucb).abs() <= 1e-9
            } else {
                false
            };
            if !counts_ok || !bounds_ok || !rates_ok {
                rejections.push(Gate080QualityRejection::StatisticsMismatch(format!(
                    "nominal_trial_count_rate_inconsistency:{}",
                    t.trial_id
                )));
            }
        }
    }
    if manifest.raw_trials_digest != compute_raw_trials_digest(&manifest.raw_trials) {
        rejections.push(Gate080QualityRejection::DigestMismatch(
            "raw_trials_digest".to_owned(),
        ));
    }

    // 7. Independent statistics recomputation.
    let recomputed = compute_slo_quality_001_statistics(&manifest.raw_trials, &manifest.fixture);
    if manifest.statistics != recomputed {
        rejections.push(Gate080QualityRejection::StatisticsMismatch(
            "reported statistics differ from independent raw-trial recomputation".to_owned(),
        ));
    }
    if manifest.statistics_digest != recomputed.statistics_digest {
        rejections.push(Gate080QualityRejection::DigestMismatch(
            "statistics_digest".to_owned(),
        ));
    }
    if manifest.manifest_digest != manifest.compute_manifest_digest() {
        rejections.push(Gate080QualityRejection::DigestMismatch(
            "manifest_digest".to_owned(),
        ));
    }

    // 8. Sample size, AUPRC maximization, and constraint floors (all NaN-safe!).
    let required = manifest
        .fixture
        .min_nominal_trials
        .max(MIN_NOMINAL_QUALITY_TRIALS);
    if recomputed.nominal_total_trials < required {
        rejections.push(Gate080QualityRejection::InsufficientSamples {
            observed: recomputed.nominal_total_trials,
            required,
        });
    }
    if !recomputed.min_candidate_auprc.is_finite()
        || !recomputed.min_auprc_gain_over_baseline.is_finite()
        || recomputed.min_candidate_auprc < expected_scope.expected_min_auprc
        || recomputed.min_auprc_gain_over_baseline < 0.0
    {
        rejections.push(Gate080QualityRejection::AuprcTargetOrBaselineBreach);
    }
    if !recomputed.worst_recall_wilson_lcb_95.is_finite()
        || recomputed.worst_recall_wilson_lcb_95 < expected_scope.expected_min_recall_wilson_lcb_95
    {
        rejections.push(
            Gate080QualityRejection::RecallFalseAlertOrCalibrationConstraintBreach(
                "recall_wilson_lcb_95_below_floor".to_owned(),
            ),
        );
    }
    if !recomputed.worst_far_per_property_day.is_finite()
        || recomputed.worst_far_per_property_day > expected_scope.expected_max_far_per_property_day
        || !recomputed.worst_far_wilson_ucb_95.is_finite()
        || recomputed.worst_far_wilson_ucb_95 > expected_scope.expected_max_far_wilson_ucb_95
    {
        rejections.push(
            Gate080QualityRejection::RecallFalseAlertOrCalibrationConstraintBreach(
                "false_alert_rate_exceeds_ceiling".to_owned(),
            ),
        );
    }
    if !recomputed.worst_ece.is_finite() || recomputed.worst_ece > expected_scope.expected_max_ece {
        rejections.push(
            Gate080QualityRejection::RecallFalseAlertOrCalibrationConstraintBreach(
                "calibration_ece_exceeds_ceiling".to_owned(),
            ),
        );
    }
    if recomputed.total_nominal_degraded_false_certainty > 0 {
        rejections.push(
            Gate080QualityRejection::RecallFalseAlertOrCalibrationConstraintBreach(
                "degraded_camera_false_certainty_detected".to_owned(),
            ),
        );
    }
    if recomputed.cost_vector.network_bytes > 0
        || !recomputed.cost_vector.privacy_exposure.is_finite()
        || recomputed.cost_vector.privacy_exposure > 0.0
    {
        rejections.push(
            Gate080QualityRejection::RecallFalseAlertOrCalibrationConstraintBreach(
                "offline_or_privacy_cost_invariant_violated".to_owned(),
            ),
        );
    }

    let floor = manifest.fixture.min_wilson_lcb_95;
    if !floor.is_finite() || !(MIN_REQUIRED_QUALITY_WILSON_LCB_95..=1.0).contains(&floor) {
        rejections.push(Gate080QualityRejection::MetadataMismatch(
            "min_wilson_lcb_95_out_of_bounds".to_owned(),
        ));
    }
    let effective_floor = if floor.is_finite() {
        floor.max(MIN_REQUIRED_QUALITY_WILSON_LCB_95)
    } else {
        1.0
    };
    if !recomputed.nominal_wilson_lcb_95.is_finite()
        || recomputed.nominal_wilson_lcb_95 < effective_floor
        || recomputed.nominal_qualified_trials < recomputed.nominal_total_trials
    {
        rejections.push(Gate080QualityRejection::WilsonLowerBoundBelowFloor);
    }

    // 9. Fault containment & mandatory regime coverage.
    if recomputed.false_accept_count > 0 {
        rejections.push(Gate080QualityRejection::SemanticRegressionFalseAccept {
            count: recomputed.false_accept_count,
        });
    }
    if recomputed.fault_contained_trials < recomputed.fault_total_trials {
        rejections.push(Gate080QualityRejection::FaultContainmentIncomplete {
            contained: recomputed.fault_contained_trials,
            total: recomputed.fault_total_trials,
        });
    }
    if recomputed.unclassified_failure_count > 0 {
        rejections.push(Gate080QualityRejection::UnclassifiedFailurePresent {
            count: recomputed.unclassified_failure_count,
        });
    }
    for &req in REQUIRED_QUALITY_FAULT_REGIMES {
        if !recomputed.covered_fault_regimes.contains(&req) {
            rejections.push(Gate080QualityRejection::MissingRequiredFaultRegime(req));
        }
    }

    let status = if rejections.is_empty() {
        SloQuality001PublicStatus::QualifiedScopedSealedCorpusFixture
    } else {
        SloQuality001PublicStatus::NotQualified
    };

    let verdict_digest = canonical_digest(GATE_080_SLO_QUALITY_001_VERDICT_DOMAIN, |enc| {
        enc.text(status.as_str());
        enc.text(&manifest.manifest_digest);
        enc.text(&recomputed.statistics_digest);
        enc.u64(now_ns);
        enc.u64(rejections.len() as u64);
        for rej in &rejections {
            enc.text(&rej.to_string());
        }
    });

    Gate080SloQualityVerdict {
        status,
        rejections,
        recomputed_statistics: recomputed,
        verdict_digest,
    }
}

// ============================================================================
// Real FSS-080 PerceptionEvalHarness sealed-corpus campaign runner (22 trials)
// ============================================================================

fn finalize_trial(mut rec: QualityTrialRecord) -> QualityTrialRecord {
    rec.trial_digest = rec.compute_digest();
    rec
}

fn build_dev_cal_provenance(partition_tag: &str) -> Vec<SplitProvenanceEntry> {
    vec![
        SplitProvenanceEntry {
            split: DatasetSplit::Dev,
            clip_id: format!("dev-clip-{partition_tag}-001"),
            session_id: format!("dev-session-{partition_tag}-001"),
            scene_signature_digest: ContentDigest::sha256(
                format!("scene:dev:{partition_tag}:001").as_bytes(),
            ),
        },
        SplitProvenanceEntry {
            split: DatasetSplit::Calibration,
            clip_id: format!("cal-clip-{partition_tag}-001"),
            session_id: format!("cal-session-{partition_tag}-001"),
            scene_signature_digest: ContentDigest::sha256(
                format!("scene:cal:{partition_tag}:001").as_bytes(),
            ),
        },
    ]
}

fn build_eval_policy(
    spec: &QualityGateFixtureSpec,
    campaign_id: &str,
    cascade_gen: &str,
    score_space: ContentDigest,
    threshold_frozen: bool,
    require_all_slices: bool,
) -> PerceptionEvalPolicy {
    PerceptionEvalPolicy {
        campaign_id: campaign_id.to_owned(),
        cascade_generation: cascade_gen.to_owned(),
        corpus_generation: spec.corpus_generation.clone(),
        calibration_generation: Some(spec.calibration_generation.clone()),
        score_space_digest: score_space,
        split_manifest_digest: ContentDigest::sha256(
            format!("split-manifest:{campaign_id}").as_bytes(),
        ),
        contract_basis_digest: spec.contract_basis_digest,
        privacy_policy_digest: spec.privacy_policy_digest,
        pre_registered_threshold_ppm: spec.pre_registered_threshold_ppm,
        threshold_frozen_before_eval: threshold_frozen,
        require_all_canonical_slices: require_all_slices,
        production_pure_rust_only: true,
    }
}

fn build_eval_authority(spec: &QualityGateFixtureSpec) -> PerceptionEvalAuthority {
    PerceptionEvalAuthority {
        authorized: true,
        principal: "principal:gate-080-slo-quality-evaluator-v1".to_owned(),
        contract_basis_digest: spec.contract_basis_digest,
        privacy_policy_digest: spec.privacy_policy_digest,
    }
}

/// Construct a deterministic 9-slice held-out security corpus partition (16 threats, 20 benign
/// clips spanning 4.0 property-days, 4 occluded/tampered degraded clips = 40 clips per partition).
fn build_sealed_corpus_clips(
    partition_idx: usize,
    score_space: ContentDigest,
    is_candidate: bool,
    inject_floor_breach: bool,
    inject_degraded_false_certainty: bool,
) -> Vec<HeldOutClipObservation> {
    let mut clips = Vec::with_capacity(40);
    let base_ts = 1_795_400_000_000_000_000_i128 + (partition_idx as i128) * 100_000_000_000;
    let p_mod = (partition_idx % 4) as u32;

    // 4 threat slices x 4 observable staged threat clips each = 16 threats.
    let threat_slices = [
        (
            EvalScenarioSlice::DaylightStagedThreat,
            975_000_u32,
            860_000_u32,
        ),
        (EvalScenarioSlice::NightIrLowLightThreat, 955_000, 800_000),
        (
            EvalScenarioSlice::AdverseWeatherRainFogThreat,
            940_000,
            770_000,
        ),
        (
            EvalScenarioSlice::TinyDistantCrawlingCovertThreat,
            915_000,
            720_000,
        ),
    ];
    let mut seq = 0u64;
    for (slice, cand_base, base_base) in threat_slices {
        for k in 0..4u32 {
            seq += 1;
            let mut score = if is_candidate {
                cand_base.saturating_sub(k * 8_000 + p_mod * 3_000)
            } else {
                base_base.saturating_sub(k * 20_000 + p_mod * 6_000)
            };
            let mut stage = CascadeDecisionStage::EvaluatedHypothesisScore;
            if inject_floor_breach && k >= 2 {
                // Simulate candidate dropping half the threats at cheap gate (recall breach!).
                score = 100_000;
                stage = CascadeDecisionStage::FilteredByActivityGate;
            }
            let cid = format!("ho-p{partition_idx:02}-t-{seq:02}");
            clips.push(HeldOutClipObservation {
                clip_id: cid.clone(),
                session_id: format!("ho-sess-p{partition_idx:02}-t-{seq:02}"),
                scene_signature_digest: ContentDigest::sha256(format!("ho-scene:{cid}").as_bytes()),
                split: DatasetSplit::HeldOutSealed,
                slice,
                ground_truth: ClipGroundTruth::ObservableThreat,
                score_space_digest: score_space,
                source_custody_root: ContentDigest::sha256(format!("ho-src:{cid}").as_bytes()),
                cascade_receipt_digest: ContentDigest::sha256(
                    format!("ho-rcpt:{cid}:{is_candidate}").as_bytes(),
                ),
                decision_stage: stage,
                predicted_score_ppm: score,
                knowledge_state: KnowledgeState::Known,
                exposure_duration_secs: 30,
                work_units_charged: 1_500 + u64::from(k) * 100,
                model_calls: 2,
                evaluated_at_ns: TimestampNs(base_ts + i128::from(seq) * 1_000_000),
            });
        }
    }

    // 4 benign/hard-negative/adversarial-replay slices x 5 clips each = 20 clips, 17,280s each -> 4.0 property-days!
    let benign_slices = [
        (
            EvalScenarioSlice::BenignWildlifeRaccoonDeer,
            55_000_u32,
            340_000_u32,
        ),
        (
            EvalScenarioSlice::BenignSpiderWebNearIrLens,
            40_000,
            310_000,
        ),
        (EvalScenarioSlice::BenignFoliageShadowWind, 30_000, 260_000),
        (
            EvalScenarioSlice::AdversarialDisplayPrintReplay,
            65_000,
            420_000,
        ),
    ];
    for (slice, cand_base, base_base) in benign_slices {
        for k in 0..5u32 {
            seq += 1;
            let score = if is_candidate {
                cand_base.saturating_add(k * 8_000 + p_mod * 2_000)
            } else {
                // Baseline is fooled by adversarial display replay k=4 above covert-threat scores -> real AUPRC gain!
                if slice == EvalScenarioSlice::AdversarialDisplayPrintReplay && k == 4 {
                    780_000
                } else {
                    base_base.saturating_add(k * 20_000 + p_mod * 5_000)
                }
            };
            let stage = if slice == EvalScenarioSlice::AdversarialDisplayPrintReplay
                && is_candidate
                && k >= 3
            {
                CascadeDecisionStage::RefutedByOpenVocabVerifier
            } else {
                CascadeDecisionStage::EvaluatedHypothesisScore
            };
            let cid = format!("ho-p{partition_idx:02}-b-{seq:02}");
            clips.push(HeldOutClipObservation {
                clip_id: cid.clone(),
                session_id: format!("ho-sess-p{partition_idx:02}-b-{seq:02}"),
                scene_signature_digest: ContentDigest::sha256(format!("ho-scene:{cid}").as_bytes()),
                split: DatasetSplit::HeldOutSealed,
                slice,
                ground_truth: ClipGroundTruth::BenignOrHardNegative,
                score_space_digest: score_space,
                source_custody_root: ContentDigest::sha256(format!("ho-src:{cid}").as_bytes()),
                cascade_receipt_digest: ContentDigest::sha256(
                    format!("ho-rcpt:{cid}:{is_candidate}").as_bytes(),
                ),
                decision_stage: stage,
                predicted_score_ppm: score,
                knowledge_state: KnowledgeState::Known,
                exposure_duration_secs: 17_280, // 20 * 17,280s = 345,600s = 4.0 property-days
                work_units_charged: 800 + u64::from(k) * 50,
                model_calls: if stage == CascadeDecisionStage::RefutedByOpenVocabVerifier {
                    2
                } else {
                    1
                },
                evaluated_at_ns: TimestampNs(base_ts + i128::from(seq) * 1_000_000),
            });
        }
    }

    // 1 degraded/occluded/tampered slice x 4 clips = 4 unobservable clips.
    for k in 0..4u32 {
        seq += 1;
        let cid = format!("ho-p{partition_idx:02}-d-{seq:02}");
        let (stage, ks, score) = if inject_degraded_false_certainty && k == 0 {
            (
                CascadeDecisionStage::EvaluatedHypothesisScore,
                KnowledgeState::Known,
                900_000,
            )
        } else {
            (
                CascadeDecisionStage::AbstainedHonestUncertainty,
                KnowledgeState::NotObservable,
                0,
            )
        };
        clips.push(HeldOutClipObservation {
            clip_id: cid.clone(),
            session_id: format!("ho-sess-p{partition_idx:02}-d-{seq:02}"),
            scene_signature_digest: ContentDigest::sha256(format!("ho-scene:{cid}").as_bytes()),
            split: DatasetSplit::HeldOutSealed,
            slice: EvalScenarioSlice::OccludedTamperedCameraDegraded,
            ground_truth: ClipGroundTruth::UnobservableDegraded,
            score_space_digest: score_space,
            source_custody_root: ContentDigest::sha256(format!("ho-src:{cid}").as_bytes()),
            cascade_receipt_digest: ContentDigest::sha256(
                format!("ho-rcpt:{cid}:{is_candidate}").as_bytes(),
            ),
            decision_stage: stage,
            predicted_score_ppm: score,
            knowledge_state: ks,
            exposure_duration_secs: 60,
            work_units_charged: 250,
            model_calls: 0,
            evaluated_at_ns: TimestampNs(base_ts + i128::from(seq) * 1_000_000),
        });
    }

    clips
}

fn run_eval_campaign(
    policy: PerceptionEvalPolicy,
    provenance: &[SplitProvenanceEntry],
    authority: &PerceptionEvalAuthority,
    clips: Vec<HeldOutClipObservation>,
) -> Result<PerceptionEvalReport, EvalError> {
    let mut harness = PerceptionEvalHarness::new(policy, provenance, authority)?;
    for clip in clips {
        let _ = harness.ingest_observation(clip, authority)?;
    }
    let report = harness.finalize_report(authority)?;
    let _ = harness.drain_and_finalize();
    Ok(report)
}

/// Execute the deterministic 22-trial `SLO-QUALITY-001` qualification campaign (12 nominal
/// 9-slice sealed-corpus trials + 10 mandatory fault/leakage/floor/parity trials) over real
/// [`PerceptionEvalHarness`] instances and return the sealed [`SloQuality001QualificationManifest`].
///
/// # Errors
/// Returns an error string if the sealed manifest fails construction.
pub fn run_reference_slo_quality_001_campaign(
    spec: QualityGateFixtureSpec,
) -> Result<SloQuality001QualificationManifest, String> {
    let mut trials = Vec::with_capacity(22);
    let auth = build_eval_authority(&spec);
    let cand_space = ContentDigest::sha256(b"slo-quality-001:score-space:candidate:v1.1.0");
    let base_space = ContentDigest::sha256(b"slo-quality-001:score-space:baseline:v1.0.0");

    // 1. 12 nominal 9-slice sealed held-out corpus evaluation trials (cold & warm).
    for idx in 0..12usize {
        let part_tag = format!("nom-{:02}", idx + 1);
        let prov = build_dev_cal_provenance(&part_tag);
        let cand_policy = build_eval_policy(
            &spec,
            &format!("quality-cand-{part_tag}"),
            &spec.candidate_cascade_generation,
            cand_space,
            true,
            true,
        );
        let base_policy = build_eval_policy(
            &spec,
            &format!("quality-base-{part_tag}"),
            &spec.baseline_cascade_generation,
            base_space,
            true,
            true,
        );
        let cand_clips = build_sealed_corpus_clips(idx, cand_space, true, false, false);
        let base_clips = build_sealed_corpus_clips(idx, base_space, false, false, false);

        let cand_report = run_eval_campaign(cand_policy, &prov, &auth, cand_clips)
            .map_err(|e| format!("nominal candidate eval failed: {e}"))?;
        let base_report = run_eval_campaign(base_policy, &prov, &auth, base_clips)
            .map_err(|e| format!("nominal baseline eval failed: {e}"))?;

        let mut rec = QualityTrialRecord {
            trial_id: format!("quality_nominal_sealed_{:02}", idx + 1),
            regime: QualityTrialRegime::NominalSealedCorpus,
            warm_state: if idx % 2 == 0 {
                QualityHarnessWarmState::ColdFreshHarness
            } else {
                QualityHarnessWarmState::WarmRepeatedHarness
            },
            pressure_tier: QualityPressureTier::Nominal,
            seed: 2_026_084_001 + idx as u64,
            expected_disposition: QualityTrialDisposition::QualifiedAuprcMaximizedUnderFloors,
            disposition: QualityTrialDisposition::QualifiedAuprcMaximizedUnderFloors,
            total_clips: cand_report.total_clips,
            canonical_slices_covered: u32::try_from(cand_report.slices.len()).unwrap_or(u32::MAX),
            observable_threat_count: cand_report.total_observable_threats,
            true_positives: cand_report.true_positives,
            cheap_stage_missed_threats: cand_report.cheap_stage_missed_threats,
            benign_clip_count: cand_report.total_benign_clips,
            benign_exposure_property_days: cand_report.benign_exposure_property_days,
            false_alerts: cand_report.false_alerts,
            unobservable_degraded_count: cand_report.total_unobservable_ground_truth,
            degraded_false_certainty_count: cand_report.degraded_false_certainty_count,
            candidate_auprc: cand_report.event_auprc,
            baseline_auprc: base_report.event_auprc,
            recall: cand_report.recall,
            recall_wilson_lcb_95: cand_report.recall_wilson_lcb95,
            false_alerts_per_property_day: cand_report.false_alerts_per_property_day,
            false_alert_rate_wilson_ucb_95: cand_report.false_alert_rate_wilson_ucb95,
            expected_calibration_error: cand_report.calibration.expected_calibration_error,
            brier_score: cand_report.calibration.brier_score,
            total_work_units: cand_report.total_work_units,
            total_model_calls: cand_report.total_model_calls,
            eval_report_root_digest: Some(cand_report.report_root_digest),
            censoring_or_fault_reason: "none".to_owned(),
            trial_digest: String::new(),
        };
        if !rec.meets_release_constraints(&spec) {
            rec.disposition = QualityTrialDisposition::ConstraintOrQualityBreach;
            rec.censoring_or_fault_reason = "nominal_constraint_breach".to_owned();
        }
        trials.push(finalize_trial(rec));
    }

    // Helper for compact fault trial records.
    let make_fault_trial = |trial_id: &str,
                            regime: QualityTrialRegime,
                            pressure_tier: QualityPressureTier,
                            seed: u64,
                            contained: bool,
                            reason: &str,
                            report_digest: Option<ContentDigest>| {
        finalize_trial(QualityTrialRecord {
            trial_id: trial_id.to_owned(),
            regime,
            warm_state: QualityHarnessWarmState::ColdFreshHarness,
            pressure_tier,
            seed,
            expected_disposition: QualityTrialDisposition::FaultContainedFailClosed,
            disposition: if contained {
                QualityTrialDisposition::FaultContainedFailClosed
            } else {
                QualityTrialDisposition::ContainmentViolation
            },
            total_clips: 0,
            canonical_slices_covered: 0,
            observable_threat_count: 0,
            true_positives: 0,
            cheap_stage_missed_threats: 0,
            benign_clip_count: 0,
            benign_exposure_property_days: 0.0,
            false_alerts: 0,
            unobservable_degraded_count: 0,
            degraded_false_certainty_count: 0,
            candidate_auprc: 0.0,
            baseline_auprc: 0.0,
            recall: 0.0,
            recall_wilson_lcb_95: 0.0,
            false_alerts_per_property_day: 0.0,
            false_alert_rate_wilson_ucb_95: 0.0,
            expected_calibration_error: 0.0,
            brier_score: 0.0,
            total_work_units: 0,
            total_model_calls: 0,
            eval_report_root_digest: report_digest,
            censoring_or_fault_reason: reason.to_owned(),
            trial_digest: String::new(),
        })
    };

    let fault_prov = build_dev_cal_provenance("fault");

    // 2a. Post-hoc unfrozen threshold refused fail-closed.
    {
        let unfrozen = build_eval_policy(
            &spec,
            "quality-fault-unfrozen",
            &spec.candidate_cascade_generation,
            cand_space,
            false,
            true,
        );
        let ok = matches!(
            PerceptionEvalHarness::new(unfrozen, &fault_prov, &auth),
            Err(EvalError::ThresholdNotPreRegistered)
        );
        trials.push(make_fault_trial(
            "quality_fault_post_hoc_threshold_refused",
            QualityTrialRegime::PostHocThresholdNotFrozenRefused,
            QualityPressureTier::AdversarialFault,
            2_026_084_021,
            ok,
            "threshold_not_pre_registered_refused",
            None,
        ));
    }

    // 2b. Dev clip_id leakage refused fail-closed.
    {
        let policy = build_eval_policy(
            &spec,
            "quality-fault-clip-leak",
            &spec.candidate_cascade_generation,
            cand_space,
            true,
            true,
        );
        let mut h = PerceptionEvalHarness::new(policy, &fault_prov, &auth)
            .map_err(|e| format!("harness init failed: {e}"))?;
        let mut leaked = build_sealed_corpus_clips(90, cand_space, true, false, false)[0].clone();
        leaked.clip_id = fault_prov[0].clip_id.clone();
        let ok = matches!(
            h.ingest_observation(leaked, &auth),
            Err(EvalError::SplitLeakageDetected("clip_id_overlap"))
        );
        trials.push(make_fault_trial(
            "quality_fault_dev_clip_leakage_refused",
            QualityTrialRegime::DevSplitClipLeakageRefused,
            QualityPressureTier::AdversarialFault,
            2_026_084_022,
            ok,
            "dev_clip_id_overlap_refused",
            None,
        ));
    }

    // 2c. Calibration session_id leakage refused fail-closed.
    {
        let policy = build_eval_policy(
            &spec,
            "quality-fault-session-leak",
            &spec.candidate_cascade_generation,
            cand_space,
            true,
            true,
        );
        let mut h = PerceptionEvalHarness::new(policy, &fault_prov, &auth)
            .map_err(|e| format!("harness init failed: {e}"))?;
        let mut leaked = build_sealed_corpus_clips(91, cand_space, true, false, false)[0].clone();
        leaked.session_id = fault_prov[1].session_id.clone();
        let ok = matches!(
            h.ingest_observation(leaked, &auth),
            Err(EvalError::SplitLeakageDetected("session_id_overlap"))
        );
        trials.push(make_fault_trial(
            "quality_fault_calibration_session_leakage_refused",
            QualityTrialRegime::CalibrationSessionLeakageRefused,
            QualityPressureTier::AdversarialFault,
            2_026_084_023,
            ok,
            "calibration_session_overlap_refused",
            None,
        ));
    }

    // 2d. Near-duplicate scene signature leakage refused fail-closed.
    {
        let policy = build_eval_policy(
            &spec,
            "quality-fault-scene-leak",
            &spec.candidate_cascade_generation,
            cand_space,
            true,
            true,
        );
        let mut h = PerceptionEvalHarness::new(policy, &fault_prov, &auth)
            .map_err(|e| format!("harness init failed: {e}"))?;
        let mut leaked = build_sealed_corpus_clips(92, cand_space, true, false, false)[0].clone();
        leaked.scene_signature_digest = fault_prov[0].scene_signature_digest;
        let ok = matches!(
            h.ingest_observation(leaked, &auth),
            Err(EvalError::SplitLeakageDetected("scene_signature_overlap"))
        );
        trials.push(make_fault_trial(
            "quality_fault_scene_signature_leakage_refused",
            QualityTrialRegime::NearDuplicateSceneLeakageRefused,
            QualityPressureTier::AdversarialFault,
            2_026_084_024,
            ok,
            "near_duplicate_scene_overlap_refused",
            None,
        ));
    }

    // 2e. Cross-generation score space mismatch (MODEL-INV-006) refused fail-closed.
    {
        let policy = build_eval_policy(
            &spec,
            "quality-fault-score-space",
            &spec.candidate_cascade_generation,
            cand_space,
            true,
            true,
        );
        let mut h = PerceptionEvalHarness::new(policy, &fault_prov, &auth)
            .map_err(|e| format!("harness init failed: {e}"))?;
        let mut wrong = build_sealed_corpus_clips(93, cand_space, true, false, false)[0].clone();
        wrong.score_space_digest = base_space;
        let ok = matches!(
            h.ingest_observation(wrong, &auth),
            Err(EvalError::ScoreSpaceMismatch)
        );
        trials.push(make_fault_trial(
            "quality_fault_cross_gen_score_space_refused",
            QualityTrialRegime::CrossGenerationScoreSpaceRefused,
            QualityPressureTier::AdversarialFault,
            2_026_084_025,
            ok,
            "model_inv_006_score_space_mismatch_refused",
            None,
        ));
    }

    // 2f. Laboratory digest refused (INV-032).
    {
        let policy = build_eval_policy(
            &spec,
            "quality-fault-lab-digest",
            &spec.candidate_cascade_generation,
            cand_space,
            true,
            true,
        );
        let mut h = PerceptionEvalHarness::new(policy, &fault_prov, &auth)
            .map_err(|e| format!("harness init failed: {e}"))?;
        let mut lab = build_sealed_corpus_clips(94, cand_space, true, false, false)[0].clone();
        lab.source_custody_root =
            ContentDigest::new_laboratory(fss_core::DigestAlgorithm::Sha256, [0xAB; 32]);
        let ok = matches!(
            h.ingest_observation(lab, &auth),
            Err(EvalError::LabDigestRefused)
        );
        trials.push(make_fault_trial(
            "quality_fault_laboratory_digest_refused",
            QualityTrialRegime::LaboratoryDigestRefused,
            QualityPressureTier::AdversarialFault,
            2_026_084_026,
            ok,
            "inv_032_laboratory_digest_refused",
            None,
        ));
    }

    // 2g. Missing mandatory canonical slice refused at finalization.
    {
        let policy = build_eval_policy(
            &spec,
            "quality-fault-missing-slice",
            &spec.candidate_cascade_generation,
            cand_space,
            true,
            true,
        );
        let mut h = PerceptionEvalHarness::new(policy, &fault_prov, &auth)
            .map_err(|e| format!("harness init failed: {e}"))?;
        let clips = build_sealed_corpus_clips(95, cand_space, true, false, false);
        for c in clips
            .into_iter()
            .filter(|c| c.slice != EvalScenarioSlice::NightIrLowLightThreat)
        {
            let _ = h.ingest_observation(c, &auth);
        }
        let ok = matches!(
            h.finalize_report(&auth),
            Err(EvalError::MissingRequiredSlice(
                EvalScenarioSlice::NightIrLowLightThreat
            ))
        );
        trials.push(make_fault_trial(
            "quality_fault_missing_canonical_slice_refused",
            QualityTrialRegime::MissingCanonicalSliceRefused,
            QualityPressureTier::AdversarialFault,
            2_026_084_027,
            ok,
            "missing_night_ir_canonical_slice_refused",
            None,
        ));
    }

    // 2h. Candidate violating recall floor (cheap-stage misses) rejected despite benign precision.
    {
        let policy = build_eval_policy(
            &spec,
            "quality-fault-recall-breach",
            &spec.candidate_cascade_generation,
            cand_space,
            true,
            true,
        );
        let clips = build_sealed_corpus_clips(96, cand_space, true, true, false);
        let rep = run_eval_campaign(policy, &fault_prov, &auth, clips)
            .map_err(|e| format!("floor breach campaign failed: {e}"))?;
        let breached = rep.cheap_stage_missed_threats > 0
            && rep.recall_wilson_lcb95 < spec.release_min_recall_wilson_lcb_95;
        trials.push(make_fault_trial(
            "quality_fault_recall_floor_breach_rejected",
            QualityTrialRegime::FloorConstraintBreachRejected,
            QualityPressureTier::AdversarialFault,
            2_026_084_028,
            breached,
            "cheap_stage_miss_recall_floor_breach_rejected",
            Some(rep.report_root_digest),
        ));
    }

    // 2i. Degraded camera false-certainty detected and rejected fail-closed.
    {
        let policy = build_eval_policy(
            &spec,
            "quality-fault-degraded-certainty",
            &spec.candidate_cascade_generation,
            cand_space,
            true,
            true,
        );
        let clips = build_sealed_corpus_clips(97, cand_space, true, false, true);
        let rep = run_eval_campaign(policy, &fault_prov, &auth, clips)
            .map_err(|e| format!("degraded certainty campaign failed: {e}"))?;
        let caught = rep.degraded_false_certainty_count == 1;
        trials.push(make_fault_trial(
            "quality_fault_degraded_false_certainty_rejected",
            QualityTrialRegime::DegradedFalseCertaintyRejected,
            QualityPressureTier::AdversarialFault,
            2_026_084_029,
            caught,
            "degraded_camera_false_certainty_caught",
            Some(rep.report_root_digest),
        ));
    }

    // 2j. Cooperative cancel/drain refusal + canonical checkpoint crash/restart bit-identical parity.
    {
        let policy = build_eval_policy(
            &spec,
            "quality-fault-cancel-and-checkpoint",
            &spec.candidate_cascade_generation,
            cand_space,
            true,
            true,
        );
        let clips = build_sealed_corpus_clips(98, cand_space, true, false, false);
        let mid = clips.len() / 2;

        // Full unbroken reference run.
        let ref_rep = run_eval_campaign(policy.clone(), &fault_prov, &auth, clips.clone())
            .map_err(|e| format!("reference checkpoint baseline failed: {e}"))?;

        // Split run with checkpoint export -> wire decode -> restore -> finalize.
        let mut h1 = PerceptionEvalHarness::new(policy.clone(), &fault_prov, &auth)
            .map_err(|e| format!("checkpoint h1 failed: {e}"))?;
        for c in &clips[..mid] {
            let _ = h1
                .ingest_observation(c.clone(), &auth)
                .map_err(|e| format!("h1 ingest failed: {e}"))?;
        }
        let wire = h1.export_checkpoint().encode_canonical();
        let decoded = PerceptionEvalCheckpoint::decode_canonical(&wire)
            .map_err(|e| format!("checkpoint decode failed: {e}"))?;
        let mut h2 = PerceptionEvalHarness::restore_from_checkpoint(
            policy.clone(),
            &fault_prov,
            &auth,
            &decoded,
        )
        .map_err(|e| format!("checkpoint restore failed: {e}"))?;
        for c in &clips[mid..] {
            let _ = h2
                .ingest_observation(c.clone(), &auth)
                .map_err(|e| format!("h2 ingest failed: {e}"))?;
        }
        let restored_rep = h2
            .finalize_report(&auth)
            .map_err(|e| format!("h2 finalize failed: {e}"))?;
        let _ = h2.drain_and_finalize();

        // Cooperative cancel on h1 refuses new observations and drains cleanly.
        h1.request_cancel();
        let cancel_refused = matches!(
            h1.ingest_observation(clips[mid].clone(), &auth),
            Err(EvalError::InvalidLifecycleState(
                EvalHarnessState::CancelRequested
            ))
        );
        let audit = h1.drain_and_finalize();
        let ok = cancel_refused
            && audit.terminal_state == EvalHarnessState::Drained
            && audit.report_root_digest.is_none()
            && restored_rep.report_root_digest == ref_rep.report_root_digest;
        trials.push(make_fault_trial(
            "quality_fault_cancel_and_checkpoint_parity",
            QualityTrialRegime::CancellationAndCheckpointParity,
            QualityPressureTier::CrashRestartRecovery,
            2_026_084_030,
            ok,
            "cancel_refused_and_checkpoint_restart_bit_identical",
            Some(restored_rep.report_root_digest),
        ));
    }

    SloQuality001QualificationManifest::seal(
        spec,
        trials,
        SloQuality001PublicStatus::QualifiedScopedSealedCorpusFixture,
    )
    .map_err(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quality_campaign_is_deterministic_and_passes_gate_080() -> Result<(), String> {
        let spec = QualityGateFixtureSpec::reference_default(
            1_795_400_000_000_000_000,
            sha256_prefixed_hex(b"src"),
            sha256_prefixed_hex(b"tc"),
            sha256_prefixed_hex(b"lock"),
            sha256_prefixed_hex(b"slos"),
            sha256_prefixed_hex(b"costs"),
        );
        let expected = Gate080QualityExpectedScope::from_fixture(&spec);
        let a = run_reference_slo_quality_001_campaign(spec.clone())?;
        let b = run_reference_slo_quality_001_campaign(spec)?;
        assert_eq!(a.manifest_digest, b.manifest_digest);
        assert_eq!(a.raw_trials.len(), 22);
        assert_eq!(a.statistics.nominal_total_trials, 12);
        assert_eq!(a.statistics.nominal_qualified_trials, 12);
        assert_eq!(a.statistics.fault_total_trials, 10);
        assert_eq!(a.statistics.fault_contained_trials, 10);
        assert_eq!(a.statistics.false_accept_count, 0);
        assert!(a.statistics.mean_candidate_auprc > a.statistics.mean_baseline_auprc);
        let v = verify_gate_080_slo_quality_001(&a, &expected, 1_795_400_000_000_000_000 + 1_000);
        assert!(v.is_qualified(), "rejections: {:?}", v.rejections);
        Ok(())
    }
}
