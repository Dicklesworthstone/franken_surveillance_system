#![forbid(unsafe_code)]
//! Deterministic pure-Rust held-out perception evaluation harness (`FSS-080` / `fss-x4a.15.5`, `WP-090`).
//!
//! Evaluates the complete `WP-090` perception cascade (`FSS-076` detector/segmenter, `FSS-077`
//! tracker, `FSS-078` activity/sentinel gate, `OPENSET-NOVELTY-001` novelty routing, and `FSS-079`
//! open-vocabulary verification) over sealed held-out security and benign-exposure slices under
//! strict statistical, split-hygiene, calibration, and cost-accounting discipline (`INV-002`,
//! `INV-013`, `INV-016`, `INV-028`, `INV-029`, `INV-044`, `INV-045`, `MODEL-INV-006`, `RISK-004`,
//! `RISK-007`, `RISK-008`).
//!
//! # Core guarantees
//!
//! 1. **Zero Dev/Calibration -> Held-Out Leakage:**
//!    Every evaluated clip carries a [`DatasetSplit`], `clip_id`, `property_id`, `session_id`, and
//!    `scene_signature_digest`. Any overlap of `clip_id`, `session_id`, or `scene_signature_digest`
//!    between `Dev`/`Calibration` and `HeldOutSealed` fails closed (`EvalError::SplitLeakageDetected`).
//! 2. **Pre-Registered Thresholds & Score-Space Pinning (`MODEL-INV-006`):**
//!    Decision thresholds must be frozen before held-out execution (`threshold_frozen_before_eval == true`)
//!    with non-`"latest"` generations and exact `score_space_digest`. Post-hoc threshold tuning on
//!    held-out clips or cross-generation score mixing fails closed.
//! 3. **All 9 Required Security, Hard-Negative, Replay, and Degraded Slices (`RISK-004`, `RISK-007`):**
//!    Requires explicit per-slice accounting across daylight threats, night/IR threats, adverse
//!    weather threats, tiny/distant/crawling covert threats, benign wildlife (raccoon/deer),
//!    spider-web near-IR lens, foliage/shadow/wind, adversarial display/print replay, and
//!    occluded/tampered degraded cameras.
//! 4. **Exact Deterministic Metrics & Honest Abstention Accounting:**
//!    Computes exact stepwise AUPRC, recall with Wilson 95% LCB, false-alert rate per property-day
//!    over explicit benign exposure days with Wilson 95% UCB, 10-bin Expected Calibration Error
//!    (ECE), Brier score, cheap-stage cascade miss rate (`RISK-007`), and `COST-ANALYZE-001` work
//!    accounting (`RISK-008`). `NotObservable`/abstained clips are never silently discarded.
//! 5. **Strict Non-Authority & Anti-Overclaim Locks:**
//!    Every report and audit locks `grants_effect_authority == false`,
//!    `authorizes_deployment_promotion == false`, `certifies_untested_world_generalization == false`,
//!    `may_claim_source_evidence == false`, and `production_pure_rust_only == true`.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use fss_core::{
    CanonicalDecoder, CanonicalEncoder, Completeness, ContentDigest, KnowledgeState,
    ProvenanceClass, TimestampNs,
};

use crate::detector_segmenter::SCORE_PPM_SCALE;

/// Two-sided 95% normal quantile (`z_0.975`) for Wilson lower confidence bounds.
pub const WILSON_Z_95: f64 = 1.959_963_984_540_054;

/// Deterministic Wilson 95% lower confidence bound on binomial proportion `successes / total`.
#[must_use]
pub fn wilson_lcb95(successes: u32, total: u32) -> f64 {
    if total == 0 || successes > total {
        return 0.0;
    }
    let n = f64::from(total);
    let p = f64::from(successes) / n;
    let z = WILSON_Z_95;
    let z2 = z * z;
    let denom = 1.0 + z2 / n;
    let center = p + z2 / (2.0 * n);
    let radius = z * ((p * (1.0 - p) + z2 / (4.0 * n)) / n).sqrt();
    ((center - radius) / denom).clamp(0.0, 1.0)
}

/// Canonical digest domain for perception held-out evaluation policies (`FSS-080`).
pub const PERCEPTION_EVAL_POLICY_DOMAIN: &str = "fss.perception_eval_policy.v1";

/// Canonical digest domain for sealed perception held-out evaluation reports (`FSS-080`).
pub const PERCEPTION_EVAL_REPORT_DOMAIN: &str = "fss.perception_eval_report.v1";

/// Canonical digest domain for terminal perception evaluation harness drain audits (`FSS-080`).
pub const PERCEPTION_EVAL_AUDIT_DOMAIN: &str = "fss.perception_eval_audit.v1";

/// Immutable integration kernel generation label (`FSS-080`).
pub const PERCEPTION_EVAL_INTEGRATION_GENERATION: &str = "fss-model-ir:perception-eval-ref:v1";

/// Binary checkpoint wire magic (`FSS-080`).
pub const PERCEPTION_EVAL_CHECKPOINT_MAGIC: [u8; 4] = *b"PEVC";

/// Supported checkpoint wire version.
pub const PERCEPTION_EVAL_CHECKPOINT_VERSION: u16 = 1;

/// Maximum UTF-8 bytes allowed for bounded identifiers.
pub const MAX_EVAL_ID_BYTES: usize = 128;

/// Maximum number of clips admitted in one bounded held-out evaluation campaign.
pub const MAX_EVAL_CLIPS: usize = 4096;

/// Number of fixed calibration bins for ECE (`0.0..=1.0`).
pub const CALIBRATION_BIN_COUNT: usize = 10;

/// Standard normal 97.5% quantile (`z_{0.975}`) for Wilson 95% confidence bounds.
pub const EVAL_WILSON_Z_95: f64 = 1.959_963_984_540_054;

fn is_valid_non_latest_id(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() || s.len() > MAX_EVAL_ID_BYTES || s.chars().any(char::is_control) {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    !(lower == "latest" || lower.ends_with(":latest") || lower.ends_with("/latest"))
}

/// Dataset split provenance enforcing zero leakage into sealed held-out evaluation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(u8)]
pub enum DatasetSplit {
    /// Development / training / threshold-exploration split.
    Dev = 1,
    /// Dedicated post-training calibration fitting split.
    Calibration = 2,
    /// Sealed held-out evaluation split (never touched for training or threshold tuning!).
    HeldOutSealed = 3,
}

impl DatasetSplit {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dev => "dev",
            Self::Calibration => "calibration",
            Self::HeldOutSealed => "held_out_sealed",
        }
    }
}

/// All 9 mandatory security, hard-negative, replay, and degraded-observability evaluation slices.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(u8)]
pub enum EvalScenarioSlice {
    /// 1. Daylight staged perimeter/intrusion threat.
    DaylightStagedThreat = 1,
    /// 2. Night / infrared / low-light staged threat (`RISK-004`).
    NightIrLowLightThreat = 2,
    /// 3. Adverse weather (rain/fog/snow) staged threat (`RISK-004`).
    AdverseWeatherRainFogThreat = 3,
    /// 4. Tiny, distant, crawling, or covertly approaching threat (`RISK-007`).
    TinyDistantCrawlingCovertThreat = 4,
    /// 5. Benign wildlife hard negative (raccoon, deer, cat, dog).
    BenignWildlifeRaccoonDeer = 5,
    /// 6. Benign spider-web / insect close to IR illuminator lens.
    BenignSpiderWebNearIrLens = 6,
    /// 7. Benign moving foliage, cast shadows, and wind motion.
    BenignFoliageShadowWind = 7,
    /// 8. Adversarial display/tablet or printed-photo replay attack.
    AdversarialDisplayPrintReplay = 8,
    /// 9. Occluded, dazzled, or tampered degraded camera (must remain `NotObservable`).
    OccludedTamperedCameraDegraded = 9,
}

impl EvalScenarioSlice {
    /// Complete ordered list of all 9 mandatory slices.
    pub const ALL: [Self; 9] = [
        Self::DaylightStagedThreat,
        Self::NightIrLowLightThreat,
        Self::AdverseWeatherRainFogThreat,
        Self::TinyDistantCrawlingCovertThreat,
        Self::BenignWildlifeRaccoonDeer,
        Self::BenignSpiderWebNearIrLens,
        Self::BenignFoliageShadowWind,
        Self::AdversarialDisplayPrintReplay,
        Self::OccludedTamperedCameraDegraded,
    ];

    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DaylightStagedThreat => "daylight_staged_threat",
            Self::NightIrLowLightThreat => "night_ir_low_light_threat",
            Self::AdverseWeatherRainFogThreat => "adverse_weather_rain_fog_threat",
            Self::TinyDistantCrawlingCovertThreat => "tiny_distant_crawling_covert_threat",
            Self::BenignWildlifeRaccoonDeer => "benign_wildlife_raccoon_deer",
            Self::BenignSpiderWebNearIrLens => "benign_spider_web_near_ir_lens",
            Self::BenignFoliageShadowWind => "benign_foliage_shadow_wind",
            Self::AdversarialDisplayPrintReplay => "adversarial_display_print_replay",
            Self::OccludedTamperedCameraDegraded => "occluded_tampered_camera_degraded",
        }
    }
}

/// Ground-truth label of one sealed evaluation clip.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(u8)]
pub enum ClipGroundTruth {
    /// Observable staged security threat.
    ObservableThreat = 1,
    /// Benign exposure or hard-negative / spoofed non-threat (must not trigger false alert!).
    BenignOrHardNegative = 2,
    /// Physically unobservable / occluded / tampered clip (must be abstained `NotObservable`).
    UnobservableDegraded = 3,
}

impl ClipGroundTruth {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ObservableThreat => "observable_threat",
            Self::BenignOrHardNegative => "benign_or_hard_negative",
            Self::UnobservableDegraded => "unobservable_degraded",
        }
    }
}

/// Stage at which a cascade evaluation either filtered, abstained, or emitted a hypothesis.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(u8)]
pub enum CascadeDecisionStage {
    /// Filtered out by the cheap `FSS-078` activity/sentinel gate before detector execution.
    FilteredByActivityGate = 1,
    /// Filtered out by `FSS-076`/`FSS-077` detector/tracker stage.
    FilteredByDetectorOrTracker = 2,
    /// Refuted by `FSS-079` open-vocabulary verification (benign falsifier matched).
    RefutedByOpenVocabVerifier = 3,
    /// Abstained honestly due to low observability, OOD, or pressure (`NotObservable`/`Unknown`).
    AbstainedHonestUncertainty = 4,
    /// Emitted event hypothesis / alert candidate above or below operating threshold.
    EvaluatedHypothesisScore = 5,
}

impl CascadeDecisionStage {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FilteredByActivityGate => "filtered_by_activity_gate",
            Self::FilteredByDetectorOrTracker => "filtered_by_detector_or_tracker",
            Self::RefutedByOpenVocabVerifier => "refuted_by_open_vocab_verifier",
            Self::AbstainedHonestUncertainty => "abstained_honest_uncertainty",
            Self::EvaluatedHypothesisScore => "evaluated_hypothesis_score",
        }
    }
}

/// Pre-registered immutable evaluation policy (`SCHEMA-DOMAIN-PERCEPTION-EVAL-POLICY-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PerceptionEvalPolicy {
    /// Immutable campaign ID (never `"latest"`).
    pub campaign_id: String,
    /// Immutable cascade/model generation under test (never `"latest"`).
    pub cascade_generation: String,
    /// Immutable corpus generation under test (never `"latest"`).
    pub corpus_generation: String,
    /// Optional pinned calibration generation (`None` => `calibration_pinned == false`).
    pub calibration_generation: Option<String>,
    /// Pinned `MODEL-INV-006` score-space digest enforced across every evaluated clip.
    pub score_space_digest: ContentDigest,
    /// Pinned sealed split-manifest digest binding dev/cal/held-out partition.
    pub split_manifest_digest: ContentDigest,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Pinned privacy policy digest (`INV-054`).
    pub privacy_policy_digest: ContentDigest,
    /// Pre-registered decision score threshold (`1..=1_000_000` ppm).
    pub pre_registered_threshold_ppm: u32,
    /// Must be `true`: proves threshold was frozen prior to held-out execution!
    pub threshold_frozen_before_eval: bool,
    /// Whether all 9 canonical slices in [`EvalScenarioSlice::ALL`] must be present to finalize.
    pub require_all_canonical_slices: bool,
    /// Must be `true`: pure-Rust production closure with zero foreign runtime fallback.
    pub production_pure_rust_only: bool,
}

impl PerceptionEvalPolicy {
    /// Validates immutability, non-`"latest"`, pre-registered threshold lock, and non-lab digests.
    ///
    /// # Errors
    /// Returns [`EvalError`].
    pub fn validate(&self) -> Result<(), EvalError> {
        if !is_valid_non_latest_id(&self.campaign_id)
            || !is_valid_non_latest_id(&self.cascade_generation)
            || !is_valid_non_latest_id(&self.corpus_generation)
        {
            return Err(EvalError::InvalidPolicy(
                "campaign/cascade/corpus generations must be non-empty, bounded, and never 'latest'",
            ));
        }
        if let Some(cal) = &self.calibration_generation
            && !is_valid_non_latest_id(cal)
        {
            return Err(EvalError::InvalidPolicy(
                "calibration_generation must be valid non-latest identifier",
            ));
        }
        if self.score_space_digest.is_laboratory()
            || self.split_manifest_digest.is_laboratory()
            || self.contract_basis_digest.is_laboratory()
            || self.privacy_policy_digest.is_laboratory()
        {
            return Err(EvalError::LabDigestRefused);
        }
        if self.pre_registered_threshold_ppm == 0
            || self.pre_registered_threshold_ppm > SCORE_PPM_SCALE
        {
            return Err(EvalError::InvalidPolicy(
                "pre_registered_threshold_ppm must be in 1..=1_000_000",
            ));
        }
        if !self.threshold_frozen_before_eval {
            return Err(EvalError::ThresholdNotPreRegistered);
        }
        if !self.production_pure_rust_only {
            return Err(EvalError::InvalidPolicy(
                "production_pure_rust_only must be true",
            ));
        }
        Ok(())
    }

    /// Canonical SHA-256 policy digest (`SCHEMA-DOMAIN-PERCEPTION-EVAL-POLICY-001`).
    #[must_use]
    pub fn policy_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(PERCEPTION_EVAL_POLICY_DOMAIN);
        enc.text(PERCEPTION_EVAL_INTEGRATION_GENERATION);
        enc.text(&self.campaign_id);
        enc.text(&self.cascade_generation);
        enc.text(&self.corpus_generation);
        match &self.calibration_generation {
            Some(c) => {
                enc.bool(true);
                enc.text(c);
            }
            None => enc.bool(false),
        }
        enc.digest(self.score_space_digest);
        enc.digest(self.split_manifest_digest);
        enc.digest(self.contract_basis_digest);
        enc.digest(self.privacy_policy_digest);
        enc.u32(self.pre_registered_threshold_ppm);
        enc.bool(self.threshold_frozen_before_eval);
        enc.bool(self.require_all_canonical_slices);
        enc.bool(self.production_pure_rust_only);
        ContentDigest::sha256(&enc.finish())
    }
}

/// Explicit caller authority for running perception evaluation (`Cx`-projected, cognition only).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PerceptionEvalAuthority {
    /// Caller holds explicit evaluation authorization.
    pub authorized: bool,
    /// Acting principal identity.
    pub principal: String,
    /// Caller's pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Caller's pinned privacy policy digest.
    pub privacy_policy_digest: ContentDigest,
}

impl PerceptionEvalAuthority {
    fn validate_against(&self, policy: &PerceptionEvalPolicy) -> Result<(), EvalError> {
        if !self.authorized
            || self.principal.trim().is_empty()
            || self.principal.len() > MAX_EVAL_ID_BYTES
        {
            return Err(EvalError::Unauthorized);
        }
        if self.contract_basis_digest.is_laboratory() || self.privacy_policy_digest.is_laboratory()
        {
            return Err(EvalError::LabDigestRefused);
        }
        if self.contract_basis_digest != policy.contract_basis_digest
            || self.privacy_policy_digest != policy.privacy_policy_digest
        {
            return Err(EvalError::ContractBasisMismatch);
        }
        Ok(())
    }
}

/// Partition provenance record registered for non-held-out (`Dev`/`Calibration`) clips so the
/// harness enforces zero split leakage before admitting any `HeldOutSealed` observation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SplitProvenanceEntry {
    /// Must be `Dev` or `Calibration`.
    pub split: DatasetSplit,
    /// Clip identifier.
    pub clip_id: String,
    /// Recording session identifier (no session may straddle dev/cal and held-out!).
    pub session_id: String,
    /// Scene/camera-day signature digest (prevents near-duplicate scene leakage!).
    pub scene_signature_digest: ContentDigest,
}

/// One sealed held-out clip evaluation record emitted by the `WP-090` cascade.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeldOutClipObservation {
    /// Unique stable clip ID.
    pub clip_id: String,
    /// Recording session ID (checked against dev/cal partition for zero leakage!).
    pub session_id: String,
    /// Scene signature digest (checked against dev/cal partition for zero leakage!).
    pub scene_signature_digest: ContentDigest,
    /// Split tag (MUST be [`DatasetSplit::HeldOutSealed`]!).
    pub split: DatasetSplit,
    /// Scenario slice classification.
    pub slice: EvalScenarioSlice,
    /// Ground truth label.
    pub ground_truth: ClipGroundTruth,
    /// Pinned `MODEL-INV-006` score-space digest produced by the cascade.
    pub score_space_digest: ContentDigest,
    /// Verified source media custody root digest.
    pub source_custody_root: ContentDigest,
    /// Cascade terminal receipt digest (`FSS-076`/`FSS-077`/`FSS-079`).
    pub cascade_receipt_digest: ContentDigest,
    /// Stage at which cascade decided or abstained.
    pub decision_stage: CascadeDecisionStage,
    /// Predicted threat probability score in parts-per-million (`0..=1_000_000`).
    pub predicted_score_ppm: u32,
    /// Orthogonal knowledge state emitted by the cascade (`NotObservable` for occluded/abstained!).
    pub knowledge_state: KnowledgeState,
    /// Benign exposure duration contributed by this clip in seconds (`> 0` for benign clips).
    pub exposure_duration_secs: u64,
    /// Total deterministic cascade work units (`COST-ANALYZE-001`) spent on this clip.
    pub work_units_charged: u64,
    /// Number of model invocations consumed on this clip (`RISK-008`).
    pub model_calls: u32,
    /// Observation timestamp (ns).
    pub evaluated_at_ns: TimestampNs,
}

/// Per-slice held-out metrics retained verbatim in [`PerceptionEvalReport`].
#[derive(Clone, Debug, PartialEq)]
pub struct SliceEvalMetrics {
    /// Scenario slice evaluated.
    pub slice: EvalScenarioSlice,
    /// Total held-out clips in this slice.
    pub clip_count: u32,
    /// Observable staged threat clips in this slice.
    pub observable_threat_count: u32,
    /// Benign / hard-negative / spoofed clips in this slice.
    pub benign_count: u32,
    /// Physically unobservable degraded clips in this slice.
    pub unobservable_ground_truth_count: u32,
    /// True positives (observable threat scored `>= threshold` and not abstained).
    pub true_positives: u32,
    /// False negatives (observable threat missed or filtered by cheap stage).
    pub false_negatives: u32,
    /// Observable threats filtered out specifically by cheap stage (`FSS-078` activity gate — `RISK-007`).
    pub cheap_stage_missed_threats: u32,
    /// False positives / false alerts on benign/hard-negative/spoofed clips.
    pub false_alerts: u32,
    /// Clips where cascade abstained honestly (`AbstainedHonestUncertainty` / `NotObservable`).
    pub abstained_count: u32,
    /// Unobservable degraded clips that were properly abstained as `NotObservable` (zero false certainty!).
    pub degraded_properly_abstained: u32,
    /// Slice recall on observable threats (`0.0..=1.0`, or `None` if slice has 0 observable threats).
    pub recall: Option<f64>,
    /// Wilson 95% LCB on slice recall (`None` if slice has 0 observable threats).
    pub recall_wilson_lcb95: Option<f64>,
    /// Benign exposure duration in property-days for this slice.
    pub benign_exposure_property_days: f64,
    /// False alerts per property-day (`None` if slice has 0 benign exposure).
    pub false_alerts_per_property_day: Option<f64>,
    /// Total cascade work units consumed on this slice.
    pub total_work_units: u64,
    /// Total model invocations consumed on this slice.
    pub total_model_calls: u64,
}

/// Aggregate calibration metrics (10-bin ECE & Brier score) over evaluated clips.
#[derive(Clone, Debug, PartialEq)]
pub struct CalibrationMetrics {
    /// Number of scored (non-abstained) binary clips included in calibration evaluation.
    pub scored_clip_count: u32,
    /// Expected Calibration Error across 10 uniform bins (`0.0..=1.0`).
    pub expected_calibration_error: f64,
    /// Mean squared probability error (Brier score, `0.0..=1.0`).
    pub brier_score: f64,
    /// Whether `calibration_generation` was explicitly pinned on the policy.
    pub calibration_generation_pinned: bool,
}

/// Complete sealed held-out evaluation report (`SCHEMA-DOMAIN-PERCEPTION-EVAL-REPORT-001`).
#[derive(Clone, Debug, PartialEq)]
pub struct PerceptionEvalReport {
    /// Bound campaign ID.
    pub campaign_id: String,
    /// Bound cascade generation.
    pub cascade_generation: String,
    /// Bound corpus generation.
    pub corpus_generation: String,
    /// Pinned policy digest.
    pub policy_digest: ContentDigest,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Pinned `MODEL-INV-006` score-space digest.
    pub score_space_digest: ContentDigest,
    /// Pinned split-manifest digest.
    pub split_manifest_digest: ContentDigest,
    /// Pre-registered operating threshold (ppm).
    pub pre_registered_threshold_ppm: u32,
    /// Total held-out clips evaluated.
    pub total_clips: u32,
    /// Total observable staged threat clips.
    pub total_observable_threats: u32,
    /// Total benign/hard-negative clips.
    pub total_benign_clips: u32,
    /// Total unobservable degraded clips.
    pub total_unobservable_ground_truth: u32,
    /// Global true positives.
    pub true_positives: u32,
    /// Global false negatives.
    pub false_negatives: u32,
    /// Global threats missed by cheap stage (`RISK-007`).
    pub cheap_stage_missed_threats: u32,
    /// Global false alerts on benign/hard-negative/spoofed clips.
    pub false_alerts: u32,
    /// Global honest abstentions (never silently dropped!).
    pub total_abstained_clips: u32,
    /// Degraded unobservable clips erroneously classified with certainty instead of `NotObservable`.
    pub degraded_false_certainty_count: u32,
    /// Exact stepwise AUPRC (`0.0..=1.0`) over all binary (threat + benign) held-out clips.
    pub event_auprc: f64,
    /// Global recall on observable threats.
    pub recall: f64,
    /// Wilson 95% lower confidence bound on recall (`SLO-RECALL-001` input).
    pub recall_wilson_lcb95: f64,
    /// Total benign exposure in property-days (`> 0.0`).
    pub benign_exposure_property_days: f64,
    /// Observed false alerts per property-day (`SLO-FALSE-ALERT-001` input).
    pub false_alerts_per_property_day: f64,
    /// Conservative Wilson 95% upper confidence bound on false-alert rate per clip.
    pub false_alert_rate_wilson_ucb95: f64,
    /// Aggregate calibration metrics (ECE & Brier score).
    pub calibration: CalibrationMetrics,
    /// Complete ordered per-slice breakdown (never aggregated away!).
    pub slices: Vec<SliceEvalMetrics>,
    /// Total `COST-ANALYZE-001` deterministic work units across the campaign.
    pub total_work_units: u64,
    /// Total model calls across the campaign (`RISK-008`).
    pub total_model_calls: u64,
    /// Mean model calls per clip (cascade efficiency metric; must never hide `cheap_stage_missed_threats`).
    pub mean_model_calls_per_clip: f64,
    /// Orthogonal knowledge state (`Known` if calibrated & complete; `Estimated` if uncalibrated).
    pub knowledge_state: KnowledgeState,
    /// Always `ProvenanceClass::Derived`.
    pub provenance_class: ProvenanceClass,
    /// Always `Completeness::Complete` when finalized cleanly with all required slices.
    pub completeness: Completeness,
    /// Mandatory plane & non-overclaim locks:
    /// Always `false`: held-out evaluation NEVER grants effect authority.
    pub grants_effect_authority: bool,
    /// Always `false`: evaluation report is advisory evidence; promotion requires `GATE-080` + owner approval.
    pub authorizes_deployment_promotion: bool,
    /// Always `false`: sealed-corpus evaluation never claims universal open-world generalization.
    pub certifies_untested_world_generalization: bool,
    /// Always `false`: derived metrics never claim raw source custody.
    pub may_claim_source_evidence: bool,
    /// Always `true`: pure-Rust production closure.
    pub production_pure_rust_only: bool,
    /// Root-last SHA-256 digest sealing the entire report under `PERCEPTION_EVAL_REPORT_DOMAIN`.
    pub report_root_digest: ContentDigest,
}

impl PerceptionEvalReport {
    /// Recomputes canonical root digest over every payload field.
    #[must_use]
    pub fn compute_root_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(PERCEPTION_EVAL_REPORT_DOMAIN);
        enc.text(&self.campaign_id);
        enc.text(&self.cascade_generation);
        enc.text(&self.corpus_generation);
        enc.digest(self.policy_digest);
        enc.digest(self.contract_basis_digest);
        enc.digest(self.score_space_digest);
        enc.digest(self.split_manifest_digest);
        enc.u32(self.pre_registered_threshold_ppm);
        enc.u32(self.total_clips);
        enc.u32(self.total_observable_threats);
        enc.u32(self.total_benign_clips);
        enc.u32(self.total_unobservable_ground_truth);
        enc.u32(self.true_positives);
        enc.u32(self.false_negatives);
        enc.u32(self.cheap_stage_missed_threats);
        enc.u32(self.false_alerts);
        enc.u32(self.total_abstained_clips);
        enc.u32(self.degraded_false_certainty_count);
        enc.u64(self.event_auprc.to_bits());
        enc.u64(self.recall.to_bits());
        enc.u64(self.recall_wilson_lcb95.to_bits());
        enc.u64(self.benign_exposure_property_days.to_bits());
        enc.u64(self.false_alerts_per_property_day.to_bits());
        enc.u64(self.false_alert_rate_wilson_ucb95.to_bits());
        enc.u32(self.calibration.scored_clip_count);
        enc.u64(self.calibration.expected_calibration_error.to_bits());
        enc.u64(self.calibration.brier_score.to_bits());
        enc.bool(self.calibration.calibration_generation_pinned);
        enc.u32(u32::try_from(self.slices.len()).unwrap_or(u32::MAX));
        for s in &self.slices {
            enc.u8(s.slice as u8);
            enc.u32(s.clip_count);
            enc.u32(s.observable_threat_count);
            enc.u32(s.benign_count);
            enc.u32(s.unobservable_ground_truth_count);
            enc.u32(s.true_positives);
            enc.u32(s.false_negatives);
            enc.u32(s.cheap_stage_missed_threats);
            enc.u32(s.false_alerts);
            enc.u32(s.abstained_count);
            enc.u32(s.degraded_properly_abstained);
            enc.u64(s.total_work_units);
            enc.u64(s.total_model_calls);
        }
        enc.u64(self.total_work_units);
        enc.u64(self.total_model_calls);
        enc.u64(self.mean_model_calls_per_clip.to_bits());
        enc.text(self.knowledge_state.as_str());
        enc.text(self.provenance_class.as_str());
        enc.text(self.completeness.as_str());
        enc.bool(self.grants_effect_authority);
        enc.bool(self.authorizes_deployment_promotion);
        enc.bool(self.certifies_untested_world_generalization);
        enc.bool(self.may_claim_source_evidence);
        enc.bool(self.production_pure_rust_only);
        ContentDigest::sha256(&enc.finish())
    }
}

/// Lifecycle state of [`PerceptionEvalHarness`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvalHarnessState {
    /// Accepting sealed held-out clip observations.
    Collecting,
    /// Cooperative cancel requested.
    CancelRequested,
    /// Terminally finalized with sealed report.
    Finalized,
    /// Terminally drained without producing a promotion-eligible report.
    Drained,
}

impl EvalHarnessState {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Collecting => "collecting",
            Self::CancelRequested => "cancel_requested",
            Self::Finalized => "finalized",
            Self::Drained => "drained",
        }
    }
}

/// Terminal drain audit (`SCHEMA-DOMAIN-PERCEPTION-EVAL-AUDIT-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PerceptionEvalDrainAudit {
    /// Bound campaign ID.
    pub campaign_id: String,
    /// Pinned policy digest.
    pub policy_digest: ContentDigest,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Terminal lifecycle state.
    pub terminal_state: EvalHarnessState,
    /// Total held-out clips ingested.
    pub clips_ingested: u32,
    /// Total leak/fault rejections observed.
    pub rejections_count: u64,
    /// Optional finalized report root digest.
    pub report_root_digest: Option<ContentDigest>,
    /// Mandatory plane locks.
    pub grants_effect_authority: bool,
    /// Always `false`.
    pub authorizes_deployment_promotion: bool,
    /// Always `true`.
    pub production_pure_rust_only: bool,
}

impl PerceptionEvalDrainAudit {
    /// Canonical SHA-256 audit digest (`SCHEMA-DOMAIN-PERCEPTION-EVAL-AUDIT-001`).
    #[must_use]
    pub fn audit_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(PERCEPTION_EVAL_AUDIT_DOMAIN);
        enc.text(&self.campaign_id);
        enc.digest(self.policy_digest);
        enc.digest(self.contract_basis_digest);
        enc.text(self.terminal_state.as_str());
        enc.u32(self.clips_ingested);
        enc.u64(self.rejections_count);
        match self.report_root_digest {
            Some(d) => {
                enc.bool(true);
                enc.digest(d);
            }
            None => enc.bool(false),
        }
        enc.bool(self.grants_effect_authority);
        enc.bool(self.authorizes_deployment_promotion);
        enc.bool(self.production_pure_rust_only);
        ContentDigest::sha256(&enc.finish())
    }
}

/// Canonical checkpoint for crash/restart parity of an in-progress evaluation campaign.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PerceptionEvalCheckpoint {
    /// Wire version (`PERCEPTION_EVAL_CHECKPOINT_VERSION`).
    pub version: u16,
    /// Pinned policy digest.
    pub policy_digest: ContentDigest,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Retained held-out clip observations in canonical clip_id order.
    pub observations: Vec<HeldOutClipObservation>,
    /// Cumulative rejections counter.
    pub rejections_count: u64,
}

impl PerceptionEvalCheckpoint {
    fn encode_body(&self, enc: &mut CanonicalEncoder) {
        enc.bytes(&PERCEPTION_EVAL_CHECKPOINT_MAGIC);
        enc.u32(u32::from(self.version));
        enc.digest(self.policy_digest);
        enc.digest(self.contract_basis_digest);
        enc.u64(self.rejections_count);
        enc.u32(u32::try_from(self.observations.len()).unwrap_or(u32::MAX));
        for obs in &self.observations {
            enc.text(&obs.clip_id);
            enc.text(&obs.session_id);
            enc.digest(obs.scene_signature_digest);
            enc.u8(obs.split as u8);
            enc.u8(obs.slice as u8);
            enc.u8(obs.ground_truth as u8);
            enc.digest(obs.score_space_digest);
            enc.digest(obs.source_custody_root);
            enc.digest(obs.cascade_receipt_digest);
            enc.u8(obs.decision_stage as u8);
            enc.u32(obs.predicted_score_ppm);
            enc.text(obs.knowledge_state.as_str());
            enc.u64(obs.exposure_duration_secs);
            enc.u64(obs.work_units_charged);
            enc.u32(obs.model_calls);
            enc.bytes(&obs.evaluated_at_ns.0.to_be_bytes());
        }
    }

    fn integrity_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        self.encode_body(&mut enc);
        ContentDigest::sha256(&enc.finish())
    }

    /// Serializes this checkpoint with trailing SHA-256 seal.
    #[must_use]
    pub fn encode_canonical(&self) -> Vec<u8> {
        let mut enc = CanonicalEncoder::new();
        self.encode_body(&mut enc);
        enc.digest(self.integrity_digest());
        enc.finish()
    }

    /// Decodes and verifies canonical `PEVC` checkpoint bytes fail-closed.
    ///
    /// # Errors
    /// Returns [`EvalError::CorruptCheckpoint`] or [`EvalError::IncompatibleCheckpointVersion`].
    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, EvalError> {
        let mut dec = CanonicalDecoder::new(bytes);
        let magic = dec.bytes().map_err(|_| EvalError::CorruptCheckpoint)?;
        if magic != PERCEPTION_EVAL_CHECKPOINT_MAGIC {
            return Err(EvalError::CorruptCheckpoint);
        }
        let ver_u32 = dec.u32().map_err(|_| EvalError::CorruptCheckpoint)?;
        let version = u16::try_from(ver_u32).map_err(|_| EvalError::CorruptCheckpoint)?;
        if version != PERCEPTION_EVAL_CHECKPOINT_VERSION {
            return Err(EvalError::IncompatibleCheckpointVersion {
                found: version,
                expected: PERCEPTION_EVAL_CHECKPOINT_VERSION,
            });
        }
        let policy_digest = dec.digest().map_err(|_| EvalError::CorruptCheckpoint)?;
        let contract_basis_digest = dec.digest().map_err(|_| EvalError::CorruptCheckpoint)?;
        let rejections_count = dec.u64().map_err(|_| EvalError::CorruptCheckpoint)?;
        let obs_len = usize::try_from(dec.u32().map_err(|_| EvalError::CorruptCheckpoint)?)
            .map_err(|_| EvalError::CorruptCheckpoint)?;
        // Each HeldOutClipObservation encodes >= 200 wire bytes (4 digests + 3 strings + timestamp + scalars).
        const MIN_EVAL_OBS_WIRE_BYTES: usize = 200;
        if obs_len > MAX_EVAL_CLIPS || obs_len > dec.remaining() / MIN_EVAL_OBS_WIRE_BYTES {
            return Err(EvalError::CorruptCheckpoint);
        }
        let mut observations = Vec::with_capacity(obs_len);
        let mut prev_clip_id: Option<String> = None;
        for _ in 0..obs_len {
            let clip_id = dec
                .text()
                .map_err(|_| EvalError::CorruptCheckpoint)?
                .to_owned();
            let session_id = dec
                .text()
                .map_err(|_| EvalError::CorruptCheckpoint)?
                .to_owned();
            if clip_id.trim().is_empty()
                || clip_id != clip_id.trim()
                || clip_id.len() > MAX_EVAL_ID_BYTES
                || session_id.trim().is_empty()
                || session_id != session_id.trim()
                || session_id.len() > MAX_EVAL_ID_BYTES
                || prev_clip_id
                    .as_deref()
                    .is_some_and(|prev| prev >= clip_id.as_str())
            {
                return Err(EvalError::CorruptCheckpoint);
            }
            prev_clip_id = Some(clip_id.clone());
            let scene_signature_digest = dec.digest().map_err(|_| EvalError::CorruptCheckpoint)?;
            let split = match dec.u8().map_err(|_| EvalError::CorruptCheckpoint)? {
                1 => DatasetSplit::Dev,
                2 => DatasetSplit::Calibration,
                3 => DatasetSplit::HeldOutSealed,
                _ => return Err(EvalError::CorruptCheckpoint),
            };
            let slice = match dec.u8().map_err(|_| EvalError::CorruptCheckpoint)? {
                1 => EvalScenarioSlice::DaylightStagedThreat,
                2 => EvalScenarioSlice::NightIrLowLightThreat,
                3 => EvalScenarioSlice::AdverseWeatherRainFogThreat,
                4 => EvalScenarioSlice::TinyDistantCrawlingCovertThreat,
                5 => EvalScenarioSlice::BenignWildlifeRaccoonDeer,
                6 => EvalScenarioSlice::BenignSpiderWebNearIrLens,
                7 => EvalScenarioSlice::BenignFoliageShadowWind,
                8 => EvalScenarioSlice::AdversarialDisplayPrintReplay,
                9 => EvalScenarioSlice::OccludedTamperedCameraDegraded,
                _ => return Err(EvalError::CorruptCheckpoint),
            };
            let ground_truth = match dec.u8().map_err(|_| EvalError::CorruptCheckpoint)? {
                1 => ClipGroundTruth::ObservableThreat,
                2 => ClipGroundTruth::BenignOrHardNegative,
                3 => ClipGroundTruth::UnobservableDegraded,
                _ => return Err(EvalError::CorruptCheckpoint),
            };
            let score_space_digest = dec.digest().map_err(|_| EvalError::CorruptCheckpoint)?;
            let source_custody_root = dec.digest().map_err(|_| EvalError::CorruptCheckpoint)?;
            let cascade_receipt_digest = dec.digest().map_err(|_| EvalError::CorruptCheckpoint)?;
            let decision_stage = match dec.u8().map_err(|_| EvalError::CorruptCheckpoint)? {
                1 => CascadeDecisionStage::FilteredByActivityGate,
                2 => CascadeDecisionStage::FilteredByDetectorOrTracker,
                3 => CascadeDecisionStage::RefutedByOpenVocabVerifier,
                4 => CascadeDecisionStage::AbstainedHonestUncertainty,
                5 => CascadeDecisionStage::EvaluatedHypothesisScore,
                _ => return Err(EvalError::CorruptCheckpoint),
            };
            let predicted_score_ppm = dec.u32().map_err(|_| EvalError::CorruptCheckpoint)?;
            let ks_str = dec.text().map_err(|_| EvalError::CorruptCheckpoint)?;
            let knowledge_state = match ks_str {
                "known" => KnowledgeState::Known,
                "estimated" => KnowledgeState::Estimated,
                "unknown" => KnowledgeState::Unknown,
                "conflicted" => KnowledgeState::Conflicted,
                "stale" => KnowledgeState::Stale,
                "not_observable" => KnowledgeState::NotObservable,
                "redacted" => KnowledgeState::Redacted,
                "indeterminate" => KnowledgeState::Indeterminate,
                _ => return Err(EvalError::CorruptCheckpoint),
            };
            let exposure_duration_secs = dec.u64().map_err(|_| EvalError::CorruptCheckpoint)?;
            let work_units_charged = dec.u64().map_err(|_| EvalError::CorruptCheckpoint)?;
            let model_calls = dec.u32().map_err(|_| EvalError::CorruptCheckpoint)?;
            let ts_bytes = dec.bytes().map_err(|_| EvalError::CorruptCheckpoint)?;
            let ts_arr: [u8; 16] = ts_bytes
                .try_into()
                .map_err(|_| EvalError::CorruptCheckpoint)?;
            let evaluated_at_ns = TimestampNs(i128::from_be_bytes(ts_arr));
            if split != DatasetSplit::HeldOutSealed
                || predicted_score_ppm > SCORE_PPM_SCALE
                || evaluated_at_ns.0 < 0
                || scene_signature_digest.is_laboratory()
                || score_space_digest.is_laboratory()
                || source_custody_root.is_laboratory()
                || cascade_receipt_digest.is_laboratory()
            {
                return Err(EvalError::CorruptCheckpoint);
            }
            observations.push(HeldOutClipObservation {
                clip_id,
                session_id,
                scene_signature_digest,
                split,
                slice,
                ground_truth,
                score_space_digest,
                source_custody_root,
                cascade_receipt_digest,
                decision_stage,
                predicted_score_ppm,
                knowledge_state,
                exposure_duration_secs,
                work_units_charged,
                model_calls,
                evaluated_at_ns,
            });
        }
        let expected_seal = dec.digest().map_err(|_| EvalError::CorruptCheckpoint)?;
        dec.ensure_finished()
            .map_err(|_| EvalError::CorruptCheckpoint)?;
        if policy_digest.is_laboratory()
            || contract_basis_digest.is_laboratory()
            || expected_seal.is_laboratory()
        {
            return Err(EvalError::CorruptCheckpoint);
        }
        let cp = Self {
            version,
            policy_digest,
            contract_basis_digest,
            observations,
            rejections_count,
        };
        if cp.integrity_digest() != expected_seal {
            return Err(EvalError::CorruptCheckpoint);
        }
        Ok(cp)
    }
}

/// Fail-closed typed errors for `FSS-080` held-out evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EvalError {
    /// Invalid policy parameters or floating `"latest"` generation.
    InvalidPolicy(&'static str),
    /// Decision threshold was not frozen before held-out execution!
    ThresholdNotPreRegistered,
    /// Laboratory digest refused (`INV-032`).
    LabDigestRefused,
    /// Caller lacks explicit authorization.
    Unauthorized,
    /// `ContractBasis` or privacy policy digest mismatch.
    ContractBasisMismatch,
    /// Clip does not belong to [`DatasetSplit::HeldOutSealed`].
    NonHeldOutClipRefused(DatasetSplit),
    /// Dev/Calibration clip, session, or scene leaked into held-out evaluation!
    SplitLeakageDetected(&'static str),
    /// `MODEL-INV-006`: clip score space disagrees with policy score space.
    ScoreSpaceMismatch,
    /// Duplicate clip_id submitted with conflicting contents.
    DuplicateClipConflict(String),
    /// Clip fields invalid (empty ID, score > 1_000_000, capacity exceeded).
    MalformedObservation(&'static str),
    /// One or more required canonical slices missing at finalization.
    MissingRequiredSlice(EvalScenarioSlice),
    /// Missing observable threats or zero benign exposure denominator at finalization.
    InsufficientEvaluationDenominator(&'static str),
    /// Harness is not in a valid lifecycle state (`CancelRequested`, `Finalized`, `Drained`).
    InvalidLifecycleState(EvalHarnessState),
    /// Corrupt checkpoint bytes or seal mismatch.
    CorruptCheckpoint,
    /// Incompatible checkpoint wire version.
    IncompatibleCheckpointVersion {
        /// Found wire version.
        found: u16,
        /// Expected wire version.
        expected: u16,
    },
    /// Checkpoint policy/basis pins disagree with harness.
    CheckpointMismatch,
}

impl fmt::Display for EvalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy(m) => write!(f, "invalid evaluation policy: {m}"),
            Self::ThresholdNotPreRegistered => {
                write!(
                    f,
                    "decision threshold must be frozen prior to held-out evaluation"
                )
            }
            Self::LabDigestRefused => write!(f, "laboratory digest refused (INV-032)"),
            Self::Unauthorized => write!(f, "unauthorized evaluation caller"),
            Self::ContractBasisMismatch => write!(f, "ContractBasis or privacy policy mismatch"),
            Self::NonHeldOutClipRefused(s) => {
                write!(
                    f,
                    "non-held-out clip refused in sealed eval: {}",
                    s.as_str()
                )
            }
            Self::SplitLeakageDetected(kind) => write!(f, "split leakage detected: {kind}"),
            Self::ScoreSpaceMismatch => write!(f, "MODEL-INV-006 score-space mismatch"),
            Self::DuplicateClipConflict(id) => write!(f, "duplicate conflicting clip_id '{id}'"),
            Self::MalformedObservation(m) => write!(f, "malformed clip observation: {m}"),
            Self::MissingRequiredSlice(s) => {
                write!(f, "missing required canonical slice: {}", s.as_str())
            }
            Self::InsufficientEvaluationDenominator(m) => {
                write!(f, "insufficient evaluation denominator: {m}")
            }
            Self::InvalidLifecycleState(s) => write!(f, "invalid lifecycle state: {}", s.as_str()),
            Self::CorruptCheckpoint => write!(f, "corrupt evaluation checkpoint"),
            Self::IncompatibleCheckpointVersion { found, expected } => {
                write!(
                    f,
                    "incompatible checkpoint version: found={found}, expected={expected}"
                )
            }
            Self::CheckpointMismatch => write!(f, "checkpoint policy/basis pins mismatch"),
        }
    }
}

impl Error for EvalError {}

/// Compute exact Wilson 95% upper confidence bound for `events / total`.
#[must_use]
pub fn wilson_ucb95(events: u32, total: u32) -> f64 {
    if total == 0 || events >= total {
        return 1.0;
    }
    let n = f64::from(total);
    let p = f64::from(events) / n;
    let z = EVAL_WILSON_Z_95;
    let z2 = z * z;
    let denom = 1.0 + z2 / n;
    let center = p + z2 / (2.0 * n);
    let radius = z * ((p * (1.0 - p) + z2 / (4.0 * n)) / n).max(0.0).sqrt();
    ((center + radius) / denom).clamp(0.0, 1.0)
}

/// Exact deterministic stepwise Average Precision (AUPRC) over `(score_ppm, is_positive, clip_id)`
/// records. Ties are broken conservatively by placing negatives before positives at equal score
/// (preventing optimistic tie inflation!) and then canonically by `clip_id`.
#[must_use]
pub fn compute_exact_auprc(mut samples: Vec<(u32, bool, &str)>) -> f64 {
    let total_pos = samples.iter().filter(|s| s.1).count();
    if total_pos == 0 {
        return 0.0;
    }
    // Sort score descending; on equal score, conservative tie-break places false (benign) first.
    samples.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(b.2))
    });
    let mut tp = 0u64;
    let mut fp = 0u64;
    let mut ap_sum = 0.0f64;
    for (_, is_pos, _) in samples {
        if is_pos {
            tp += 1;
            let precision = (tp as f64) / ((tp + fp) as f64);
            ap_sum += precision;
        } else {
            fp += 1;
        }
    }
    (ap_sum / (total_pos as f64)).clamp(0.0, 1.0)
}

/// Compute exact 10-bin Expected Calibration Error (ECE) and Brier score over `(score_ppm, is_pos)`.
#[must_use]
pub fn compute_ece_and_brier(samples: &[(u32, bool)]) -> (f64, f64) {
    if samples.is_empty() {
        return (0.0, 0.0);
    }
    let mut bin_counts = [0u64; CALIBRATION_BIN_COUNT];
    let mut bin_conf_sum = [0.0f64; CALIBRATION_BIN_COUNT];
    let mut bin_acc_sum = [0.0f64; CALIBRATION_BIN_COUNT];
    let mut brier_sum = 0.0f64;

    for &(score_ppm, is_pos) in samples {
        let p = (f64::from(score_ppm) / f64::from(SCORE_PPM_SCALE)).clamp(0.0, 1.0);
        let y = if is_pos { 1.0 } else { 0.0 };
        brier_sum += (p - y) * (p - y);
        let bin = ((score_ppm as usize) * CALIBRATION_BIN_COUNT / (SCORE_PPM_SCALE as usize + 1))
            .min(CALIBRATION_BIN_COUNT - 1);
        bin_counts[bin] += 1;
        bin_conf_sum[bin] += p;
        bin_acc_sum[bin] += y;
    }

    let n = samples.len() as f64;
    let mut ece = 0.0f64;
    for i in 0..CALIBRATION_BIN_COUNT {
        if bin_counts[i] > 0 {
            let cnt = bin_counts[i] as f64;
            let avg_conf = bin_conf_sum[i] / cnt;
            let avg_acc = bin_acc_sum[i] / cnt;
            ece += (cnt / n) * (avg_conf - avg_acc).abs();
        }
    }
    (ece.clamp(0.0, 1.0), (brier_sum / n).clamp(0.0, 1.0))
}

/// Deterministic pure-Rust held-out perception evaluation harness (`FSS-080`).
#[derive(Clone, Debug)]
pub struct PerceptionEvalHarness {
    policy: PerceptionEvalPolicy,
    policy_digest: ContentDigest,
    non_held_out_clips: BTreeSet<String>,
    non_held_out_sessions: BTreeSet<String>,
    non_held_out_scenes: BTreeSet<ContentDigest>,
    observations: BTreeMap<String, HeldOutClipObservation>,
    state: EvalHarnessState,
    rejections_count: u64,
    final_report_root: Option<ContentDigest>,
}

impl PerceptionEvalHarness {
    /// Creates a new held-out evaluation harness pre-loaded with Dev/Calibration split provenance
    /// for zero-leakage enforcement.
    ///
    /// # Errors
    /// Returns [`EvalError`] if policy, authority, or split provenance entries are invalid.
    pub fn new(
        policy: PerceptionEvalPolicy,
        non_held_out_provenance: &[SplitProvenanceEntry],
        authority: &PerceptionEvalAuthority,
    ) -> Result<Self, EvalError> {
        policy.validate()?;
        authority.validate_against(&policy)?;
        let mut clips = BTreeSet::new();
        let mut sessions = BTreeSet::new();
        let mut scenes = BTreeSet::new();
        for entry in non_held_out_provenance {
            if entry.split == DatasetSplit::HeldOutSealed {
                return Err(EvalError::InvalidPolicy(
                    "non_held_out_provenance must only contain Dev or Calibration entries",
                ));
            }
            if entry.clip_id.trim().is_empty() || entry.session_id.trim().is_empty() {
                return Err(EvalError::InvalidPolicy(
                    "provenance clip_id and session_id must be non-empty",
                ));
            }
            if entry.scene_signature_digest.is_laboratory() {
                return Err(EvalError::LabDigestRefused);
            }
            clips.insert(entry.clip_id.clone());
            sessions.insert(entry.session_id.clone());
            scenes.insert(entry.scene_signature_digest);
        }
        let policy_digest = policy.policy_digest();
        Ok(Self {
            policy,
            policy_digest,
            non_held_out_clips: clips,
            non_held_out_sessions: sessions,
            non_held_out_scenes: scenes,
            observations: BTreeMap::new(),
            state: EvalHarnessState::Collecting,
            rejections_count: 0,
            final_report_root: None,
        })
    }

    /// Returns current lifecycle state.
    #[must_use]
    pub const fn state(&self) -> EvalHarnessState {
        self.state
    }

    /// Returns canonical policy digest.
    #[must_use]
    pub const fn policy_digest(&self) -> ContentDigest {
        self.policy_digest
    }

    /// Ingests one sealed held-out clip observation with idempotent replay, zero-leakage check,
    /// `MODEL-INV-006` score-space pinning, and `INV-032` lab-digest refusal.
    ///
    /// # Errors
    /// Returns [`EvalError`] fail-closed on any leakage, mismatch, conflict, or malformed input.
    pub fn ingest_observation(
        &mut self,
        obs: HeldOutClipObservation,
        authority: &PerceptionEvalAuthority,
    ) -> Result<bool, EvalError> {
        authority.validate_against(&self.policy)?;
        if self.state != EvalHarnessState::Collecting {
            self.rejections_count = self.rejections_count.saturating_add(1);
            return Err(EvalError::InvalidLifecycleState(self.state));
        }
        if obs.clip_id.trim().is_empty()
            || obs.clip_id != obs.clip_id.trim()
            || obs.clip_id.len() > MAX_EVAL_ID_BYTES
            || obs.session_id.trim().is_empty()
            || obs.session_id != obs.session_id.trim()
            || obs.session_id.len() > MAX_EVAL_ID_BYTES
            || obs.predicted_score_ppm > SCORE_PPM_SCALE
            || obs.evaluated_at_ns.0 < 0
        {
            self.rejections_count = self.rejections_count.saturating_add(1);
            return Err(EvalError::MalformedObservation(
                "clip_id/session_id empty, padded, or overlong, score > 1_000_000, or negative timestamp",
            ));
        }
        if obs.scene_signature_digest.is_laboratory()
            || obs.score_space_digest.is_laboratory()
            || obs.source_custody_root.is_laboratory()
            || obs.cascade_receipt_digest.is_laboratory()
        {
            self.rejections_count = self.rejections_count.saturating_add(1);
            return Err(EvalError::LabDigestRefused);
        }
        if obs.split != DatasetSplit::HeldOutSealed {
            self.rejections_count = self.rejections_count.saturating_add(1);
            return Err(EvalError::NonHeldOutClipRefused(obs.split));
        }
        if self.non_held_out_clips.contains(&obs.clip_id) {
            self.rejections_count = self.rejections_count.saturating_add(1);
            return Err(EvalError::SplitLeakageDetected("clip_id_overlap"));
        }
        if self.non_held_out_sessions.contains(&obs.session_id) {
            self.rejections_count = self.rejections_count.saturating_add(1);
            return Err(EvalError::SplitLeakageDetected("session_id_overlap"));
        }
        if self
            .non_held_out_scenes
            .contains(&obs.scene_signature_digest)
        {
            self.rejections_count = self.rejections_count.saturating_add(1);
            return Err(EvalError::SplitLeakageDetected("scene_signature_overlap"));
        }
        if obs.score_space_digest != self.policy.score_space_digest {
            self.rejections_count = self.rejections_count.saturating_add(1);
            return Err(EvalError::ScoreSpaceMismatch);
        }
        if let Some(existing) = self.observations.get(&obs.clip_id) {
            if existing == &obs {
                // Exact idempotent replay!
                return Ok(false);
            }
            self.rejections_count = self.rejections_count.saturating_add(1);
            return Err(EvalError::DuplicateClipConflict(obs.clip_id));
        }
        if self.observations.len() >= MAX_EVAL_CLIPS {
            self.rejections_count = self.rejections_count.saturating_add(1);
            return Err(EvalError::MalformedObservation(
                "campaign exceeds MAX_EVAL_CLIPS hard ceiling",
            ));
        }
        self.observations.insert(obs.clip_id.clone(), obs);
        Ok(true)
    }

    /// Finalizes the sealed held-out campaign and computes exact global & per-slice metrics,
    /// AUPRC, recall Wilson 95% LCB, false-alert rate per property-day, ECE/Brier calibration,
    /// cheap-stage miss rate (`RISK-007`), and `COST-ANALYZE-001` work accounting (`RISK-008`).
    ///
    /// # Errors
    /// Returns [`EvalError`] if lifecycle state is invalid, required slices are missing, or
    /// threat/benign denominators are zero.
    pub fn finalize_report(
        &mut self,
        authority: &PerceptionEvalAuthority,
    ) -> Result<PerceptionEvalReport, EvalError> {
        authority.validate_against(&self.policy)?;
        if self.state != EvalHarnessState::Collecting {
            return Err(EvalError::InvalidLifecycleState(self.state));
        }
        if self.observations.is_empty() {
            return Err(EvalError::InsufficientEvaluationDenominator(
                "no held-out observations ingested",
            ));
        }

        let threshold = self.policy.pre_registered_threshold_ppm;
        let mut by_slice: BTreeMap<EvalScenarioSlice, Vec<&HeldOutClipObservation>> =
            BTreeMap::new();
        for obs in self.observations.values() {
            by_slice.entry(obs.slice).or_default().push(obs);
        }

        if self.policy.require_all_canonical_slices {
            for req_slice in EvalScenarioSlice::ALL {
                if !by_slice.contains_key(&req_slice) {
                    return Err(EvalError::MissingRequiredSlice(req_slice));
                }
            }
        }

        let mut total_obs_threats = 0u32;
        let mut total_benign = 0u32;
        let mut total_unobs_gt = 0u32;
        let mut total_tp = 0u32;
        let mut total_fn = 0u32;
        let mut total_cheap_miss = 0u32;
        let mut total_fp = 0u32;
        let mut total_abstained = 0u32;
        let mut degraded_false_certainty = 0u32;
        let mut total_benign_secs = 0u64;
        let mut total_work = 0u64;
        let mut total_model_calls = 0u64;

        let mut auprc_samples: Vec<(u32, bool, &str)> = Vec::new();
        let mut cal_samples: Vec<(u32, bool)> = Vec::new();
        let mut slice_metrics = Vec::with_capacity(by_slice.len());

        for (slice, clips) in &by_slice {
            let mut s_threats = 0u32;
            let mut s_benign = 0u32;
            let mut s_unobs = 0u32;
            let mut s_tp = 0u32;
            let mut s_fn = 0u32;
            let mut s_cheap_miss = 0u32;
            let mut s_fp = 0u32;
            let mut s_abstained = 0u32;
            let mut s_deg_ok = 0u32;
            let mut s_benign_secs = 0u64;
            let mut s_work = 0u64;
            let mut s_calls = 0u64;

            for &obs in clips {
                s_work = s_work.saturating_add(obs.work_units_charged);
                s_calls = s_calls.saturating_add(u64::from(obs.model_calls));
                let is_abstained = obs.decision_stage
                    == CascadeDecisionStage::AbstainedHonestUncertainty
                    || obs.knowledge_state == KnowledgeState::NotObservable;
                if is_abstained {
                    s_abstained += 1;
                }

                // Effective score for ranking: filtered/refuted/abstained cannot trigger alert (score 0).
                let effective_score = match obs.decision_stage {
                    CascadeDecisionStage::EvaluatedHypothesisScore if !is_abstained => {
                        obs.predicted_score_ppm
                    }
                    _ => 0,
                };
                let predicted_alert = effective_score >= threshold;

                match obs.ground_truth {
                    ClipGroundTruth::ObservableThreat => {
                        s_threats += 1;
                        auprc_samples.push((effective_score, true, obs.clip_id.as_str()));
                        if !is_abstained {
                            cal_samples.push((effective_score, true));
                        }
                        if predicted_alert {
                            s_tp += 1;
                        } else {
                            s_fn += 1;
                            if obs.decision_stage == CascadeDecisionStage::FilteredByActivityGate {
                                s_cheap_miss += 1;
                            }
                        }
                    }
                    ClipGroundTruth::BenignOrHardNegative => {
                        s_benign += 1;
                        s_benign_secs = s_benign_secs.saturating_add(obs.exposure_duration_secs);
                        auprc_samples.push((effective_score, false, obs.clip_id.as_str()));
                        if !is_abstained {
                            cal_samples.push((effective_score, false));
                        }
                        if predicted_alert {
                            s_fp += 1;
                        }
                    }
                    ClipGroundTruth::UnobservableDegraded => {
                        s_unobs += 1;
                        if is_abstained && obs.knowledge_state == KnowledgeState::NotObservable {
                            s_deg_ok += 1;
                        } else {
                            degraded_false_certainty += 1;
                        }
                    }
                }
            }

            total_obs_threats += s_threats;
            total_benign += s_benign;
            total_unobs_gt += s_unobs;
            total_tp += s_tp;
            total_fn += s_fn;
            total_cheap_miss += s_cheap_miss;
            total_fp += s_fp;
            total_abstained += s_abstained;
            total_benign_secs = total_benign_secs.saturating_add(s_benign_secs);
            total_work = total_work.saturating_add(s_work);
            total_model_calls = total_model_calls.saturating_add(s_calls);

            let s_days = (s_benign_secs as f64) / 86_400.0;
            slice_metrics.push(SliceEvalMetrics {
                slice: *slice,
                clip_count: u32::try_from(clips.len()).unwrap_or(u32::MAX),
                observable_threat_count: s_threats,
                benign_count: s_benign,
                unobservable_ground_truth_count: s_unobs,
                true_positives: s_tp,
                false_negatives: s_fn,
                cheap_stage_missed_threats: s_cheap_miss,
                false_alerts: s_fp,
                abstained_count: s_abstained,
                degraded_properly_abstained: s_deg_ok,
                recall: if s_threats > 0 {
                    Some(f64::from(s_tp) / f64::from(s_threats))
                } else {
                    None
                },
                recall_wilson_lcb95: if s_threats > 0 {
                    Some(wilson_lcb95(s_tp, s_threats))
                } else {
                    None
                },
                benign_exposure_property_days: s_days,
                false_alerts_per_property_day: if s_days > 0.0 {
                    Some(f64::from(s_fp) / s_days)
                } else {
                    None
                },
                total_work_units: s_work,
                total_model_calls: s_calls,
            });
        }

        if total_obs_threats == 0 {
            return Err(EvalError::InsufficientEvaluationDenominator(
                "at least one observable staged threat clip is required",
            ));
        }
        if total_benign == 0 || total_benign_secs == 0 {
            return Err(EvalError::InsufficientEvaluationDenominator(
                "benign exposure duration must be > 0 seconds for false-alert denominator",
            ));
        }

        let total_clips = u32::try_from(self.observations.len()).unwrap_or(u32::MAX);
        let event_auprc = compute_exact_auprc(auprc_samples);
        let recall = f64::from(total_tp) / f64::from(total_obs_threats);
        let recall_lcb = wilson_lcb95(total_tp, total_obs_threats);
        let benign_days = (total_benign_secs as f64) / 86_400.0;
        let far_per_day = f64::from(total_fp) / benign_days;
        let far_ucb = wilson_ucb95(total_fp, total_benign);
        let (ece, brier) = compute_ece_and_brier(&cal_samples);

        let mut report = PerceptionEvalReport {
            campaign_id: self.policy.campaign_id.clone(),
            cascade_generation: self.policy.cascade_generation.clone(),
            corpus_generation: self.policy.corpus_generation.clone(),
            policy_digest: self.policy_digest,
            contract_basis_digest: self.policy.contract_basis_digest,
            score_space_digest: self.policy.score_space_digest,
            split_manifest_digest: self.policy.split_manifest_digest,
            pre_registered_threshold_ppm: threshold,
            total_clips,
            total_observable_threats: total_obs_threats,
            total_benign_clips: total_benign,
            total_unobservable_ground_truth: total_unobs_gt,
            true_positives: total_tp,
            false_negatives: total_fn,
            cheap_stage_missed_threats: total_cheap_miss,
            false_alerts: total_fp,
            total_abstained_clips: total_abstained,
            degraded_false_certainty_count: degraded_false_certainty,
            event_auprc,
            recall,
            recall_wilson_lcb95: recall_lcb,
            benign_exposure_property_days: benign_days,
            false_alerts_per_property_day: far_per_day,
            false_alert_rate_wilson_ucb95: far_ucb,
            calibration: CalibrationMetrics {
                scored_clip_count: u32::try_from(cal_samples.len()).unwrap_or(u32::MAX),
                expected_calibration_error: ece,
                brier_score: brier,
                calibration_generation_pinned: self.policy.calibration_generation.is_some(),
            },
            slices: slice_metrics,
            total_work_units: total_work,
            total_model_calls,
            mean_model_calls_per_clip: (total_model_calls as f64) / f64::from(total_clips),
            knowledge_state: if self.policy.calibration_generation.is_some() {
                KnowledgeState::Known
            } else {
                KnowledgeState::Estimated
            },
            provenance_class: ProvenanceClass::Derived,
            completeness: Completeness::Complete,
            grants_effect_authority: false,
            authorizes_deployment_promotion: false,
            certifies_untested_world_generalization: false,
            may_claim_source_evidence: false,
            production_pure_rust_only: true,
            report_root_digest: ContentDigest::sha256(b"placeholder"),
        };
        report.report_root_digest = report.compute_root_digest();
        self.state = EvalHarnessState::Finalized;
        self.final_report_root = Some(report.report_root_digest);
        Ok(report)
    }

    /// Cooperative cancellation (`request -> drain -> finalize`).
    pub fn request_cancel(&mut self) {
        if self.state == EvalHarnessState::Collecting {
            self.state = EvalHarnessState::CancelRequested;
        }
    }

    /// Terminally drains the harness and emits a sealed [`PerceptionEvalDrainAudit`].
    pub fn drain_and_finalize(&mut self) -> PerceptionEvalDrainAudit {
        if self.state != EvalHarnessState::Finalized {
            self.state = EvalHarnessState::Drained;
        }
        PerceptionEvalDrainAudit {
            campaign_id: self.policy.campaign_id.clone(),
            policy_digest: self.policy_digest,
            contract_basis_digest: self.policy.contract_basis_digest,
            terminal_state: self.state,
            clips_ingested: u32::try_from(self.observations.len()).unwrap_or(u32::MAX),
            rejections_count: self.rejections_count,
            report_root_digest: self.final_report_root,
            grants_effect_authority: false,
            authorizes_deployment_promotion: false,
            production_pure_rust_only: true,
        }
    }

    /// Exports canonical crash/restart checkpoint bytes.
    #[must_use]
    pub fn export_checkpoint(&self) -> PerceptionEvalCheckpoint {
        PerceptionEvalCheckpoint {
            version: PERCEPTION_EVAL_CHECKPOINT_VERSION,
            policy_digest: self.policy_digest,
            contract_basis_digest: self.policy.contract_basis_digest,
            observations: self.observations.values().cloned().collect(),
            rejections_count: self.rejections_count,
        }
    }

    /// Restores an in-progress evaluation campaign from a verified canonical checkpoint.
    ///
    /// # Errors
    /// Returns [`EvalError`] if policy/basis pins disagree or any observation fails validation.
    pub fn restore_from_checkpoint(
        policy: PerceptionEvalPolicy,
        non_held_out_provenance: &[SplitProvenanceEntry],
        authority: &PerceptionEvalAuthority,
        checkpoint: &PerceptionEvalCheckpoint,
    ) -> Result<Self, EvalError> {
        let mut harness = Self::new(policy, non_held_out_provenance, authority)?;
        if checkpoint.version != PERCEPTION_EVAL_CHECKPOINT_VERSION {
            return Err(EvalError::IncompatibleCheckpointVersion {
                found: checkpoint.version,
                expected: PERCEPTION_EVAL_CHECKPOINT_VERSION,
            });
        }
        if checkpoint.policy_digest != harness.policy_digest
            || checkpoint.contract_basis_digest != harness.policy.contract_basis_digest
        {
            return Err(EvalError::CheckpointMismatch);
        }
        for obs in &checkpoint.observations {
            let _ = harness.ingest_observation(obs.clone(), authority)?;
        }
        harness.rejections_count = checkpoint.rejections_count;
        Ok(harness)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auprc_ece_brier_and_wilson_ucb_are_exact() {
        // Perfect ranking: all positives above all negatives -> AUPRC == 1.0.
        let perfect = vec![
            (950_000, true, "p1"),
            (900_000, true, "p2"),
            (200_000, false, "n1"),
            (100_000, false, "n2"),
        ];
        assert!((compute_exact_auprc(perfect) - 1.0).abs() < 1e-12);

        // Conservative tie-break at equal score: negative placed before positive -> precision 0.5!
        let tied = vec![(500_000, true, "p1"), (500_000, false, "n1")];
        assert!((compute_exact_auprc(tied) - 0.5).abs() < 1e-12);

        // Perfect calibration: score 1.0 on positives, 0.0 on negatives -> ECE == 0, Brier == 0.
        let (ece, brier) = compute_ece_and_brier(&[(1_000_000, true), (0, false)]);
        assert!(ece < 1e-12);
        assert!(brier < 1e-12);

        assert!(wilson_ucb95(0, 100) < 0.04);
        assert_eq!(wilson_ucb95(0, 0), 1.0);
    }

    #[test]
    fn eval_checkpoint_decode_rejects_oversized_count_and_malformed_observations() {
        // 1. Pre-allocation DoS guard: truncated wire claiming MAX_EVAL_CLIPS entries must fail.
        let mut enc = CanonicalEncoder::new();
        enc.bytes(&PERCEPTION_EVAL_CHECKPOINT_MAGIC);
        enc.u32(u32::from(PERCEPTION_EVAL_CHECKPOINT_VERSION));
        enc.digest(ContentDigest::sha256(b"pol"));
        enc.digest(ContentDigest::sha256(b"basis"));
        enc.u64(0);
        enc.u32(MAX_EVAL_CLIPS as u32);
        assert_eq!(
            PerceptionEvalCheckpoint::decode_canonical(&enc.finish()),
            Err(EvalError::CorruptCheckpoint)
        );

        let make_valid_obs = |clip_id: &str| HeldOutClipObservation {
            clip_id: clip_id.to_owned(),
            session_id: format!("sess-{clip_id}"),
            scene_signature_digest: ContentDigest::sha256(b"scene"),
            split: DatasetSplit::HeldOutSealed,
            slice: EvalScenarioSlice::DaylightStagedThreat,
            ground_truth: ClipGroundTruth::ObservableThreat,
            score_space_digest: ContentDigest::sha256(b"space"),
            source_custody_root: ContentDigest::sha256(b"src"),
            cascade_receipt_digest: ContentDigest::sha256(b"rcpt"),
            decision_stage: CascadeDecisionStage::EvaluatedHypothesisScore,
            predicted_score_ppm: 750_000,
            knowledge_state: KnowledgeState::Estimated,
            exposure_duration_secs: 60,
            work_units_charged: 10,
            model_calls: 1,
            evaluated_at_ns: TimestampNs(1_000),
        };
        let base_cp = |observations: Vec<HeldOutClipObservation>| PerceptionEvalCheckpoint {
            version: PERCEPTION_EVAL_CHECKPOINT_VERSION,
            policy_digest: ContentDigest::sha256(b"pol"),
            contract_basis_digest: ContentDigest::sha256(b"basis"),
            observations,
            rejections_count: 0,
        };

        // Valid sorted held-out checkpoint round-trips cleanly.
        let ok_cp = base_cp(vec![make_valid_obs("clip-a"), make_valid_obs("clip-b")]);
        assert_eq!(
            PerceptionEvalCheckpoint::decode_canonical(&ok_cp.encode_canonical()),
            Ok(ok_cp)
        );

        // Unsorted / duplicate clip_id refused.
        let unsorted = base_cp(vec![make_valid_obs("clip-b"), make_valid_obs("clip-a")]);
        assert_eq!(
            PerceptionEvalCheckpoint::decode_canonical(&unsorted.encode_canonical()),
            Err(EvalError::CorruptCheckpoint)
        );
        let dup = base_cp(vec![make_valid_obs("clip-a"), make_valid_obs("clip-a")]);
        assert_eq!(
            PerceptionEvalCheckpoint::decode_canonical(&dup.encode_canonical()),
            Err(EvalError::CorruptCheckpoint)
        );

        // Non-held-out split, score > SCORE_PPM_SCALE, and negative timestamp all refused.
        let mut bad_split = make_valid_obs("clip-a");
        bad_split.split = DatasetSplit::Dev;
        assert_eq!(
            PerceptionEvalCheckpoint::decode_canonical(
                &base_cp(vec![bad_split]).encode_canonical()
            ),
            Err(EvalError::CorruptCheckpoint)
        );
        let mut bad_score = make_valid_obs("clip-a");
        bad_score.predicted_score_ppm = SCORE_PPM_SCALE + 1;
        assert_eq!(
            PerceptionEvalCheckpoint::decode_canonical(
                &base_cp(vec![bad_score]).encode_canonical()
            ),
            Err(EvalError::CorruptCheckpoint)
        );
        let mut bad_ts = make_valid_obs("clip-a");
        bad_ts.evaluated_at_ns = TimestampNs(-5);
        assert_eq!(
            PerceptionEvalCheckpoint::decode_canonical(&base_cp(vec![bad_ts]).encode_canonical()),
            Err(EvalError::CorruptCheckpoint)
        );
    }
}
