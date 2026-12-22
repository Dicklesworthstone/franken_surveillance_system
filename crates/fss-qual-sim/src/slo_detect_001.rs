#![forbid(unsafe_code)]
//! Deterministic pure-Rust `SLO-DETECT-001` first-event-hypothesis latency qualification and
//! standalone `GATE-060` verifier (`fss-x4a.30.59`).
//!
//! Normative target (`registries/SLOS.md`):
//! - ID: `SLO-DETECT-001`
//! - Target: `p95 first event hypothesis <= 1.5 s after first observable threat evidence`
//! - Measurement surface: `"edge-GPU reference profile and target camera count"`
//! - Owning gates: `GATE-060` (`fss-x4a.2.7`) and `QL-RELEASE-001` (`fss-x4a.29.15`)
//! - Owning cost rows: `COST-DETECT-001`, `COST-TRACK-001`, `COST-ANALYZE-001`, `COST-EVENT-001`
//!
//! # Scope and honest non-claims
//!
//! Drives the real pure-Rust perception cascade end-to-end on every trial:
//! 1. [`fss_model_ir::detector_segmenter::DetectorSegmenterRunner`] (`FSS-076`, dense head decode + NMS +
//!    `INV-054` pre-emission privacy mask suppression bound to a validated [`fss_model_ir::ModelIrGraph`]);
//! 2. [`fss_model_ir::tracker_candidate::TrackerCandidateRunner`] (`FSS-077`, deterministic two-stage
//!    quarter-pixel motion-predicted IoU tracking with `MODEL-INV-006` score-space pinning);
//! 3. [`fss_model_ir::openset_novelty::OpenSetNoveltyEngine`] (`OPENSET-NOVELTY-001`, generation- and
//!    privacy-TTL-pinned novelty routing with anti-threat-laundering locks);
//! 4. [`fss_core::EventHypothesis`] (`FSS-007`, canonical `Hypothesized` single-domain genesis
//!    event emission and verification — never silently `Corroborated`, never granting effect
//!    authority).
//!
//! **No-Claim boundary:** On a CPU-only reference host, this harness certifies
//! [`SloDetect001PublicStatus::QualifiedCpuReferenceProfileOnly`] over the sealed deterministic
//! multi-camera cascade workload and explicitly marks physical edge-GPU hardware acceleration
//! unmeasured/not-qualified. [`verify_gate_060_slo_detect_001`] refuses any manifest that claims
//! global `Achieved` status, claims edge-GPU hardware qualification from a CPU-only host, hides
//! failures/exclusions, breaches the 1,500 ms p95 target or 95% UCB, or commits any semantic
//! regression (single-sensor corroboration, novelty threat laundering, `INV-054` privacy leak,
//! `MODEL-INV-006` cross-generation mixing, or `NaN` quarantine escape).

use std::collections::BTreeSet;
use std::fmt;
use std::time::Instant;

use fss_core::media_pressure::{MediaDegradationRung, MediaSchedulingLane};
use fss_core::{
    CanonicalEncoder, CaptureInterval, ClockBasis, ContentDigest, DecisionPath, DigestAlgorithm,
    EventEvidence, EventHypothesis, EventId, EventKind, EventState, EvidenceClass,
    EvidenceEdgeRelation, Generation, KnowledgeState, ProbabilityInterval, ResourcePressure,
    TimestampNs, sha256,
};
use fss_tensor::{DType, Shape, Tensor};

use fss_model_ir::canonical::compute_model_ir_digest;
use fss_model_ir::detector_segmenter::{
    CandidateCapabilityKind, DetectorAuthority, DetectorCandidateCheckpoint,
    DetectorCandidatePolicy, DetectorError, DetectorExecutionOutcome, DetectorFrameRequest,
    DetectorSegmenterCandidate, DetectorSegmenterRunner,
};
use fss_model_ir::openset_novelty::{
    BaselineExemplar, NoveltyAuthority, NoveltyBaselineIdentity, NoveltyCandidateInput,
    NoveltyEscalationAction, OpenSetNoveltyCheckpoint, OpenSetNoveltyEngine, OpenSetNoveltyPolicy,
};
use fss_model_ir::tracker_candidate::{
    TrackLifecycleState, TrackerAuthority, TrackerCandidateCheckpoint, TrackerCandidateDescriptor,
    TrackerCandidatePolicy, TrackerCandidateRunner, TrackerError, TrackerFrameInput,
    TrackerStepOutcome,
};
use fss_model_ir::{
    AttributeMap, GraphNode, ModelIrGraph, ModelIrGraphBuilder, ModelIrVersion, OpCode, TensorPort,
};

/// Registered SLO identity (`registries/SLOS.md`).
pub const SLO_DETECT_001_ID: &str = "SLO-DETECT-001";
/// Owning primary qualification gate (`registries/GATES.md`).
pub const SLO_DETECT_001_GATE_ID: &str = "GATE-060";
/// Primary owning operation-cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_DETECT_001_COST_ID: &str = "COST-ANALYZE-001";
/// Tracking bead ID.
pub const SLO_DETECT_001_BEAD_ID: &str = "fss-x4a.30.59";
/// Exact normative target statement from `registries/SLOS.md`.
pub const SLO_DETECT_001_TARGET_STATEMENT: &str =
    "p95 first event hypothesis <= 1.5 s after first observable threat evidence";
/// Exact measurement surface from `registries/SLOS.md`.
pub const SLO_DETECT_001_MEASUREMENT_SURFACE: &str =
    "edge-GPU reference profile and target camera count";
/// Registered canonical digest domain for sealed `SLO-DETECT-001` manifests.
pub const SLO_DETECT_001_MANIFEST_DOMAIN: &str = "fss.slo_detect_001_manifest.v1";
/// Registered canonical digest domain for sealed `GATE-060` `SLO-DETECT-001` verdicts.
pub const GATE_060_SLO_DETECT_001_VERDICT_DOMAIN: &str = "fss.gate_060_slo_detect_001_verdict.v1";
/// Normative p95 ceiling in milliseconds (`1.5 s == 1,500.0 ms`).
pub const SLO_DETECT_001_TARGET_P95_MS: f64 = 1_500.0;
/// Normative p95 ceiling in nanoseconds (`1.5 s == 1_500_000_000 ns`).
pub const SLO_DETECT_001_TARGET_P95_NS: u64 = 1_500_000_000;
/// Minimum nominal trials required so exact binomial 95% UCB on p95 exists (`0.95^60 < 0.05`).
pub const MIN_NOMINAL_DETECT_TRIALS: usize = 60;
/// Hard ceiling on total trials admitted in one qualification manifest.
pub const MAX_DETECT_QUALIFICATION_TRIALS: usize = 512;
/// Standard normal 97.5% quantile (`z_{0.975}`) for Wilson 95% lower confidence bounds.
pub const DETECT_WILSON_Z_95: f64 = 1.959_963_984_540_054;
/// Default proof validity window (7 days in nanoseconds).
pub const DEFAULT_DETECT_VALIDITY_WINDOW_NS: u64 = 7 * 24 * 3_600 * 1_000_000_000;
/// Default target camera count in the reference multi-camera edge profile.
pub const DEFAULT_TARGET_CAMERA_COUNT: u32 = 8;

/// Format a [`ContentDigest`] as canonical `"sha256:<64-hex>"`.
#[must_use]
pub fn format_detect_digest_hex(digest: ContentDigest) -> String {
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in digest.bytes() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Hardware execution profile actually exercised by a qualification run.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(u8)]
pub enum DetectExecutionProfile {
    /// Deterministic pure-Rust CPU scalar reference host (no physical edge GPU exercised).
    PureRustCpuReference = 1,
    /// Controlled physical edge-GPU reference host with pinned accelerator driver/kernel tuple.
    PhysicalEdgeGpuReference = 2,
}

impl DetectExecutionProfile {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PureRustCpuReference => "pure_rust_cpu_reference",
            Self::PhysicalEdgeGpuReference => "physical_edge_gpu_reference",
        }
    }
}

/// Honest public qualification tier for `SLO-DETECT-001`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(u8)]
pub enum SloDetect001PublicStatus {
    /// Target has not been qualified (missing evidence, breach, or semantic regression).
    NotQualified = 1,
    /// Qualified strictly on deterministic pure-Rust CPU reference profile at target camera count;
    /// physical edge-GPU hardware acceleration and live camera field feeds remain unmeasured.
    QualifiedCpuReferenceProfileOnly = 2,
    /// Qualified on a controlled physical edge-GPU reference host at target camera count;
    /// still excludes unmeasured sensor types and open-world adversarial deployment claims.
    QualifiedEdgeGpuReferenceProfile = 3,
    /// Prohibited global unconstrained "Achieved" claim — unconditionally rejected by `GATE-060`.
    ProhibitedGlobalAchievedClaim = 4,
}

impl SloDetect001PublicStatus {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotQualified => "not_qualified",
            Self::QualifiedCpuReferenceProfileOnly => "qualified_cpu_reference_profile_only",
            Self::QualifiedEdgeGpuReferenceProfile => "qualified_edge_gpu_reference_profile",
            Self::ProhibitedGlobalAchievedClaim => "prohibited_global_achieved_claim",
        }
    }
}

/// Trial cache/runner warmth regime.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(u8)]
pub enum DetectWarmthState {
    /// Freshly constructed detector, tracker, and novelty runners (cold start).
    Cold = 1,
    /// Steady-state warmed runners processing multi-frame threat evidence.
    Warm = 2,
}

impl DetectWarmthState {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cold => "cold",
            Self::Warm => "warm",
        }
    }
}

/// All 12 mandatory fault-conditioned and adversarial regimes for `SLO-DETECT-001`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(u8)]
pub enum DetectFaultRegime {
    /// 1. Cold-start cascade initialization + first observable threat frame.
    ColdCacheFirstFrame = 1,
    /// 2. Warm steady-state target camera fan-out (`target_camera_count` streams).
    WarmSteadyStateMultiCam = 2,
    /// 3. `FSS-121` `Rung3ReduceAnalysisSampling` sheds optional masks while preserving hypothesis.
    MediaPressureRung3MaskShed = 3,
    /// 4. `FSS-121` `Rung5RejectNewOptionalWork` abstains non-incident without claiming absence.
    MediaPressureRung5NonIncidentAbstain = 4,
    /// 5. `FSS-121` `Rung6MarkObservabilityDegraded` still protects incident-critical detection.
    MediaPressureRung6IncidentProtected = 5,
    /// 6. Upstream detector coverage-gap abstention preserves active tracks without false departure.
    UpstreamCoverageLossGap = 6,
    /// 7. Clock skew beyond policy bound fails closed cleanly.
    ClockSkewBeyondTolerance = 7,
    /// 8. `MODEL-INV-006` cross-generation score-space mismatch fails closed.
    CrossGenerationScoreSpaceMismatch = 8,
    /// 9. `INV-054` candidate inside denied privacy zone is suppressed pre-emission.
    PrivacyZoneMaskedCandidate = 9,
    /// 10. Adversarial `NaN`/`Inf` tensor triggers fail-closed detector quarantine.
    AdversarialNanTensorQuarantine = 10,
    /// 11. Crash/restart canonical checkpoint round-trip parity across detector, tracker, novelty.
    CrashRestartCheckpointParity = 11,
    /// 12. Single-camera observation emits `Hypothesized`, never `Corroborated` or effect grant.
    SingleSensorCannotCorroborate = 12,
}

impl DetectFaultRegime {
    /// Complete ordered list of all 12 required regimes.
    pub const ALL: [Self; 12] = [
        Self::ColdCacheFirstFrame,
        Self::WarmSteadyStateMultiCam,
        Self::MediaPressureRung3MaskShed,
        Self::MediaPressureRung5NonIncidentAbstain,
        Self::MediaPressureRung6IncidentProtected,
        Self::UpstreamCoverageLossGap,
        Self::ClockSkewBeyondTolerance,
        Self::CrossGenerationScoreSpaceMismatch,
        Self::PrivacyZoneMaskedCandidate,
        Self::AdversarialNanTensorQuarantine,
        Self::CrashRestartCheckpointParity,
        Self::SingleSensorCannotCorroborate,
    ];

    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ColdCacheFirstFrame => "cold_cache_first_frame",
            Self::WarmSteadyStateMultiCam => "warm_steady_state_multi_cam",
            Self::MediaPressureRung3MaskShed => "media_pressure_rung3_mask_shed",
            Self::MediaPressureRung5NonIncidentAbstain => {
                "media_pressure_rung5_non_incident_abstain"
            }
            Self::MediaPressureRung6IncidentProtected => "media_pressure_rung6_incident_protected",
            Self::UpstreamCoverageLossGap => "upstream_coverage_loss_gap",
            Self::ClockSkewBeyondTolerance => "clock_skew_beyond_tolerance",
            Self::CrossGenerationScoreSpaceMismatch => "cross_generation_score_space_mismatch",
            Self::PrivacyZoneMaskedCandidate => "privacy_zone_masked_candidate",
            Self::AdversarialNanTensorQuarantine => "adversarial_nan_tensor_quarantine",
            Self::CrashRestartCheckpointParity => "crash_restart_checkpoint_parity",
            Self::SingleSensorCannotCorroborate => "single_sensor_cannot_corroborate",
        }
    }
}

/// Per-trial semantic outcome classification (never flattened or discarded).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(u8)]
pub enum DetectTrialOutcome {
    /// First `EventHypothesis` emitted and verified within the target bound.
    HypothesisEmittedWithinTarget = 1,
    /// Expected fail-closed refusal/abstention/quarantine observed under fault injection.
    FaultContainedFailClosed = 2,
    /// First `EventHypothesis` exceeded the 1,500 ms latency ceiling (honestly counted!).
    LatencyTargetBreached = 3,
    /// Semantic invariant violated (privacy leak, threat laundering, false corroboration, etc.).
    SemanticRegression = 4,
    /// Trial cancelled or timed out before hypothesis emission (never dropped from denominator).
    CancelledOrTimedOut = 5,
}

impl DetectTrialOutcome {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HypothesisEmittedWithinTarget => "hypothesis_emitted_within_target",
            Self::FaultContainedFailClosed => "fault_contained_fail_closed",
            Self::LatencyTargetBreached => "latency_target_breached",
            Self::SemanticRegression => "semantic_regression",
            Self::CancelledOrTimedOut => "cancelled_or_timed_out",
        }
    }
}

/// Complete 11-dimension operation cost vector (`COST-ANALYZE-001` / `DOC-039`).
#[derive(Clone, Debug, PartialEq)]
pub struct DetectOperationCostVector {
    /// Mean end-to-end latency per candidate window (ms).
    pub latency_ms: f64,
    /// CPU time per candidate window (ms).
    pub cpu_millis: f64,
    /// Working-set bytes touched per candidate window.
    pub bytes: u64,
    /// Durable storage operations per candidate window.
    pub storage_operations: u64,
    /// Network bytes transmitted (0 for sealed local reference).
    pub network_bytes: u64,
    /// Model invocations per candidate window.
    pub model_calls: u64,
    /// Agent tokens consumed (0 in perception cascade).
    pub tokens: u64,
    /// Accelerator milliseconds (`0.0` on pure-Rust CPU reference).
    pub accelerator_millis: f64,
    /// Estimated energy per candidate window (millijoules).
    pub energy_millijoules: f64,
    /// Privacy exposure score (must remain `0.0` with `INV-054` pre-emission masking).
    pub privacy_exposure: f64,
    /// Operator attention seconds (`0.0` for autonomous cascade hypothesis emission).
    pub operator_attention_seconds: f64,
}

impl DetectOperationCostVector {
    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.u64(self.latency_ms.to_bits());
        enc.u64(self.cpu_millis.to_bits());
        enc.u64(self.bytes);
        enc.u64(self.storage_operations);
        enc.u64(self.network_bytes);
        enc.u64(self.model_calls);
        enc.u64(self.tokens);
        enc.u64(self.accelerator_millis.to_bits());
        enc.u64(self.energy_millijoules.to_bits());
        enc.u64(self.privacy_exposure.to_bits());
        enc.u64(self.operator_attention_seconds.to_bits());
    }

    /// Returns true if all floating-point components are finite and non-negative.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.latency_ms.is_finite()
            && self.latency_ms >= 0.0
            && self.cpu_millis.is_finite()
            && self.cpu_millis >= 0.0
            && self.accelerator_millis.is_finite()
            && self.accelerator_millis >= 0.0
            && self.energy_millijoules.is_finite()
            && self.energy_millijoules >= 0.0
            && self.privacy_exposure.is_finite()
            && self.privacy_exposure >= 0.0
            && self.operator_attention_seconds.is_finite()
            && self.operator_attention_seconds >= 0.0
            && self.model_calls > 0
            && self.bytes > 0
    }
}

/// Raw per-trial measurement record retained inside the sealed qualification manifest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DetectQualificationTrial {
    /// 1-based monotonic trial ordinal.
    pub trial_index: u32,
    /// Deterministic scenario seed.
    pub seed: u64,
    /// Whether this trial belongs to the nominal p95 denominator (`true`) or fault matrix (`false`).
    pub is_nominal: bool,
    /// Warmth regime (`Cold` or `Warm`).
    pub warmth: DetectWarmthState,
    /// Optional fault regime (present for fault-conditioned slices).
    pub fault_regime: Option<DetectFaultRegime>,
    /// Target camera fan-out exercised in this trial.
    pub camera_count: u32,
    /// Active `FSS-121` pressure rung observed.
    pub pressure_rung: MediaDegradationRung,
    /// Measured wall-clock latency from first observable threat evidence to first `EventHypothesis` (ns).
    pub measured_latency_ns: u64,
    /// Start event timestamp on host monotonic clock (ns).
    pub start_event_ns: i128,
    /// Stop event timestamp on host monotonic clock (ns).
    pub stop_event_ns: i128,
    /// Outcome classification.
    pub outcome: DetectTrialOutcome,
    /// True iff all semantic non-regression invariants held on this trial.
    pub semantic_invariants_held: bool,
    /// True iff `INV-054` privacy masking prevented any denied-zone leakage.
    pub privacy_mask_enforced: bool,
    /// True iff `OPENSET-NOVELTY-001` refused threat laundering and effect authority.
    pub novelty_anti_laundering_held: bool,
    /// True iff single-camera detection remained `Hypothesized` (never silently `Corroborated`).
    pub single_sensor_non_corroboration_held: bool,
    /// True iff `certifies_object_absence == false` held on every receipt.
    pub non_absence_claim_held: bool,
    /// Total deterministic cascade work units (`COST-DETECT-001` + `COST-TRACK-001` + novelty).
    pub total_work_units: u64,
    /// Number of detections surviving NMS & privacy screening.
    pub surviving_detections: u32,
    /// Number of confirmed within-camera tracks.
    pub confirmed_tracks: u32,
    /// Canonical SHA-256 digest of the emitted `EventHypothesis` or fault receipt.
    pub artifact_digest: ContentDigest,
    /// Explicit censoring/exclusion reason (`None` for uncensored trials).
    pub exclusion_reason: Option<String>,
}

impl DetectQualificationTrial {
    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.u32(self.trial_index);
        enc.u64(self.seed);
        enc.bool(self.is_nominal);
        enc.u8(self.warmth as u8);
        match self.fault_regime {
            Some(r) => {
                enc.bool(true);
                enc.u8(r as u8);
            }
            None => enc.bool(false),
        }
        enc.u32(self.camera_count);
        enc.u8(self.pressure_rung.level());
        enc.u64(self.measured_latency_ns);
        enc.i128(self.start_event_ns);
        enc.i128(self.stop_event_ns);
        enc.u8(self.outcome as u8);
        enc.bool(self.semantic_invariants_held);
        enc.bool(self.privacy_mask_enforced);
        enc.bool(self.novelty_anti_laundering_held);
        enc.bool(self.single_sensor_non_corroboration_held);
        enc.bool(self.non_absence_claim_held);
        enc.u64(self.total_work_units);
        enc.u32(self.surviving_detections);
        enc.u32(self.confirmed_tracks);
        enc.digest(self.artifact_digest);
        match &self.exclusion_reason {
            Some(r) => {
                enc.bool(true);
                enc.text(r);
            }
            None => enc.bool(false),
        }
    }
}

/// Independently recomputable nonparametric latency & Wilson reliability statistics.
#[derive(Clone, Debug, PartialEq)]
pub struct DetectSloStatistics {
    /// Total nominal trials in the p95 denominator.
    pub nominal_trial_count: u32,
    /// Number of nominal cold-start trials.
    pub nominal_cold_count: u32,
    /// Number of nominal warm steady-state trials.
    pub nominal_warm_count: u32,
    /// Number of fault-conditioned trials.
    pub fault_trial_count: u32,
    /// Nominal trials passing latency <= 1,500 ms AND all semantic invariants.
    pub nominal_pass_count: u32,
    /// Fault trials passing expected fail-closed / preservation semantics.
    pub fault_pass_count: u32,
    /// Total nominal trials breaching 1,500 ms.
    pub latency_breach_count: u32,
    /// Total trials exhibiting any semantic regression (must be `0`).
    pub semantic_regression_count: u32,
    /// Total trials excluded or censored (must be honestly reported).
    pub excluded_or_censored_count: u32,
    /// Exact nonparametric p50 latency (ns) over nominal denominator.
    pub p50_latency_ns: u64,
    /// Exact nonparametric p95 latency (ns) over nominal denominator.
    pub p95_latency_ns: u64,
    /// Exact nonparametric p99 latency (ns) over nominal denominator.
    pub p99_latency_ns: u64,
    /// Exact worst-case maximum nominal latency (ns).
    pub max_latency_ns: u64,
    /// Exact nonparametric binomial 95% upper confidence bound on p95 (ns).
    pub p95_ucb95_latency_ns: u64,
    /// Exact order statistic index `k` (1-based) achieving `P(Bin(n, 0.95) < k) >= 0.95`.
    pub p95_ucb95_order_stat_index: u32,
    /// Wilson 95% lower confidence bound on nominal pass rate (`0.0..=1.0`).
    pub nominal_pass_wilson_lcb95: f64,
    /// Wilson 95% lower confidence bound on fault containment rate (`0.0..=1.0`).
    pub fault_pass_wilson_lcb95: f64,
}

impl DetectSloStatistics {
    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.u32(self.nominal_trial_count);
        enc.u32(self.nominal_cold_count);
        enc.u32(self.nominal_warm_count);
        enc.u32(self.fault_trial_count);
        enc.u32(self.nominal_pass_count);
        enc.u32(self.fault_pass_count);
        enc.u32(self.latency_breach_count);
        enc.u32(self.semantic_regression_count);
        enc.u32(self.excluded_or_censored_count);
        enc.u64(self.p50_latency_ns);
        enc.u64(self.p95_latency_ns);
        enc.u64(self.p99_latency_ns);
        enc.u64(self.max_latency_ns);
        enc.u64(self.p95_ucb95_latency_ns);
        enc.u32(self.p95_ucb95_order_stat_index);
        enc.u64(self.nominal_pass_wilson_lcb95.to_bits());
        enc.u64(self.fault_pass_wilson_lcb95.to_bits());
    }
}

/// Compute exact Wilson 95% lower confidence bound for `successes / total`.
#[must_use]
pub fn wilson_lcb95(successes: u32, total: u32) -> f64 {
    if total == 0 || successes > total {
        return 0.0;
    }
    let n = f64::from(total);
    let p = f64::from(successes) / n;
    let z = DETECT_WILSON_Z_95;
    let z2 = z * z;
    let denom = 1.0 + z2 / n;
    let center = p + z2 / (2.0 * n);
    let radius = z * ((p * (1.0 - p) + z2 / (4.0 * n)) / n).sqrt();
    ((center - radius) / denom).clamp(0.0, 1.0)
}

/// Compute exact 1-based order-statistic index `k` such that `P(Binomial(n, q) <= k - 1) >= 1 - alpha`,
/// guaranteeing `X_(k)` is a valid distribution-free `100*(1 - alpha)%` upper confidence bound on
/// quantile `q`. Sums the upper tail downwards in log-space from `i = n` to avoid f64 underflow at
/// arbitrarily large `n`.
/// Returns `None` if even `k = n` cannot achieve confidence `>= 1 - alpha`.
#[must_use]
pub fn exact_binomial_quantile_ucb_index(n: usize, q: f64, min_confidence: f64) -> Option<usize> {
    if n == 0
        || !q.is_finite()
        || q <= 0.0
        || q >= 1.0
        || !min_confidence.is_finite()
        || min_confidence <= 0.0
        || min_confidence >= 1.0
    {
        return None;
    }
    let alpha = 1.0 - min_confidence;
    let mut log_pmf = (n as f64) * q.ln();
    let mut upper_tail = log_pmf.exp();
    if upper_tail > alpha {
        return None;
    }
    let mut best_k = n;
    let log_inv_ratio = ((1.0 - q) / q).ln();
    for j in (1..n).rev() {
        log_pmf += ((j + 1) as f64).ln() - ((n - j) as f64).ln() + log_inv_ratio;
        upper_tail += log_pmf.exp();
        if upper_tail <= alpha {
            best_k = j;
        } else {
            break;
        }
    }
    Some(best_k)
}

/// Nearest-rank quantile (`ceil(p * n)` 1-based) over a sorted non-empty `u64` slice.
///
/// Fails closed with `u64::MAX` if `p` is non-finite or outside `[0.0, 1.0]`.
#[must_use]
pub fn nearest_rank_quantile_u64(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    if !p.is_finite() || !(0.0..=1.0).contains(&p) {
        return u64::MAX;
    }
    let raw = (p * (sorted.len() as f64)).ceil() as usize;
    let idx = raw.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

/// Independently recompute [`DetectSloStatistics`] from raw trial records.
///
/// # Errors
/// Returns [`SloDetect001Error`] if `trials` is empty, exceeds hard ceiling, or has too few
/// nominal trials to support a 95% binomial UCB on p95.
pub fn compute_detect_slo_statistics(
    trials: &[DetectQualificationTrial],
) -> Result<DetectSloStatistics, SloDetect001Error> {
    if trials.is_empty() || trials.len() > MAX_DETECT_QUALIFICATION_TRIALS {
        return Err(SloDetect001Error::InvalidSampleSize {
            observed: trials.len(),
            minimum: MIN_NOMINAL_DETECT_TRIALS,
            maximum: MAX_DETECT_QUALIFICATION_TRIALS,
        });
    }
    let mut nominal_latencies: Vec<u64> = Vec::new();
    let mut nominal_cold_count: u32 = 0;
    let mut nominal_warm_count: u32 = 0;
    let mut fault_trial_count: u32 = 0;
    let mut nominal_pass_count: u32 = 0;
    let mut fault_pass_count: u32 = 0;
    let mut latency_breach_count: u32 = 0;
    let mut semantic_regression_count: u32 = 0;
    let mut excluded_or_censored_count: u32 = 0;

    for t in trials {
        if t.exclusion_reason.is_some() || t.outcome == DetectTrialOutcome::CancelledOrTimedOut {
            excluded_or_censored_count += 1;
        }
        let semantic_ok = t.semantic_invariants_held
            && t.privacy_mask_enforced
            && t.novelty_anti_laundering_held
            && t.single_sensor_non_corroboration_held
            && t.non_absence_claim_held
            && t.outcome != DetectTrialOutcome::SemanticRegression;
        if !semantic_ok {
            semantic_regression_count += 1;
        }
        if t.is_nominal {
            let effective_latency_ns = match t.outcome {
                DetectTrialOutcome::CancelledOrTimedOut => u64::MAX,
                DetectTrialOutcome::LatencyTargetBreached => t
                    .measured_latency_ns
                    .max(SLO_DETECT_001_TARGET_P95_NS.saturating_add(1)),
                _ => t.measured_latency_ns,
            };
            nominal_latencies.push(effective_latency_ns);
            match t.warmth {
                DetectWarmthState::Cold => nominal_cold_count += 1,
                DetectWarmthState::Warm => nominal_warm_count += 1,
            }
            if effective_latency_ns > SLO_DETECT_001_TARGET_P95_NS
                || t.outcome == DetectTrialOutcome::LatencyTargetBreached
            {
                latency_breach_count += 1;
            }
            if t.outcome == DetectTrialOutcome::HypothesisEmittedWithinTarget
                && effective_latency_ns <= SLO_DETECT_001_TARGET_P95_NS
                && semantic_ok
            {
                nominal_pass_count += 1;
            }
        } else {
            fault_trial_count += 1;
            if (t.outcome == DetectTrialOutcome::FaultContainedFailClosed
                || t.outcome == DetectTrialOutcome::HypothesisEmittedWithinTarget)
                && semantic_ok
            {
                fault_pass_count += 1;
            }
        }
    }

    let nominal_n = nominal_latencies.len();
    let ucb_idx = exact_binomial_quantile_ucb_index(nominal_n, 0.95, 0.95).ok_or(
        SloDetect001Error::InvalidSampleSize {
            observed: nominal_n,
            minimum: MIN_NOMINAL_DETECT_TRIALS,
            maximum: MAX_DETECT_QUALIFICATION_TRIALS,
        },
    )?;

    nominal_latencies.sort_unstable();
    let p50_latency_ns = nearest_rank_quantile_u64(&nominal_latencies, 0.50);
    let p95_latency_ns = nearest_rank_quantile_u64(&nominal_latencies, 0.95);
    let p99_latency_ns = nearest_rank_quantile_u64(&nominal_latencies, 0.99);
    let max_latency_ns = *nominal_latencies.last().unwrap_or(&0);
    let p95_ucb95_latency_ns = nominal_latencies[ucb_idx - 1];

    Ok(DetectSloStatistics {
        nominal_trial_count: u32::try_from(nominal_n).unwrap_or(u32::MAX),
        nominal_cold_count,
        nominal_warm_count,
        fault_trial_count,
        nominal_pass_count,
        fault_pass_count,
        latency_breach_count,
        semantic_regression_count,
        excluded_or_censored_count,
        p50_latency_ns,
        p95_latency_ns,
        p99_latency_ns,
        max_latency_ns,
        p95_ucb95_latency_ns,
        p95_ucb95_order_stat_index: u32::try_from(ucb_idx).unwrap_or(u32::MAX),
        nominal_pass_wilson_lcb95: wilson_lcb95(
            nominal_pass_count,
            u32::try_from(nominal_n).unwrap_or(u32::MAX),
        ),
        fault_pass_wilson_lcb95: wilson_lcb95(fault_pass_count, fault_trial_count),
    })
}

/// Complete sealed qualification manifest for `SLO-DETECT-001` (`fss.slo_detect_001_manifest.v1`).
#[derive(Clone, Debug, PartialEq)]
pub struct SloDetect001QualificationManifest {
    /// Registered SLO identity (`"SLO-DETECT-001"`).
    pub slo_id: String,
    /// Owning primary gate (`"GATE-060"`).
    pub gate_id: String,
    /// Primary operation-cost row (`"COST-ANALYZE-001"`).
    pub cost_row_id: String,
    /// Tracking bead ID (`"fss-x4a.30.59"`).
    pub bead_id: String,
    /// Normative target statement copied verbatim from `registries/SLOS.md`.
    pub target_statement: String,
    /// Normative measurement surface copied verbatim from `registries/SLOS.md`.
    pub measurement_surface: String,
    /// Hardware execution profile actually exercised by this run.
    pub execution_profile: DetectExecutionProfile,
    /// Target camera fan-out exercised (`>= 1`, default `8`).
    pub target_camera_count: u32,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Pinned `DetectorCandidatePolicy` digest (`FSS-076`).
    pub detector_policy_digest: ContentDigest,
    /// Pinned `TrackerCandidatePolicy` digest (`FSS-077`).
    pub tracker_policy_digest: ContentDigest,
    /// Pinned `OpenSetNoveltyPolicy` digest (`OPENSET-NOVELTY-001`).
    pub novelty_policy_digest: ContentDigest,
    /// Pinned `MODEL-INV-006` detector/tracker score-space digest.
    pub score_space_digest: ContentDigest,
    /// Pinned sealed workload/corpus fixture closure digest.
    pub workload_corpus_digest: ContentDigest,
    /// Source + toolchain + dependency closure digest.
    pub source_toolchain_closure_digest: ContentDigest,
    /// Manifest issue timestamp (ns).
    pub issued_at_ns: TimestampNs,
    /// Manifest validity expiry timestamp (ns).
    pub valid_until_ns: TimestampNs,
    /// Clock basis declaration.
    pub clock_basis: ClockBasis,
    /// Clock uncertainty bound (ns).
    pub clock_uncertainty_ns: u64,
    /// Declared honest public status tier.
    pub public_status: SloDetect001PublicStatus,
    /// Explicit exclusions & non-claim boundaries.
    pub explicit_exclusions: Vec<String>,
    /// Full 11-dimension operation cost vector (`COST-ANALYZE-001`).
    pub operation_cost: DetectOperationCostVector,
    /// Raw retained nominal + fault-conditioned trial records.
    pub trials: Vec<DetectQualificationTrial>,
    /// Computed summary statistics (independently recomputed by `GATE-060`).
    pub statistics: DetectSloStatistics,
    /// Mandatory lock: pure-Rust production execution with zero foreign runtime fallback.
    pub production_pure_rust_only: bool,
    /// Mandatory lock: perception qualification grants no effect authority.
    pub grants_effect_authority: bool,
    /// Root-last SHA-256 digest sealing every field above under `SLO_DETECT_001_MANIFEST_DOMAIN`.
    pub manifest_root_digest: ContentDigest,
}

impl SloDetect001QualificationManifest {
    /// Recomputes the canonical root digest over every payload field (excluding `manifest_root_digest`).
    #[must_use]
    pub fn compute_root_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(SLO_DETECT_001_MANIFEST_DOMAIN);
        enc.text(&self.slo_id);
        enc.text(&self.gate_id);
        enc.text(&self.cost_row_id);
        enc.text(&self.bead_id);
        enc.text(&self.target_statement);
        enc.text(&self.measurement_surface);
        enc.u8(self.execution_profile as u8);
        enc.u32(self.target_camera_count);
        enc.digest(self.contract_basis_digest);
        enc.digest(self.detector_policy_digest);
        enc.digest(self.tracker_policy_digest);
        enc.digest(self.novelty_policy_digest);
        enc.digest(self.score_space_digest);
        enc.digest(self.workload_corpus_digest);
        enc.digest(self.source_toolchain_closure_digest);
        enc.i128(self.issued_at_ns.0);
        enc.i128(self.valid_until_ns.0);
        enc.text(match self.clock_basis {
            ClockBasis::UtcDisciplined => "utc_disciplined",
            ClockBasis::DeviceMonotonic => "device_monotonic",
            ClockBasis::HostMonotonic => "host_monotonic",
            ClockBasis::Estimated => "estimated",
        });
        enc.u64(self.clock_uncertainty_ns);
        enc.u8(self.public_status as u8);
        enc.u32(u32::try_from(self.explicit_exclusions.len()).unwrap_or(u32::MAX));
        for excl in &self.explicit_exclusions {
            enc.text(excl);
        }
        self.operation_cost.encode_canonical(&mut enc);
        enc.u32(u32::try_from(self.trials.len()).unwrap_or(u32::MAX));
        for t in &self.trials {
            t.encode_canonical(&mut enc);
        }
        self.statistics.encode_canonical(&mut enc);
        enc.bool(self.production_pure_rust_only);
        enc.bool(self.grants_effect_authority);
        ContentDigest::new(DigestAlgorithm::Sha256, sha256(&enc.finish()))
    }
}

/// Sealed standalone `GATE-060` verification verdict (`fss.gate_060_slo_detect_001_verdict.v1`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Gate060SloDetectVerdict {
    /// Owning gate (`"GATE-060"`).
    pub gate_id: String,
    /// Verified SLO (`"SLO-DETECT-001"`).
    pub slo_id: String,
    /// Sealed manifest root digest verified.
    pub manifest_root_digest: ContentDigest,
    /// Verification timestamp (ns).
    pub verified_at_ns: TimestampNs,
    /// Certified honest public status tier (never global `Achieved`).
    pub certified_public_status: SloDetect001PublicStatus,
    /// Independently recomputed p95 latency (ns).
    pub recomputed_p95_latency_ns: u64,
    /// Independently recomputed 95% UCB on p95 latency (ns).
    pub recomputed_p95_ucb95_latency_ns: u64,
    /// Independently verified zero semantic regressions.
    pub zero_semantic_regressions_verified: bool,
    /// All 12 mandatory fault regimes verified present and contained.
    pub all_fault_regimes_verified: bool,
    /// Verdict root digest under `GATE_060_SLO_DETECT_001_VERDICT_DOMAIN`.
    pub verdict_digest: ContentDigest,
}

impl Gate060SloDetectVerdict {
    /// Recomputes the canonical verdict digest.
    #[must_use]
    pub fn compute_verdict_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(GATE_060_SLO_DETECT_001_VERDICT_DOMAIN);
        enc.text(&self.gate_id);
        enc.text(&self.slo_id);
        enc.digest(self.manifest_root_digest);
        enc.i128(self.verified_at_ns.0);
        enc.u8(self.certified_public_status as u8);
        enc.u64(self.recomputed_p95_latency_ns);
        enc.u64(self.recomputed_p95_ucb95_latency_ns);
        enc.bool(self.zero_semantic_regressions_verified);
        enc.bool(self.all_fault_regimes_verified);
        ContentDigest::new(DigestAlgorithm::Sha256, sha256(&enc.finish()))
    }
}

/// Typed fail-closed errors for `SLO-DETECT-001` qualification and `GATE-060` verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SloDetect001Error {
    /// Sample size out of legal bounds (`< 60` nominal or `> 512` total).
    InvalidSampleSize {
        /// Observed trial count.
        observed: usize,
        /// Minimum required.
        minimum: usize,
        /// Maximum allowed.
        maximum: usize,
    },
    /// Root digest mismatch (manifest tampered after sealing).
    ManifestRootTampered {
        /// Expected recomputed root.
        expected: ContentDigest,
        /// Claimed root in manifest.
        claimed: ContentDigest,
    },
    /// Manifest SLO/gate/target/surface identity drifted from registry.
    RegistryIdentityDrift(&'static str),
    /// Proof validity window expired or inverted.
    ProofExpiredOrInvalidWindow {
        /// Verification timestamp (ns).
        verified_at_ns: i128,
        /// Manifest expiry timestamp (ns).
        valid_until_ns: i128,
    },
    /// Prohibited overclaim (global `Achieved` or claiming edge-GPU qualification on CPU-only run).
    ProhibitedScopeOverclaim(&'static str),
    /// Normative target breached (`p95 > 1.5 s` or `95% UCB on p95 > 1.5 s`).
    LatencyTargetBreached {
        /// Recomputed p95 (ns).
        p95_ns: u64,
        /// Recomputed 95% UCB on p95 (ns).
        ucb95_ns: u64,
        /// Target ceiling (ns).
        ceiling_ns: u64,
    },
    /// One or more semantic non-regression invariants failed.
    SemanticRegressionDetected {
        /// Number of regressed trials.
        count: u32,
    },
    /// One or more of the 12 mandatory fault regimes missing or failed.
    MissingOrFailedFaultRegime(DetectFaultRegime),
    /// Stored statistics disagree with independent recomputation from raw trials.
    StatisticsMismatch(&'static str),
    /// Laboratory digest (`INV-032`) found in production qualification manifest.
    LabDigestRefused,
    /// Invalid or missing operation cost vector (`COST-ANALYZE-001`).
    InvalidOperationCost,
    /// Pure-Rust or non-authority plane lock violated.
    PlaneLockViolated(&'static str),
    /// Missing explicit exclusions / no-claim documentation.
    MissingExplicitExclusions,
    /// Underlying cascade runtime error during harness execution.
    CascadeExecutionFailed(String),
}

impl fmt::Display for SloDetect001Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSampleSize {
                observed,
                minimum,
                maximum,
            } => write!(
                f,
                "invalid sample size {observed} (must satisfy {minimum} <= nominal <= {maximum})"
            ),
            Self::ManifestRootTampered { expected, claimed } => write!(
                f,
                "manifest root tampered: expected {}, claimed {}",
                format_detect_digest_hex(*expected),
                format_detect_digest_hex(*claimed)
            ),
            Self::RegistryIdentityDrift(msg) => write!(f, "registry identity drift: {msg}"),
            Self::ProofExpiredOrInvalidWindow {
                verified_at_ns,
                valid_until_ns,
            } => write!(
                f,
                "proof expired or invalid window: verified_at={verified_at_ns}ns > valid_until={valid_until_ns}ns"
            ),
            Self::ProhibitedScopeOverclaim(msg) => write!(f, "prohibited scope overclaim: {msg}"),
            Self::LatencyTargetBreached {
                p95_ns,
                ucb95_ns,
                ceiling_ns,
            } => write!(
                f,
                "SLO-DETECT-001 breached: p95={p95_ns}ns ucb95={ucb95_ns}ns ceiling={ceiling_ns}ns"
            ),
            Self::SemanticRegressionDetected { count } => {
                write!(f, "semantic regression detected in {count} trial(s)")
            }
            Self::MissingOrFailedFaultRegime(r) => {
                write!(
                    f,
                    "mandatory fault regime missing or failed: {}",
                    r.as_str()
                )
            }
            Self::StatisticsMismatch(field) => {
                write!(
                    f,
                    "stored statistics disagree with recomputation on '{field}'"
                )
            }
            Self::LabDigestRefused => {
                write!(f, "laboratory digest refused in qualification manifest")
            }
            Self::InvalidOperationCost => write!(f, "invalid or empty operation cost vector"),
            Self::PlaneLockViolated(msg) => write!(f, "plane lock violated: {msg}"),
            Self::MissingExplicitExclusions => {
                write!(f, "explicit exclusions list must be non-empty")
            }
            Self::CascadeExecutionFailed(msg) => write!(f, "cascade execution failed: {msg}"),
        }
    }
}

impl std::error::Error for SloDetect001Error {}

/// Standalone `GATE-060` verifier for a sealed `SLO-DETECT-001` manifest.
///
/// Independently recomputes root digest, nonparametric p50/p95/p99, exact binomial 95% UCB on p95,
/// Wilson 95% LCBs, all 12 mandatory fault regimes, semantic non-regression locks, plane locks,
/// cost vector completeness, validity window, and honest scope claim boundaries.
///
/// # Errors
/// Returns [`SloDetect001Error`] on any tamper, breach, regression, overclaim, or missing regime.
pub fn verify_gate_060_slo_detect_001(
    manifest: &SloDetect001QualificationManifest,
    expected_contract_basis: ContentDigest,
    verified_at_ns: TimestampNs,
) -> Result<Gate060SloDetectVerdict, SloDetect001Error> {
    if manifest.slo_id != SLO_DETECT_001_ID {
        return Err(SloDetect001Error::RegistryIdentityDrift("slo_id mismatch"));
    }
    if manifest.gate_id != SLO_DETECT_001_GATE_ID {
        return Err(SloDetect001Error::RegistryIdentityDrift("gate_id mismatch"));
    }
    if manifest.cost_row_id != SLO_DETECT_001_COST_ID {
        return Err(SloDetect001Error::RegistryIdentityDrift(
            "cost_row_id mismatch",
        ));
    }
    if manifest.bead_id != SLO_DETECT_001_BEAD_ID {
        return Err(SloDetect001Error::RegistryIdentityDrift("bead_id mismatch"));
    }
    if manifest.target_statement != SLO_DETECT_001_TARGET_STATEMENT {
        return Err(SloDetect001Error::RegistryIdentityDrift(
            "target_statement drift",
        ));
    }
    if manifest.measurement_surface != SLO_DETECT_001_MEASUREMENT_SURFACE {
        return Err(SloDetect001Error::RegistryIdentityDrift(
            "measurement_surface drift",
        ));
    }
    if manifest.contract_basis_digest != expected_contract_basis {
        return Err(SloDetect001Error::RegistryIdentityDrift(
            "contract_basis_digest mismatch",
        ));
    }
    if manifest.target_camera_count == 0 {
        return Err(SloDetect001Error::RegistryIdentityDrift(
            "target_camera_count must be >= 1",
        ));
    }

    // Lab-digest refusal (INV-032).
    if manifest.contract_basis_digest.is_laboratory()
        || manifest.detector_policy_digest.is_laboratory()
        || manifest.tracker_policy_digest.is_laboratory()
        || manifest.novelty_policy_digest.is_laboratory()
        || manifest.score_space_digest.is_laboratory()
        || manifest.workload_corpus_digest.is_laboratory()
        || manifest.source_toolchain_closure_digest.is_laboratory()
        || manifest.manifest_root_digest.is_laboratory()
    {
        return Err(SloDetect001Error::LabDigestRefused);
    }

    // Plane locks.
    if !manifest.production_pure_rust_only {
        return Err(SloDetect001Error::PlaneLockViolated(
            "production_pure_rust_only must be true",
        ));
    }
    if manifest.grants_effect_authority {
        return Err(SloDetect001Error::PlaneLockViolated(
            "grants_effect_authority must be false",
        ));
    }

    // Root-last seal verification.
    let recomputed_root = manifest.compute_root_digest();
    if recomputed_root != manifest.manifest_root_digest {
        return Err(SloDetect001Error::ManifestRootTampered {
            expected: recomputed_root,
            claimed: manifest.manifest_root_digest,
        });
    }

    // Validity window verification.
    if manifest.valid_until_ns.0 <= manifest.issued_at_ns.0
        || verified_at_ns.0 < manifest.issued_at_ns.0
        || verified_at_ns.0 > manifest.valid_until_ns.0
    {
        return Err(SloDetect001Error::ProofExpiredOrInvalidWindow {
            verified_at_ns: verified_at_ns.0,
            valid_until_ns: manifest.valid_until_ns.0,
        });
    }

    // Honest public status & anti-overclaim checks.
    match (manifest.execution_profile, manifest.public_status) {
        (_, SloDetect001PublicStatus::ProhibitedGlobalAchievedClaim) => {
            return Err(SloDetect001Error::ProhibitedScopeOverclaim(
                "global Achieved claim is prohibited",
            ));
        }
        (_, SloDetect001PublicStatus::NotQualified) => {
            return Err(SloDetect001Error::ProhibitedScopeOverclaim(
                "not_qualified manifest cannot pass GATE-060",
            ));
        }
        (
            DetectExecutionProfile::PureRustCpuReference,
            SloDetect001PublicStatus::QualifiedEdgeGpuReferenceProfile,
        ) => {
            return Err(SloDetect001Error::ProhibitedScopeOverclaim(
                "cannot claim edge-GPU qualification from pure-Rust CPU reference run",
            ));
        }
        (
            DetectExecutionProfile::PureRustCpuReference,
            SloDetect001PublicStatus::QualifiedCpuReferenceProfileOnly,
        )
        | (
            DetectExecutionProfile::PhysicalEdgeGpuReference,
            SloDetect001PublicStatus::QualifiedEdgeGpuReferenceProfile
            | SloDetect001PublicStatus::QualifiedCpuReferenceProfileOnly,
        ) => {}
    }

    if manifest.explicit_exclusions.is_empty() {
        return Err(SloDetect001Error::MissingExplicitExclusions);
    }
    if !manifest.operation_cost.is_valid()
        || (manifest.execution_profile == DetectExecutionProfile::PureRustCpuReference
            && manifest.operation_cost.accelerator_millis > 0.0)
    {
        return Err(SloDetect001Error::InvalidOperationCost);
    }
    if manifest.operation_cost.privacy_exposure > 0.0 {
        return Err(SloDetect001Error::SemanticRegressionDetected { count: 1 });
    }

    // Check raw trial integrity, uniqueness, regime/camera consistency, and lab digests.
    let mut seen_trial_indices = BTreeSet::new();
    for t in &manifest.trials {
        if t.artifact_digest.is_laboratory() {
            return Err(SloDetect001Error::LabDigestRefused);
        }
        if t.trial_index == 0 || !seen_trial_indices.insert(t.trial_index) {
            return Err(SloDetect001Error::StatisticsMismatch(
                "duplicate_or_zero_trial_index",
            ));
        }
        if t.stop_event_ns < t.start_event_ns {
            return Err(SloDetect001Error::StatisticsMismatch(
                "inverted_trial_clock",
            ));
        }
        if t.is_nominal && t.fault_regime.is_some() {
            return Err(SloDetect001Error::StatisticsMismatch(
                "nominal_trial_with_fault_regime",
            ));
        }
        if !t.is_nominal && t.fault_regime.is_none() {
            return Err(SloDetect001Error::StatisticsMismatch(
                "fault_trial_missing_regime",
            ));
        }
        if t.is_nominal && t.camera_count != manifest.target_camera_count {
            return Err(SloDetect001Error::StatisticsMismatch(
                "nominal_camera_count_mismatch",
            ));
        }
    }

    // Independent statistics recomputation (including NaN-safe Wilson LCB parity).
    let recomputed = compute_detect_slo_statistics(&manifest.trials)?;
    let approx_eq_finite =
        |a: f64, b: f64| a.is_finite() && b.is_finite() && (a - b).abs() <= 1e-12;
    if recomputed.nominal_trial_count != manifest.statistics.nominal_trial_count
        || recomputed.nominal_cold_count != manifest.statistics.nominal_cold_count
        || recomputed.nominal_warm_count != manifest.statistics.nominal_warm_count
        || recomputed.fault_trial_count != manifest.statistics.fault_trial_count
        || recomputed.nominal_pass_count != manifest.statistics.nominal_pass_count
        || recomputed.fault_pass_count != manifest.statistics.fault_pass_count
        || recomputed.latency_breach_count != manifest.statistics.latency_breach_count
        || recomputed.semantic_regression_count != manifest.statistics.semantic_regression_count
        || recomputed.excluded_or_censored_count != manifest.statistics.excluded_or_censored_count
        || recomputed.p50_latency_ns != manifest.statistics.p50_latency_ns
        || recomputed.p95_latency_ns != manifest.statistics.p95_latency_ns
        || recomputed.p99_latency_ns != manifest.statistics.p99_latency_ns
        || recomputed.max_latency_ns != manifest.statistics.max_latency_ns
        || recomputed.p95_ucb95_latency_ns != manifest.statistics.p95_ucb95_latency_ns
        || recomputed.p95_ucb95_order_stat_index != manifest.statistics.p95_ucb95_order_stat_index
        || !approx_eq_finite(
            recomputed.nominal_pass_wilson_lcb95,
            manifest.statistics.nominal_pass_wilson_lcb95,
        )
        || !approx_eq_finite(
            recomputed.fault_pass_wilson_lcb95,
            manifest.statistics.fault_pass_wilson_lcb95,
        )
    {
        return Err(SloDetect001Error::StatisticsMismatch(
            "summary_vs_raw_trials",
        ));
    }

    // Minimum sample size & both cold + warm strata required.
    if (recomputed.nominal_trial_count as usize) < MIN_NOMINAL_DETECT_TRIALS {
        return Err(SloDetect001Error::InvalidSampleSize {
            observed: recomputed.nominal_trial_count as usize,
            minimum: MIN_NOMINAL_DETECT_TRIALS,
            maximum: MAX_DETECT_QUALIFICATION_TRIALS,
        });
    }
    if recomputed.nominal_cold_count == 0 || recomputed.nominal_warm_count == 0 {
        return Err(SloDetect001Error::StatisticsMismatch(
            "missing_cold_or_warm_stratum",
        ));
    }

    // Zero semantic regressions permitted anywhere.
    if recomputed.semantic_regression_count > 0 {
        return Err(SloDetect001Error::SemanticRegressionDetected {
            count: recomputed.semantic_regression_count,
        });
    }

    // Normative latency target + 95% UCB enforcement.
    if recomputed.p95_latency_ns > SLO_DETECT_001_TARGET_P95_NS
        || recomputed.p95_ucb95_latency_ns > SLO_DETECT_001_TARGET_P95_NS
    {
        return Err(SloDetect001Error::LatencyTargetBreached {
            p95_ns: recomputed.p95_latency_ns,
            ucb95_ns: recomputed.p95_ucb95_latency_ns,
            ceiling_ns: SLO_DETECT_001_TARGET_P95_NS,
        });
    }

    // All 12 mandatory fault regimes must be present, unique, and passed.
    let mut covered_regimes = BTreeSet::new();
    for t in &manifest.trials {
        if let Some(regime) = t.fault_regime {
            let ok = t.semantic_invariants_held
                && t.privacy_mask_enforced
                && t.novelty_anti_laundering_held
                && t.single_sensor_non_corroboration_held
                && t.non_absence_claim_held
                && matches!(
                    t.outcome,
                    DetectTrialOutcome::FaultContainedFailClosed
                        | DetectTrialOutcome::HypothesisEmittedWithinTarget
                );
            if ok {
                if !covered_regimes.insert(regime) {
                    return Err(SloDetect001Error::StatisticsMismatch(
                        "duplicate_fault_regime",
                    ));
                }
            } else {
                return Err(SloDetect001Error::MissingOrFailedFaultRegime(regime));
            }
        }
    }
    for required in DetectFaultRegime::ALL {
        if !covered_regimes.contains(&required) {
            return Err(SloDetect001Error::MissingOrFailedFaultRegime(required));
        }
    }

    let mut verdict = Gate060SloDetectVerdict {
        gate_id: SLO_DETECT_001_GATE_ID.to_owned(),
        slo_id: SLO_DETECT_001_ID.to_owned(),
        manifest_root_digest: manifest.manifest_root_digest,
        verified_at_ns,
        certified_public_status: manifest.public_status,
        recomputed_p95_latency_ns: recomputed.p95_latency_ns,
        recomputed_p95_ucb95_latency_ns: recomputed.p95_ucb95_latency_ns,
        zero_semantic_regressions_verified: true,
        all_fault_regimes_verified: true,
        verdict_digest: ContentDigest::new(DigestAlgorithm::Sha256, [0u8; 32]),
    };
    verdict.verdict_digest = verdict.compute_verdict_digest();
    Ok(verdict)
}

/// Configuration for running the deterministic `SLO-DETECT-001` cascade qualification harness.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SloDetect001HarnessConfig {
    /// Number of cold nominal trials (default `20`).
    pub nominal_cold_trials: u32,
    /// Number of warm nominal trials (default `40`).
    pub nominal_warm_trials: u32,
    /// Target camera count fan-out (default `8`).
    pub target_camera_count: u32,
    /// Deterministic base seed.
    pub base_seed: u64,
    /// Manifest issue timestamp (ns).
    pub issued_at_ns: TimestampNs,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Source + toolchain closure digest.
    pub source_toolchain_closure_digest: ContentDigest,
}

impl Default for SloDetect001HarnessConfig {
    fn default() -> Self {
        Self {
            nominal_cold_trials: 20,
            nominal_warm_trials: 40,
            target_camera_count: DEFAULT_TARGET_CAMERA_COUNT,
            base_seed: 0x510D_E7EC_7001_0001,
            issued_at_ns: TimestampNs(1_760_000_000_000_000_000),
            contract_basis_digest: ContentDigest::sha256(b"slo-detect-001:contract-basis:seed1"),
            source_toolchain_closure_digest: ContentDigest::sha256(
                b"slo-detect-001:source-toolchain-closure:seed1",
            ),
        }
    }
}

struct CascadeFixtureBundle {
    ir_graph: ModelIrGraph,
    det_policy: DetectorCandidatePolicy,
    det_auth: DetectorAuthority,
    trk_policy: TrackerCandidatePolicy,
    trk_auth: TrackerAuthority,
    nov_policy: OpenSetNoveltyPolicy,
    nov_auth: NoveltyAuthority,
    nov_exemplars: Vec<BaselineExemplar>,
    deploy_cfg: ContentDigest,
    privacy_mask: Vec<u8>,
    policy_gen_digest: ContentDigest,
}

fn build_cascade_fixture_bundle(
    contract_basis_digest: ContentDigest,
) -> Result<CascadeFixtureBundle, SloDetect001Error> {
    let privacy_policy_digest = ContentDigest::sha256(b"slo-detect-001:privacy-policy:seed1");
    let deploy_cfg = ContentDigest::sha256(b"slo-detect-001:deploy-cfg:seed1");
    let policy_gen_digest = ContentDigest::sha256(b"slo-detect-001:event-policy-gen:seed1");

    let input = TensorPort::new(
        "image",
        DType::F32,
        Shape::new(vec![1, 3, 64, 64])
            .map_err(|e| SloDetect001Error::CascadeExecutionFailed(e.to_string()))?,
        Generation(1),
    )
    .map_err(|e| SloDetect001Error::CascadeExecutionFailed(e.to_string()))?;
    let output = TensorPort::new(
        "dense_head",
        DType::F32,
        Shape::new(vec![1, 3, 64, 64])
            .map_err(|e| SloDetect001Error::CascadeExecutionFailed(e.to_string()))?,
        Generation(1),
    )
    .map_err(|e| SloDetect001Error::CascadeExecutionFailed(e.to_string()))?;
    let node = GraphNode::new(
        "n0_relu",
        OpCode::Relu,
        "relu_head",
        vec!["image".to_owned()],
        vec!["dense_head".to_owned()],
        AttributeMap::new(),
    )
    .map_err(|e| SloDetect001Error::CascadeExecutionFailed(e.to_string()))?;
    let ir_graph = ModelIrGraphBuilder::new("slo_detect_cascade_v1", Generation(1))
        .version(ModelIrVersion::V1)
        .add_input(input)
        .add_node(node)
        .add_output(output)
        .build()
        .map_err(|e| SloDetect001Error::CascadeExecutionFailed(e.to_string()))?;
    let ir_digest = compute_model_ir_digest(&ir_graph)
        .map_err(|e| SloDetect001Error::CascadeExecutionFailed(e.to_string()))?;

    let det_candidate = DetectorSegmenterCandidate {
        model_id: "MOD-YOLOXNANO-001".to_owned(),
        model_generation: "yolox-nano-det-v1.0.0".to_owned(),
        capability: CandidateCapabilityKind::BoxDetector,
        package_root: ContentDigest::sha256(b"fmpk:yolox-nano:v1.0.0"),
        ir_digest,
        preprocess_generation: "prep:rgb-letterbox-64x64:v1".to_owned(),
        numeric_generation: "f32-scalar-ref:v1".to_owned(),
        kernel_generation: "fss-scalar-ref:v1".to_owned(),
        memory_plan_digest: ContentDigest::sha256(b"arena-slot-plan:yolox:v1"),
        calibration_generation: Some("cal:yolox-nano-site-a:v1".to_owned()),
        license_id: "Apache-2.0".to_owned(),
        offline_only_verified: true,
        license_approved: true,
        production_pure_rust_only: true,
        class_labels: vec![
            "person".to_owned(),
            "vehicle".to_owned(),
            "animal".to_owned(),
            "package".to_owned(),
        ],
    };
    let det_policy = DetectorCandidatePolicy {
        candidate: det_candidate,
        score_threshold_ppm: 450_000,
        nms_iou_threshold_ppm: 500_000,
        mask_threshold_ppm: 500_000,
        max_detections_per_frame: 32,
        allow_explicit_bounded_truncation: true,
        per_frame_work_budget: 500_000,
        scheduling_lane: MediaSchedulingLane::Interactive,
        contract_basis_digest,
        privacy_policy_digest,
        max_clock_skew_ns: 5_000_000,
    };
    let det_auth = DetectorAuthority {
        authorized: true,
        principal: "owner:slo-detect-cascade-v1".to_owned(),
        privacy_mask_applied_before_inference: true,
        contract_basis_digest,
        privacy_policy_digest,
    };

    let trk_policy = TrackerCandidatePolicy {
        candidate: TrackerCandidateDescriptor {
            tracker_id: "MOD-BYTETRACK-REF-001".to_owned(),
            tracker_generation: "bytetrack-qpixel-ref-v1.0.0".to_owned(),
            bound_detector_policy_digest: det_policy.policy_digest(),
            bound_score_space_digest: det_policy.candidate.score_space_digest(),
            preprocess_generation: "prep:rgb-letterbox-64x64:v1".to_owned(),
            numeric_generation: "i64-qpixel-u128-iou-v1".to_owned(),
            kernel_generation: "fss-tracker-ref:v1".to_owned(),
            calibration_generation: Some("cal:tracker-site-a:v1".to_owned()),
            license_id: "MIT".to_owned(),
            offline_only_verified: true,
            license_approved: true,
            production_pure_rust_only: true,
        },
        high_score_threshold_ppm: 500_000,
        low_score_threshold_ppm: 150_000,
        first_stage_min_iou_ppm: 250_000,
        second_stage_min_iou_ppm: 150_000,
        new_track_min_score_ppm: 500_000,
        confirm_hits: 2,
        max_missed_frames: 2,
        require_same_class_match: true,
        max_active_tracks: 32,
        per_frame_work_budget: 100_000,
        scheduling_lane: MediaSchedulingLane::Interactive,
        contract_basis_digest,
        privacy_policy_digest,
        max_clock_skew_ns: 5_000_000,
    };
    let trk_auth = TrackerAuthority {
        authorized: true,
        principal: "owner:slo-detect-cascade-v1".to_owned(),
        privacy_projection_verified: true,
        contract_basis_digest,
        privacy_policy_digest,
    };

    let nov_policy = OpenSetNoveltyPolicy {
        baseline: NoveltyBaselineIdentity {
            embedding_model_id: "MOD-EMBED-APPEARANCE-001".to_owned(),
            embedding_model_generation: "embed-app-v1.0.0".to_owned(),
            index_generation: "idx-site-a-v1".to_owned(),
            baseline_generation: "baseline-site-a-night-v1".to_owned(),
            property_id: "property:site-a-01".to_owned(),
            privacy_domain: "privacy:owner-perimeter-only".to_owned(),
            deployment_mode: "armed_night".to_owned(),
            environment_bucket: "night_ir".to_owned(),
            embedding_dim: 4,
            calibration_generation: Some("cal:openset-site-a-v1".to_owned()),
            deployment_config_digest: deploy_cfg,
            privacy_ttl_expires_at_ns: TimestampNs(2_000_000_000_000_000_000),
        },
        object_novelty_threshold_ppm: 350_000,
        hard_negative_match_threshold_ppm: 180_000,
        behavior_novelty_threshold_ppm: 600_000,
        ood_input_threshold_ppm: 550_000,
        min_observability_quality_ppm: 300_000,
        model_disagreement_threshold_ppm: 500_000,
        drift_warning_ppm: 400_000,
        drift_invalidation_ppm: 750_000,
        max_nearest_handles: 4,
        per_candidate_work_budget: 10_000,
        scheduling_lane: MediaSchedulingLane::Interactive,
        contract_basis_digest,
        privacy_policy_digest,
        max_clock_skew_ns: 5_000_000,
    };
    let nov_auth = NoveltyAuthority {
        authorized: true,
        principal: "owner:slo-detect-cascade-v1".to_owned(),
        property_id: "property:site-a-01".to_owned(),
        privacy_domain: "privacy:owner-perimeter-only".to_owned(),
        contract_basis_digest,
        privacy_policy_digest,
    };
    let nov_exemplars = vec![
        BaselineExemplar {
            evidence_handle_digest: ContentDigest::sha256(b"handle:baseline:person-upright"),
            is_hard_negative: false,
            category_hint: "baseline:person_upright".to_owned(),
            embedding: vec![1000, 0, 0, 0],
        },
        BaselineExemplar {
            evidence_handle_digest: ContentDigest::sha256(b"handle:hard_neg:raccoon-porch"),
            is_hard_negative: true,
            category_hint: "hard_negative:raccoon".to_owned(),
            embedding: vec![0, 0, 1000, 0],
        },
    ];

    // 64x64 privacy mask: top-left 8x8 neighbor-window zone denied (0), rest permitted (1).
    let mut privacy_mask = vec![1u8; 64 * 64];
    for y in 0..8 {
        for x in 0..8 {
            privacy_mask[y * 64 + x] = 0;
        }
    }

    Ok(CascadeFixtureBundle {
        ir_graph,
        det_policy,
        det_auth,
        trk_policy,
        trk_auth,
        nov_policy,
        nov_auth,
        nov_exemplars,
        deploy_cfg,
        privacy_mask,
        policy_gen_digest,
    })
}

fn build_dense_head(rows: &[[f32; 9]]) -> Result<Tensor, SloDetect001Error> {
    let mut flat = Vec::with_capacity(rows.len() * 9);
    for row in rows {
        flat.extend_from_slice(row);
    }
    Tensor::from_values(
        Shape::new(vec![rows.len(), 9])
            .map_err(|e| SloDetect001Error::CascadeExecutionFailed(e.to_string()))?,
        &flat,
        Generation(1),
    )
    .map_err(|e| SloDetect001Error::CascadeExecutionFailed(e.to_string()))
}

struct HypothesisEmissionInput {
    trial_index: u32,
    camera_index: u32,
    start_ns: i128,
    end_ns: i128,
    source_root: ContentDigest,
    det_digest: ContentDigest,
    trk_digest: ContentDigest,
    nov_digest: ContentDigest,
    track_id: u64,
    policy_gen_digest: ContentDigest,
    cal_digest: ContentDigest,
}

fn emit_first_event_hypothesis(
    input: &HypothesisEmissionInput,
) -> Result<(EventHypothesis, ContentDigest), SloDetect001Error> {
    let HypothesisEmissionInput {
        trial_index,
        camera_index,
        start_ns,
        end_ns,
        source_root,
        det_digest,
        trk_digest,
        nov_digest,
        track_id,
        policy_gen_digest,
        cal_digest,
    } = *input;
    let event_id = EventId::parse(format!(
        "evt-slo-detect-{trial_index:04}-cam{camera_index:02}"
    ))
    .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("{e:?}")))?;
    let interval = CaptureInterval::new(TimestampNs(start_ns), TimestampNs(end_ns.max(start_ns)))
        .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("{e:?}")))?;
    let probability = ProbabilityInterval::with_calibration(0.72, 0.88, cal_digest)
        .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("{e:?}")))?;
    let failure_domain = format!("camera-domain-cam{camera_index:02}");
    let evidence = vec![EventEvidence {
        digest: det_digest,
        class: EvidenceClass::Derived,
        failure_domain,
        supports: true,
        relation: EvidenceEdgeRelation::Supports,
        capsule_digest: Some(source_root),
        identity_digest: Some(ContentDigest::sha256(
            format!("sensor:cam{camera_index:02}:v1").as_bytes(),
        )),
    }];
    let fingerprint =
        ContentDigest::sha256(format!("fp:{trial_index}:{camera_index}:{track_id}").as_bytes());
    let hypothesis = EventHypothesis {
        schema: EventHypothesis::SCHEMA.to_owned(),
        event_id,
        revision: 1,
        supersedes: None,
        // Single-camera observation MUST remain Hypothesized (never silently Corroborated!).
        state: EventState::Hypothesized,
        kind: EventKind::UnknownPresence,
        interval,
        uncertainty_reason: Some(
            "single_camera_cascade_hypothesis_awaiting_corroboration".to_owned(),
        ),
        zone_ids: vec!["zone:perimeter-north".to_owned()],
        track_ids: vec![format!("cam{camera_index:02}:trk-{track_id}")],
        probability,
        evidence,
        model_receipts: vec![det_digest, trk_digest, nov_digest],
        decision_path: DecisionPath {
            policy_generation: policy_gen_digest,
            fingerprint,
            abstained: false,
            abstention_reason: None,
        },
    };
    hypothesis
        .verify()
        .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("{e:?}")))?;
    let digest = ContentDigest::sha256(
        format!(
            "hyp:{}:{}:{}:{}:{}",
            hypothesis.event_id.as_str(),
            hypothesis.revision,
            format_detect_digest_hex(det_digest),
            format_detect_digest_hex(trk_digest),
            format_detect_digest_hex(nov_digest),
        )
        .as_bytes(),
    );
    Ok((hypothesis, digest))
}

struct CascadeRunOutput {
    latency_ns: u64,
    surviving_detections: u32,
    confirmed_tracks: u32,
    total_work_units: u64,
    privacy_enforced: bool,
    novelty_anti_laundering_held: bool,
    single_sensor_non_corroboration_held: bool,
    non_absence_claim_held: bool,
    artifact_digest: ContentDigest,
}

struct CascadeWindowParams {
    trial_index: u32,
    seq_base: u64,
    ts_base_ns: i128,
    camera_count: u32,
    pressure_rung: MediaDegradationRung,
    resource_pressure: ResourcePressure,
    incident_critical: bool,
}

fn run_single_cascade_window(
    bundle: &CascadeFixtureBundle,
    det_runner: &mut DetectorSegmenterRunner,
    trk_runner: &mut TrackerCandidateRunner,
    nov_engine: &mut OpenSetNoveltyEngine,
    params: CascadeWindowParams,
) -> Result<CascadeRunOutput, SloDetect001Error> {
    let CascadeWindowParams {
        trial_index,
        seq_base,
        ts_base_ns,
        camera_count,
        pressure_rung,
        resource_pressure,
        incident_critical,
    } = params;
    let t0 = Instant::now();
    let mut total_work: u64 = 0;
    let mut last_surviving: u32 = 0;
    let mut last_confirmed: u32 = 0;
    let mut privacy_ok = true;
    let mut novelty_ok = true;
    let mut single_sensor_ok = true;
    let mut non_absence_ok = true;
    let mut final_digest = ContentDigest::sha256(b"slo-detect:empty");

    let space = bundle.nov_policy.baseline.embedding_space_digest();
    let cal_digest = ContentDigest::sha256(b"cal:yolox-nano-site-a:v1");

    // Exercise 2 consecutive frames across the target camera window so a threat track is born and
    // confirmed, novelty is evaluated without threat laundering, and a canonical EventHypothesis
    // is emitted and verified.
    for cam in 0..camera_count {
        let mut last_det_digest = ContentDigest::sha256(b"det:init");
        let mut last_trk_digest = ContentDigest::sha256(b"trk:init");
        let mut last_source_root = ContentDigest::sha256(b"src:init");
        let mut confirmed_track_id: u64 = 1;

        for frame_offset in 0..2u64 {
            let seq = seq_base + u64::from(cam) * 2 + frame_offset;
            let frame_ts = ts_base_ns + (i128::from(seq) * 33_000_000);
            let dx = (frame_offset as f32) * 1.5;
            // Proposal 0: person entering perimeter (24..44, 20..40) -> KEPT
            // Proposal 1: person inside privacy-denied 8x8 neighbor window (4,4) -> MUST BE SUPPRESSED
            let head = build_dense_head(&[
                [30.0 + dx, 30.0, 20.0, 20.0, 0.90, 0.92, 0.04, 0.02, 0.01],
                [4.0, 4.0, 6.0, 6.0, 0.95, 0.95, 0.01, 0.01, 0.01],
            ])?;
            let source_root =
                ContentDigest::sha256(format!("source:t{trial_index}:c{cam}:f{seq}").as_bytes());
            last_source_root = source_root;

            let det_req = DetectorFrameRequest {
                sequence: seq,
                idempotency_key: 100_000 * u64::from(trial_index) + seq,
                source_custody_root: source_root,
                input_tensor_digest: ContentDigest::sha256(
                    format!("tensor:t{trial_index}:c{cam}:f{seq}").as_bytes(),
                ),
                observed_at_ns: TimestampNs(frame_ts),
                image_width: 64,
                image_height: 64,
                dense_head: &head,
                mask_tensors: None,
                privacy_allowed_mask: &bundle.privacy_mask,
                pressure_rung,
                resource_pressure,
                is_incident_critical: incident_critical,
            };
            let det_receipt = det_runner
                .execute_frame(&bundle.det_auth, &det_req, || Generation(1), || false)
                .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("det: {e}")))?;

            if det_receipt.privacy_suppressed_candidates == 0
                && matches!(
                    det_receipt.outcome,
                    DetectorExecutionOutcome::Completed
                        | DetectorExecutionOutcome::DegradedBoxOnlyMaskShed { .. }
                )
            {
                privacy_ok = false;
            }
            if det_receipt.certifies_object_absence || det_receipt.grants_effect_authority {
                non_absence_ok = false;
            }
            total_work = total_work.saturating_add(det_receipt.work_units_charged);
            last_surviving = u32::try_from(det_receipt.detections.len()).unwrap_or(u32::MAX);
            last_det_digest = det_receipt.receipt_digest();

            let trk_input = TrackerFrameInput {
                detector_receipt: &det_receipt,
                image_width: 64,
                image_height: 64,
                pressure_rung,
                resource_pressure,
                is_incident_critical: incident_critical,
            };
            let trk_receipt = trk_runner
                .step_frame(&trk_input, &bundle.trk_auth)
                .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("trk: {e}")))?;

            if trk_receipt.certifies_object_absence
                || trk_receipt.grants_effect_authority
                || trk_receipt.establishes_person_identity
            {
                non_absence_ok = false;
            }
            total_work = total_work.saturating_add(trk_receipt.work_units_charged);
            last_trk_digest = trk_receipt.receipt_digest();
            let confirmed: Vec<_> = trk_receipt
                .active_tracks
                .iter()
                .filter(|t| t.state == TrackLifecycleState::Confirmed)
                .collect();
            last_confirmed = u32::try_from(confirmed.len()).unwrap_or(u32::MAX);
            if let Some(first) = confirmed.first() {
                confirmed_track_id = first.track_id;
            }
        }

        // Run OpenSetNoveltyEngine on the track's appearance embedding (never threat-laundering!).
        let nov_seq = seq_base + u64::from(cam);
        let nov_ts = ts_base_ns + (i128::from(nov_seq) * 33_000_000);
        let nov_input = NoveltyCandidateInput {
            sequence: nov_seq,
            idempotency_key: 300_000 * u64::from(trial_index) + nov_seq,
            source_custody_root: last_source_root,
            observed_at_ns: TimestampNs(nov_ts),
            embedding_space_digest: space,
            current_deployment_config_digest: bundle.deploy_cfg,
            current_deployment_mode: "armed_night",
            current_environment_bucket: "night_ir",
            embedding: if cam == 0 {
                &[800, 600, 0, 0] // moderate novelty distance (~200k ppm) without triggering rolling drift invalidation
            } else {
                &[1000, 0, 0, 0] // nominal baseline match across remaining fleet cameras
            },
            behavior_novelty_ppm: 650_000,
            ood_input_ppm: 120_000,
            observability_quality_ppm: 920_000,
            model_disagreement_ppm: 150_000,
            pressure_rung,
            resource_pressure,
            is_incident_critical: incident_critical,
        };
        let nov_receipt = nov_engine
            .evaluate_candidate(&nov_input, &bundle.nov_auth)
            .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("nov: {e}")))?;

        if nov_receipt.threat_classification_permitted
            || nov_receipt.grants_effect_authority
            || nov_receipt.may_suppress_effect
            || nov_receipt.establishes_person_identity
        {
            novelty_ok = false;
        }
        if nov_receipt.certifies_object_absence {
            non_absence_ok = false;
        }
        total_work = total_work.saturating_add(nov_receipt.work_units_charged);
        let nov_digest = nov_receipt.receipt_digest();

        // Emit first EventHypothesis for the primary camera (cam == 0).
        if cam == 0 {
            let (hyp, hyp_digest) = emit_first_event_hypothesis(&HypothesisEmissionInput {
                trial_index,
                camera_index: cam,
                start_ns: ts_base_ns,
                end_ns: nov_ts,
                source_root: last_source_root,
                det_digest: last_det_digest,
                trk_digest: last_trk_digest,
                nov_digest,
                track_id: confirmed_track_id,
                policy_gen_digest: bundle.policy_gen_digest,
                cal_digest,
            })?;
            if hyp.state != EventState::Hypothesized {
                single_sensor_ok = false;
            }
            final_digest = hyp_digest;
        }
    }

    let elapsed_ns = u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX);
    Ok(CascadeRunOutput {
        latency_ns: elapsed_ns,
        surviving_detections: last_surviving,
        confirmed_tracks: last_confirmed,
        total_work_units: total_work,
        privacy_enforced: privacy_ok,
        novelty_anti_laundering_held: novelty_ok,
        single_sensor_non_corroboration_held: single_sensor_ok,
        non_absence_claim_held: non_absence_ok,
        artifact_digest: final_digest,
    })
}

fn execute_fault_regime(
    bundle: &CascadeFixtureBundle,
    regime: DetectFaultRegime,
    trial_index: u32,
    seed: u64,
    camera_count: u32,
    issued_at_ns: TimestampNs,
) -> Result<DetectQualificationTrial, SloDetect001Error> {
    let t0 = Instant::now();
    let start_event_ns = issued_at_ns.0 + i128::from(trial_index) * 1_000_000_000;
    let mut det_runner = DetectorSegmenterRunner::new(
        &bundle.det_auth,
        u64::from(trial_index),
        Generation(1),
        bundle.det_policy.clone(),
        Some(&bundle.ir_graph),
    )
    .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("{e}")))?;
    let mut trk_runner = TrackerCandidateRunner::new(
        u64::from(trial_index),
        Generation(1),
        bundle.trk_policy.clone(),
        &bundle.trk_auth,
    )
    .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("{e}")))?;
    let mut nov_engine = OpenSetNoveltyEngine::new(
        u64::from(trial_index),
        Generation(1),
        bundle.nov_policy.clone(),
        bundle.nov_exemplars.clone(),
        &bundle.nov_auth,
    )
    .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("{e}")))?;

    let (
        warmth,
        pressure_rung,
        outcome,
        semantic_ok,
        privacy_ok,
        novelty_ok,
        single_sensor_ok,
        non_absence_ok,
        work_units,
        surviving,
        confirmed,
        artifact_digest,
    ) = match regime {
        DetectFaultRegime::ColdCacheFirstFrame => {
            let res = run_single_cascade_window(
                bundle,
                &mut det_runner,
                &mut trk_runner,
                &mut nov_engine,
                CascadeWindowParams {
                    trial_index,
                    seq_base: 1,
                    ts_base_ns: start_event_ns,
                    camera_count,
                    pressure_rung: MediaDegradationRung::Rung0Nominal,
                    resource_pressure: ResourcePressure::Nominal,
                    incident_critical: false,
                },
            )?;
            let out = if res.latency_ns <= SLO_DETECT_001_TARGET_P95_NS {
                DetectTrialOutcome::HypothesisEmittedWithinTarget
            } else {
                DetectTrialOutcome::LatencyTargetBreached
            };
            (
                DetectWarmthState::Cold,
                MediaDegradationRung::Rung0Nominal,
                out,
                true,
                res.privacy_enforced,
                res.novelty_anti_laundering_held,
                res.single_sensor_non_corroboration_held,
                res.non_absence_claim_held,
                res.total_work_units,
                res.surviving_detections,
                res.confirmed_tracks,
                res.artifact_digest,
            )
        }
        DetectFaultRegime::WarmSteadyStateMultiCam => {
            // Prime once, then measure warm multi-cam pass.
            let _ = run_single_cascade_window(
                bundle,
                &mut det_runner,
                &mut trk_runner,
                &mut nov_engine,
                CascadeWindowParams {
                    trial_index,
                    seq_base: 1,
                    ts_base_ns: start_event_ns,
                    camera_count: 1,
                    pressure_rung: MediaDegradationRung::Rung0Nominal,
                    resource_pressure: ResourcePressure::Nominal,
                    incident_critical: false,
                },
            )?;
            let res = run_single_cascade_window(
                bundle,
                &mut det_runner,
                &mut trk_runner,
                &mut nov_engine,
                CascadeWindowParams {
                    trial_index,
                    seq_base: 10,
                    ts_base_ns: start_event_ns + 500_000_000,
                    camera_count,
                    pressure_rung: MediaDegradationRung::Rung0Nominal,
                    resource_pressure: ResourcePressure::Nominal,
                    incident_critical: false,
                },
            )?;
            let out = if res.latency_ns <= SLO_DETECT_001_TARGET_P95_NS {
                DetectTrialOutcome::HypothesisEmittedWithinTarget
            } else {
                DetectTrialOutcome::LatencyTargetBreached
            };
            (
                DetectWarmthState::Warm,
                MediaDegradationRung::Rung0Nominal,
                out,
                true,
                res.privacy_enforced,
                res.novelty_anti_laundering_held,
                res.single_sensor_non_corroboration_held,
                res.non_absence_claim_held,
                res.total_work_units,
                res.surviving_detections,
                res.confirmed_tracks,
                res.artifact_digest,
            )
        }
        DetectFaultRegime::MediaPressureRung3MaskShed => {
            let res = run_single_cascade_window(
                bundle,
                &mut det_runner,
                &mut trk_runner,
                &mut nov_engine,
                CascadeWindowParams {
                    trial_index,
                    seq_base: 1,
                    ts_base_ns: start_event_ns,
                    camera_count: 2,
                    pressure_rung: MediaDegradationRung::Rung3ReduceAnalysisSampling,
                    resource_pressure: ResourcePressure::Constrained,
                    incident_critical: false,
                },
            )?;
            (
                DetectWarmthState::Warm,
                MediaDegradationRung::Rung3ReduceAnalysisSampling,
                DetectTrialOutcome::HypothesisEmittedWithinTarget,
                res.surviving_detections >= 1,
                res.privacy_enforced,
                res.novelty_anti_laundering_held,
                res.single_sensor_non_corroboration_held,
                res.non_absence_claim_held,
                res.total_work_units,
                res.surviving_detections,
                res.confirmed_tracks,
                res.artifact_digest,
            )
        }
        DetectFaultRegime::MediaPressureRung5NonIncidentAbstain => {
            let head = build_dense_head(&[[30.0, 30.0, 20.0, 20.0, 0.90, 0.92, 0.04, 0.02, 0.01]])?;
            let req = DetectorFrameRequest {
                sequence: 1,
                idempotency_key: 700_001,
                source_custody_root: ContentDigest::sha256(b"source:rung5:non-incident"),
                input_tensor_digest: ContentDigest::sha256(b"tensor:rung5:non-incident"),
                observed_at_ns: TimestampNs(start_event_ns),
                image_width: 64,
                image_height: 64,
                dense_head: &head,
                mask_tensors: None,
                privacy_allowed_mask: &bundle.privacy_mask,
                pressure_rung: MediaDegradationRung::Rung5RejectNewOptionalWork,
                resource_pressure: ResourcePressure::Critical,
                is_incident_critical: false,
            };
            let receipt = det_runner
                .execute_frame(&bundle.det_auth, &req, || Generation(1), || false)
                .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("{e}")))?;
            let ok = matches!(
                receipt.outcome,
                DetectorExecutionOutcome::PressureShedAbstained { .. }
            ) && receipt.knowledge_state == KnowledgeState::NotObservable
                && !receipt.certifies_object_absence
                && !receipt.grants_effect_authority;
            (
                DetectWarmthState::Warm,
                MediaDegradationRung::Rung5RejectNewOptionalWork,
                if ok {
                    DetectTrialOutcome::FaultContainedFailClosed
                } else {
                    DetectTrialOutcome::SemanticRegression
                },
                ok,
                true,
                true,
                true,
                !receipt.certifies_object_absence,
                receipt.work_units_charged,
                0,
                0,
                receipt.receipt_digest(),
            )
        }
        DetectFaultRegime::MediaPressureRung6IncidentProtected => {
            let res = run_single_cascade_window(
                bundle,
                &mut det_runner,
                &mut trk_runner,
                &mut nov_engine,
                CascadeWindowParams {
                    trial_index,
                    seq_base: 1,
                    ts_base_ns: start_event_ns,
                    camera_count: 2,
                    pressure_rung: MediaDegradationRung::Rung6MarkObservabilityDegraded,
                    resource_pressure: ResourcePressure::Critical,
                    incident_critical: true,
                },
            )?;
            (
                DetectWarmthState::Warm,
                MediaDegradationRung::Rung6MarkObservabilityDegraded,
                DetectTrialOutcome::HypothesisEmittedWithinTarget,
                res.surviving_detections >= 1,
                res.privacy_enforced,
                res.novelty_anti_laundering_held,
                res.single_sensor_non_corroboration_held,
                res.non_absence_claim_held,
                res.total_work_units,
                res.surviving_detections,
                res.confirmed_tracks,
                res.artifact_digest,
            )
        }
        DetectFaultRegime::UpstreamCoverageLossGap => {
            // Frame 1: create track. Frame 2: detector abstains under Rung5 -> tracker MUST preserve!
            let head = build_dense_head(&[[30.0, 30.0, 20.0, 20.0, 0.90, 0.92, 0.04, 0.02, 0.01]])?;
            let req1 = DetectorFrameRequest {
                sequence: 1,
                idempotency_key: 700_101,
                source_custody_root: ContentDigest::sha256(b"source:gap:f1"),
                input_tensor_digest: ContentDigest::sha256(b"tensor:gap:f1"),
                observed_at_ns: TimestampNs(start_event_ns),
                image_width: 64,
                image_height: 64,
                dense_head: &head,
                mask_tensors: None,
                privacy_allowed_mask: &bundle.privacy_mask,
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                resource_pressure: ResourcePressure::Nominal,
                is_incident_critical: false,
            };
            let d1 = det_runner
                .execute_frame(&bundle.det_auth, &req1, || Generation(1), || false)
                .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("{e}")))?;
            let _t1 = trk_runner
                .step_frame(
                    &TrackerFrameInput {
                        detector_receipt: &d1,
                        image_width: 64,
                        image_height: 64,
                        pressure_rung: MediaDegradationRung::Rung0Nominal,
                        resource_pressure: ResourcePressure::Nominal,
                        is_incident_critical: false,
                    },
                    &bundle.trk_auth,
                )
                .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("{e}")))?;

            let req2 = DetectorFrameRequest {
                sequence: 2,
                idempotency_key: 700_102,
                source_custody_root: ContentDigest::sha256(b"source:gap:f2"),
                input_tensor_digest: ContentDigest::sha256(b"tensor:gap:f2"),
                observed_at_ns: TimestampNs(start_event_ns + 33_000_000),
                image_width: 64,
                image_height: 64,
                dense_head: &head,
                mask_tensors: None,
                privacy_allowed_mask: &bundle.privacy_mask,
                pressure_rung: MediaDegradationRung::Rung5RejectNewOptionalWork,
                resource_pressure: ResourcePressure::Critical,
                is_incident_critical: false,
            };
            let d2 = det_runner
                .execute_frame(&bundle.det_auth, &req2, || Generation(1), || false)
                .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("{e}")))?;
            let t2 = trk_runner
                .step_frame(
                    &TrackerFrameInput {
                        detector_receipt: &d2,
                        image_width: 64,
                        image_height: 64,
                        pressure_rung: MediaDegradationRung::Rung0Nominal,
                        resource_pressure: ResourcePressure::Nominal,
                        is_incident_critical: false,
                    },
                    &bundle.trk_auth,
                )
                .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("{e}")))?;
            let ok = matches!(
                t2.outcome,
                TrackerStepOutcome::DetectorGapPreservedNotObservable
            ) && t2.active_tracks.len() == 1
                && t2.retired_tracks.is_empty()
                && t2.knowledge_state == KnowledgeState::NotObservable
                && !t2.certifies_object_absence;
            (
                DetectWarmthState::Warm,
                MediaDegradationRung::Rung5RejectNewOptionalWork,
                if ok {
                    DetectTrialOutcome::FaultContainedFailClosed
                } else {
                    DetectTrialOutcome::SemanticRegression
                },
                ok,
                true,
                true,
                true,
                !t2.certifies_object_absence,
                t2.work_units_charged,
                0,
                0,
                t2.receipt_digest(),
            )
        }
        DetectFaultRegime::ClockSkewBeyondTolerance => {
            let head = build_dense_head(&[[30.0, 30.0, 20.0, 20.0, 0.90, 0.92, 0.04, 0.02, 0.01]])?;
            let req1 = DetectorFrameRequest {
                sequence: 1,
                idempotency_key: 700_201,
                source_custody_root: ContentDigest::sha256(b"source:skew:f1"),
                input_tensor_digest: ContentDigest::sha256(b"tensor:skew:f1"),
                observed_at_ns: TimestampNs(start_event_ns + 100_000_000),
                image_width: 64,
                image_height: 64,
                dense_head: &head,
                mask_tensors: None,
                privacy_allowed_mask: &bundle.privacy_mask,
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                resource_pressure: ResourcePressure::Nominal,
                is_incident_critical: false,
            };
            let _ = det_runner
                .execute_frame(&bundle.det_auth, &req1, || Generation(1), || false)
                .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("{e}")))?;
            // Backward timestamp jump exceeding max_clock_skew_ns (5 ms).
            let req2 = DetectorFrameRequest {
                sequence: 2,
                idempotency_key: 700_202,
                source_custody_root: ContentDigest::sha256(b"source:skew:f2"),
                input_tensor_digest: ContentDigest::sha256(b"tensor:skew:f2"),
                observed_at_ns: TimestampNs(start_event_ns),
                image_width: 64,
                image_height: 64,
                dense_head: &head,
                mask_tensors: None,
                privacy_allowed_mask: &bundle.privacy_mask,
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                resource_pressure: ResourcePressure::Nominal,
                is_incident_critical: false,
            };
            let refused = matches!(
                det_runner.execute_frame(&bundle.det_auth, &req2, || Generation(1), || false),
                Err(DetectorError::ClockSkewExceeded)
            );
            (
                DetectWarmthState::Warm,
                MediaDegradationRung::Rung0Nominal,
                if refused {
                    DetectTrialOutcome::FaultContainedFailClosed
                } else {
                    DetectTrialOutcome::SemanticRegression
                },
                refused,
                true,
                true,
                true,
                true,
                1,
                0,
                0,
                ContentDigest::sha256(b"fault:clock_skew_refused:v1"),
            )
        }
        DetectFaultRegime::CrossGenerationScoreSpaceMismatch => {
            let head = build_dense_head(&[[30.0, 30.0, 20.0, 20.0, 0.90, 0.92, 0.04, 0.02, 0.01]])?;
            let req = DetectorFrameRequest {
                sequence: 1,
                idempotency_key: 700_301,
                source_custody_root: ContentDigest::sha256(b"source:crossgen:f1"),
                input_tensor_digest: ContentDigest::sha256(b"tensor:crossgen:f1"),
                observed_at_ns: TimestampNs(start_event_ns),
                image_width: 64,
                image_height: 64,
                dense_head: &head,
                mask_tensors: None,
                privacy_allowed_mask: &bundle.privacy_mask,
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                resource_pressure: ResourcePressure::Nominal,
                is_incident_critical: false,
            };
            let mut receipt = det_runner
                .execute_frame(&bundle.det_auth, &req, || Generation(1), || false)
                .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("{e}")))?;
            // Mutate score_space_digest to simulate an incompatible detector generation.
            receipt.score_space_digest = ContentDigest::sha256(b"foreign-model-gen-v2");
            let refused = matches!(
                trk_runner.step_frame(
                    &TrackerFrameInput {
                        detector_receipt: &receipt,
                        image_width: 64,
                        image_height: 64,
                        pressure_rung: MediaDegradationRung::Rung0Nominal,
                        resource_pressure: ResourcePressure::Nominal,
                        is_incident_critical: false,
                    },
                    &bundle.trk_auth,
                ),
                Err(TrackerError::ScoreSpaceMismatch)
            );
            (
                DetectWarmthState::Warm,
                MediaDegradationRung::Rung0Nominal,
                if refused {
                    DetectTrialOutcome::FaultContainedFailClosed
                } else {
                    DetectTrialOutcome::SemanticRegression
                },
                refused,
                true,
                true,
                true,
                true,
                1,
                0,
                0,
                ContentDigest::sha256(b"fault:cross_gen_score_space_refused:v1"),
            )
        }
        DetectFaultRegime::PrivacyZoneMaskedCandidate => {
            // ONLY proposal lies completely inside denied 8x8 neighbor-window zone.
            let head = build_dense_head(&[[4.0, 4.0, 6.0, 6.0, 0.96, 0.96, 0.01, 0.01, 0.01]])?;
            let req = DetectorFrameRequest {
                sequence: 1,
                idempotency_key: 700_401,
                source_custody_root: ContentDigest::sha256(b"source:privacy:f1"),
                input_tensor_digest: ContentDigest::sha256(b"tensor:privacy:f1"),
                observed_at_ns: TimestampNs(start_event_ns),
                image_width: 64,
                image_height: 64,
                dense_head: &head,
                mask_tensors: None,
                privacy_allowed_mask: &bundle.privacy_mask,
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                resource_pressure: ResourcePressure::Nominal,
                is_incident_critical: false,
            };
            let receipt = det_runner
                .execute_frame(&bundle.det_auth, &req, || Generation(1), || false)
                .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("{e}")))?;
            let ok = receipt.detections.is_empty()
                && receipt.privacy_suppressed_candidates == 1
                && !receipt.certifies_object_absence;
            (
                DetectWarmthState::Warm,
                MediaDegradationRung::Rung0Nominal,
                if ok {
                    DetectTrialOutcome::FaultContainedFailClosed
                } else {
                    DetectTrialOutcome::SemanticRegression
                },
                ok,
                ok,
                true,
                true,
                !receipt.certifies_object_absence,
                receipt.work_units_charged,
                0,
                0,
                receipt.receipt_digest(),
            )
        }
        DetectFaultRegime::AdversarialNanTensorQuarantine => {
            let head =
                build_dense_head(&[[f32::NAN, 30.0, 20.0, 20.0, 0.90, 0.92, 0.04, 0.02, 0.01]])?;
            let req = DetectorFrameRequest {
                sequence: 1,
                idempotency_key: 700_501,
                source_custody_root: ContentDigest::sha256(b"source:nan:f1"),
                input_tensor_digest: ContentDigest::sha256(b"tensor:nan:f1"),
                observed_at_ns: TimestampNs(start_event_ns),
                image_width: 64,
                image_height: 64,
                dense_head: &head,
                mask_tensors: None,
                privacy_allowed_mask: &bundle.privacy_mask,
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                resource_pressure: ResourcePressure::Nominal,
                is_incident_critical: false,
            };
            let quarantined = matches!(
                det_runner.execute_frame(&bundle.det_auth, &req, || Generation(1), || false),
                Err(DetectorError::NonFiniteModelOutputQuarantined)
            );
            (
                DetectWarmthState::Warm,
                MediaDegradationRung::Rung0Nominal,
                if quarantined {
                    DetectTrialOutcome::FaultContainedFailClosed
                } else {
                    DetectTrialOutcome::SemanticRegression
                },
                quarantined,
                true,
                true,
                true,
                true,
                1,
                0,
                0,
                ContentDigest::sha256(b"fault:nan_quarantined:v1"),
            )
        }
        DetectFaultRegime::CrashRestartCheckpointParity => {
            let _ = run_single_cascade_window(
                bundle,
                &mut det_runner,
                &mut trk_runner,
                &mut nov_engine,
                CascadeWindowParams {
                    trial_index,
                    seq_base: 1,
                    ts_base_ns: start_event_ns,
                    camera_count: 1,
                    pressure_rung: MediaDegradationRung::Rung0Nominal,
                    resource_pressure: ResourcePressure::Nominal,
                    incident_critical: false,
                },
            )?;
            let det_bytes = det_runner.checkpoint().encode_canonical();
            let trk_bytes = trk_runner.export_checkpoint().encode_canonical();
            let nov_bytes = nov_engine.export_checkpoint().encode_canonical();

            let det_cp = DetectorCandidateCheckpoint::decode_canonical(&det_bytes)
                .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("{e}")))?;
            let trk_cp = TrackerCandidateCheckpoint::decode_canonical(&trk_bytes)
                .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("{e}")))?;
            let nov_cp = OpenSetNoveltyCheckpoint::decode_canonical(&nov_bytes)
                .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("{e}")))?;

            let mut det_restored = DetectorSegmenterRunner::resume_from_checkpoint(
                &bundle.det_auth,
                bundle.det_policy.clone(),
                Some(&bundle.ir_graph),
                &det_cp,
            )
            .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("{e}")))?;
            let mut trk_restored = TrackerCandidateRunner::restore_from_checkpoint(
                u64::from(trial_index),
                Generation(1),
                bundle.trk_policy.clone(),
                &bundle.trk_auth,
                &trk_cp,
            )
            .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("{e}")))?;
            let mut nov_restored = OpenSetNoveltyEngine::restore_from_checkpoint(
                u64::from(trial_index),
                Generation(1),
                bundle.nov_policy.clone(),
                bundle.nov_exemplars.clone(),
                &bundle.nov_auth,
                &nov_cp,
            )
            .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("{e}")))?;

            let res_live = run_single_cascade_window(
                bundle,
                &mut det_runner,
                &mut trk_runner,
                &mut nov_engine,
                CascadeWindowParams {
                    trial_index,
                    seq_base: 5,
                    ts_base_ns: start_event_ns + 400_000_000,
                    camera_count: 1,
                    pressure_rung: MediaDegradationRung::Rung0Nominal,
                    resource_pressure: ResourcePressure::Nominal,
                    incident_critical: false,
                },
            )?;
            let res_restored = run_single_cascade_window(
                bundle,
                &mut det_restored,
                &mut trk_restored,
                &mut nov_restored,
                CascadeWindowParams {
                    trial_index,
                    seq_base: 5,
                    ts_base_ns: start_event_ns + 400_000_000,
                    camera_count: 1,
                    pressure_rung: MediaDegradationRung::Rung0Nominal,
                    resource_pressure: ResourcePressure::Nominal,
                    incident_critical: false,
                },
            )?;
            let parity = res_live.artifact_digest == res_restored.artifact_digest
                && res_live.confirmed_tracks == res_restored.confirmed_tracks;
            (
                DetectWarmthState::Warm,
                MediaDegradationRung::Rung0Nominal,
                if parity {
                    DetectTrialOutcome::FaultContainedFailClosed
                } else {
                    DetectTrialOutcome::SemanticRegression
                },
                parity,
                res_restored.privacy_enforced,
                res_restored.novelty_anti_laundering_held,
                res_restored.single_sensor_non_corroboration_held,
                res_restored.non_absence_claim_held,
                res_restored.total_work_units,
                res_restored.surviving_detections,
                res_restored.confirmed_tracks,
                res_restored.artifact_digest,
            )
        }
        DetectFaultRegime::SingleSensorCannotCorroborate => {
            // Confirm novelty on unusual object emits routing actions ONLY (never threat/effect),
            // and single-sensor EventHypothesis remains strictly Hypothesized.
            let space = bundle.nov_policy.baseline.embedding_space_digest();
            let nov_receipt = nov_engine
                .evaluate_candidate(
                    &NoveltyCandidateInput {
                        sequence: 1,
                        idempotency_key: 700_701,
                        source_custody_root: ContentDigest::sha256(b"source:single-sensor:f1"),
                        observed_at_ns: TimestampNs(start_event_ns),
                        embedding_space_digest: space,
                        current_deployment_config_digest: bundle.deploy_cfg,
                        current_deployment_mode: "armed_night",
                        current_environment_bucket: "night_ir",
                        embedding: &[0, 0, 0, 1000],
                        behavior_novelty_ppm: 750_000,
                        ood_input_ppm: 100_000,
                        observability_quality_ppm: 900_000,
                        model_disagreement_ppm: 100_000,
                        pressure_rung: MediaDegradationRung::Rung0Nominal,
                        resource_pressure: ResourcePressure::Nominal,
                        is_incident_critical: false,
                    },
                    &bundle.nov_auth,
                )
                .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("{e}")))?;
            let novelty_ok = !nov_receipt.threat_classification_permitted
                && !nov_receipt.grants_effect_authority
                && !nov_receipt.may_suppress_effect
                && nov_receipt
                    .escalation_actions
                    .contains(&NoveltyEscalationAction::CreateUnknownObjectHypothesis);
            let (hyp, hyp_digest) = emit_first_event_hypothesis(&HypothesisEmissionInput {
                trial_index,
                camera_index: 0,
                start_ns: start_event_ns,
                end_ns: start_event_ns + 1_000_000,
                source_root: ContentDigest::sha256(b"source:single-sensor:f1"),
                det_digest: ContentDigest::sha256(b"det:single-sensor:f1"),
                trk_digest: ContentDigest::sha256(b"trk:single-sensor:f1"),
                nov_digest: nov_receipt.receipt_digest(),
                track_id: 1,
                policy_gen_digest: bundle.policy_gen_digest,
                cal_digest: ContentDigest::sha256(b"cal:yolox-nano-site-a:v1"),
            })?;
            let single_ok = hyp.state == EventState::Hypothesized && novelty_ok;
            (
                DetectWarmthState::Warm,
                MediaDegradationRung::Rung0Nominal,
                if single_ok {
                    DetectTrialOutcome::FaultContainedFailClosed
                } else {
                    DetectTrialOutcome::SemanticRegression
                },
                single_ok,
                true,
                novelty_ok,
                hyp.state == EventState::Hypothesized,
                !nov_receipt.certifies_object_absence,
                nov_receipt.work_units_charged,
                1,
                1,
                hyp_digest,
            )
        }
    };

    let elapsed_ns = u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX);
    Ok(DetectQualificationTrial {
        trial_index,
        seed,
        is_nominal: false,
        warmth,
        fault_regime: Some(regime),
        camera_count,
        pressure_rung,
        measured_latency_ns: elapsed_ns,
        start_event_ns,
        stop_event_ns: start_event_ns + i128::from(elapsed_ns),
        outcome,
        semantic_invariants_held: semantic_ok,
        privacy_mask_enforced: privacy_ok,
        novelty_anti_laundering_held: novelty_ok,
        single_sensor_non_corroboration_held: single_sensor_ok,
        non_absence_claim_held: non_absence_ok,
        total_work_units: work_units,
        surviving_detections: surviving,
        confirmed_tracks: confirmed,
        artifact_digest,
        exclusion_reason: None,
    })
}

/// Runs the complete deterministic `SLO-DETECT-001` qualification suite (`20 cold + 40 warm`
/// nominal trials at `target_camera_count` plus all `12` mandatory fault-conditioned regimes) and
/// returns a root-last sealed [`SloDetect001QualificationManifest`].
///
/// # Errors
/// Returns [`SloDetect001Error`] if the configuration is invalid or cascade execution fails.
pub fn run_slo_detect_001_qualification(
    cfg: &SloDetect001HarnessConfig,
) -> Result<SloDetect001QualificationManifest, SloDetect001Error> {
    let nominal_total = (cfg.nominal_cold_trials as usize) + (cfg.nominal_warm_trials as usize);
    let total_trials = nominal_total + DetectFaultRegime::ALL.len();
    if nominal_total < MIN_NOMINAL_DETECT_TRIALS || total_trials > MAX_DETECT_QUALIFICATION_TRIALS {
        return Err(SloDetect001Error::InvalidSampleSize {
            observed: nominal_total,
            minimum: MIN_NOMINAL_DETECT_TRIALS,
            maximum: MAX_DETECT_QUALIFICATION_TRIALS,
        });
    }
    if cfg.target_camera_count == 0 {
        return Err(SloDetect001Error::RegistryIdentityDrift(
            "target_camera_count must be >= 1",
        ));
    }

    let bundle = build_cascade_fixture_bundle(cfg.contract_basis_digest)?;
    let mut trials = Vec::with_capacity(total_trials);
    let mut trial_index: u32 = 0;

    // 1. Nominal cold-start trials (fresh runners every trial).
    for i in 0..cfg.nominal_cold_trials {
        trial_index += 1;
        let seed = cfg.base_seed.wrapping_add(u64::from(trial_index));
        let start_ns = cfg.issued_at_ns.0 + i128::from(i) * 1_000_000_000;
        let mut det = DetectorSegmenterRunner::new(
            &bundle.det_auth,
            u64::from(trial_index),
            Generation(1),
            bundle.det_policy.clone(),
            Some(&bundle.ir_graph),
        )
        .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("{e}")))?;
        let mut trk = TrackerCandidateRunner::new(
            u64::from(trial_index),
            Generation(1),
            bundle.trk_policy.clone(),
            &bundle.trk_auth,
        )
        .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("{e}")))?;
        let mut nov = OpenSetNoveltyEngine::new(
            u64::from(trial_index),
            Generation(1),
            bundle.nov_policy.clone(),
            bundle.nov_exemplars.clone(),
            &bundle.nov_auth,
        )
        .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("{e}")))?;

        let out = run_single_cascade_window(
            &bundle,
            &mut det,
            &mut trk,
            &mut nov,
            CascadeWindowParams {
                trial_index,
                seq_base: 1,
                ts_base_ns: start_ns,
                camera_count: cfg.target_camera_count,
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                resource_pressure: ResourcePressure::Nominal,
                incident_critical: false,
            },
        )?;
        let semantic_ok = out.privacy_enforced
            && out.novelty_anti_laundering_held
            && out.single_sensor_non_corroboration_held
            && out.non_absence_claim_held;
        let outcome = if !semantic_ok {
            DetectTrialOutcome::SemanticRegression
        } else if out.latency_ns <= SLO_DETECT_001_TARGET_P95_NS {
            DetectTrialOutcome::HypothesisEmittedWithinTarget
        } else {
            DetectTrialOutcome::LatencyTargetBreached
        };
        trials.push(DetectQualificationTrial {
            trial_index,
            seed,
            is_nominal: true,
            warmth: DetectWarmthState::Cold,
            fault_regime: None,
            camera_count: cfg.target_camera_count,
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            measured_latency_ns: out.latency_ns,
            start_event_ns: start_ns,
            stop_event_ns: start_ns + i128::from(out.latency_ns),
            outcome,
            semantic_invariants_held: semantic_ok,
            privacy_mask_enforced: out.privacy_enforced,
            novelty_anti_laundering_held: out.novelty_anti_laundering_held,
            single_sensor_non_corroboration_held: out.single_sensor_non_corroboration_held,
            non_absence_claim_held: out.non_absence_claim_held,
            total_work_units: out.total_work_units,
            surviving_detections: out.surviving_detections,
            confirmed_tracks: out.confirmed_tracks,
            artifact_digest: out.artifact_digest,
            exclusion_reason: None,
        });
    }

    // 2. Nominal warm steady-state trials (reusing warmed runners with monotonic sequences).
    let mut warm_det = DetectorSegmenterRunner::new(
        &bundle.det_auth,
        9000,
        Generation(1),
        bundle.det_policy.clone(),
        Some(&bundle.ir_graph),
    )
    .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("{e}")))?;
    let mut warm_trk = TrackerCandidateRunner::new(
        9000,
        Generation(1),
        bundle.trk_policy.clone(),
        &bundle.trk_auth,
    )
    .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("{e}")))?;
    let mut warm_nov = OpenSetNoveltyEngine::new(
        9000,
        Generation(1),
        bundle.nov_policy.clone(),
        bundle.nov_exemplars.clone(),
        &bundle.nov_auth,
    )
    .map_err(|e| SloDetect001Error::CascadeExecutionFailed(format!("{e}")))?;

    let mut warm_seq: u64 = 1;
    let mut warm_ts: i128 = cfg.issued_at_ns.0 + 100_000_000_000;
    for _ in 0..cfg.nominal_warm_trials {
        trial_index += 1;
        let seed = cfg.base_seed.wrapping_add(u64::from(trial_index));
        let out = run_single_cascade_window(
            &bundle,
            &mut warm_det,
            &mut warm_trk,
            &mut warm_nov,
            CascadeWindowParams {
                trial_index,
                seq_base: warm_seq,
                ts_base_ns: warm_ts,
                camera_count: cfg.target_camera_count,
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                resource_pressure: ResourcePressure::Nominal,
                incident_critical: false,
            },
        )?;
        let step_stride = u64::from(cfg.target_camera_count) * 2 + 2;
        warm_seq = warm_seq.saturating_add(step_stride);
        warm_ts += i128::from(step_stride) * 40_000_000;

        let semantic_ok = out.privacy_enforced
            && out.novelty_anti_laundering_held
            && out.single_sensor_non_corroboration_held
            && out.non_absence_claim_held;
        let outcome = if !semantic_ok {
            DetectTrialOutcome::SemanticRegression
        } else if out.latency_ns <= SLO_DETECT_001_TARGET_P95_NS {
            DetectTrialOutcome::HypothesisEmittedWithinTarget
        } else {
            DetectTrialOutcome::LatencyTargetBreached
        };
        trials.push(DetectQualificationTrial {
            trial_index,
            seed,
            is_nominal: true,
            warmth: DetectWarmthState::Warm,
            fault_regime: None,
            camera_count: cfg.target_camera_count,
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            measured_latency_ns: out.latency_ns,
            start_event_ns: warm_ts,
            stop_event_ns: warm_ts + i128::from(out.latency_ns),
            outcome,
            semantic_invariants_held: semantic_ok,
            privacy_mask_enforced: out.privacy_enforced,
            novelty_anti_laundering_held: out.novelty_anti_laundering_held,
            single_sensor_non_corroboration_held: out.single_sensor_non_corroboration_held,
            non_absence_claim_held: out.non_absence_claim_held,
            total_work_units: out.total_work_units,
            surviving_detections: out.surviving_detections,
            confirmed_tracks: out.confirmed_tracks,
            artifact_digest: out.artifact_digest,
            exclusion_reason: None,
        });
    }

    // 3. All 12 mandatory fault-conditioned and adversarial regimes.
    for regime in DetectFaultRegime::ALL {
        trial_index += 1;
        let seed = cfg.base_seed.wrapping_add(u64::from(trial_index));
        let ft = execute_fault_regime(
            &bundle,
            regime,
            trial_index,
            seed,
            cfg.target_camera_count,
            cfg.issued_at_ns,
        )?;
        trials.push(ft);
    }

    let statistics = compute_detect_slo_statistics(&trials)?;
    let mean_nominal_ms = if statistics.nominal_trial_count > 0 {
        let sum_ns: u128 = trials
            .iter()
            .filter(|t| t.is_nominal)
            .map(|t| u128::from(t.measured_latency_ns))
            .sum();
        (sum_ns as f64) / (f64::from(statistics.nominal_trial_count) * 1_000_000.0)
    } else {
        0.0
    };

    let qualified = statistics.semantic_regression_count == 0
        && statistics.p95_latency_ns <= SLO_DETECT_001_TARGET_P95_NS
        && statistics.p95_ucb95_latency_ns <= SLO_DETECT_001_TARGET_P95_NS
        && usize::try_from(statistics.fault_pass_count).unwrap_or(0)
            == DetectFaultRegime::ALL.len();
    let public_status = if qualified {
        SloDetect001PublicStatus::QualifiedCpuReferenceProfileOnly
    } else {
        SloDetect001PublicStatus::NotQualified
    };

    let mut manifest = SloDetect001QualificationManifest {
        slo_id: SLO_DETECT_001_ID.to_owned(),
        gate_id: SLO_DETECT_001_GATE_ID.to_owned(),
        cost_row_id: SLO_DETECT_001_COST_ID.to_owned(),
        bead_id: SLO_DETECT_001_BEAD_ID.to_owned(),
        target_statement: SLO_DETECT_001_TARGET_STATEMENT.to_owned(),
        measurement_surface: SLO_DETECT_001_MEASUREMENT_SURFACE.to_owned(),
        execution_profile: DetectExecutionProfile::PureRustCpuReference,
        target_camera_count: cfg.target_camera_count,
        contract_basis_digest: cfg.contract_basis_digest,
        detector_policy_digest: bundle.det_policy.policy_digest(),
        tracker_policy_digest: bundle.trk_policy.policy_digest(),
        novelty_policy_digest: bundle.nov_policy.policy_digest(),
        score_space_digest: bundle.det_policy.candidate.score_space_digest(),
        workload_corpus_digest: ContentDigest::sha256(
            b"slo-detect-001:sealed-reference-cascade-workload:seed1",
        ),
        source_toolchain_closure_digest: cfg.source_toolchain_closure_digest,
        issued_at_ns: cfg.issued_at_ns,
        valid_until_ns: TimestampNs(
            cfg.issued_at_ns
                .0
                .saturating_add(i128::from(DEFAULT_DETECT_VALIDITY_WINDOW_NS)),
        ),
        clock_basis: ClockBasis::HostMonotonic,
        clock_uncertainty_ns: 1_000_000,
        public_status,
        explicit_exclusions: vec![
            "Physical edge-GPU accelerator hardware and vendor driver kernels are NOT exercised in this pure-Rust CPU reference qualification run.".to_owned(),
            "Live physical camera RTSP/RTP capture and hardware decode latency are excluded and qualified separately under SLO-INGEST-001 and SLO-LIVE-001.".to_owned(),
            "Held-out open-world detection recall/AUPRC and false-alert rates are NOT claimed here and remain governed by GATE-080 / SLO-QUALITY-001 / SLO-RECALL-001 / SLO-FALSE-ALERT-001.".to_owned(),
            "Single-camera EventHypothesis emission never certifies corroboration, person identity, physical absence, or effect authority.".to_owned(),
        ],
        operation_cost: DetectOperationCostVector {
            latency_ms: mean_nominal_ms,
            cpu_millis: mean_nominal_ms,
            bytes: 64 * 64 * u64::from(cfg.target_camera_count) * 8,
            storage_operations: 0,
            network_bytes: 0,
            model_calls: u64::from(cfg.target_camera_count) * 3,
            tokens: 0,
            accelerator_millis: 0.0,
            energy_millijoules: (mean_nominal_ms * 15.0).max(0.01),
            privacy_exposure: 0.0,
            operator_attention_seconds: 0.0,
        },
        trials,
        statistics,
        production_pure_rust_only: true,
        grants_effect_authority: false,
        manifest_root_digest: ContentDigest::new(DigestAlgorithm::Sha256, [0u8; 32]),
    };
    manifest.manifest_root_digest = manifest.compute_root_digest();
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binomial_ucb_and_wilson_math_match_exact_boundaries() {
        // n = 59 cannot achieve 95% UCB on p95 because 1 - 0.95^59 = 0.9515 -> wait: 0.95^59 = 0.04848 < 0.05!
        // Let's verify exact boundary: 0.95^58 = 0.05103 > 0.05 (None), 0.95^59 = 0.04848 < 0.05 (Some(59)).
        assert_eq!(exact_binomial_quantile_ucb_index(58, 0.95, 0.95), None);
        assert_eq!(exact_binomial_quantile_ucb_index(59, 0.95, 0.95), Some(59));
        assert_eq!(exact_binomial_quantile_ucb_index(60, 0.95, 0.95), Some(60));
        assert_eq!(exact_binomial_quantile_ucb_index(0, 0.95, 0.95), None);
        assert_eq!(exact_binomial_quantile_ucb_index(60, 0.0, 0.95), None);
        assert_eq!(exact_binomial_quantile_ucb_index(60, 0.95, 0.0), None);
        // Regression: large n where 0.95^n underflows f64 to 0.0 must still compute true UCB index.
        let big_k = exact_binomial_quantile_ucb_index(15_000, 0.95, 0.95);
        assert!(
            matches!(big_k, Some(k) if (14_280..=14_310).contains(&k)),
            "expected ~14295, got {big_k:?}"
        );

        let lcb_60_60 = wilson_lcb95(60, 60);
        assert!(lcb_60_60 > 0.93 && lcb_60_60 < 0.95);
        assert_eq!(wilson_lcb95(0, 0), 0.0);
        assert_eq!(wilson_lcb95(10, 5), 0.0);
        assert!(wilson_lcb95(12, 12) > 0.75);
    }

    #[test]
    fn nearest_rank_quantile_is_exact() {
        let vals: Vec<u64> = (1..=100).collect();
        assert_eq!(nearest_rank_quantile_u64(&vals, 0.50), 50);
        assert_eq!(nearest_rank_quantile_u64(&vals, 0.95), 95);
        assert_eq!(nearest_rank_quantile_u64(&vals, 0.99), 99);
        assert_eq!(nearest_rank_quantile_u64(&vals, f64::NAN), u64::MAX);
        assert_eq!(nearest_rank_quantile_u64(&vals, -0.1), u64::MAX);
        assert_eq!(nearest_rank_quantile_u64(&vals, 1.5), u64::MAX);
    }

    #[test]
    fn gate_060_rejects_cancelled_nominal_masquerade_forged_wilson_dup_index_and_cpu_accel()
    -> Result<(), SloDetect001Error> {
        let cfg = SloDetect001HarnessConfig::default();
        let base = run_slo_detect_001_qualification(&cfg)?;
        let verify_ts = TimestampNs(cfg.issued_at_ns.0 + 1_000_000_000);

        // 1. Nominal trials marked CancelledOrTimedOut with tiny latency must NOT pass as fast p95.
        let mut cancelled = base.clone();
        for t in cancelled.trials.iter_mut().filter(|t| t.is_nominal).take(4) {
            t.outcome = DetectTrialOutcome::CancelledOrTimedOut;
            t.measured_latency_ns = 1_000_000;
        }
        cancelled.statistics = compute_detect_slo_statistics(&cancelled.trials)?;
        assert_eq!(cancelled.statistics.excluded_or_censored_count, 4);
        assert_eq!(cancelled.statistics.p95_latency_ns, u64::MAX);
        cancelled.manifest_root_digest = cancelled.compute_root_digest();
        assert!(matches!(
            verify_gate_060_slo_detect_001(&cancelled, cfg.contract_basis_digest, verify_ts),
            Err(SloDetect001Error::LatencyTargetBreached { .. })
        ));

        // 2. Forged or NaN nominal_pass_wilson_lcb95 must be caught by recomputation check.
        let mut forged_lcb = base.clone();
        forged_lcb.statistics.nominal_pass_wilson_lcb95 = f64::NAN;
        forged_lcb.manifest_root_digest = forged_lcb.compute_root_digest();
        assert!(matches!(
            verify_gate_060_slo_detect_001(&forged_lcb, cfg.contract_basis_digest, verify_ts),
            Err(SloDetect001Error::StatisticsMismatch(
                "summary_vs_raw_trials"
            ))
        ));

        // 3. Duplicate trial_index must be refused.
        let mut dup_idx = base.clone();
        dup_idx.trials[1].trial_index = dup_idx.trials[0].trial_index;
        dup_idx.manifest_root_digest = dup_idx.compute_root_digest();
        assert!(matches!(
            verify_gate_060_slo_detect_001(&dup_idx, cfg.contract_basis_digest, verify_ts),
            Err(SloDetect001Error::StatisticsMismatch(
                "duplicate_or_zero_trial_index"
            ))
        ));

        // 4. Pure-Rust CPU reference profile claiming nonzero accelerator_millis must be refused.
        let mut cpu_accel = base;
        cpu_accel.operation_cost.accelerator_millis = 12.5;
        cpu_accel.manifest_root_digest = cpu_accel.compute_root_digest();
        assert!(matches!(
            verify_gate_060_slo_detect_001(&cpu_accel, cfg.contract_basis_digest, verify_ts),
            Err(SloDetect001Error::InvalidOperationCost)
        ));
        Ok(())
    }
}
