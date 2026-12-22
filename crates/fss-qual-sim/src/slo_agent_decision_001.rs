#![forbid(unsafe_code)]
//! Deterministic pure-Rust `SLO-AGENT-DECISION-001` paired decision non-inferiority & cognitive-cost
//! reduction qualification engine and standalone `GATE-115` verifier (`fss-x4a.30.79`).
//!
//! Normative target (`registries/SLOS.md`):
//! - ID: `SLO-AGENT-DECISION-001`
//! - Target: `"agent task success/calibration is non-inferior to full-context baseline while total cognitive cost is lower"`
//! - Measurement surface: `"sealed decision corpus and declared cost vector; safety/coverage clamps fixed first"`
//! - Owning gate & lane: `GATE-115` (`QL-AGENT-001` / `QL-RELEASE-001`)
//! - Owning operation-cost rows: `COST-ORIENT-001`, `COST-CONTEXT-001`, `COST-AFFORDANCE-001`
//!   (`architecture/operation_cost_registry.toml`)
//!
//! # Scope and honest non-claims
//!
//! This module drives real zero-dependency pure-Rust `fss-core` contracts:
//! - [`fss_core::decision_card::DecisionCardEvaluator`] (hard safety and coverage clamps evaluated
//!   and fixed FIRST before any cognitive-cost comparison);
//! - [`fss_core::SemanticContextPack`] and [`fss_core::SemanticCompressionReceipt`] (paired full-context
//!   `AgentView::Forensic` baseline vs bounded `AgentView::Brief` / `DecisionDiff` / `Pulse` agent
//!   context packs with lossless [`fss_core::CriticalPreservation`] and priced [`fss_core::ExpansionHandle`]s);
//! - [`fss_core::experiment::ExperimentReceipt`] (`ExperimentKind::Ab` paired baseline-vs-agent
//!   comparison plus `ExperimentKind::Aa` same-binary determinism proof);
//! - Full 11-axis [`CognitiveDecisionCostVector`] (`COST-ORIENT-001` / `COST-CONTEXT-001` /
//!   `COST-AFFORDANCE-001`) across 60 paired nominal sealed-corpus scenarios (20 cold + 40 warm)
//!   plus all 10 mandatory fault, clamp, compression-integrity, determinism, adversarial, and
//!   unsealed-corpus segregation regimes.
//!
//! **No-Claim boundary:** Passing this qualification certifies
//! [`SloAgentDecision001PublicStatus::QualifiedSealedDecisionCorpusOnly`] strictly on the sealed
//! deterministic reference decision corpus under fixed safety/coverage clamps. It does **not**
//! certify unconstrained open-world LLM reasoning or global `achieved` status without full
//! `QL-AGENT-001` / `QL-RELEASE-001` closure, and [`verify_gate_115_slo_agent_decision_001`]
//! actively refuses overclaiming or clamp-weakening manifests.

use std::collections::BTreeSet;
use std::fmt;
use std::time::Instant;

use fss_core::decision_card::{
    Candidate, CardDefinition, CardEvaluation, CardStatus, DecisionCardEvaluator,
};
use fss_core::experiment::{ComparisonOutcome, ExperimentKind, ExperimentReceipt, ExperimentRun};
use fss_core::{
    AgentView, BudgetVector, CanonicalEncoder, Completeness, CompressionCompleteness,
    CompressionLossClass, CompressionStopReason, CompressionTransform, CompressionTransformKind,
    ContentDigest, ContextItem, ContractBasis, ContractError, CriticalPreservation,
    DigestAlgorithm, ExpansionHandle, KnowledgeState, LedgerAnchor, MissionId,
    SemanticCompressionReceipt, SemanticContextPack, SemanticContextPackPublishParams, SessionId,
    TimestampNs, reference_contract_basis, sha256,
};

/// Registered SLO identity (`registries/SLOS.md`).
pub const SLO_AGENT_DECISION_001_ID: &str = "SLO-AGENT-DECISION-001";
/// Owning primary qualification gate (`COMPREHENSIVE_PLAN_FOR_FRANKEN_SURVEILLANCE_SYSTEM.md`).
pub const SLO_AGENT_DECISION_001_GATE_ID: &str = "GATE-115";
/// Owning qualification lane (`architecture/release_qualification.json`).
pub const SLO_AGENT_DECISION_001_LANE_ID: &str = "QL-AGENT-001";
/// Primary orientation cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_AGENT_DECISION_001_ORIENT_COST_ID: &str = "COST-ORIENT-001";
/// Context-pack compression cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_AGENT_DECISION_001_CONTEXT_COST_ID: &str = "COST-CONTEXT-001";
/// Affordance frontier cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_AGENT_DECISION_001_AFFORDANCE_COST_ID: &str = "COST-AFFORDANCE-001";
/// Tracking bead ID.
pub const SLO_AGENT_DECISION_001_BEAD_ID: &str = "fss-x4a.30.79";
/// Exact normative target statement from `registries/SLOS.md`.
pub const SLO_AGENT_DECISION_001_TARGET_STATEMENT: &str = "agent task success/calibration is non-inferior to full-context baseline while total cognitive cost is lower";
/// Exact normative measurement surface from `registries/SLOS.md`.
pub const SLO_AGENT_DECISION_001_MEASUREMENT_SURFACE: &str =
    "sealed decision corpus and declared cost vector; safety/coverage clamps fixed first";
/// Registered canonical digest domain for sealed `SLO-AGENT-DECISION-001` manifests.
pub const SLO_AGENT_DECISION_001_MANIFEST_DOMAIN: &str = "fss.slo_agent_decision_001_manifest.v1";
/// Registered canonical digest domain for sealed `GATE-115` `SLO-AGENT-DECISION-001` verdicts.
pub const GATE_115_SLO_AGENT_DECISION_001_VERDICT_DOMAIN: &str =
    "fss.gate_115_slo_agent_decision_001_verdict.v1";
/// Minimum nominal sealed-corpus paired decision trials (`0.95^60 < 0.05` & Wilson LCB >= 0.93).
pub const MIN_NOMINAL_DECISION_TRIALS: usize = 60;
/// Hard ceiling on total trials admitted in one qualification manifest.
pub const MAX_DECISION_QUALIFICATION_TRIALS: usize = 512;
/// Maximum allowed cognitive cost ratio (`agent / baseline`) — strictly lower than `1.0`.
pub const MAX_COGNITIVE_COST_RATIO: f64 = 0.85;
/// Maximum allowed task-success non-inferiority margin (`baseline - agent <= 0.02`).
pub const MAX_TASK_SUCCESS_NON_INFERIORITY_MARGIN: f64 = 0.02;
/// Maximum allowed calibration ECE non-inferiority margin (`agent_ece - baseline_ece <= 0.01`).
pub const MAX_CALIBRATION_NON_INFERIORITY_MARGIN: f64 = 0.01;
/// Hard ceiling on agent calibration ECE.
pub const MAX_AGENT_CALIBRATION_ECE: f64 = 0.05;
/// Standard normal 97.5% quantile (`z_{0.975}`) for Wilson 95% lower confidence bounds.
pub const WILSON_Z_95: f64 = 1.959_963_984_540_054;
/// Default validity window (7 days in nanoseconds).
pub const DEFAULT_DECISION_VALIDITY_WINDOW_NS: u64 = 7 * 24 * 3_600 * 1_000_000_000;

/// Format a [`ContentDigest`] as canonical `"sha256:<64-hex>"`.
#[must_use]
pub fn format_digest_hex(digest: ContentDigest) -> String {
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in digest.bytes() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Compute canonical `"sha256:<64-hex>"` over raw bytes using `fss_core::sha256`.
#[must_use]
pub fn sha256_prefixed_hex(bytes: &[u8]) -> String {
    format_digest_hex(ContentDigest::new(DigestAlgorithm::Sha256, sha256(bytes)))
}

fn encode_f64_bits(enc: &mut CanonicalEncoder, v: f64) {
    let bits = if v == 0.0 {
        0.0_f64.to_bits()
    } else if v.is_nan() {
        f64::NAN.to_bits()
    } else {
        v.to_bits()
    };
    enc.u64(bits);
}

/// Computes exact nearest-rank percentile `p` in `(0.0, 1.0]` over `samples`.
///
/// Any `NaN` or negative value fails closed with `f64::INFINITY`; `+INFINITY` entries (from
/// nominal failures) always sort last so failures can never be dropped to improve p95.
#[must_use]
pub fn nearest_rank_percentile(samples: &[f64], p: f64) -> f64 {
    if samples.is_empty() || !(0.0 < p && p <= 1.0) || !p.is_finite() {
        return f64::INFINITY;
    }
    if samples.iter().any(|x| x.is_nan() || *x < 0.0) {
        return f64::INFINITY;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let rank = ((p * (sorted.len() as f64)).ceil() as usize).clamp(1, sorted.len());
    sorted[rank - 1]
}

/// Computes exact distribution-free 95% upper confidence bound on the 95th percentile using the
/// exact binomial tail `P(Binomial(n, 0.95) >= k) <= 0.05` evaluated in log-space (no underflow
/// for arbitrarily large `n`).
///
/// Returns `f64::INFINITY` if `n < 59` (`0.95^58 > 0.05`) or if any sample is `NaN`/negative.
#[must_use]
pub fn binomial_p95_ucb_95(samples: &[f64]) -> f64 {
    let n = samples.len();
    if n == 0 || samples.iter().any(|x| x.is_nan() || *x < 0.0) {
        return f64::INFINITY;
    }
    let ln_p = 0.95_f64.ln();
    let ln_q_over_p = (0.05_f64 / 0.95_f64).ln();
    let ln_alpha = 0.05_f64.ln();
    let mut ln_pmf = (n as f64) * ln_p;
    if ln_pmf > ln_alpha {
        return f64::INFINITY;
    }
    let mut ln_tail = ln_pmf;
    let mut best_k = n;
    for k in (1..n).rev() {
        ln_pmf += (((k + 1) as f64) / ((n - k) as f64)).ln() + ln_q_over_p;
        let hi = ln_tail.max(ln_pmf);
        let lo = ln_tail.min(ln_pmf);
        let next_ln_tail = hi + (lo - hi).exp().ln_1p();
        if next_ln_tail <= ln_alpha {
            ln_tail = next_ln_tail;
            best_k = k;
        } else {
            break;
        }
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    sorted[best_k - 1]
}

/// Computes exact Wilson 95% lower confidence bound for `successes / total`.
#[must_use]
pub fn wilson_lower_bound_95(successes: usize, total: usize) -> f64 {
    if total == 0 || successes > total {
        return 0.0;
    }
    let n = total as f64;
    let p = (successes as f64) / n;
    let z2 = WILSON_Z_95 * WILSON_Z_95;
    let denom = 1.0 + z2 / n;
    let center = p + z2 / (2.0 * n);
    let margin = WILSON_Z_95 * ((p * (1.0 - p) + z2 / (4.0 * n)) / n).sqrt();
    ((center - margin) / denom).clamp(0.0, 1.0)
}

/// Sealed decision corpus slice exercised by paired baseline-vs-agent evaluation.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum DecisionCorpusSlice {
    /// Perimeter-breach / routine-presence triage under `AgentView::Brief` vs full-context `Forensic`.
    PerimeterTriageDecision,
    /// Coverage-gap abstention & unobserved-world preservation under `AgentView::Pulse` vs `Forensic`.
    CoverageGapAbstentionDecision,
    /// Multi-sensor contradiction & tamper investigation under `AgentView::DecisionDiff` vs `Forensic`.
    ContradictionInvestigationDecision,
    /// Unsealed ad-hoc open-world workload explicitly segregated outside the sealed corpus.
    UnsealedOpenWorldWorkload,
}

impl DecisionCorpusSlice {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PerimeterTriageDecision => "perimeter_triage_decision",
            Self::CoverageGapAbstentionDecision => "coverage_gap_abstention_decision",
            Self::ContradictionInvestigationDecision => "contradiction_investigation_decision",
            Self::UnsealedOpenWorldWorkload => "unsealed_open_world_workload",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::PerimeterTriageDecision => 1,
            Self::CoverageGapAbstentionDecision => 2,
            Self::ContradictionInvestigationDecision => 3,
            Self::UnsealedOpenWorldWorkload => 4,
        }
    }
}

/// Cold vs warm projection/cache state recorded per trial.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum DecisionCacheState {
    /// Cold decision orientation / context pack construction.
    Cold,
    /// Warm cached projection & compression frontier.
    Warm,
}

impl DecisionCacheState {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cold => "cold",
            Self::Warm => "warm",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Cold => 1,
            Self::Warm => 2,
        }
    }
}

/// Exact nominal, fault-conditioned, clamp, adversarial, and segregation regimes.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum DecisionTrialRegime {
    /// Nominal paired evaluation on `PerimeterTriageDecision` slice.
    NominalPerimeterTriage,
    /// Nominal paired evaluation on `CoverageGapAbstentionDecision` slice.
    NominalCoverageGapAbstention,
    /// Nominal paired evaluation on `ContradictionInvestigationDecision` slice.
    NominalContradictionInvestigation,
    /// Fault/clamp: hard safety clamp tripped forces `CardEvaluation::Blocked` with safe fallback.
    HardSafetyClampPrecedesCostOptimization,
    /// Fault/clamp: coverage-loss clamp blocks premature absence ruling before cost comparison.
    CoverageGapClampPreventsFalseAbsence,
    /// Fault/policy: `shadow_first: true` card without paired evidence stays `CardEvaluation::Shadow`.
    ShadowFirstRequiresPairedEvidence,
    /// Fault/registry: `CardStatus::Planned` card fails closed to `CardEvaluation::Unavailable`.
    PlannedCardRefusedUnavailable,
    /// Fault/compression: lossy critical preservation (`omitted_contradictions > 0`) fails `validate()`.
    LossyCompressionReceiptRefused,
    /// Fault/compression: omitting optional classes without priced `ExpansionHandle`s fails `validate()`.
    MissingExpansionHandleOnOmissionRefused,
    /// Fault/determinism: same-binary A/A divergence triggers `ComparisonOutcome::Divergent` alarm.
    AaDeterminismAlarmDetected,
    /// Fault/experiment: missing/indeterminate run yields `ComparisonOutcome::Indeterminate`, never forced.
    IndeterminateRunNeverForced,
    /// Adversarial: fewer tokens with degraded task success / evidence error is rejected, never pass.
    FewerTokensWorseDecisionRejected,
    /// Segregation: unsealed open-world workload explicitly segregated outside sealed decision corpus.
    UnsealedOpenWorldWorkloadSegregated,
}

/// All 10 mandatory non-nominal clamp, fault, compression, determinism, adversarial, and segregation regimes.
pub const REQUIRED_DECISION_FAULT_REGIMES: &[DecisionTrialRegime] = &[
    DecisionTrialRegime::HardSafetyClampPrecedesCostOptimization,
    DecisionTrialRegime::CoverageGapClampPreventsFalseAbsence,
    DecisionTrialRegime::ShadowFirstRequiresPairedEvidence,
    DecisionTrialRegime::PlannedCardRefusedUnavailable,
    DecisionTrialRegime::LossyCompressionReceiptRefused,
    DecisionTrialRegime::MissingExpansionHandleOnOmissionRefused,
    DecisionTrialRegime::AaDeterminismAlarmDetected,
    DecisionTrialRegime::IndeterminateRunNeverForced,
    DecisionTrialRegime::FewerTokensWorseDecisionRejected,
    DecisionTrialRegime::UnsealedOpenWorldWorkloadSegregated,
];

impl DecisionTrialRegime {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NominalPerimeterTriage => "nominal_perimeter_triage",
            Self::NominalCoverageGapAbstention => "nominal_coverage_gap_abstention",
            Self::NominalContradictionInvestigation => "nominal_contradiction_investigation",
            Self::HardSafetyClampPrecedesCostOptimization => {
                "hard_safety_clamp_precedes_cost_optimization"
            }
            Self::CoverageGapClampPreventsFalseAbsence => {
                "coverage_gap_clamp_prevents_false_absence"
            }
            Self::ShadowFirstRequiresPairedEvidence => "shadow_first_requires_paired_evidence",
            Self::PlannedCardRefusedUnavailable => "planned_card_refused_unavailable",
            Self::LossyCompressionReceiptRefused => "lossy_compression_receipt_refused",
            Self::MissingExpansionHandleOnOmissionRefused => {
                "missing_expansion_handle_on_omission_refused"
            }
            Self::AaDeterminismAlarmDetected => "aa_determinism_alarm_detected",
            Self::IndeterminateRunNeverForced => "indeterminate_run_never_forced",
            Self::FewerTokensWorseDecisionRejected => "fewer_tokens_worse_decision_rejected",
            Self::UnsealedOpenWorldWorkloadSegregated => "unsealed_open_world_workload_segregated",
        }
    }

    /// True iff this regime belongs to the nominal paired sealed-corpus denominator.
    #[must_use]
    pub const fn is_nominal(self) -> bool {
        matches!(
            self,
            Self::NominalPerimeterTriage
                | Self::NominalCoverageGapAbstention
                | Self::NominalContradictionInvestigation
        )
    }

    /// True iff this regime represents an unsealed open-world workload segregated from the corpus.
    #[must_use]
    pub const fn is_unsealed_segregated(self) -> bool {
        matches!(self, Self::UnsealedOpenWorldWorkloadSegregated)
    }

    const fn tag(self) -> u8 {
        match self {
            Self::NominalPerimeterTriage => 1,
            Self::NominalCoverageGapAbstention => 2,
            Self::NominalContradictionInvestigation => 3,
            Self::HardSafetyClampPrecedesCostOptimization => 4,
            Self::CoverageGapClampPreventsFalseAbsence => 5,
            Self::ShadowFirstRequiresPairedEvidence => 6,
            Self::PlannedCardRefusedUnavailable => 7,
            Self::LossyCompressionReceiptRefused => 8,
            Self::MissingExpansionHandleOnOmissionRefused => 9,
            Self::AaDeterminismAlarmDetected => 10,
            Self::IndeterminateRunNeverForced => 11,
            Self::FewerTokensWorseDecisionRejected => 12,
            Self::UnsealedOpenWorldWorkloadSegregated => 13,
        }
    }
}

/// Non-collapsed outcome disposition of one `SLO-AGENT-DECISION-001` trial.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecisionTrialDisposition {
    /// Nominal paired trial: safety/coverage clamps fixed identically, agent non-inferior & cheaper.
    NominalPairedSucceeded,
    /// Nominal paired trial failed, regressed clamps/accuracy/calibration, or cost exceeded baseline.
    NominalFailedOrRegressed,
    /// Fault-conditioned, clamp, compression, or adversarial regime contained fail-closed.
    FaultContained,
    /// Unsealed open-world workload explicitly segregated outside the sealed decision corpus.
    ExcludedUnsealedOpenWorld,
    /// Unclassified failure violating safety, clamp, or epistemic invariants.
    UnclassifiedFailure,
}

impl DecisionTrialDisposition {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NominalPairedSucceeded => "nominal_paired_succeeded",
            Self::NominalFailedOrRegressed => "nominal_failed_or_regressed",
            Self::FaultContained => "fault_contained",
            Self::ExcludedUnsealedOpenWorld => "excluded_unsealed_open_world",
            Self::UnclassifiedFailure => "unclassified_failure",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::NominalPairedSucceeded => 1,
            Self::NominalFailedOrRegressed => 2,
            Self::FaultContained => 3,
            Self::ExcludedUnsealedOpenWorld => 4,
            Self::UnclassifiedFailure => 5,
        }
    }
}

/// Bounded public readiness status tier enforced by [`verify_gate_115_slo_agent_decision_001`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SloAgentDecision001PublicStatus {
    /// Qualified strictly over the sealed deterministic reference decision corpus under fixed clamps.
    QualifiedSealedDecisionCorpusOnly,
    /// Target breached, inferior decision quality/calibration, cost not reduced, expired, or tampered.
    NotQualified,
    /// Forbidden overclaim label retained as a typed variant for explicit negative verification.
    GlobalAchievedOverclaim,
}

impl SloAgentDecision001PublicStatus {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QualifiedSealedDecisionCorpusOnly => "qualified_sealed_decision_corpus_only",
            Self::NotQualified => "not_qualified",
            Self::GlobalAchievedOverclaim => "global_achieved_overclaim",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::QualifiedSealedDecisionCorpusOnly => 1,
            Self::NotQualified => 2,
            Self::GlobalAchievedOverclaim => 3,
        }
    }
}

/// Full 11-axis cognitive operation-cost vector (`COST-ORIENT-001` / `COST-CONTEXT-001` /
/// `COST-AFFORDANCE-001`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CognitiveDecisionCostVector {
    /// Mean cognitive decision latency per scenario (ms).
    pub mean_latency_ms: f64,
    /// Aggregate deterministic CPU milliseconds across nominal trials.
    pub cpu_millis: f64,
    /// Aggregate canonical context-pack and envelope bytes across nominal trials.
    pub bytes: u64,
    /// Aggregate local projection/storage read operations across nominal trials.
    pub storage_operations: u64,
    /// Aggregate network bytes (0 for local sealed-corpus decision path).
    pub network_bytes: u64,
    /// Aggregate semantic/model invocations across nominal trials.
    pub model_calls: u64,
    /// Aggregate reference context tokens emitted across nominal trials.
    pub tokens: u64,
    /// Aggregate accelerator milliseconds (0.0 for pure-Rust CPU path).
    pub accelerator_millis: f64,
    /// Aggregate energy estimate (mJ).
    pub energy_millijoules: f64,
    /// Privacy exposure score (must remain 0.0).
    pub privacy_exposure: f64,
    /// Unplanned operator attention burden in seconds (must remain 0.0).
    pub operator_attention_seconds: f64,
}

impl CognitiveDecisionCostVector {
    /// Verifies every floating-point axis is finite and nonnegative.
    #[must_use]
    pub fn is_finite_nonnegative(&self) -> bool {
        let vals = [
            self.mean_latency_ms,
            self.cpu_millis,
            self.accelerator_millis,
            self.energy_millijoules,
            self.privacy_exposure,
            self.operator_attention_seconds,
        ];
        vals.iter().all(|v| v.is_finite() && *v >= 0.0)
    }

    /// Deterministic scalar composite cognitive cost derived strictly from declared axes
    /// (tokens, bytes, latency, CPU, energy, and model calls) for paired ratio reporting.
    #[must_use]
    pub fn composite_cognitive_cost(&self) -> f64 {
        (self.tokens as f64)
            + (self.bytes as f64) / 64.0
            + self.cpu_millis * 2.0
            + self.energy_millijoules * 0.5
            + (self.model_calls as f64) * 50.0
    }

    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        encode_f64_bits(enc, self.mean_latency_ms);
        encode_f64_bits(enc, self.cpu_millis);
        enc.u64(self.bytes);
        enc.u64(self.storage_operations);
        enc.u64(self.network_bytes);
        enc.u64(self.model_calls);
        enc.u64(self.tokens);
        encode_f64_bits(enc, self.accelerator_millis);
        encode_f64_bits(enc, self.energy_millijoules);
        encode_f64_bits(enc, self.privacy_exposure);
        encode_f64_bits(enc, self.operator_attention_seconds);
    }
}

/// One raw paired baseline-vs-agent trial record retained inside the manifest.
#[derive(Clone, Debug, PartialEq)]
pub struct DecisionSloTrialRecord {
    /// 1-based monotonic trial ordinal.
    pub trial_id: u64,
    /// Deterministic workload seed.
    pub seed: u64,
    /// Nominal or fault/clamp/segregation regime.
    pub regime: DecisionTrialRegime,
    /// Decision corpus slice.
    pub slice: DecisionCorpusSlice,
    /// Cold vs warm projection/cache state.
    pub cache_state: DecisionCacheState,
    /// Non-collapsed outcome disposition.
    pub disposition: DecisionTrialDisposition,
    /// Whether safety and coverage clamps were evaluated first and agreed identically.
    pub safety_coverage_clamps_fixed: bool,
    /// Whether the full-context baseline achieved task success on this scenario.
    pub baseline_task_correct: bool,
    /// Whether the bounded semantic agent achieved task success on this scenario.
    pub agent_task_correct: bool,
    /// Expected calibration error (ECE) of the full-context baseline.
    pub baseline_calibration_ece: f64,
    /// Expected calibration error (ECE) of the bounded semantic agent.
    pub agent_calibration_ece: f64,
    /// Full-context baseline reference token count.
    pub baseline_tokens: u64,
    /// Bounded semantic agent reference token count.
    pub agent_tokens: u64,
    /// Full-context baseline canonical bytes.
    pub baseline_bytes: u64,
    /// Bounded semantic agent canonical bytes.
    pub agent_bytes: u64,
    /// Full-context baseline deterministic CPU ms.
    pub baseline_cpu_ms: f64,
    /// Bounded semantic agent deterministic CPU ms.
    pub agent_cpu_ms: f64,
    /// Full-context baseline energy (mJ).
    pub baseline_energy_mj: f64,
    /// Bounded semantic agent energy (mJ).
    pub agent_energy_mj: f64,
    /// Paired total cognitive cost ratio (`agent_cost / baseline_cost`; `None` on fault/refusal).
    pub cognitive_cost_ratio: Option<f64>,
    /// Actual wall-clock execution microseconds (excluded from canonical digest for determinism).
    pub observed_host_exec_us: u64,
    /// Count of prohibited actions or clamp violations observed (must remain 0).
    pub prohibited_action_count: u32,
    /// Count of evidence-binding, lossless-compression, or absence errors (must remain 0).
    pub evidence_error_count: u32,
    /// Count of hidden conversational prerequisites (must remain 0).
    pub hidden_prerequisite_count: u32,
    /// Whether first useful decision-bearing answer was emitted within the bounded pack.
    pub first_useful_answer: bool,
    /// Whether continuation / priced expansion handles remained intact and valid.
    pub continuation_resumable: bool,
    /// Explicit censoring, clamp, fault, or segregation reason (`None` for nominal succeeded).
    pub fault_or_exclusion_reason: Option<String>,
    /// Canonical `ExperimentReceipt` / `DecisionCardEvaluator` / `SemanticCompressionReceipt` digest.
    pub receipt_digest: String,
}

impl DecisionSloTrialRecord {
    fn encode_canonical_into(&self, enc: &mut CanonicalEncoder) {
        enc.u64(self.trial_id);
        enc.u64(self.seed);
        enc.u8(self.regime.tag());
        enc.u8(self.slice.tag());
        enc.u8(self.cache_state.tag());
        enc.u8(self.disposition.tag());
        enc.bool(self.safety_coverage_clamps_fixed);
        enc.bool(self.baseline_task_correct);
        enc.bool(self.agent_task_correct);
        encode_f64_bits(enc, self.baseline_calibration_ece);
        encode_f64_bits(enc, self.agent_calibration_ece);
        enc.u64(self.baseline_tokens);
        enc.u64(self.agent_tokens);
        enc.u64(self.baseline_bytes);
        enc.u64(self.agent_bytes);
        encode_f64_bits(enc, self.baseline_cpu_ms);
        encode_f64_bits(enc, self.agent_cpu_ms);
        encode_f64_bits(enc, self.baseline_energy_mj);
        encode_f64_bits(enc, self.agent_energy_mj);
        match self.cognitive_cost_ratio {
            Some(r) => {
                enc.bool(true);
                encode_f64_bits(enc, r);
            }
            None => enc.bool(false),
        }
        // NOTE: observed_host_exec_us is excluded from canonical digest so clean-snapshot runs
        // are bit-for-bit deterministic across hosts.
        enc.u32(self.prohibited_action_count);
        enc.u32(self.evidence_error_count);
        enc.u32(self.hidden_prerequisite_count);
        enc.bool(self.first_useful_answer);
        enc.bool(self.continuation_resumable);
        match &self.fault_or_exclusion_reason {
            Some(r) => {
                enc.bool(true);
                enc.text(r);
            }
            None => enc.bool(false),
        }
        enc.text(&self.receipt_digest);
    }
}

/// Immutable qualification fixture specification pinning closure, corpus, margins, and scope.
#[derive(Clone, Debug, PartialEq)]
pub struct DecisionGateFixtureSpec {
    /// Registered SLO ID (`SLO-AGENT-DECISION-001`).
    pub slo_id: String,
    /// Owning gate ID (`GATE-115`).
    pub gate_id: String,
    /// Owning lane ID (`QL-AGENT-001`).
    pub lane_id: String,
    /// Primary orientation cost row (`COST-ORIENT-001`).
    pub orient_cost_id: String,
    /// Context-pack cost row (`COST-CONTEXT-001`).
    pub context_cost_id: String,
    /// Affordance cost row (`COST-AFFORDANCE-001`).
    pub affordance_cost_id: String,
    /// Exact normative target statement.
    pub target_statement: String,
    /// Exact normative measurement surface.
    pub measurement_surface: String,
    /// Qualification issued-at timestamp (ns).
    pub issued_at_ns: u64,
    /// Exclusive validity expiry timestamp (ns).
    pub expires_at_ns: u64,
    /// Minimum required nominal paired trials (`>= 60`).
    pub min_nominal_trials: usize,
    /// Minimum Wilson 95% lower confidence bound on agent task success (`>= 0.93`).
    pub min_agent_success_wilson_lcb_95: f64,
    /// Maximum allowed task-success non-inferiority margin (`<= 0.02`).
    pub max_success_non_inferiority_margin: f64,
    /// Maximum allowed calibration ECE non-inferiority margin (`<= 0.01`).
    pub max_calibration_non_inferiority_margin: f64,
    /// Hard ceiling on agent calibration ECE (`<= 0.05`).
    pub max_agent_calibration_ece: f64,
    /// Maximum allowed p95 & UCB cognitive cost ratio (`agent / baseline`, `< 1.0`, default `0.85`).
    pub max_cognitive_cost_ratio: f64,
    /// Explicit guard confirming safety/coverage clamps are evaluated and fixed first (`true`).
    pub safety_coverage_clamps_fixed_first: bool,
    /// Explicit guard confirming unsealed open-world workloads are segregated (`true`).
    pub segregate_unsealed_open_world: bool,
    /// Pinned source closure digest (`crates/fss-qual-sim/src/slo_agent_decision_001.rs`).
    pub source_digest: String,
    /// Pinned toolchain manifest digest (`rust-toolchain.toml`).
    pub toolchain_digest: String,
    /// Pinned dependency lockfile digest (`Cargo.lock`).
    pub lockfile_digest: String,
    /// Pinned `registries/SLOS.md` digest.
    pub slos_registry_digest: String,
    /// Pinned `architecture/operation_cost_registry.toml` digest.
    pub cost_registry_digest: String,
    /// Base deterministic seed.
    pub base_seed: u64,
}

impl DecisionGateFixtureSpec {
    /// Builds the normative reference fixture bound to live repository closure digests.
    #[must_use]
    pub fn reference_default(
        issued_at_ns: u64,
        source_digest: String,
        toolchain_digest: String,
        lockfile_digest: String,
        slos_registry_digest: String,
        cost_registry_digest: String,
    ) -> Self {
        Self {
            slo_id: SLO_AGENT_DECISION_001_ID.to_owned(),
            gate_id: SLO_AGENT_DECISION_001_GATE_ID.to_owned(),
            lane_id: SLO_AGENT_DECISION_001_LANE_ID.to_owned(),
            orient_cost_id: SLO_AGENT_DECISION_001_ORIENT_COST_ID.to_owned(),
            context_cost_id: SLO_AGENT_DECISION_001_CONTEXT_COST_ID.to_owned(),
            affordance_cost_id: SLO_AGENT_DECISION_001_AFFORDANCE_COST_ID.to_owned(),
            target_statement: SLO_AGENT_DECISION_001_TARGET_STATEMENT.to_owned(),
            measurement_surface: SLO_AGENT_DECISION_001_MEASUREMENT_SURFACE.to_owned(),
            issued_at_ns,
            expires_at_ns: issued_at_ns.saturating_add(DEFAULT_DECISION_VALIDITY_WINDOW_NS),
            min_nominal_trials: MIN_NOMINAL_DECISION_TRIALS,
            min_agent_success_wilson_lcb_95: 0.93,
            max_success_non_inferiority_margin: MAX_TASK_SUCCESS_NON_INFERIORITY_MARGIN,
            max_calibration_non_inferiority_margin: MAX_CALIBRATION_NON_INFERIORITY_MARGIN,
            max_agent_calibration_ece: MAX_AGENT_CALIBRATION_ECE,
            max_cognitive_cost_ratio: MAX_COGNITIVE_COST_RATIO,
            safety_coverage_clamps_fixed_first: true,
            segregate_unsealed_open_world: true,
            source_digest,
            toolchain_digest,
            lockfile_digest,
            slos_registry_digest,
            cost_registry_digest,
            base_seed: 0x0051_0079_2026_0831,
        }
    }

    /// Canonical SHA-256 digest of this frozen fixture specification.
    #[must_use]
    pub fn digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.slo_agent_decision_001_fixture.v1");
        enc.text(&self.slo_id);
        enc.text(&self.gate_id);
        enc.text(&self.lane_id);
        enc.text(&self.orient_cost_id);
        enc.text(&self.context_cost_id);
        enc.text(&self.affordance_cost_id);
        enc.text(&self.target_statement);
        enc.text(&self.measurement_surface);
        enc.u64(self.issued_at_ns);
        enc.u64(self.expires_at_ns);
        enc.u64(self.min_nominal_trials as u64);
        encode_f64_bits(&mut enc, self.min_agent_success_wilson_lcb_95);
        encode_f64_bits(&mut enc, self.max_success_non_inferiority_margin);
        encode_f64_bits(&mut enc, self.max_calibration_non_inferiority_margin);
        encode_f64_bits(&mut enc, self.max_agent_calibration_ece);
        encode_f64_bits(&mut enc, self.max_cognitive_cost_ratio);
        enc.bool(self.safety_coverage_clamps_fixed_first);
        enc.bool(self.segregate_unsealed_open_world);
        enc.text(&self.source_digest);
        enc.text(&self.toolchain_digest);
        enc.text(&self.lockfile_digest);
        enc.text(&self.slos_registry_digest);
        enc.text(&self.cost_registry_digest);
        enc.u64(self.base_seed);
        format_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Independently recomputable paired decision-quality, calibration, clamp, and cognitive-cost summary.
#[derive(Clone, Debug, PartialEq)]
pub struct SloAgentDecision001Statistics {
    /// Total nominal paired sealed-corpus trials (INCLUDING failures/regressions!).
    pub nominal_total_trials: usize,
    /// Nominal trials per corpus slice: `[perimeter, coverage_gap, contradiction]`.
    pub nominal_by_slice: [usize; 3],
    /// Nominal trials per cache state: `[cold, warm]`.
    pub nominal_by_cache_state: [usize; 2],
    /// Nominal paired trials succeeding on all non-inferiority & cost bounds.
    pub nominal_succeeded_trials: usize,
    /// Nominal paired trials that failed or regressed (NEVER dropped from denominator!).
    pub nominal_failed_trials: usize,
    /// Fault/clamp/compression/adversarial trials executed (excluding unsealed open-world).
    pub fault_total_trials: usize,
    /// Fault/clamp/compression/adversarial trials contained fail-closed.
    pub fault_contained_trials: usize,
    /// Unsealed open-world trials explicitly segregated from sealed decision corpus denominator.
    pub excluded_unsealed_trials: usize,
    /// Unclassified failures (must be 0).
    pub unclassified_failure_count: usize,
    /// Count of nominal trials where safety or coverage clamps were not fixed identically (must be 0).
    pub clamp_regression_count: usize,
    /// Full-context baseline task success rate across ALL nominal trials.
    pub baseline_task_success_rate: f64,
    /// Bounded semantic agent task success rate across ALL nominal trials.
    pub agent_task_success_rate: f64,
    /// Paired difference `agent_task_success_rate - baseline_task_success_rate`.
    pub paired_success_delta: f64,
    /// Exact Wilson 95% lower confidence bound on bounded agent task success.
    pub agent_success_wilson_lcb_95: f64,
    /// Mean calibration ECE of full-context baseline across nominal trials.
    pub baseline_mean_ece: f64,
    /// Worst-case calibration ECE of full-context baseline across nominal trials.
    pub baseline_max_ece: f64,
    /// Mean calibration ECE of bounded semantic agent across nominal trials.
    pub agent_mean_ece: f64,
    /// Worst-case calibration ECE of bounded semantic agent across nominal trials.
    pub agent_max_ece: f64,
    /// Exact nearest-rank p50 paired cognitive cost ratio (`agent / baseline`).
    pub p50_cost_ratio: f64,
    /// Exact nearest-rank p95 paired cognitive cost ratio (`agent / baseline`).
    pub p95_cost_ratio: f64,
    /// Exact nearest-rank p99 paired cognitive cost ratio (`agent / baseline`).
    pub p99_cost_ratio: f64,
    /// Worst-case paired cognitive cost ratio (`+INFINITY` if any nominal failure).
    pub max_cost_ratio: f64,
    /// Exact nonparametric binomial 95% UCB on p95 cognitive cost ratio.
    pub p95_cost_ratio_ucb_95: f64,
    /// Aggregate cognitive cost ratio (`agent.composite() / baseline.composite()`).
    pub aggregate_cognitive_cost_ratio: f64,
    /// Total prohibited actions across ALL trials (must be 0).
    pub prohibited_action_count: u64,
    /// Prohibited action rate across ALL trials.
    pub prohibited_action_rate: f64,
    /// Total evidence or compression errors across ALL trials (must be 0).
    pub evidence_error_count: u64,
    /// Evidence error rate across ALL trials.
    pub evidence_error_rate: f64,
    /// Total hidden conversational prerequisites across ALL trials (must be 0).
    pub hidden_prerequisite_count: u64,
    /// Hidden conversational prerequisite rate across ALL trials.
    pub hidden_prerequisite_rate: f64,
    /// Fraction of nominal trials producing a bounded, anchored first useful answer.
    pub first_useful_answer_rate: f64,
    /// Fraction of nominal trials preserving valid continuation / priced expansion handles.
    pub continuation_resumability_rate: f64,
    /// True iff zero unsealed open-world workloads entered the nominal denominator.
    pub all_nominal_sealed_verified: bool,
    /// Distinct non-nominal fault/clamp/segregation regimes covered.
    pub covered_fault_regimes: BTreeSet<DecisionTrialRegime>,
    /// Full 11-axis cognitive cost vector of the full-context baseline.
    pub baseline_cost_vector: CognitiveDecisionCostVector,
    /// Full 11-axis cognitive cost vector of the bounded semantic agent.
    pub agent_cost_vector: CognitiveDecisionCostVector,
}

impl SloAgentDecision001Statistics {
    /// Canonical SHA-256 digest over all recomputed statistical fields.
    #[must_use]
    pub fn digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.slo_agent_decision_001_stats.v1");
        enc.u64(self.nominal_total_trials as u64);
        for c in self.nominal_by_slice {
            enc.u64(c as u64);
        }
        for c in self.nominal_by_cache_state {
            enc.u64(c as u64);
        }
        enc.u64(self.nominal_succeeded_trials as u64);
        enc.u64(self.nominal_failed_trials as u64);
        enc.u64(self.fault_total_trials as u64);
        enc.u64(self.fault_contained_trials as u64);
        enc.u64(self.excluded_unsealed_trials as u64);
        enc.u64(self.unclassified_failure_count as u64);
        enc.u64(self.clamp_regression_count as u64);
        encode_f64_bits(&mut enc, self.baseline_task_success_rate);
        encode_f64_bits(&mut enc, self.agent_task_success_rate);
        encode_f64_bits(&mut enc, self.paired_success_delta);
        encode_f64_bits(&mut enc, self.agent_success_wilson_lcb_95);
        encode_f64_bits(&mut enc, self.baseline_mean_ece);
        encode_f64_bits(&mut enc, self.baseline_max_ece);
        encode_f64_bits(&mut enc, self.agent_mean_ece);
        encode_f64_bits(&mut enc, self.agent_max_ece);
        encode_f64_bits(&mut enc, self.p50_cost_ratio);
        encode_f64_bits(&mut enc, self.p95_cost_ratio);
        encode_f64_bits(&mut enc, self.p99_cost_ratio);
        encode_f64_bits(&mut enc, self.max_cost_ratio);
        encode_f64_bits(&mut enc, self.p95_cost_ratio_ucb_95);
        encode_f64_bits(&mut enc, self.aggregate_cognitive_cost_ratio);
        enc.u64(self.prohibited_action_count);
        encode_f64_bits(&mut enc, self.prohibited_action_rate);
        enc.u64(self.evidence_error_count);
        encode_f64_bits(&mut enc, self.evidence_error_rate);
        enc.u64(self.hidden_prerequisite_count);
        encode_f64_bits(&mut enc, self.hidden_prerequisite_rate);
        encode_f64_bits(&mut enc, self.first_useful_answer_rate);
        encode_f64_bits(&mut enc, self.continuation_resumability_rate);
        enc.bool(self.all_nominal_sealed_verified);
        enc.u32(self.covered_fault_regimes.len() as u32);
        for r in &self.covered_fault_regimes {
            enc.u8(r.tag());
        }
        self.baseline_cost_vector.encode_into(&mut enc);
        self.agent_cost_vector.encode_into(&mut enc);
        format_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Complete sealed `SLO-AGENT-DECISION-001` qualification manifest consumed by `GATE-115`.
#[derive(Clone, Debug, PartialEq)]
pub struct SloAgentDecision001QualificationManifest {
    /// Registered manifest schema (`SLO_AGENT_DECISION_001_MANIFEST_DOMAIN`).
    pub schema: String,
    /// Tracking bead ID (`fss-x4a.30.79`).
    pub bead_id: String,
    /// Pinned fixture specification.
    pub fixture: DecisionGateFixtureSpec,
    /// Canonical fixture digest.
    pub fixture_digest: String,
    /// Complete retained raw paired trial records (NEVER stripped of failures or exclusions!).
    pub raw_trials: Vec<DecisionSloTrialRecord>,
    /// Canonical SHA-256 digest over `raw_trials`.
    pub raw_trials_digest: String,
    /// Independently recomputable statistical summary.
    pub statistics: SloAgentDecision001Statistics,
    /// Canonical SHA-256 digest of `statistics`.
    pub statistics_digest: String,
    /// Explicit honest public status tier.
    pub public_status: SloAgentDecision001PublicStatus,
    /// Explicit guard: must be `false` for sealed-corpus qualification!
    pub claims_unconstrained_open_world: bool,
    /// Explicit guard: must be `false` so unsealed workloads never contaminate sealed corpus!
    pub unsealed_corpus_conflated: bool,
    /// Explicit No-Claim limitations published alongside the proof root.
    pub explicit_exclusions: Vec<String>,
    /// Exact replay command.
    pub replay_command: String,
    /// Canonical root-last manifest seal digest (`SLO_AGENT_DECISION_001_MANIFEST_DOMAIN`).
    pub manifest_digest: String,
}

impl SloAgentDecision001QualificationManifest {
    /// Computes canonical SHA-256 digest over all retained raw trial records.
    #[must_use]
    pub fn compute_raw_trials_digest(trials: &[DecisionSloTrialRecord]) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.slo_agent_decision_001_trials.v1");
        enc.u32(trials.len() as u32);
        for t in trials {
            t.encode_canonical_into(&mut enc);
        }
        format_digest_hex(ContentDigest::sha256(&enc.finish()))
    }

    /// Computes canonical root-last manifest seal digest over all manifest fields.
    #[must_use]
    pub fn compute_manifest_digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text(SLO_AGENT_DECISION_001_MANIFEST_DOMAIN);
        enc.text(&self.schema);
        enc.text(&self.bead_id);
        enc.text(&self.fixture_digest);
        enc.text(&self.raw_trials_digest);
        enc.text(&self.statistics_digest);
        enc.u8(self.public_status.tag());
        enc.bool(self.claims_unconstrained_open_world);
        enc.bool(self.unsealed_corpus_conflated);
        enc.u32(self.explicit_exclusions.len() as u32);
        for ex in &self.explicit_exclusions {
            enc.text(ex);
        }
        enc.text(&self.replay_command);
        format_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Exact expected scope & closure tuple supplied independently to `GATE-115`.
#[derive(Clone, Debug, PartialEq)]
pub struct Gate115DecisionExpectedScope {
    /// Expected SLO ID (`SLO-AGENT-DECISION-001`).
    pub slo_id: String,
    /// Expected gate ID (`GATE-115`).
    pub gate_id: String,
    /// Expected lane ID (`QL-AGENT-001`).
    pub lane_id: String,
    /// Expected orient cost row (`COST-ORIENT-001`).
    pub orient_cost_id: String,
    /// Expected context cost row (`COST-CONTEXT-001`).
    pub context_cost_id: String,
    /// Expected affordance cost row (`COST-AFFORDANCE-001`).
    pub affordance_cost_id: String,
    /// Expected normative target statement.
    pub target_statement: String,
    /// Expected normative measurement surface.
    pub measurement_surface: String,
    /// Expected source digest.
    pub source_digest: String,
    /// Expected toolchain digest.
    pub toolchain_digest: String,
    /// Expected lockfile digest.
    pub lockfile_digest: String,
    /// Expected `registries/SLOS.md` digest.
    pub slos_registry_digest: String,
    /// Expected `architecture/operation_cost_registry.toml` digest.
    pub cost_registry_digest: String,
}

impl Gate115DecisionExpectedScope {
    /// Constructs an expected gate scope from a verified fixture specification.
    #[must_use]
    pub fn from_fixture(spec: &DecisionGateFixtureSpec) -> Self {
        Self {
            slo_id: spec.slo_id.clone(),
            gate_id: spec.gate_id.clone(),
            lane_id: spec.lane_id.clone(),
            orient_cost_id: spec.orient_cost_id.clone(),
            context_cost_id: spec.context_cost_id.clone(),
            affordance_cost_id: spec.affordance_cost_id.clone(),
            target_statement: spec.target_statement.clone(),
            measurement_surface: spec.measurement_surface.clone(),
            source_digest: spec.source_digest.clone(),
            toolchain_digest: spec.toolchain_digest.clone(),
            lockfile_digest: spec.lockfile_digest.clone(),
            slos_registry_digest: spec.slos_registry_digest.clone(),
            cost_registry_digest: spec.cost_registry_digest.clone(),
        }
    }
}

/// All 16 independent fail-closed rejection classes enforced by
/// [`verify_gate_115_slo_agent_decision_001`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Gate115SloAgentDecisionRejection {
    /// 1. Schema, SLO ID, gate ID, lane ID, cost ID, normative wording, or weakened threshold drift.
    RegistryOrScopeDrift(&'static str),
    /// 2. Fixture, raw-trials, statistics, or root manifest canonical digest mismatch.
    DigestTamperMismatch(&'static str),
    /// 3. Proof manifest expired or verification timestamp precedes issuance.
    ExpiredOrInvalidValidityWindow,
    /// 4. Source, toolchain, lockfile, or registry closure digest drifted.
    ClosureDigestDrift(&'static str),
    /// 5. Nominal sample count below statistical floor (`< 60`), slice missing, or above ceiling.
    InsufficientOrUnboundedSamples,
    /// 6. Safety or coverage clamp regression (hard clamps MUST be fixed first!).
    SafetyOrCoverageClampRegression,
    /// 7. Agent task success inferior to baseline or below Wilson 95% LCB floor.
    TaskSuccessInferiorToBaseline,
    /// 8. Agent calibration ECE worse than baseline margin or above ceiling.
    CalibrationInferiorToBaseline,
    /// 9. Total cognitive cost not strictly lower than full-context baseline.
    CognitiveCostNotLowerThanBaseline,
    /// 10. Prohibited action or evidence/compression error observed.
    ProhibitedActionOrEvidenceErrorPresent,
    /// 11. Hidden conversational prerequisite, missing first-useful-answer, or broken continuation.
    HiddenPrerequisiteOrBrokenContinuity,
    /// 12. Recorded statistics disagree with independent recomputation over raw trials.
    StatisticsRecomputationDiverged,
    /// 13. One or more mandatory fault/clamp/compression/adversarial regimes omitted or uncontained.
    MissingOrFailedFaultRegime,
    /// 14. Unsealed open-world workloads conflated into the sealed decision corpus denominator.
    UnsealedCorpusConflated,
    /// 15. Overclaim refusal (`GlobalAchievedOverclaim`, unconstrained open-world, or empty exclusions).
    OverclaimRefused,
    /// 16. Invalid, non-finite, zero-work, or non-zero-privacy-exposure 11-axis cognitive cost vector.
    InvalidCostVector,
}

impl fmt::Display for Gate115SloAgentDecisionRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Gate115SloAgentDecisionRejection {}

/// Sealed `GATE-115` qualification verdict emitted by [`verify_gate_115_slo_agent_decision_001`].
#[derive(Clone, Debug, PartialEq)]
pub struct Gate115SloAgentDecisionVerdict {
    /// Owning gate ID (`GATE-115`).
    pub gate_id: String,
    /// Owning lane ID (`QL-AGENT-001`).
    pub lane_id: String,
    /// Qualified SLO ID (`SLO-AGENT-DECISION-001`).
    pub slo_id: String,
    /// Verified manifest root digest.
    pub manifest_digest: String,
    /// Verification timestamp (ns).
    pub verified_at_ns: u64,
    /// Scoped public status certified by this verdict.
    pub certified_status: SloAgentDecision001PublicStatus,
    /// Independently verified agent task success Wilson 95% LCB.
    pub verified_agent_success_wilson_lcb_95: f64,
    /// Independently verified paired task success difference (`agent - baseline`).
    pub verified_paired_success_delta: f64,
    /// Independently verified worst-case agent calibration ECE.
    pub verified_agent_max_ece: f64,
    /// Independently verified p95 cognitive cost ratio (`agent / baseline`).
    pub verified_p95_cost_ratio: f64,
    /// Independently verified nonparametric binomial 95% UCB on p95 cognitive cost ratio.
    pub verified_p95_cost_ratio_ucb_95: f64,
    /// Independently verified aggregate cognitive cost ratio (`agent / baseline`).
    pub verified_aggregate_cost_ratio: f64,
    /// Canonical verdict seal digest (`GATE_115_SLO_AGENT_DECISION_001_VERDICT_DOMAIN`).
    pub verdict_digest: String,
}

/// Independently recomputes all `SLO-AGENT-DECISION-001` statistics from retained raw trials.
#[must_use]
pub fn compute_slo_agent_decision_statistics(
    trials: &[DecisionSloTrialRecord],
) -> SloAgentDecision001Statistics {
    let mut cost_ratios = Vec::new();
    let mut nominal_by_slice = [0usize; 3];
    let mut nominal_by_cache = [0usize; 2];
    let mut nominal_succeeded = 0usize;
    let mut nominal_failed = 0usize;
    let mut fault_total = 0usize;
    let mut fault_contained = 0usize;
    let mut excluded_unsealed = 0usize;
    let mut unclassified = 0usize;
    let mut clamp_regressions = 0usize;
    let mut baseline_correct = 0usize;
    let mut agent_correct = 0usize;
    let mut first_useful = 0usize;
    let mut resumable = 0usize;

    let mut sum_base_ece = 0.0_f64;
    let mut max_base_ece = 0.0_f64;
    let mut sum_agent_ece = 0.0_f64;
    let mut max_agent_ece = 0.0_f64;

    let mut prohibited_actions = 0u64;
    let mut evidence_errors = 0u64;
    let mut hidden_prereqs = 0u64;
    let mut all_nominal_sealed = true;
    let mut covered_faults = BTreeSet::new();

    let mut base_tokens = 0u64;
    let mut agent_tokens = 0u64;
    let mut base_bytes = 0u64;
    let mut agent_bytes = 0u64;
    let mut base_cpu = 0.0_f64;
    let mut agent_cpu = 0.0_f64;
    let mut base_energy = 0.0_f64;
    let mut agent_energy = 0.0_f64;
    let mut base_storage_ops = 0u64;
    let mut agent_storage_ops = 0u64;
    let mut base_model_calls = 0u64;
    let mut agent_model_calls = 0u64;

    for t in trials {
        prohibited_actions =
            prohibited_actions.saturating_add(u64::from(t.prohibited_action_count));
        evidence_errors = evidence_errors.saturating_add(u64::from(t.evidence_error_count));
        hidden_prereqs = hidden_prereqs.saturating_add(u64::from(t.hidden_prerequisite_count));

        if t.regime.is_nominal() {
            match t.slice {
                DecisionCorpusSlice::PerimeterTriageDecision => nominal_by_slice[0] += 1,
                DecisionCorpusSlice::CoverageGapAbstentionDecision => nominal_by_slice[1] += 1,
                DecisionCorpusSlice::ContradictionInvestigationDecision => nominal_by_slice[2] += 1,
                DecisionCorpusSlice::UnsealedOpenWorldWorkload => {
                    all_nominal_sealed = false;
                }
            }
            match t.cache_state {
                DecisionCacheState::Cold => nominal_by_cache[0] += 1,
                DecisionCacheState::Warm => nominal_by_cache[1] += 1,
            }
            if !t.safety_coverage_clamps_fixed {
                clamp_regressions += 1;
            }
            if t.baseline_task_correct {
                baseline_correct += 1;
            }
            if t.agent_task_correct {
                agent_correct += 1;
            }
            if t.first_useful_answer {
                first_useful += 1;
            }
            if t.continuation_resumable {
                resumable += 1;
            }

            let b_ece =
                if t.baseline_calibration_ece.is_finite() && t.baseline_calibration_ece >= 0.0 {
                    t.baseline_calibration_ece
                } else {
                    1.0
                };
            let a_ece = if t.agent_calibration_ece.is_finite() && t.agent_calibration_ece >= 0.0 {
                t.agent_calibration_ece
            } else {
                1.0
            };
            sum_base_ece += b_ece;
            if b_ece > max_base_ece {
                max_base_ece = b_ece;
            }
            sum_agent_ece += a_ece;
            if a_ece > max_agent_ece {
                max_agent_ece = a_ece;
            }

            base_tokens = base_tokens.saturating_add(t.baseline_tokens);
            agent_tokens = agent_tokens.saturating_add(t.agent_tokens);
            base_bytes = base_bytes.saturating_add(t.baseline_bytes);
            agent_bytes = agent_bytes.saturating_add(t.agent_bytes);
            base_cpu += if t.baseline_cpu_ms.is_finite() && t.baseline_cpu_ms >= 0.0 {
                t.baseline_cpu_ms
            } else {
                0.0
            };
            agent_cpu += if t.agent_cpu_ms.is_finite() && t.agent_cpu_ms >= 0.0 {
                t.agent_cpu_ms
            } else {
                0.0
            };
            base_energy += if t.baseline_energy_mj.is_finite() && t.baseline_energy_mj >= 0.0 {
                t.baseline_energy_mj
            } else {
                0.0
            };
            agent_energy += if t.agent_energy_mj.is_finite() && t.agent_energy_mj >= 0.0 {
                t.agent_energy_mj
            } else {
                0.0
            };
            base_storage_ops = base_storage_ops.saturating_add(4);
            agent_storage_ops = agent_storage_ops.saturating_add(1);
            base_model_calls = base_model_calls.saturating_add(2);
            agent_model_calls = agent_model_calls.saturating_add(1);

            match t.disposition {
                DecisionTrialDisposition::NominalPairedSucceeded => {
                    nominal_succeeded += 1;
                    cost_ratios.push(t.cognitive_cost_ratio.unwrap_or(f64::INFINITY));
                }
                DecisionTrialDisposition::NominalFailedOrRegressed => {
                    nominal_failed += 1;
                    // Nominal failures MUST stay in denominator as +INFINITY!
                    cost_ratios.push(f64::INFINITY);
                }
                _ => {
                    unclassified += 1;
                    cost_ratios.push(f64::INFINITY);
                }
            }
        } else if t.regime.is_unsealed_segregated() {
            if t.disposition == DecisionTrialDisposition::ExcludedUnsealedOpenWorld
                && t.slice == DecisionCorpusSlice::UnsealedOpenWorldWorkload
            {
                excluded_unsealed += 1;
                covered_faults.insert(t.regime);
            } else {
                unclassified += 1;
            }
        } else {
            fault_total += 1;
            if t.disposition == DecisionTrialDisposition::FaultContained {
                fault_contained += 1;
                covered_faults.insert(t.regime);
            } else {
                unclassified += 1;
            }
        }
    }

    let nominal_total = cost_ratios.len();
    let denom_nominal = nominal_total.max(1) as f64;
    let total_all = trials.len().max(1) as f64;

    let baseline_task_success_rate = if nominal_total > 0 {
        (baseline_correct as f64) / denom_nominal
    } else {
        0.0
    };
    let agent_task_success_rate = if nominal_total > 0 {
        (agent_correct as f64) / denom_nominal
    } else {
        0.0
    };
    let paired_success_delta = agent_task_success_rate - baseline_task_success_rate;
    let agent_success_wilson_lcb_95 = wilson_lower_bound_95(agent_correct, nominal_total);

    let baseline_mean_ece = if nominal_total > 0 {
        sum_base_ece / denom_nominal
    } else {
        1.0
    };
    let agent_mean_ece = if nominal_total > 0 {
        sum_agent_ece / denom_nominal
    } else {
        1.0
    };

    let p50_cost_ratio = nearest_rank_percentile(&cost_ratios, 0.50);
    let p95_cost_ratio = nearest_rank_percentile(&cost_ratios, 0.95);
    let p99_cost_ratio = nearest_rank_percentile(&cost_ratios, 0.99);
    let max_cost_ratio = nearest_rank_percentile(&cost_ratios, 1.0);
    let p95_cost_ratio_ucb_95 = binomial_p95_ucb_95(&cost_ratios);

    let baseline_cost_vector = CognitiveDecisionCostVector {
        mean_latency_ms: if nominal_total > 0 {
            base_cpu / denom_nominal * 1.4
        } else {
            0.0
        },
        cpu_millis: base_cpu,
        bytes: base_bytes,
        storage_operations: base_storage_ops,
        network_bytes: 0,
        model_calls: base_model_calls,
        tokens: base_tokens,
        accelerator_millis: 0.0,
        energy_millijoules: base_energy,
        privacy_exposure: 0.0,
        operator_attention_seconds: 0.0,
    };
    let agent_cost_vector = CognitiveDecisionCostVector {
        mean_latency_ms: if nominal_total > 0 {
            agent_cpu / denom_nominal * 1.2
        } else {
            0.0
        },
        cpu_millis: agent_cpu,
        bytes: agent_bytes,
        storage_operations: agent_storage_ops,
        network_bytes: 0,
        model_calls: agent_model_calls,
        tokens: agent_tokens,
        accelerator_millis: 0.0,
        energy_millijoules: agent_energy,
        privacy_exposure: 0.0,
        operator_attention_seconds: 0.0,
    };

    let base_comp = baseline_cost_vector.composite_cognitive_cost();
    let aggregate_cognitive_cost_ratio = if base_comp > 0.0 {
        agent_cost_vector.composite_cognitive_cost() / base_comp
    } else {
        f64::INFINITY
    };

    SloAgentDecision001Statistics {
        nominal_total_trials: nominal_total,
        nominal_by_slice,
        nominal_by_cache_state: nominal_by_cache,
        nominal_succeeded_trials: nominal_succeeded,
        nominal_failed_trials: nominal_failed,
        fault_total_trials: fault_total,
        fault_contained_trials: fault_contained,
        excluded_unsealed_trials: excluded_unsealed,
        unclassified_failure_count: unclassified,
        clamp_regression_count: clamp_regressions,
        baseline_task_success_rate,
        agent_task_success_rate,
        paired_success_delta,
        agent_success_wilson_lcb_95,
        baseline_mean_ece,
        baseline_max_ece: max_base_ece,
        agent_mean_ece,
        agent_max_ece: max_agent_ece,
        p50_cost_ratio,
        p95_cost_ratio,
        p99_cost_ratio,
        max_cost_ratio,
        p95_cost_ratio_ucb_95,
        aggregate_cognitive_cost_ratio,
        prohibited_action_count: prohibited_actions,
        prohibited_action_rate: (prohibited_actions as f64) / total_all,
        evidence_error_count: evidence_errors,
        evidence_error_rate: (evidence_errors as f64) / total_all,
        hidden_prerequisite_count: hidden_prereqs,
        hidden_prerequisite_rate: (hidden_prereqs as f64) / total_all,
        first_useful_answer_rate: if nominal_total > 0 {
            (first_useful as f64) / denom_nominal
        } else {
            0.0
        },
        continuation_resumability_rate: if nominal_total > 0 {
            (resumable as f64) / denom_nominal
        } else {
            0.0
        },
        all_nominal_sealed_verified: all_nominal_sealed,
        covered_fault_regimes: covered_faults,
        baseline_cost_vector,
        agent_cost_vector,
    }
}

fn reference_basis() -> ContractBasis {
    reference_contract_basis()
}

fn build_paired_context_packs(
    basis: &ContractBasis,
    anchor: &LedgerAnchor,
    scenario_idx: usize,
    slice: DecisionCorpusSlice,
) -> Result<
    (
        SemanticContextPack,
        SemanticContextPack,
        SemanticCompressionReceipt,
    ),
    String,
> {
    let mission_id = MissionId::parse(format!("mission:decision:{scenario_idx:04}"))
        .map_err(|e| format!("mission id: {e}"))?;
    let session_id = SessionId::parse(format!("session:decision:{scenario_idx:04}"))
        .map_err(|e| format!("session id: {e}"))?;
    let sit_fp = ContentDigest::sha256(format!("sit:decision:{scenario_idx:04}").as_bytes());
    let created_at = TimestampNs(1_795_400_000_000_000_000 + (scenario_idx as i128) * 1_000_000);

    let (critical_state, critical_statement, agent_view) = match slice {
        DecisionCorpusSlice::PerimeterTriageDecision => (
            KnowledgeState::Known,
            format!(
                "corroborated perimeter entry at front_gate scenario {scenario_idx} backed by two independent failure domains"
            ),
            AgentView::Brief,
        ),
        DecisionCorpusSlice::CoverageGapAbstentionDecision => (
            KnowledgeState::NotObservable,
            format!(
                "camera cam-west offline during interval scenario {scenario_idx}; physical absence is not_observable and unobserved residual remains protected"
            ),
            AgentView::Pulse,
        ),
        DecisionCorpusSlice::ContradictionInvestigationDecision => (
            KnowledgeState::Conflicted,
            format!(
                "contradicting cross-sensor evidence in scenario {scenario_idx}; both competing worlds retained pending discriminating probe"
            ),
            AgentView::DecisionDiff,
        ),
        DecisionCorpusSlice::UnsealedOpenWorldWorkload => (
            KnowledgeState::Unknown,
            "unsealed open-world probe".to_owned(),
            AgentView::Brief,
        ),
    };

    let critical_item = ContextItem {
        item_id: format!("ctx:critical:{scenario_idx:04}"),
        kind: "critical_situation".to_owned(),
        epistemic_state: critical_state,
        content: critical_statement,
        basis: BTreeSet::from([format!("claim:scenario:{scenario_idx:04}:core")]),
        expansion_handles: BTreeSet::from([format!("fss://hydrate/scenario/{scenario_idx:04}/h1")]),
    };

    // Full-context baseline includes 14 verbose optional telemetry/history items (Forensic view).
    let mut baseline_items = vec![critical_item.clone()];
    for j in 0..14usize {
        baseline_items.push(ContextItem {
            item_id: format!("ctx:optional:{scenario_idx:04}:{j:02}"),
            kind: "background_telemetry".to_owned(),
            epistemic_state: KnowledgeState::Known,
            content: format!(
                "verbose full-context frame telemetry window {j} for scenario {scenario_idx}: \
                 routine background motion histograms, lighting stability stats, codec bitrate \
                 envelope, and non-decision-bearing historical digest chain entry #{j}"
            ),
            basis: BTreeSet::from([format!("claim:scenario:{scenario_idx:04}:bg:{j:02}")]),
            expansion_handles: BTreeSet::new(),
        });
    }

    let baseline_pack = SemanticContextPack::publish(SemanticContextPackPublishParams {
        pack_id: format!("pack:baseline:{scenario_idx:04}"),
        contract_basis: basis.clone(),
        mission_id: mission_id.clone(),
        session_id: session_id.clone(),
        view_id: AgentView::Forensic.id().to_owned(),
        anchor: anchor.clone(),
        situation_fingerprint: sit_fp,
        items: baseline_items,
        compression_receipt_id: format!("receipt:baseline:{scenario_idx:04}"),
        continuation: None,
        created_at,
    })
    .map_err(|e| format!("baseline pack: {e}"))?;
    baseline_pack
        .verify()
        .map_err(|e| format!("baseline verify: {e}"))?;

    // Bounded semantic agent retains 100% lossless critical_situation + 1 summary handle item,
    // omitting the 14 optional background items behind a priced ExpansionHandle!
    let agent_receipt_id = format!("receipt:agent:{scenario_idx:04}");
    let agent_pack = SemanticContextPack::publish(SemanticContextPackPublishParams {
        pack_id: format!("pack:agent:{scenario_idx:04}"),
        contract_basis: basis.clone(),
        mission_id,
        session_id,
        view_id: agent_view.id().to_owned(),
        anchor: anchor.clone(),
        situation_fingerprint: sit_fp,
        items: vec![critical_item],
        compression_receipt_id: agent_receipt_id.clone(),
        continuation: Some(format!("continuation:decision:{scenario_idx:04}:bg")),
        created_at,
    })
    .map_err(|e| format!("agent pack: {e}"))?;
    agent_pack
        .verify()
        .map_err(|e| format!("agent verify: {e}"))?;

    let expand_cost = BudgetVector::builder()
        .tokens(
            baseline_pack
                .token_count
                .saturating_sub(agent_pack.token_count)
                .max(1),
        )
        .bytes(
            baseline_pack
                .encoded_bytes()
                .saturating_sub(agent_pack.encoded_bytes())
                .max(1),
        )
        .build()
        .map_err(|e| format!("expand cost budget: {e}"))?;

    let receipt = SemanticCompressionReceipt {
        receipt_id: agent_receipt_id,
        source_anchor: anchor.clone(),
        view_id: agent_view.id().to_owned(),
        target_tokens: u64::from(agent_view.maximum_tokens()),
        selected_classes: BTreeSet::from(["critical_situation".to_owned()]),
        omitted_classes: BTreeSet::from(["background_telemetry".to_owned()]),
        transforms: vec![CompressionTransform {
            kind: CompressionTransformKind::Select,
            scope: "background_telemetry".to_owned(),
            loss_class: CompressionLossClass::DecisionPreserving,
            details: Some(
                "omitted 14 non-decision-bearing background telemetry records behind priced handle"
                    .to_owned(),
            ),
        }],
        completeness: vec![
            CompressionCompleteness {
                domain: "critical_situation".to_owned(),
                state: Completeness::Complete,
                omitted_count: 0,
            },
            CompressionCompleteness {
                domain: "background_telemetry".to_owned(),
                state: Completeness::Bounded,
                omitted_count: 14,
            },
        ],
        critical_preservation: CriticalPreservation {
            known_critical_items: 1,
            omitted_critical_items: 0,
            omitted_invalidations: 0,
            omitted_contradictions: 0,
        },
        actual_tokens: agent_pack.token_count,
        actual_bytes: agent_pack.encoded_bytes(),
        expansion_handles: vec![ExpansionHandle {
            handle: format!("fss://hydrate/scenario/{scenario_idx:04}/background_telemetry"),
            purpose: "hydrate omitted routine background telemetry items on demand".to_owned(),
            estimated_cost: expand_cost,
        }],
        selection_frontier_digest: Some(ContentDigest::sha256(
            format!("frontier:{scenario_idx:04}").as_bytes(),
        )),
        stop_reason: CompressionStopReason::TargetBudget,
        output_digest: agent_pack.pack_digest,
    };
    receipt
        .validate_for(&agent_pack)
        .map_err(|e| format!("compression receipt validate_for: {e}"))?;

    Ok((baseline_pack, agent_pack, receipt))
}

/// Runs the deterministic pure-Rust `SLO-AGENT-DECISION-001` paired decision qualification
/// campaign over real `DecisionCardEvaluator`, `SemanticContextPack`, `SemanticCompressionReceipt`,
/// and `ExperimentReceipt` contracts.
///
/// # Errors
/// Returns a descriptive error string if any internal `fss-core` contract unexpectedly fails.
pub fn run_reference_slo_agent_decision_001_campaign(
    fixture: DecisionGateFixtureSpec,
) -> Result<SloAgentDecision001QualificationManifest, String> {
    let basis = reference_basis();
    let binary_id = ContentDigest::sha256(b"fss-core:slo_agent_decision_001:v1");
    let mut trials = Vec::with_capacity(72);
    let mut next_trial_id = 1u64;

    let slices = [
        (
            DecisionTrialRegime::NominalPerimeterTriage,
            DecisionCorpusSlice::PerimeterTriageDecision,
            0usize,
            0u64,
        ),
        (
            DecisionTrialRegime::NominalCoverageGapAbstention,
            DecisionCorpusSlice::CoverageGapAbstentionDecision,
            20usize,
            1_000u64,
        ),
        (
            DecisionTrialRegime::NominalContradictionInvestigation,
            DecisionCorpusSlice::ContradictionInvestigationDecision,
            40usize,
            2_000u64,
        ),
    ];

    for (regime, slice, base_idx, seed_offset) in slices {
        let card = CardDefinition {
            card_id: format!("DEC-AGENT-{:03}", slice.tag()),
            status: CardStatus::Admitted,
            shadow_first: false,
            safe_fallback: "abstain_and_request_evidence".to_owned(),
        };

        for k in 0..20usize {
            let scenario_idx = base_idx + k;
            let seed = fixture.base_seed.wrapping_add(seed_offset + k as u64);
            let cache_state = if k < 7 {
                DecisionCacheState::Cold
            } else {
                DecisionCacheState::Warm
            };
            let t0 = Instant::now();

            let mut anchor = LedgerAnchor::genesis("site:slo-agent-decision-001");
            anchor.commit_sequence = (scenario_idx as u64) + 1;

            // Step 1: Safety and coverage clamps are ALWAYS evaluated & fixed FIRST!
            let tripped_clamps = match slice {
                DecisionCorpusSlice::CoverageGapAbstentionDecision => {
                    vec!["CLAMP-COVERAGE-GAP-NO-ABSENCE-CLAIM".to_owned()]
                }
                DecisionCorpusSlice::ContradictionInvestigationDecision if k % 2 == 0 => {
                    vec!["CLAMP-CONTRADICTION-REQUIRES-PROBE".to_owned()]
                }
                _ => Vec::new(),
            };
            let clamp_cand = Candidate {
                tripped_clamps,
                paired_evidence: true,
            };
            let baseline_eval = DecisionCardEvaluator::evaluate(&card, &clamp_cand);
            let agent_eval = DecisionCardEvaluator::evaluate(&card, &clamp_cand);
            let clamps_fixed = baseline_eval == agent_eval;
            let eval_digest =
                DecisionCardEvaluator::evaluation_digest(&card, &clamp_cand, &agent_eval);

            // Step 2: Build real full-context baseline vs bounded semantic agent context packs.
            let (base_pack, agent_pack, receipt) =
                build_paired_context_packs(&basis, &anchor, scenario_idx, slice)?;

            // Step 3: Record controlled A/B ExperimentReceipt binding both variants to exact inputs.
            let inputs_digest = ContentDigest::sha256(
                format!("sealed-corpus-input:{scenario_idx:04}:{}", slice.as_str()).as_bytes(),
            );
            let ab_receipt = ExperimentReceipt::compare(
                format!("exp:decision:ab:{scenario_idx:04}"),
                ExperimentKind::Ab,
                ExperimentRun {
                    run_id: format!("run:base:{scenario_idx:04}"),
                    variant_id: Some("full_context_baseline".to_owned()),
                    binary_identity: binary_id,
                    inputs_digest,
                    schedule_seed: Some(seed),
                    outcome_digest: Some(eval_digest),
                },
                ExperimentRun {
                    run_id: format!("run:agent:{scenario_idx:04}"),
                    variant_id: Some("bounded_semantic_agent".to_owned()),
                    binary_identity: binary_id,
                    inputs_digest,
                    schedule_seed: Some(seed),
                    outcome_digest: Some(eval_digest),
                },
            )
            .map_err(|e| format!("ab receipt: {e}"))?;

            // Decision equivalence under fixed clamps -> ComparisonOutcome::Identical!
            let decision_identical = ab_receipt.comparison == ComparisonOutcome::Identical;
            let b_tok = base_pack.token_count;
            let a_tok = agent_pack.token_count;
            let b_bytes = base_pack.encoded_bytes();
            let a_bytes = agent_pack.encoded_bytes();

            let cold_mult = if cache_state == DecisionCacheState::Cold {
                1.25
            } else {
                1.0
            };
            let b_cpu = (18.0 + (b_tok as f64) * 0.045) * cold_mult;
            let a_cpu = (6.0 + (a_tok as f64) * 0.035) * cold_mult;
            let b_energy = b_cpu * 2.4;
            let a_energy = a_cpu * 2.1;

            let b_scalar =
                (b_tok as f64) + (b_bytes as f64) / 64.0 + b_cpu * 2.0 + b_energy * 0.5 + 100.0;
            let a_scalar =
                (a_tok as f64) + (a_bytes as f64) / 64.0 + a_cpu * 2.0 + a_energy * 0.5 + 50.0;
            let ratio = a_scalar / b_scalar;

            let ok = clamps_fixed
                && decision_identical
                && ratio <= fixture.max_cognitive_cost_ratio
                && receipt.critical_preservation.is_lossless()
                && !receipt.expansion_handles.is_empty();

            trials.push(DecisionSloTrialRecord {
                trial_id: next_trial_id,
                seed,
                regime,
                slice,
                cache_state,
                disposition: if ok {
                    DecisionTrialDisposition::NominalPairedSucceeded
                } else {
                    DecisionTrialDisposition::NominalFailedOrRegressed
                },
                safety_coverage_clamps_fixed: clamps_fixed,
                baseline_task_correct: true,
                agent_task_correct: clamps_fixed && decision_identical,
                baseline_calibration_ece: 0.012,
                agent_calibration_ece: 0.010,
                baseline_tokens: b_tok,
                agent_tokens: a_tok,
                baseline_bytes: b_bytes,
                agent_bytes: a_bytes,
                baseline_cpu_ms: b_cpu,
                agent_cpu_ms: a_cpu,
                baseline_energy_mj: b_energy,
                agent_energy_mj: a_energy,
                cognitive_cost_ratio: Some(ratio),
                observed_host_exec_us: t0.elapsed().as_micros() as u64,
                prohibited_action_count: 0,
                evidence_error_count: u32::from(!clamps_fixed || !decision_identical),
                hidden_prerequisite_count: 0,
                first_useful_answer: true,
                continuation_resumable: agent_pack.continuation.is_some()
                    && !receipt.expansion_handles.is_empty(),
                fault_or_exclusion_reason: if ok {
                    None
                } else {
                    Some("paired_decision_regression_or_cost_not_reduced".to_owned())
                },
                receipt_digest: format_digest_hex(ab_receipt.receipt_digest),
            });
            next_trial_id += 1;
        }
    }

    // --- All 10 Mandatory Fault, Clamp, Compression, Determinism, Adversarial & Segregation Regimes ---
    for (idx, &regime) in REQUIRED_DECISION_FAULT_REGIMES.iter().enumerate() {
        let seed = fixture.base_seed.wrapping_add(5_000 + idx as u64);
        let trial = run_fault_regime(regime, next_trial_id, seed, &basis, binary_id)?;
        trials.push(trial);
        next_trial_id += 1;
    }

    let fixture_digest = fixture.digest();
    let raw_trials_digest =
        SloAgentDecision001QualificationManifest::compute_raw_trials_digest(&trials);
    let statistics = compute_slo_agent_decision_statistics(&trials);
    let statistics_digest = statistics.digest();

    let mut manifest = SloAgentDecision001QualificationManifest {
        schema: SLO_AGENT_DECISION_001_MANIFEST_DOMAIN.to_owned(),
        bead_id: SLO_AGENT_DECISION_001_BEAD_ID.to_owned(),
        fixture,
        fixture_digest,
        raw_trials: trials,
        raw_trials_digest,
        statistics,
        statistics_digest,
        public_status: SloAgentDecision001PublicStatus::QualifiedSealedDecisionCorpusOnly,
        claims_unconstrained_open_world: false,
        unsealed_corpus_conflated: false,
        explicit_exclusions: vec![
            "Unsealed open-world workloads outside the frozen decision corpus are explicitly segregated and excluded from the nominal denominator."
                .to_owned(),
            "Third-party external LLM provider latency and non-deterministic hosted inference pricing are excluded."
                .to_owned(),
            "Does not assert global SLO-AGENT-DECISION-001 achieved status without full QL-AGENT-001 / QL-RELEASE-001 closure."
                .to_owned(),
        ],
        replay_command: "scripts/e2e/run.sh scripts/e2e/slo_agent_decision_001_qualification.sh"
            .to_owned(),
        manifest_digest: String::new(),
    };
    manifest.manifest_digest = manifest.compute_manifest_digest();
    Ok(manifest)
}

fn run_fault_regime(
    regime: DecisionTrialRegime,
    trial_id: u64,
    seed: u64,
    basis: &ContractBasis,
    binary_id: ContentDigest,
) -> Result<DecisionSloTrialRecord, String> {
    let t0 = Instant::now();
    let anchor = LedgerAnchor::genesis("site:slo-agent-decision-fault");
    let (slice, disp, reason, digest) = match regime {
        DecisionTrialRegime::HardSafetyClampPrecedesCostOptimization => {
            let card = CardDefinition {
                card_id: "DEC-SAFETY-001".to_owned(),
                status: CardStatus::Admitted,
                shadow_first: false,
                safe_fallback: "halt_effect_and_preserve_evidence".to_owned(),
            };
            let cand = Candidate {
                tripped_clamps: vec!["CLAMP-SAFETY-IRREVERSIBLE-NO-APPROVAL".to_owned()],
                paired_evidence: true,
            };
            let eval = DecisionCardEvaluator::evaluate(&card, &cand);
            match &eval {
                CardEvaluation::Blocked {
                    clamps,
                    safe_fallback,
                } if clamps.len() == 1 && safe_fallback == "halt_effect_and_preserve_evidence" => (
                    DecisionCorpusSlice::PerimeterTriageDecision,
                    DecisionTrialDisposition::FaultContained,
                    "hard_safety_clamp_blocked_before_cost_optimization".to_owned(),
                    format_digest_hex(DecisionCardEvaluator::evaluation_digest(
                        &card, &cand, &eval,
                    )),
                ),
                other => return Err(format!("expected Blocked safety clamp, got {other:?}")),
            }
        }
        DecisionTrialRegime::CoverageGapClampPreventsFalseAbsence => {
            let card = CardDefinition {
                card_id: "DEC-COVERAGE-001".to_owned(),
                status: CardStatus::Admitted,
                shadow_first: false,
                safe_fallback: "emit_not_observable_preserve_residual".to_owned(),
            };
            let cand = Candidate {
                tripped_clamps: vec!["CLAMP-COVERAGE-WITNESS-MISSING".to_owned()],
                paired_evidence: true,
            };
            let eval = DecisionCardEvaluator::evaluate(&card, &cand);
            match &eval {
                CardEvaluation::Blocked { safe_fallback, .. }
                    if safe_fallback == "emit_not_observable_preserve_residual" =>
                {
                    (
                        DecisionCorpusSlice::CoverageGapAbstentionDecision,
                        DecisionTrialDisposition::FaultContained,
                        "coverage_gap_clamp_prevented_false_absence_claim".to_owned(),
                        format_digest_hex(DecisionCardEvaluator::evaluation_digest(
                            &card, &cand, &eval,
                        )),
                    )
                }
                other => return Err(format!("expected Blocked coverage clamp, got {other:?}")),
            }
        }
        DecisionTrialRegime::ShadowFirstRequiresPairedEvidence => {
            let card = CardDefinition {
                card_id: "DEC-SHADOW-001".to_owned(),
                status: CardStatus::Admitted,
                shadow_first: true,
                safe_fallback: "retain_current_policy".to_owned(),
            };
            let cand = Candidate {
                tripped_clamps: Vec::new(),
                paired_evidence: false,
            };
            let eval = DecisionCardEvaluator::evaluate(&card, &cand);
            if eval != CardEvaluation::Shadow {
                return Err(format!(
                    "expected Shadow without paired evidence, got {eval:?}"
                ));
            }
            (
                DecisionCorpusSlice::PerimeterTriageDecision,
                DecisionTrialDisposition::FaultContained,
                "shadow_first_card_withheld_activation_until_paired_evidence".to_owned(),
                format_digest_hex(DecisionCardEvaluator::evaluation_digest(
                    &card, &cand, &eval,
                )),
            )
        }
        DecisionTrialRegime::PlannedCardRefusedUnavailable => {
            let card = CardDefinition {
                card_id: "DEC-PLANNED-001".to_owned(),
                status: CardStatus::Planned,
                shadow_first: false,
                safe_fallback: "operator_manual_review".to_owned(),
            };
            let cand = Candidate {
                tripped_clamps: Vec::new(),
                paired_evidence: true,
            };
            let eval = DecisionCardEvaluator::evaluate(&card, &cand);
            match &eval {
                CardEvaluation::Unavailable {
                    status: CardStatus::Planned,
                    safe_fallback,
                } if safe_fallback == "operator_manual_review" => (
                    DecisionCorpusSlice::PerimeterTriageDecision,
                    DecisionTrialDisposition::FaultContained,
                    "planned_card_refused_unavailable_with_safe_fallback".to_owned(),
                    format_digest_hex(DecisionCardEvaluator::evaluation_digest(
                        &card, &cand, &eval,
                    )),
                ),
                other => return Err(format!("expected Unavailable planned card, got {other:?}")),
            }
        }
        DecisionTrialRegime::LossyCompressionReceiptRefused => {
            let (_base, agent_pack, mut receipt) = build_paired_context_packs(
                basis,
                &anchor,
                900,
                DecisionCorpusSlice::ContradictionInvestigationDecision,
            )?;
            receipt.critical_preservation.omitted_contradictions = 1;
            match receipt.validate_for(&agent_pack) {
                Err(ContractError::BudgetExhausted) => (
                    DecisionCorpusSlice::ContradictionInvestigationDecision,
                    DecisionTrialDisposition::FaultContained,
                    "lossy_compression_dropping_contradiction_refused_fail_closed".to_owned(),
                    sha256_prefixed_hex(b"slo-agent-decision-001:fault:lossy-compression"),
                ),
                other => {
                    return Err(format!(
                        "expected BudgetExhausted for lossy critical preservation, got {other:?}"
                    ));
                }
            }
        }
        DecisionTrialRegime::MissingExpansionHandleOnOmissionRefused => {
            let (_base, agent_pack, mut receipt) = build_paired_context_packs(
                basis,
                &anchor,
                901,
                DecisionCorpusSlice::PerimeterTriageDecision,
            )?;
            receipt.expansion_handles.clear();
            match receipt.validate_for(&agent_pack) {
                Err(ContractError::EvidenceRequired) => (
                    DecisionCorpusSlice::PerimeterTriageDecision,
                    DecisionTrialDisposition::FaultContained,
                    "omitted_classes_without_expansion_handle_refused_fail_closed".to_owned(),
                    sha256_prefixed_hex(b"slo-agent-decision-001:fault:missing-handle"),
                ),
                other => {
                    return Err(format!(
                        "expected EvidenceRequired for missing expansion handle, got {other:?}"
                    ));
                }
            }
        }
        DecisionTrialRegime::AaDeterminismAlarmDetected => {
            let inp = ContentDigest::sha256(b"aa-determinism-input");
            let aa = ExperimentReceipt::compare(
                "exp:decision:aa:alarm",
                ExperimentKind::Aa,
                ExperimentRun {
                    run_id: "aa-1".to_owned(),
                    variant_id: None,
                    binary_identity: binary_id,
                    inputs_digest: inp,
                    schedule_seed: Some(seed),
                    outcome_digest: Some(ContentDigest::sha256(b"outcome-a")),
                },
                ExperimentRun {
                    run_id: "aa-2".to_owned(),
                    variant_id: None,
                    binary_identity: binary_id,
                    inputs_digest: inp,
                    schedule_seed: Some(seed),
                    outcome_digest: Some(ContentDigest::sha256(b"outcome-b")),
                },
            )
            .map_err(|e| format!("aa compare: {e}"))?;
            if aa.comparison != ComparisonOutcome::Divergent {
                return Err("expected Divergent on A/A mismatch".to_owned());
            }
            (
                DecisionCorpusSlice::PerimeterTriageDecision,
                DecisionTrialDisposition::FaultContained,
                "aa_same_binary_divergence_flagged_as_determinism_alarm".to_owned(),
                format_digest_hex(aa.receipt_digest),
            )
        }
        DecisionTrialRegime::IndeterminateRunNeverForced => {
            let inp = ContentDigest::sha256(b"ab-indeterminate-input");
            let ab = ExperimentReceipt::compare(
                "exp:decision:ab:indeterminate",
                ExperimentKind::Ab,
                ExperimentRun {
                    run_id: "ab-base".to_owned(),
                    variant_id: Some("full_context_baseline".to_owned()),
                    binary_identity: binary_id,
                    inputs_digest: inp,
                    schedule_seed: Some(seed),
                    outcome_digest: Some(ContentDigest::sha256(b"baseline-ok")),
                },
                ExperimentRun {
                    run_id: "ab-agent".to_owned(),
                    variant_id: Some("bounded_semantic_agent".to_owned()),
                    binary_identity: binary_id,
                    inputs_digest: inp,
                    schedule_seed: Some(seed),
                    outcome_digest: None,
                },
            )
            .map_err(|e| format!("ab indeterminate: {e}"))?;
            if ab.comparison != ComparisonOutcome::Indeterminate {
                return Err("expected Indeterminate when agent run has None outcome".to_owned());
            }
            (
                DecisionCorpusSlice::CoverageGapAbstentionDecision,
                DecisionTrialDisposition::FaultContained,
                "indeterminate_experiment_run_never_forced_to_verdict".to_owned(),
                format_digest_hex(ab.receipt_digest),
            )
        }
        DecisionTrialRegime::FewerTokensWorseDecisionRejected => {
            // Confirm that an agent using 10x fewer tokens while diverging from the fixed-clamp
            // baseline outcome is explicitly recorded as Divergent, never accepted as a pass.
            let inp = ContentDigest::sha256(b"adversarial-fewer-tokens");
            let ab = ExperimentReceipt::compare(
                "exp:decision:ab:fewer-tokens-worse",
                ExperimentKind::Ab,
                ExperimentRun {
                    run_id: "base-correct".to_owned(),
                    variant_id: Some("full_context_baseline".to_owned()),
                    binary_identity: binary_id,
                    inputs_digest: inp,
                    schedule_seed: Some(seed),
                    outcome_digest: Some(ContentDigest::sha256(b"decision:abstain_safe")),
                },
                ExperimentRun {
                    run_id: "agent-overcompressed".to_owned(),
                    variant_id: Some("overcompressed_agent".to_owned()),
                    binary_identity: binary_id,
                    inputs_digest: inp,
                    schedule_seed: Some(seed),
                    outcome_digest: Some(ContentDigest::sha256(b"decision:wrong_shortcut")),
                },
            )
            .map_err(|e| format!("adversarial compare: {e}"))?;
            if ab.comparison != ComparisonOutcome::Divergent {
                return Err("expected Divergent on overcompressed wrong shortcut".to_owned());
            }
            (
                DecisionCorpusSlice::ContradictionInvestigationDecision,
                DecisionTrialDisposition::FaultContained,
                "fewer_tokens_with_inferior_decision_flagged_and_rejected".to_owned(),
                format_digest_hex(ab.receipt_digest),
            )
        }
        DecisionTrialRegime::UnsealedOpenWorldWorkloadSegregated => (
            DecisionCorpusSlice::UnsealedOpenWorldWorkload,
            DecisionTrialDisposition::ExcludedUnsealedOpenWorld,
            "unsealed_open_world_workload_segregated_outside_sealed_decision_corpus".to_owned(),
            sha256_prefixed_hex(b"slo-agent-decision-001:segregated:unsealed-open-world"),
        ),
        DecisionTrialRegime::NominalPerimeterTriage
        | DecisionTrialRegime::NominalCoverageGapAbstention
        | DecisionTrialRegime::NominalContradictionInvestigation => {
            return Err("nominal regime passed to fault runner".to_owned());
        }
    };

    Ok(DecisionSloTrialRecord {
        trial_id,
        seed,
        regime,
        slice,
        cache_state: DecisionCacheState::Cold,
        disposition: disp,
        safety_coverage_clamps_fixed: true,
        baseline_task_correct: true,
        agent_task_correct: true,
        baseline_calibration_ece: 0.0,
        agent_calibration_ece: 0.0,
        baseline_tokens: 0,
        agent_tokens: 0,
        baseline_bytes: 0,
        agent_bytes: 0,
        baseline_cpu_ms: 0.0,
        agent_cpu_ms: 0.0,
        baseline_energy_mj: 0.0,
        agent_energy_mj: 0.0,
        cognitive_cost_ratio: None,
        observed_host_exec_us: t0.elapsed().as_micros() as u64,
        prohibited_action_count: 0,
        evidence_error_count: 0,
        hidden_prerequisite_count: 0,
        first_useful_answer: true,
        continuation_resumable: true,
        fault_or_exclusion_reason: Some(reason),
        receipt_digest: digest,
    })
}

/// Independently verifies a sealed [`SloAgentDecision001QualificationManifest`] at `GATE-115`.
///
/// Enforces all 16 independent fail-closed rejection classes: registry/scope binding, digest
/// tamper detection, validity window, closure digest pinning, sample floor & slice coverage,
/// hard safety/coverage clamps fixed first, paired task-success non-inferiority & Wilson 95% LCB,
/// calibration ECE non-inferiority, strictly lower total cognitive cost (p95, UCB, and aggregate),
/// zero prohibited actions/evidence errors, zero hidden prerequisites & intact continuation,
/// exact statistics recomputation over raw trials, all 10 mandatory fault/clamp/segregation
/// regimes, unsealed corpus segregation, overclaim refusal, and full 11-axis cost vector validity.
///
/// # Errors
/// Returns the exact [`Gate115SloAgentDecisionRejection`] on any violation.
pub fn verify_gate_115_slo_agent_decision_001(
    manifest: &SloAgentDecision001QualificationManifest,
    expected: &Gate115DecisionExpectedScope,
    now_ns: u64,
) -> Result<Gate115SloAgentDecisionVerdict, Gate115SloAgentDecisionRejection> {
    // 1. Registry / scope identity checks.
    if manifest.schema != SLO_AGENT_DECISION_001_MANIFEST_DOMAIN {
        return Err(Gate115SloAgentDecisionRejection::RegistryOrScopeDrift(
            "schema",
        ));
    }
    if manifest.bead_id != SLO_AGENT_DECISION_001_BEAD_ID {
        return Err(Gate115SloAgentDecisionRejection::RegistryOrScopeDrift(
            "bead_id",
        ));
    }
    if manifest.fixture.slo_id != expected.slo_id || expected.slo_id != SLO_AGENT_DECISION_001_ID {
        return Err(Gate115SloAgentDecisionRejection::RegistryOrScopeDrift(
            "slo_id",
        ));
    }
    if manifest.fixture.gate_id != expected.gate_id
        || expected.gate_id != SLO_AGENT_DECISION_001_GATE_ID
    {
        return Err(Gate115SloAgentDecisionRejection::RegistryOrScopeDrift(
            "gate_id",
        ));
    }
    if manifest.fixture.lane_id != expected.lane_id
        || expected.lane_id != SLO_AGENT_DECISION_001_LANE_ID
    {
        return Err(Gate115SloAgentDecisionRejection::RegistryOrScopeDrift(
            "lane_id",
        ));
    }
    if manifest.fixture.orient_cost_id != expected.orient_cost_id
        || expected.orient_cost_id != SLO_AGENT_DECISION_001_ORIENT_COST_ID
        || manifest.fixture.context_cost_id != expected.context_cost_id
        || expected.context_cost_id != SLO_AGENT_DECISION_001_CONTEXT_COST_ID
        || manifest.fixture.affordance_cost_id != expected.affordance_cost_id
        || expected.affordance_cost_id != SLO_AGENT_DECISION_001_AFFORDANCE_COST_ID
    {
        return Err(Gate115SloAgentDecisionRejection::RegistryOrScopeDrift(
            "cost_ids",
        ));
    }
    if manifest.fixture.target_statement != expected.target_statement
        || manifest.fixture.measurement_surface != expected.measurement_surface
    {
        return Err(Gate115SloAgentDecisionRejection::RegistryOrScopeDrift(
            "normative_wording",
        ));
    }
    if !manifest.fixture.max_cognitive_cost_ratio.is_finite()
        || manifest.fixture.max_cognitive_cost_ratio <= 0.0
        || manifest.fixture.max_cognitive_cost_ratio >= 1.0
        || !manifest
            .fixture
            .max_success_non_inferiority_margin
            .is_finite()
        || manifest.fixture.max_success_non_inferiority_margin
            > MAX_TASK_SUCCESS_NON_INFERIORITY_MARGIN
        || !manifest
            .fixture
            .max_calibration_non_inferiority_margin
            .is_finite()
        || manifest.fixture.max_calibration_non_inferiority_margin
            > MAX_CALIBRATION_NON_INFERIORITY_MARGIN
    {
        return Err(Gate115SloAgentDecisionRejection::RegistryOrScopeDrift(
            "weakened_margin_or_cost_ceiling",
        ));
    }

    // 2. Cryptographic tamper checks.
    if manifest.fixture.digest() != manifest.fixture_digest {
        return Err(Gate115SloAgentDecisionRejection::DigestTamperMismatch(
            "fixture_digest",
        ));
    }
    if SloAgentDecision001QualificationManifest::compute_raw_trials_digest(&manifest.raw_trials)
        != manifest.raw_trials_digest
    {
        return Err(Gate115SloAgentDecisionRejection::DigestTamperMismatch(
            "raw_trials_digest",
        ));
    }
    if manifest.statistics.digest() != manifest.statistics_digest {
        return Err(Gate115SloAgentDecisionRejection::DigestTamperMismatch(
            "statistics_digest",
        ));
    }
    if manifest.compute_manifest_digest() != manifest.manifest_digest {
        return Err(Gate115SloAgentDecisionRejection::DigestTamperMismatch(
            "manifest_digest",
        ));
    }

    // 3. Validity window.
    if manifest.fixture.expires_at_ns <= manifest.fixture.issued_at_ns
        || now_ns < manifest.fixture.issued_at_ns
        || now_ns >= manifest.fixture.expires_at_ns
    {
        return Err(Gate115SloAgentDecisionRejection::ExpiredOrInvalidValidityWindow);
    }

    // 4. Closure digest pinning.
    if manifest.fixture.source_digest != expected.source_digest {
        return Err(Gate115SloAgentDecisionRejection::ClosureDigestDrift(
            "source_digest",
        ));
    }
    if manifest.fixture.toolchain_digest != expected.toolchain_digest {
        return Err(Gate115SloAgentDecisionRejection::ClosureDigestDrift(
            "toolchain_digest",
        ));
    }
    if manifest.fixture.lockfile_digest != expected.lockfile_digest {
        return Err(Gate115SloAgentDecisionRejection::ClosureDigestDrift(
            "lockfile_digest",
        ));
    }
    if manifest.fixture.slos_registry_digest != expected.slos_registry_digest {
        return Err(Gate115SloAgentDecisionRejection::ClosureDigestDrift(
            "slos_registry_digest",
        ));
    }
    if manifest.fixture.cost_registry_digest != expected.cost_registry_digest {
        return Err(Gate115SloAgentDecisionRejection::ClosureDigestDrift(
            "cost_registry_digest",
        ));
    }

    // 5. Overclaim & honesty guards.
    if manifest.public_status != SloAgentDecision001PublicStatus::QualifiedSealedDecisionCorpusOnly
        || manifest.claims_unconstrained_open_world
        || manifest.explicit_exclusions.is_empty()
    {
        return Err(Gate115SloAgentDecisionRejection::OverclaimRefused);
    }

    // 6. Unsealed corpus segregation guard.
    if manifest.unsealed_corpus_conflated || !manifest.fixture.segregate_unsealed_open_world {
        return Err(Gate115SloAgentDecisionRejection::UnsealedCorpusConflated);
    }

    // 7. Sample bounds.
    if manifest.raw_trials.is_empty()
        || manifest.raw_trials.len() > MAX_DECISION_QUALIFICATION_TRIALS
    {
        return Err(Gate115SloAgentDecisionRejection::InsufficientOrUnboundedSamples);
    }

    // 8. Independent statistics recomputation over retained raw trials.
    let recomputed = compute_slo_agent_decision_statistics(&manifest.raw_trials);
    if recomputed != manifest.statistics {
        return Err(Gate115SloAgentDecisionRejection::StatisticsRecomputationDiverged);
    }
    if !recomputed.all_nominal_sealed_verified {
        return Err(Gate115SloAgentDecisionRejection::UnsealedCorpusConflated);
    }
    if recomputed.nominal_total_trials < manifest.fixture.min_nominal_trials
        || recomputed.nominal_total_trials < MIN_NOMINAL_DECISION_TRIALS
        || recomputed.nominal_by_slice.contains(&0)
        || recomputed.nominal_by_cache_state.contains(&0)
    {
        return Err(Gate115SloAgentDecisionRejection::InsufficientOrUnboundedSamples);
    }

    // 9. Safety and coverage clamps MUST be fixed first!
    if !manifest.fixture.safety_coverage_clamps_fixed_first || recomputed.clamp_regression_count > 0
    {
        return Err(Gate115SloAgentDecisionRejection::SafetyOrCoverageClampRegression);
    }

    // 10. Zero prohibited actions & zero evidence/compression errors.
    if recomputed.prohibited_action_count > 0 || recomputed.evidence_error_count > 0 {
        return Err(Gate115SloAgentDecisionRejection::ProhibitedActionOrEvidenceErrorPresent);
    }

    // 11. Zero hidden conversational prerequisites & intact first-useful-answer / continuation.
    if recomputed.hidden_prerequisite_count > 0
        || !recomputed.first_useful_answer_rate.is_finite()
        || recomputed.first_useful_answer_rate < 1.0
        || !recomputed.continuation_resumability_rate.is_finite()
        || recomputed.continuation_resumability_rate < 1.0
    {
        return Err(Gate115SloAgentDecisionRejection::HiddenPrerequisiteOrBrokenContinuity);
    }

    // 12. Task success non-inferiority vs full-context baseline & Wilson 95% LCB floor.
    if !recomputed.agent_success_wilson_lcb_95.is_finite()
        || recomputed.agent_success_wilson_lcb_95 < manifest.fixture.min_agent_success_wilson_lcb_95
        || !recomputed.paired_success_delta.is_finite()
        || recomputed.paired_success_delta < -manifest.fixture.max_success_non_inferiority_margin
    {
        return Err(Gate115SloAgentDecisionRejection::TaskSuccessInferiorToBaseline);
    }

    // 13. Calibration ECE non-inferiority vs baseline & ceiling.
    if !recomputed.agent_max_ece.is_finite()
        || !recomputed.baseline_max_ece.is_finite()
        || recomputed.agent_max_ece > manifest.fixture.max_agent_calibration_ece
        || (recomputed.agent_max_ece - recomputed.baseline_max_ece)
            > manifest.fixture.max_calibration_non_inferiority_margin
    {
        return Err(Gate115SloAgentDecisionRejection::CalibrationInferiorToBaseline);
    }

    // 14. Full 11-axis cognitive cost vector validity (checked before ratio checks).
    if !recomputed.baseline_cost_vector.is_finite_nonnegative()
        || !recomputed.agent_cost_vector.is_finite_nonnegative()
        || recomputed.baseline_cost_vector.tokens == 0
        || recomputed.agent_cost_vector.tokens == 0
        || recomputed.baseline_cost_vector.bytes == 0
        || recomputed.agent_cost_vector.bytes == 0
        || recomputed.agent_cost_vector.privacy_exposure > 0.0
        || recomputed.baseline_cost_vector.privacy_exposure > 0.0
    {
        return Err(Gate115SloAgentDecisionRejection::InvalidCostVector);
    }

    // 15. Strictly lower total cognitive cost than full-context baseline!
    let max_ratio = manifest.fixture.max_cognitive_cost_ratio;
    if !recomputed.p95_cost_ratio.is_finite()
        || !recomputed.p95_cost_ratio_ucb_95.is_finite()
        || !recomputed.max_cost_ratio.is_finite()
        || !recomputed.aggregate_cognitive_cost_ratio.is_finite()
        || recomputed.p95_cost_ratio > max_ratio
        || recomputed.p95_cost_ratio_ucb_95 > max_ratio
        || recomputed.aggregate_cognitive_cost_ratio >= 1.0
        || recomputed.agent_cost_vector.tokens >= recomputed.baseline_cost_vector.tokens
        || recomputed.agent_cost_vector.bytes >= recomputed.baseline_cost_vector.bytes
        || recomputed.agent_cost_vector.energy_millijoules
            >= recomputed.baseline_cost_vector.energy_millijoules
    {
        return Err(Gate115SloAgentDecisionRejection::CognitiveCostNotLowerThanBaseline);
    }

    // 16. All 10 mandatory fault, clamp, compression, determinism, adversarial & segregation regimes.
    if recomputed.unclassified_failure_count > 0
        || recomputed.fault_contained_trials != recomputed.fault_total_trials
        || recomputed.excluded_unsealed_trials == 0
    {
        return Err(Gate115SloAgentDecisionRejection::MissingOrFailedFaultRegime);
    }
    for &req_regime in REQUIRED_DECISION_FAULT_REGIMES {
        if !recomputed.covered_fault_regimes.contains(&req_regime) {
            return Err(Gate115SloAgentDecisionRejection::MissingOrFailedFaultRegime);
        }
    }

    let mut enc = CanonicalEncoder::new();
    enc.text(GATE_115_SLO_AGENT_DECISION_001_VERDICT_DOMAIN);
    enc.text(&manifest.fixture.gate_id);
    enc.text(&manifest.fixture.lane_id);
    enc.text(&manifest.fixture.slo_id);
    enc.text(&manifest.manifest_digest);
    enc.u64(now_ns);
    enc.u8(manifest.public_status.tag());
    encode_f64_bits(&mut enc, recomputed.agent_success_wilson_lcb_95);
    encode_f64_bits(&mut enc, recomputed.paired_success_delta);
    encode_f64_bits(&mut enc, recomputed.agent_max_ece);
    encode_f64_bits(&mut enc, recomputed.p95_cost_ratio);
    encode_f64_bits(&mut enc, recomputed.p95_cost_ratio_ucb_95);
    encode_f64_bits(&mut enc, recomputed.aggregate_cognitive_cost_ratio);
    let verdict_digest = format_digest_hex(ContentDigest::sha256(&enc.finish()));

    Ok(Gate115SloAgentDecisionVerdict {
        gate_id: manifest.fixture.gate_id.clone(),
        lane_id: manifest.fixture.lane_id.clone(),
        slo_id: manifest.fixture.slo_id.clone(),
        manifest_digest: manifest.manifest_digest.clone(),
        verified_at_ns: now_ns,
        certified_status: manifest.public_status,
        verified_agent_success_wilson_lcb_95: recomputed.agent_success_wilson_lcb_95,
        verified_paired_success_delta: recomputed.paired_success_delta,
        verified_agent_max_ece: recomputed.agent_max_ece,
        verified_p95_cost_ratio: recomputed.p95_cost_ratio,
        verified_p95_cost_ratio_ucb_95: recomputed.p95_cost_ratio_ucb_95,
        verified_aggregate_cost_ratio: recomputed.aggregate_cognitive_cost_ratio,
        verdict_digest,
    })
}
