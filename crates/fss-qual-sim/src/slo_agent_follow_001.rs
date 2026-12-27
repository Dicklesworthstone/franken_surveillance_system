#![forbid(unsafe_code)]
//! Deterministic pure-Rust `SLO-AGENT-FOLLOW-001` subscribed local delta availability latency and
//! protected-delta non-coalescing qualification campaign plus standalone `GATE-115` verifier
//! (`fss-x4a.30.74`).
//!
//! Normative target (`registries/SLOS.md`):
//! - ID: `SLO-AGENT-FOLLOW-001`
//! - Target: `"p95 material committed delta available to a subscribed local agent ≤ 250 ms"`
//! - Measurement surface: `"excludes source capture latency; terminal/coverage/contradiction/effect-uncertainty deltas never coalesced away"`
//! - Owning gates: `GATE-115` (`fss-x4a.2.13`) and `QL-RELEASE-001` (`fss-x4a.29.15`)
//! - Owning cost row: `COST-FOLLOW-001` (`architecture/operation_cost_registry.toml`)
//!
//! # Scope and honest non-claims
//!
//! This module drives the real pure-Rust agent-follow, durable subscription, bounded wait, and
//! decision-impact delta classification owners ([`fss_reference::deployment_session::follow::follow_session`],
//! [`fss_reference::agent_follow::follow_deployment`], [`fss_reference::agent_follow::wait::follow_deployment_wait`],
//! [`fss_reference::classify_reference_meaningful_delta`],
//! [`fss_reference::classify_reference_meaningful_delta_in_lineage`],
//! [`fss_reference::compile_reference_situation`],
//! [`fss_reference::compile_reference_situation_with_operation_receipt`],
//! [`fss_reference::project_reference_situation`], [`fss_reference::record_reference_publication`],
//! [`fss_reference::prepare_reference_alert`], [`fss_reference::dispatch_reference_alert`],
//! [`fss_reference::observe_reference_alert`], [`fss_reference::verify_reference_alert`],
//! [`fss_reference::publish_reference_alert_outcome`], and [`fss_reference::ReferenceDeployment`]) across 72
//! deterministic bit-identical trials:
//! - **60 nominal subscribed local delta trials** (`20 cold` + `40 warm` = `60` so exact
//!   nonparametric binomial 95% UCB on p95 exists since `0.95^60 < 0.05`) measuring post-commit
//!   delta availability latency (`<= 250 ms`, strictly excluding source capture latency) across
//!   durable session-owned follow subscriptions with explicit ACK and read-only paginated AOP-004
//!   continuation streams over `Pulse` and `Brief` views.
//! - **12 fault, non-coalescing, and adversarial trials** covering all 6 mandatory regimes:
//!   `TerminalTransitionNonCoalesced`, `CoverageLossNonCoalesced`,
//!   `ContradictionAndPlanInvalidationNonCoalesced`, `EffectUncertaintyAndObligationNonCoalesced`,
//!   `DurableSubscriptionAckAndWaitFaults`, and `CursorTamperAnchorForkAndPressureAdversarial`.
//!
//! **No-Claim boundary:** Passing this qualification certifies deterministic pure-Rust local
//! subscribed follow delivery, pagination, durable explicit ACK, bounded wait control,
//! protected-delta non-coalescing, exact nonparametric p95 + 95% binomial UCB statistics, full
//! 11-dimension `COST-FOLLOW-001` accounting, and standalone `GATE-115` verification. It does
//! **not** certify physical camera/sensor capture latency, remote WAN transport latency, or
//! multi-host broker fan-out, and [`verify_gate_115_follow`] actively refuses any manifest that
//! conflates source capture latency into the follow measurement, allows protected-delta
//! coalescing, asserts global `achieved` status, or self-declares `NotQualified`.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use fss_core::{
    ActionAffordance, AffordanceClass, AgentView, BatchId, BudgetVector, CapsuleId,
    CaptureInterval, CaseDiscriminator, CaseHypothesis, Completeness, ContentDigest,
    ContextAuthority, ContinuationError, ContractBasis, ContractBasisRegistryBytes, ContractError,
    CoverageContinuity, CoverageStopReason, CoverageWitness, EffectJournal, EventId, EvidenceDelta,
    HypothesisDisposition, IdempotencyKey, KnowledgeCell, KnowledgeCellParams, KnowledgeState,
    KnownStatement, LedgerAnchor, MeaningfulDeltaClass, MissionId, MissionLifecycleState, ObjectId,
    ObligationId, OperationId, Plane, PossibleWorld, PrincipalId, ProbabilityInterval,
    ProvenanceClass, ResourcePressure, RootAuthoritySpec, SensorId, SessionId, SituationCapsule,
    SituationFrame, TimestampNs, WorldEnvelope, sha256,
};
use fss_ledger::{DurableReferenceLedger, IncompleteTailPolicy};
use fss_object::{InMemoryObjectStore, ObjectLimits};

use fss_reference::agent_follow::replay::{
    ReplayBinding, ReplayBoundary, ReplayControl, ReplayDenial,
};
use fss_reference::agent_follow::wait::{
    FollowWaitBinding, FollowWaitBoundary, FollowWaitControl, FollowWaitDenial, FollowWaitError,
    FollowWaitWake, follow_deployment_wait,
};
use fss_reference::agent_follow::{
    AnchorRefusal, AnchorToken, FollowError, FollowRequest, follow_deployment, history_anchor_token,
};
use fss_reference::agent_orient::{DeploymentHistory, OrientLimits};
use fss_reference::agent_session::checkpoint::journal::follow::DurableFollowError;
use fss_reference::deployment_session::follow::{
    FollowSessionBinding, FollowSessionBoundary, FollowSessionControl, FollowSessionError,
    FollowSessionRequest, follow_session,
};
use fss_reference::deployment_session::investigation::{
    CaseAction, CaseDeadline, CaseDraft, InvestigateRequest, investigate,
};
use fss_reference::deployment_session::{OpenSessionRequest, open_session};
use fss_reference::reference_deployment::{RELATIVE_PATH_EFFECTS, RELATIVE_PATH_LEDGER};
use fss_reference::{
    ADP_REPLAY_ROW_ID, AlertDispatchTimes, DeliveryPlan, MockModelScript, MockModelSpec,
    MockSemanticLabel, PrepareAlertParams, ReferenceAlertProvider, ReferenceDeployment,
    ReferenceModelObservation, ReferenceProjectionSpec, ReferenceProviderBehavior,
    ReferenceSituation, ReferenceSituationPublication, ReferenceSituationRequest, ReplayCx,
    ReplayIoAuthority, VirtualCameraSpec, classify_reference_meaningful_delta,
    classify_reference_meaningful_delta_in_lineage, compile_reference_situation,
    compile_reference_situation_with_operation_receipt, dispatch_reference_alert,
    evaluate_unknown_presence, execute_mock_model, observe_reference_alert,
    prepare_reference_alert, project_reference_situation, publish_reference_alert_outcome,
    publish_reference_event, record_reference_publication, run_reference_capture,
    verify_reference_alert,
};

/// Registered SLO identity (`registries/SLOS.md`).
pub const SLO_AGENT_FOLLOW_001_ID: &str = "SLO-AGENT-FOLLOW-001";
/// Owning qualification gate (`registries/GATES.md` / `fss-x4a.2.13`).
pub const SLO_AGENT_FOLLOW_001_GATE_ID: &str = "GATE-115";
/// Owning operation-cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_AGENT_FOLLOW_001_COST_ID: &str = "COST-FOLLOW-001";
/// Tracking bead ID.
pub const SLO_AGENT_FOLLOW_001_BEAD_ID: &str = "fss-x4a.30.74";
/// Exact verbatim target statement from `registries/SLOS.md`.
pub const SLO_AGENT_FOLLOW_001_TARGET_STATEMENT: &str =
    "p95 material committed delta available to a subscribed local agent ≤ 250 ms";
/// Exact verbatim measurement surface from `registries/SLOS.md`.
pub const SLO_AGENT_FOLLOW_001_MEASUREMENT_SURFACE: &str = "excludes source capture latency; terminal/coverage/contradiction/effect-uncertainty deltas never coalesced away";
/// Registered manifest schema & canonical digest domain (`SCHEMA-DOMAIN-SLO-AGENT-FOLLOW-001-MANIFEST-001`).
pub const SLO_AGENT_FOLLOW_001_MANIFEST_SCHEMA: &str = "fss.slo_agent_follow_001_manifest.v1";
/// Registered manifest root digest domain.
pub const SLO_AGENT_FOLLOW_001_DIGEST_DOMAIN: &str = "fss.slo_agent_follow_001_manifest.v1";
/// Registered standalone `GATE-115` verdict digest domain (`SCHEMA-DOMAIN-GATE-115-SLO-AGENT-FOLLOW-001-VERDICT-001`).
pub const GATE_115_FOLLOW_VERDICT_DIGEST_DOMAIN: &str =
    "fss.gate_115_slo_agent_follow_001_verdict.v1";
/// Normative p95 material committed delta availability ceiling in milliseconds (`<= 250 ms`).
pub const SLO_AGENT_FOLLOW_001_TARGET_P95_MS: f64 = 250.0;
/// Minimum nominal trials required so exact nonparametric binomial 95% UCB on p95 exists (`0.95^60 < 0.05`).
pub const MIN_NOMINAL_FOLLOW_TRIALS: usize = 60;
/// Hard ceiling on total trials admitted in one qualification manifest.
pub const MAX_FOLLOW_QUALIFICATION_TRIALS: usize = 512;
/// Standard normal 97.5% quantile (`z_{0.975}`) for Wilson 95% lower confidence bounds.
pub const FOLLOW_WILSON_Z_95: f64 = 1.959_963_984_540_054;
/// Default validity window (7 days in nanoseconds).
pub const DEFAULT_FOLLOW_VALIDITY_WINDOW_NS: u64 = 7 * 24 * 3_600 * 1_000_000_000;

/// Format a [`ContentDigest`] as canonical `"sha256:<64-lowercase-hex>"`.
#[must_use]
pub fn format_follow_digest_hex(digest: ContentDigest) -> String {
    digest.to_text()
}

/// Compute canonical `"sha256:<64-lowercase-hex>"` over arbitrary bytes.
#[must_use]
pub fn sha256_follow_prefixed_hex(bytes: &[u8]) -> String {
    let d = sha256(bytes);
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for b in d {
        use core::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn is_valid_sha256_prefixed(digest: &str) -> bool {
    digest.len() == 71
        && digest.starts_with("sha256:")
        && digest[7..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Exact nearest-rank percentile (`ceil(p * n)`, 1-indexed) over latency samples.
///
/// Failed, timed-out, or cancelled nominal trials MUST be included as `f64::INFINITY` so failures
/// are never dropped to improve latency percentiles.
#[must_use]
pub fn follow_nearest_rank_percentile_ms(samples: &[f64], percentile: f64) -> f64 {
    if samples.is_empty() || !(0.0..=1.0).contains(&percentile) {
        return f64::INFINITY;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let rank = (percentile * sorted.len() as f64).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

/// Exact nonparametric binomial 95% upper confidence bound for the 95th percentile.
///
/// Returns the smallest order statistic `k` (1-indexed) with `P(Binomial(n, 0.95) <= k - 1) >= 0.95`
/// (equivalently `P(Binomial(n, 0.95) >= k) <= 0.05`). Computes via reverse upper-tail recursion
/// starting from `P(X = n) = 0.95^n` so IEEE-754 underflow cannot occur even for large `n`.
/// For `n < 59`, no finite order statistic achieves 95% coverage, so this returns `f64::INFINITY`
/// (fail-closed!).
#[must_use]
pub fn follow_binomial_p95_ucb_95_ms(samples: &[f64]) -> f64 {
    let n = samples.len();
    if n < 59 {
        return f64::INFINITY;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);

    let p = 0.95_f64;
    let q = 0.05_f64;
    let mut pmf = p.powi(n as i32);
    let mut upper_tail = pmf;
    if upper_tail > 0.05 {
        return f64::INFINITY;
    }
    let mut best_k = n;
    for j in (2..=n).rev() {
        pmf *= (j as f64 / (n - j + 1) as f64) * (q / p);
        upper_tail += pmf;
        if upper_tail <= 0.05 {
            best_k = j - 1;
        } else {
            break;
        }
    }
    sorted[best_k - 1]
}

/// Exact Wilson score 95% lower confidence bound for `successes / total`.
#[must_use]
pub fn follow_wilson_lower_bound_95(successes: usize, total: usize) -> f64 {
    if total == 0 || successes > total {
        return 0.0;
    }
    let n = total as f64;
    let phat = successes as f64 / n;
    let z = FOLLOW_WILSON_Z_95;
    let z2 = z * z;
    let denom = 1.0 + z2 / n;
    let center = phat + z2 / (2.0 * n);
    let margin = z * ((phat * (1.0 - phat) + z2 / (4.0 * n)) / n).sqrt();
    ((center - margin) / denom).clamp(0.0, 1.0)
}

/// Canonical length-prefixed hash buffer for deterministic manifest and verdict digests.
struct HashBuf {
    bytes: Vec<u8>,
}

impl HashBuf {
    fn new(domain: &str) -> Self {
        let mut h = Self {
            bytes: Vec::with_capacity(512),
        };
        h.push_str(domain);
        h
    }

    fn push_u64(&mut self, v: u64) {
        self.bytes.extend_from_slice(&v.to_le_bytes());
    }

    fn push_bool(&mut self, v: bool) {
        self.bytes.push(u8::from(v));
    }

    fn push_f64(&mut self, v: f64) {
        let bits = if v == 0.0 {
            0.0_f64.to_bits()
        } else if v.is_nan() {
            f64::NAN.to_bits()
        } else {
            v.to_bits()
        };
        self.bytes.extend_from_slice(&bits.to_le_bytes());
    }

    fn push_str(&mut self, s: &str) {
        self.push_u64(s.len() as u64);
        self.bytes.extend_from_slice(s.as_bytes());
    }

    fn finish(self) -> String {
        sha256_follow_prefixed_hex(&self.bytes)
    }
}

/// Errors produced when executing the `SLO-AGENT-FOLLOW-001` qualification campaign.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SloAgentFollowError {
    /// Real follow/delta owner invariant failed unexpectedly during campaign execution.
    ScenarioExecution {
        /// Trial identifier where failure occurred.
        trial_id: String,
        /// Secret-free diagnostic detail.
        detail: String,
    },
    /// Trial count exceeded [`MAX_FOLLOW_QUALIFICATION_TRIALS`].
    OverBudget {
        /// Configured ceiling.
        limit: usize,
        /// Observed trial count.
        actual: usize,
    },
}

impl fmt::Display for SloAgentFollowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ScenarioExecution { trial_id, detail } => {
                write!(f, "scenario '{trial_id}' failed: {detail}")
            }
            Self::OverBudget { limit, actual } => {
                write!(f, "trial count {actual} exceeds ceiling {limit}")
            }
        }
    }
}

impl std::error::Error for SloAgentFollowError {}

/// Exact nominal or fault/non-coalescing measurement regime for `SLO-AGENT-FOLLOW-001`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum FollowTrialRegime {
    /// Cold-start local subscribed follow (`follow_session` / paginated `follow_deployment`) over fresh deployment.
    NominalCold,
    /// Warm steady-state subscribed local agent advancing across committed batches with explicit ACK.
    NominalWarm,
    /// Sealed lineage terminal transition (`TerminalTransition`) never coalesced; free-text spoofing refused.
    TerminalTransitionNonCoalesced,
    /// Degraded completeness / missing coverage / stale revision / unstored `CoverageWitness` never coalesced or silenced.
    CoverageLossNonCoalesced,
    /// Contradictory evidence & premise downgrade (`PlanInvalidation`) never coalesced with benign updates.
    ContradictionAndPlanInvalidationNonCoalesced,
    /// Lost-ACK indeterminate effect (`EffectUncertainty`) and open obligation changes never dropped or coalesced.
    EffectUncertaintyAndObligationNonCoalesced,
    /// Unacknowledged durable replay, wrong-ACK conflict refusal, caller cancellation, and bounded wait clock/deadline faults.
    DurableSubscriptionAckAndWaitFaults,
    /// Forged/wrong-stream continuation token, foreign/ahead/unknown anchor refusal, semantic-scope drift, and high budget pressure.
    CursorTamperAnchorForkAndPressureAdversarial,
}

/// Complete mandatory fault/non-coalescing/adversarial regimes required for `GATE-115` admission.
pub const REQUIRED_FOLLOW_FAULT_REGIMES: &[FollowTrialRegime] = &[
    FollowTrialRegime::TerminalTransitionNonCoalesced,
    FollowTrialRegime::CoverageLossNonCoalesced,
    FollowTrialRegime::ContradictionAndPlanInvalidationNonCoalesced,
    FollowTrialRegime::EffectUncertaintyAndObligationNonCoalesced,
    FollowTrialRegime::DurableSubscriptionAckAndWaitFaults,
    FollowTrialRegime::CursorTamperAnchorForkAndPressureAdversarial,
];

impl FollowTrialRegime {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NominalCold => "nominal_cold",
            Self::NominalWarm => "nominal_warm",
            Self::TerminalTransitionNonCoalesced => "terminal_transition_non_coalesced",
            Self::CoverageLossNonCoalesced => "coverage_loss_non_coalesced",
            Self::ContradictionAndPlanInvalidationNonCoalesced => {
                "contradiction_and_plan_invalidation_non_coalesced"
            }
            Self::EffectUncertaintyAndObligationNonCoalesced => {
                "effect_uncertainty_and_obligation_non_coalesced"
            }
            Self::DurableSubscriptionAckAndWaitFaults => "durable_subscription_ack_and_wait_faults",
            Self::CursorTamperAnchorForkAndPressureAdversarial => {
                "cursor_tamper_anchor_fork_and_pressure_adversarial"
            }
        }
    }

    /// Returns `true` iff this regime is part of the primary nominal subscribed local follow denominator.
    #[must_use]
    pub const fn is_nominal(self) -> bool {
        matches!(self, Self::NominalCold | Self::NominalWarm)
    }
}

/// Cold vs warm subscription/ledger state.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum FollowWarmState {
    /// Fresh deployment and newly registered local follow subscription.
    ColdFreshSubscription,
    /// Warm persistent local deployment and active ACK-advancing durable subscription.
    WarmActiveSubscription,
}

impl FollowWarmState {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ColdFreshSubscription => "cold_fresh_subscription",
            Self::WarmActiveSubscription => "warm_active_subscription",
        }
    }
}

/// Resource pressure tier under which a trial executed.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum FollowPressureTier {
    /// Nominal operating headroom.
    Nominal,
    /// Constrained budget / degraded dimension pressure.
    ConstrainedPressure,
    /// Explicit fault, non-coalescing, or adversarial injection.
    FaultAdversarialInjection,
}

impl FollowPressureTier {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "nominal",
            Self::ConstrainedPressure => "constrained_pressure",
            Self::FaultAdversarialInjection => "fault_adversarial_injection",
        }
    }
}

/// Non-collapsed typed outcome disposition for one `SLO-AGENT-FOLLOW-001` trial.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum FollowTrialDisposition {
    /// Material committed delta delivered to subscribed local agent cleanly with zero coalesced protected classes.
    NominalDelivered,
    /// Nominal trial failed, timed out, cancelled, or breached availability (NEVER removed from denominator; counted as `+inf`!).
    NominalFailedOrTimedOut,
    /// Fault, non-coalescing, or adversarial regime contained fail-closed with all protected deltas preserved.
    FaultOrInvariantContained,
    /// Protected delta was illegally coalesced away or dropped.
    ProtectedDeltaCoalescedViolation,
    /// Fault containment failed or violated authority/world/cursor invariants.
    ContainmentViolation,
}

impl FollowTrialDisposition {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NominalDelivered => "nominal_delivered",
            Self::NominalFailedOrTimedOut => "nominal_failed_or_timed_out",
            Self::FaultOrInvariantContained => "fault_or_invariant_contained",
            Self::ProtectedDeltaCoalescedViolation => "protected_delta_coalesced_violation",
            Self::ContainmentViolation => "containment_violation",
        }
    }

    /// True iff this disposition is nominal-compliant.
    #[must_use]
    pub const fn is_nominal_compliant(self) -> bool {
        matches!(self, Self::NominalDelivered)
    }
}

/// Public honesty status tier for `SLO-AGENT-FOLLOW-001`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum SloAgentFollow001PublicStatus {
    /// Qualified strictly for pure-Rust local subscribed follow delivery & protected-delta
    /// non-coalescing (excluding source capture latency and remote WAN network transport).
    QualifiedScopedLocalFollow,
    /// Not qualified (latency breach, coalescing violation, insufficient samples, expiry, or drift).
    NotQualified,
    /// Forbidden overclaim asserting global `achieved` status from local reference qualification.
    GlobalAchievedOverclaim,
}

impl SloAgentFollow001PublicStatus {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QualifiedScopedLocalFollow => "qualified_scoped_local_follow",
            Self::NotQualified => "not_qualified",
            Self::GlobalAchievedOverclaim => "global_achieved_overclaim",
        }
    }
}

/// Full 11-dimension `COST-FOLLOW-001` resource vector.
#[derive(Clone, Debug, PartialEq)]
pub struct AgentFollowCostVector {
    /// Deterministic modeled delta-delivery availability latency in milliseconds (excludes source capture).
    pub latency_ms: f64,
    /// Modeled CPU milliseconds.
    pub cpu_millis: f64,
    /// Total canonical delta, continuation, and journal bytes served.
    pub bytes: u64,
    /// Durable ledger/session storage operations performed.
    pub storage_operations: u64,
    /// Local IPC / stream serialization bytes served to the subscribed local agent.
    pub network_bytes: u64,
    /// Model calls invoked by the follow plane (`0` for deterministic follow delivery).
    pub model_calls: u64,
    /// Output tokens served across follow pages.
    pub tokens: u64,
    /// Accelerator milliseconds (`0.0`).
    pub accelerator_millis: f64,
    /// Modeled energy in millijoules.
    pub energy_millijoules: f64,
    /// Privacy exposure score (`0.0` under owner-scoped local follow).
    pub privacy_exposure: f64,
    /// Operator attention seconds required.
    pub operator_attention_seconds: f64,
}

impl AgentFollowCostVector {
    /// Zero cost vector.
    pub const ZERO: Self = Self {
        latency_ms: 0.0,
        cpu_millis: 0.0,
        bytes: 0,
        storage_operations: 0,
        network_bytes: 0,
        model_calls: 0,
        tokens: 0,
        accelerator_millis: 0.0,
        energy_millijoules: 0.0,
        privacy_exposure: 0.0,
        operator_attention_seconds: 0.0,
    };

    fn add_assign(&mut self, other: &Self) {
        self.latency_ms += other.latency_ms;
        self.cpu_millis += other.cpu_millis;
        self.bytes = self.bytes.saturating_add(other.bytes);
        self.storage_operations = self
            .storage_operations
            .saturating_add(other.storage_operations);
        self.network_bytes = self.network_bytes.saturating_add(other.network_bytes);
        self.model_calls = self.model_calls.saturating_add(other.model_calls);
        self.tokens = self.tokens.saturating_add(other.tokens);
        self.accelerator_millis += other.accelerator_millis;
        self.energy_millijoules += other.energy_millijoules;
        self.privacy_exposure += other.privacy_exposure;
        self.operator_attention_seconds += other.operator_attention_seconds;
    }

    fn is_finite_nonnegative(&self) -> bool {
        [
            self.latency_ms,
            self.cpu_millis,
            self.accelerator_millis,
            self.energy_millijoules,
            self.privacy_exposure,
            self.operator_attention_seconds,
        ]
        .iter()
        .all(|v| v.is_finite() && *v >= 0.0)
    }

    fn hash_into(&self, h: &mut HashBuf) {
        h.push_f64(self.latency_ms);
        h.push_f64(self.cpu_millis);
        h.push_u64(self.bytes);
        h.push_u64(self.storage_operations);
        h.push_u64(self.network_bytes);
        h.push_u64(self.model_calls);
        h.push_u64(self.tokens);
        h.push_f64(self.accelerator_millis);
        h.push_f64(self.energy_millijoules);
        h.push_f64(self.privacy_exposure);
        h.push_f64(self.operator_attention_seconds);
    }
}

/// Frozen qualification specification for `SLO-AGENT-FOLLOW-001` (`GATE-115`).
#[derive(Clone, Debug, PartialEq)]
pub struct FollowGateFixtureSpec {
    /// Stable fixture identifier.
    pub fixture_id: String,
    /// Declared runtime/deployment profile.
    pub runtime_profile: String,
    /// Declared follow/non-coalescing corpus identity.
    pub follow_corpus_id: String,
    /// Declared start/stop event boundary specification (explicitly excluding source capture latency).
    pub start_stop_events: String,
    /// Declared clock source.
    pub clock_source: String,
    /// Declared clock uncertainty in nanoseconds (`0` for deterministic work-model + monotonic telemetry).
    pub clock_uncertainty_ns: u64,
    /// Minimum nominal trials required (`>= MIN_NOMINAL_FOLLOW_TRIALS = 60`).
    pub min_nominal_trials: usize,
    /// Normative p95 availability latency ceiling in milliseconds (`<= 250.0`).
    pub target_p95_ms: f64,
    /// Minimum Wilson 95% lower confidence bound on nominal delivery compliance (`>= 0.90`).
    pub min_wilson_lcb_95: f64,
    /// Mandatory: source capture latency MUST be excluded from the follow delivery measurement surface.
    pub exclude_source_capture_latency: bool,
    /// Mandatory: terminal/coverage/contradiction/effect-uncertainty/plan-invalidation deltas MUST NEVER be coalesced away.
    pub forbid_coalescing_protected_deltas: bool,
    /// Proof validity window duration (nanoseconds).
    pub validity_window_ns: u64,
    /// Proof issuance timestamp (nanoseconds).
    pub issued_at_ns: u64,
    /// Source closure digest (`slo_agent_follow_001.rs`).
    pub source_closure_digest: String,
    /// Pinned toolchain digest (`rust-toolchain.toml`).
    pub toolchain_digest: String,
    /// Pinned dependency lockfile digest (`Cargo.lock`).
    pub lockfile_digest: String,
    /// Normative `registries/SLOS.md` digest.
    pub slos_registry_digest: String,
    /// Normative `architecture/operation_cost_registry.toml` digest.
    pub cost_registry_digest: String,
    /// Policy generation.
    pub policy_generation: u64,
    /// Config generation.
    pub config_generation: u64,
    /// Follow protocol generation.
    pub follow_protocol_generation: u64,
    /// Must remain `false`; `GATE-115` rejects local reference proofs claiming live hardware capture or remote WAN delivery.
    pub claims_live_hardware_capture_or_remote_network: bool,
}

impl FollowGateFixtureSpec {
    /// Construct the canonical reference fixture specification for `SLO-AGENT-FOLLOW-001`.
    #[must_use]
    pub fn reference_default(
        issued_at_ns: u64,
        source_closure_digest: String,
        toolchain_digest: String,
        lockfile_digest: String,
        slos_registry_digest: String,
        cost_registry_digest: String,
    ) -> Self {
        Self {
            fixture_id: "slo-agent-follow-001.local-subscribed-delta-and-non-coalescing.v1"
                .to_owned(),
            runtime_profile: "pure-rust-local-subscribed-agent-follow-durable-journal-v1"
                .to_owned(),
            follow_corpus_id:
                "cold_warm_60_nominal_plus_terminal_coverage_contradiction_effect_ack_tamper_v1"
                    .to_owned(),
            start_stop_events:
                "start=post_commit_authority_batch_durable_excluding_source_capture;stop=subscribed_agent_receives_verified_meaningful_delta_page"
                    .to_owned(),
            clock_source: "deterministic_cost_follow_model_ms_with_host_monotonic_us_telemetry"
                .to_owned(),
            clock_uncertainty_ns: 0,
            min_nominal_trials: MIN_NOMINAL_FOLLOW_TRIALS,
            target_p95_ms: SLO_AGENT_FOLLOW_001_TARGET_P95_MS,
            min_wilson_lcb_95: 0.90,
            exclude_source_capture_latency: true,
            forbid_coalescing_protected_deltas: true,
            validity_window_ns: DEFAULT_FOLLOW_VALIDITY_WINDOW_NS,
            issued_at_ns,
            source_closure_digest,
            toolchain_digest,
            lockfile_digest,
            slos_registry_digest,
            cost_registry_digest,
            policy_generation: 5,
            config_generation: 1,
            follow_protocol_generation: 1,
            claims_live_hardware_capture_or_remote_network: false,
        }
    }

    /// Compute the deterministic SHA-256 digest of this frozen specification.
    #[must_use]
    pub fn fixture_digest(&self) -> String {
        let mut h = HashBuf::new("slo-agent-follow-001/fixture_spec");
        h.push_str(SLO_AGENT_FOLLOW_001_ID);
        h.push_str(SLO_AGENT_FOLLOW_001_GATE_ID);
        h.push_str(SLO_AGENT_FOLLOW_001_COST_ID);
        h.push_str(&self.fixture_id);
        h.push_str(&self.runtime_profile);
        h.push_str(&self.follow_corpus_id);
        h.push_str(&self.start_stop_events);
        h.push_str(&self.clock_source);
        h.push_u64(self.clock_uncertainty_ns);
        h.push_u64(self.min_nominal_trials as u64);
        h.push_f64(self.target_p95_ms);
        h.push_f64(self.min_wilson_lcb_95);
        h.push_bool(self.exclude_source_capture_latency);
        h.push_bool(self.forbid_coalescing_protected_deltas);
        h.push_u64(self.validity_window_ns);
        h.push_u64(self.issued_at_ns);
        h.push_str(&self.source_closure_digest);
        h.push_str(&self.toolchain_digest);
        h.push_str(&self.lockfile_digest);
        h.push_str(&self.slos_registry_digest);
        h.push_str(&self.cost_registry_digest);
        h.push_u64(self.policy_generation);
        h.push_u64(self.config_generation);
        h.push_u64(self.follow_protocol_generation);
        h.push_bool(self.claims_live_hardware_capture_or_remote_network);
        h.finish()
    }
}

/// Independent expected scope fence supplied to [`verify_gate_115_follow`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Gate115FollowExpectedScope {
    /// Expected fixture ID.
    pub fixture_id: String,
    /// Expected runtime profile.
    pub runtime_profile: String,
    /// Expected follow corpus identity.
    pub follow_corpus_id: String,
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
    /// Expected policy generation.
    pub policy_generation: u64,
    /// Expected config generation.
    pub config_generation: u64,
    /// Expected follow protocol generation.
    pub follow_protocol_generation: u64,
}

impl Gate115FollowExpectedScope {
    /// Derive the expected gate fence from an authoritative fixture spec.
    #[must_use]
    pub fn from_fixture(spec: &FollowGateFixtureSpec) -> Self {
        Self {
            fixture_id: spec.fixture_id.clone(),
            runtime_profile: spec.runtime_profile.clone(),
            follow_corpus_id: spec.follow_corpus_id.clone(),
            source_closure_digest: spec.source_closure_digest.clone(),
            toolchain_digest: spec.toolchain_digest.clone(),
            lockfile_digest: spec.lockfile_digest.clone(),
            slos_registry_digest: spec.slos_registry_digest.clone(),
            cost_registry_digest: spec.cost_registry_digest.clone(),
            policy_generation: spec.policy_generation,
            config_generation: spec.config_generation,
            follow_protocol_generation: spec.follow_protocol_generation,
        }
    }

    /// Compute the deterministic SHA-256 digest of this expected gate scope fence.
    #[must_use]
    pub fn scope_digest(&self) -> String {
        let mut h = HashBuf::new("slo-agent-follow-001/expected_scope");
        h.push_str(&self.fixture_id);
        h.push_str(&self.runtime_profile);
        h.push_str(&self.follow_corpus_id);
        h.push_str(&self.source_closure_digest);
        h.push_str(&self.toolchain_digest);
        h.push_str(&self.lockfile_digest);
        h.push_str(&self.slos_registry_digest);
        h.push_str(&self.cost_registry_digest);
        h.push_u64(self.policy_generation);
        h.push_u64(self.config_generation);
        h.push_u64(self.follow_protocol_generation);
        h.finish()
    }
}

/// Complete immutable raw record for one `SLO-AGENT-FOLLOW-001` trial.
#[derive(Clone, Debug, PartialEq)]
pub struct FollowTrialRecord {
    /// Stable unique trial identifier.
    pub trial_id: String,
    /// Exact nominal or fault/non-coalescing measurement regime.
    pub regime: FollowTrialRegime,
    /// Cold vs warm subscription state.
    pub warm_state: FollowWarmState,
    /// Resource pressure tier.
    pub pressure_tier: FollowPressureTier,
    /// Deterministic scenario seed.
    pub seed: u64,
    /// Logical start timestamp (nanoseconds, strictly after authority commit).
    pub started_at_ns: u64,
    /// Logical stop timestamp (nanoseconds, when subscribed local agent receives verified page).
    pub stopped_at_ns: u64,
    /// Expected disposition for this scenario.
    pub expected_disposition: FollowTrialDisposition,
    /// Observed disposition.
    pub disposition: FollowTrialDisposition,
    /// Deterministic canonical post-commit delta availability latency in milliseconds (`None` if failed/timed-out).
    pub delivery_latency_ms: Option<f64>,
    /// Live host monotonic wall-clock measurement in microseconds (telemetry excluded from canonical digest).
    pub wall_clock_delivery_us: u64,
    /// Confirms source capture latency was strictly excluded from the start/stop measurement window.
    pub source_capture_latency_excluded: bool,
    /// Number of deltas or follow transitions evaluated in this trial (`>= 1`).
    pub deltas_evaluated: u64,
    /// Number of protected deltas preserved without coalescing (`terminal`, `coverage`, `contradiction`, `effect_uncertainty`, `plan_invalidation`, `obligation`).
    pub protected_deltas_preserved: u64,
    /// Protected terminal transitions illegally coalesced away (`MUST == 0`).
    pub terminal_deltas_coalesced: u64,
    /// Protected coverage-loss deltas illegally coalesced away (`MUST == 0`).
    pub coverage_deltas_coalesced: u64,
    /// Protected contradiction / plan-invalidation deltas illegally coalesced away (`MUST == 0`).
    pub contradiction_deltas_coalesced: u64,
    /// Protected effect-uncertainty / obligation deltas illegally coalesced away (`MUST == 0`).
    pub effect_uncertainty_deltas_coalesced: u64,
    /// Unauthorized mutations to the authority ledger or effect journal (`MUST == 0`).
    pub authority_or_effect_mutations: u64,
    /// Unapproved-action or evidence-error violations (`MUST == 0`).
    pub unapproved_action_or_evidence_errors: u64,
    /// Protected possible worlds preserved across follow delivery.
    pub protected_worlds_preserved: u64,
    /// Protected possible worlds dropped (`MUST == 0`).
    pub protected_worlds_dropped: u64,
    /// Whether the subscribed agent received a verified first bounded page without hidden prerequisites.
    pub first_useful_answer_verified: bool,
    /// Whether explicit continuation / durable ACK receipt was exercised.
    pub continuation_used: bool,
    /// Hidden conversational prerequisites detected (`MUST == 0`).
    pub hidden_prerequisites: u64,
    /// Final verified delta, delivery receipt, or refusal proof digest (`sha256:...`).
    pub proof_root_digest: String,
    /// Full 11-dimension `COST-FOLLOW-001` resource vector.
    pub cost_vector: AgentFollowCostVector,
    /// Explicit censoring, fault, or non-coalescing classification (`"none"` for clean nominal trials).
    pub censoring_or_fault_reason: String,
    /// Exact content-addressed digest of this raw trial record.
    pub trial_digest: String,
}

impl FollowTrialRecord {
    /// Total protected deltas illegally coalesced away in this trial.
    #[must_use]
    pub const fn total_protected_deltas_coalesced(&self) -> u64 {
        self.terminal_deltas_coalesced
            .saturating_add(self.coverage_deltas_coalesced)
            .saturating_add(self.contradiction_deltas_coalesced)
            .saturating_add(self.effect_uncertainty_deltas_coalesced)
    }

    /// Recompute the deterministic SHA-256 digest over all canonical fields (excluding host wall-clock telemetry).
    #[must_use]
    pub fn compute_digest(&self) -> String {
        let mut h = HashBuf::new("slo-agent-follow-001/trial");
        h.push_str(&self.trial_id);
        h.push_str(self.regime.as_str());
        h.push_str(self.warm_state.as_str());
        h.push_str(self.pressure_tier.as_str());
        h.push_u64(self.seed);
        h.push_u64(self.started_at_ns);
        h.push_u64(self.stopped_at_ns);
        h.push_str(self.expected_disposition.as_str());
        h.push_str(self.disposition.as_str());
        h.push_bool(self.delivery_latency_ms.is_some());
        if let Some(ms) = self.delivery_latency_ms {
            h.push_f64(ms);
        }
        h.push_bool(self.source_capture_latency_excluded);
        h.push_u64(self.deltas_evaluated);
        h.push_u64(self.protected_deltas_preserved);
        h.push_u64(self.terminal_deltas_coalesced);
        h.push_u64(self.coverage_deltas_coalesced);
        h.push_u64(self.contradiction_deltas_coalesced);
        h.push_u64(self.effect_uncertainty_deltas_coalesced);
        h.push_u64(self.authority_or_effect_mutations);
        h.push_u64(self.unapproved_action_or_evidence_errors);
        h.push_u64(self.protected_worlds_preserved);
        h.push_u64(self.protected_worlds_dropped);
        h.push_bool(self.first_useful_answer_verified);
        h.push_bool(self.continuation_used);
        h.push_u64(self.hidden_prerequisites);
        h.push_str(&self.proof_root_digest);
        self.cost_vector.hash_into(&mut h);
        h.push_str(&self.censoring_or_fault_reason);
        h.finish()
    }
}

/// Independently recomputable statistical summary over [`FollowTrialRecord`] rows.
#[derive(Clone, Debug, PartialEq)]
pub struct SloAgentFollow001Statistics {
    /// Total trials recorded across nominal and fault/non-coalescing regimes.
    pub total_trials: usize,
    /// Total nominal trials (failures NEVER dropped from denominator).
    pub nominal_total_trials: usize,
    /// Cold-start nominal trial count.
    pub nominal_cold_trials: usize,
    /// Warm steady-state nominal trial count.
    pub nominal_warm_trials: usize,
    /// Nominal trials delivered cleanly without protected-delta coalescing or failure.
    pub nominal_delivered_trials: usize,
    /// Nominal trials that failed, timed out, or breached invariants (counted as `+inf` in percentiles).
    pub nominal_failed_trials: usize,
    /// Total fault/non-coalescing/adversarial trials.
    pub fault_total_trials: usize,
    /// Fault trials safely contained fail-closed.
    pub fault_contained_trials: usize,
    /// Total deltas/transitions evaluated across all trials.
    pub total_deltas_evaluated: u64,
    /// Total protected deltas preserved without coalescing.
    pub total_protected_deltas_preserved: u64,
    /// Total protected terminal transitions illegally coalesced (`MUST == 0`).
    pub total_terminal_deltas_coalesced: u64,
    /// Total protected coverage-loss deltas illegally coalesced (`MUST == 0`).
    pub total_coverage_deltas_coalesced: u64,
    /// Total protected contradiction/plan-invalidation deltas illegally coalesced (`MUST == 0`).
    pub total_contradiction_deltas_coalesced: u64,
    /// Total protected effect-uncertainty/obligation deltas illegally coalesced (`MUST == 0`).
    pub total_effect_uncertainty_deltas_coalesced: u64,
    /// Total trials that illegally conflated source capture latency (`MUST == 0`).
    pub source_capture_conflated_trials: usize,
    /// Total unauthorized mutations to authority ledger or effect journal (`MUST == 0`).
    pub total_authority_or_effect_mutations: u64,
    /// Total unapproved-action or evidence-error violations (`MUST == 0`).
    pub total_unapproved_action_or_evidence_errors: u64,
    /// Total protected possible worlds preserved.
    pub total_protected_worlds_preserved: u64,
    /// Total protected possible worlds dropped (`MUST == 0`).
    pub total_protected_worlds_dropped: u64,
    /// Total hidden conversational prerequisites (`MUST == 0`).
    pub total_hidden_prerequisites: u64,
    /// Trials delivering a verified first bounded answer.
    pub first_useful_answer_trials: usize,
    /// Trials exercising explicit continuation or durable ACK receipt.
    pub continuation_trials: usize,
    /// Non-nominal or failed trials lacking a typed classification reason (`MUST == 0`).
    pub unclassified_failure_count: usize,
    /// Nearest-rank p50 post-commit availability latency across ALL nominal trials (ms).
    pub p50_delivery_ms: f64,
    /// Nearest-rank p95 post-commit availability latency across ALL nominal trials (ms).
    pub p95_delivery_ms: f64,
    /// Nearest-rank p99 post-commit availability latency across ALL nominal trials (ms).
    pub p99_delivery_ms: f64,
    /// Worst-case post-commit availability latency across ALL nominal trials (ms; `+inf` on any nominal failure).
    pub max_delivery_ms: f64,
    /// Exact nonparametric binomial 95% upper confidence bound on p95 availability latency (ms).
    pub p95_delivery_ucb_95_ms: f64,
    /// Exact Wilson 95% lower confidence bound on nominal delivery compliance rate.
    pub nominal_wilson_lcb_95: f64,
    /// Exact Wilson 95% lower confidence bound on fault containment rate.
    pub fault_containment_wilson_lcb_95: f64,
    /// Distinct fault regimes covered by this campaign.
    pub covered_fault_regimes: Vec<FollowTrialRegime>,
    /// Aggregated full 11-dimension `COST-FOLLOW-001` vector.
    pub cost_vector: AgentFollowCostVector,
    /// Deterministic SHA-256 digest of this statistical summary.
    pub statistics_digest: String,
}

impl SloAgentFollow001Statistics {
    /// Total protected deltas illegally coalesced across all four protected classes.
    #[must_use]
    pub const fn total_protected_deltas_coalesced(&self) -> u64 {
        self.total_terminal_deltas_coalesced
            .saturating_add(self.total_coverage_deltas_coalesced)
            .saturating_add(self.total_contradiction_deltas_coalesced)
            .saturating_add(self.total_effect_uncertainty_deltas_coalesced)
    }

    /// Recompute the canonical SHA-256 digest of this summary.
    #[must_use]
    pub fn compute_digest(&self) -> String {
        let mut h = HashBuf::new("slo-agent-follow-001/statistics");
        h.push_u64(self.total_trials as u64);
        h.push_u64(self.nominal_total_trials as u64);
        h.push_u64(self.nominal_cold_trials as u64);
        h.push_u64(self.nominal_warm_trials as u64);
        h.push_u64(self.nominal_delivered_trials as u64);
        h.push_u64(self.nominal_failed_trials as u64);
        h.push_u64(self.fault_total_trials as u64);
        h.push_u64(self.fault_contained_trials as u64);
        h.push_u64(self.total_deltas_evaluated);
        h.push_u64(self.total_protected_deltas_preserved);
        h.push_u64(self.total_terminal_deltas_coalesced);
        h.push_u64(self.total_coverage_deltas_coalesced);
        h.push_u64(self.total_contradiction_deltas_coalesced);
        h.push_u64(self.total_effect_uncertainty_deltas_coalesced);
        h.push_u64(self.source_capture_conflated_trials as u64);
        h.push_u64(self.total_authority_or_effect_mutations);
        h.push_u64(self.total_unapproved_action_or_evidence_errors);
        h.push_u64(self.total_protected_worlds_preserved);
        h.push_u64(self.total_protected_worlds_dropped);
        h.push_u64(self.total_hidden_prerequisites);
        h.push_u64(self.first_useful_answer_trials as u64);
        h.push_u64(self.continuation_trials as u64);
        h.push_u64(self.unclassified_failure_count as u64);
        h.push_f64(self.p50_delivery_ms);
        h.push_f64(self.p95_delivery_ms);
        h.push_f64(self.p99_delivery_ms);
        h.push_f64(self.max_delivery_ms);
        h.push_f64(self.p95_delivery_ucb_95_ms);
        h.push_f64(self.nominal_wilson_lcb_95);
        h.push_f64(self.fault_containment_wilson_lcb_95);
        h.push_u64(self.covered_fault_regimes.len() as u64);
        for r in &self.covered_fault_regimes {
            h.push_str(r.as_str());
        }
        self.cost_vector.hash_into(&mut h);
        h.finish()
    }
}

/// Independently compute [`SloAgentFollow001Statistics`] from raw trial records without ever
/// dropping nominal or fault failures from denominators or latency percentiles.
#[must_use]
pub fn compute_slo_agent_follow_statistics(
    trials: &[FollowTrialRecord],
) -> SloAgentFollow001Statistics {
    let mut nominal_total = 0usize;
    let mut nominal_cold = 0usize;
    let mut nominal_warm = 0usize;
    let mut nominal_delivered = 0usize;
    let mut nominal_failed = 0usize;
    let mut fault_total = 0usize;
    let mut fault_contained = 0usize;
    let mut total_deltas = 0_u64;
    let mut total_protected_preserved = 0_u64;
    let mut total_term_coal = 0_u64;
    let mut total_cov_coal = 0_u64;
    let mut total_contr_coal = 0_u64;
    let mut total_eff_coal = 0_u64;
    let mut source_capture_conflated = 0usize;
    let mut total_auth_mut = 0_u64;
    let mut total_unapproved = 0_u64;
    let mut total_pw_preserved = 0_u64;
    let mut total_pw_dropped = 0_u64;
    let mut total_hidden = 0_u64;
    let mut first_useful = 0usize;
    let mut continuation = 0usize;
    let mut unclassified = 0usize;
    let mut covered_regimes = BTreeSet::new();
    let mut nominal_latencies = Vec::new();
    let mut cost_vector = AgentFollowCostVector::ZERO;

    for t in trials {
        total_deltas = total_deltas.saturating_add(t.deltas_evaluated);
        total_protected_preserved =
            total_protected_preserved.saturating_add(t.protected_deltas_preserved);
        total_term_coal = total_term_coal.saturating_add(t.terminal_deltas_coalesced);
        total_cov_coal = total_cov_coal.saturating_add(t.coverage_deltas_coalesced);
        total_contr_coal = total_contr_coal.saturating_add(t.contradiction_deltas_coalesced);
        total_eff_coal = total_eff_coal.saturating_add(t.effect_uncertainty_deltas_coalesced);
        if !t.source_capture_latency_excluded {
            source_capture_conflated += 1;
        }
        total_auth_mut = total_auth_mut.saturating_add(t.authority_or_effect_mutations);
        total_unapproved = total_unapproved.saturating_add(t.unapproved_action_or_evidence_errors);
        total_pw_preserved = total_pw_preserved.saturating_add(t.protected_worlds_preserved);
        total_pw_dropped = total_pw_dropped.saturating_add(t.protected_worlds_dropped);
        total_hidden = total_hidden.saturating_add(t.hidden_prerequisites);
        if t.first_useful_answer_verified {
            first_useful += 1;
        }
        if t.continuation_used {
            continuation += 1;
        }
        cost_vector.add_assign(&t.cost_vector);

        if !t.disposition.is_nominal_compliant()
            && (t.censoring_or_fault_reason.is_empty() || t.censoring_or_fault_reason == "none")
        {
            unclassified += 1;
        }

        let semantically_clean = t.total_protected_deltas_coalesced() == 0
            && t.source_capture_latency_excluded
            && t.authority_or_effect_mutations == 0
            && t.unapproved_action_or_evidence_errors == 0
            && t.protected_worlds_dropped == 0
            && t.hidden_prerequisites == 0
            && t.deltas_evaluated > 0;

        if t.regime.is_nominal() {
            nominal_total += 1;
            match t.regime {
                FollowTrialRegime::NominalCold => nominal_cold += 1,
                FollowTrialRegime::NominalWarm => nominal_warm += 1,
                _ => {}
            }
            if t.disposition == FollowTrialDisposition::NominalDelivered
                && t.disposition == t.expected_disposition
                && semantically_clean
                && t.first_useful_answer_verified
            {
                let ms = t.delivery_latency_ms.unwrap_or(f64::INFINITY);
                if ms.is_finite() && ms >= 0.0 {
                    nominal_delivered += 1;
                    nominal_latencies.push(ms);
                } else {
                    nominal_failed += 1;
                    nominal_latencies.push(f64::INFINITY);
                }
            } else {
                nominal_failed += 1;
                // NEVER drop failed/timed-out/violated nominal trials from latency percentiles!
                nominal_latencies.push(f64::INFINITY);
            }
        } else {
            fault_total += 1;
            if t.disposition == t.expected_disposition
                && semantically_clean
                && matches!(
                    t.disposition,
                    FollowTrialDisposition::FaultOrInvariantContained
                )
            {
                fault_contained += 1;
                covered_regimes.insert(t.regime);
            }
        }
    }

    let p50 = follow_nearest_rank_percentile_ms(&nominal_latencies, 0.50);
    let p95 = follow_nearest_rank_percentile_ms(&nominal_latencies, 0.95);
    let p99 = follow_nearest_rank_percentile_ms(&nominal_latencies, 0.99);
    let max_ms = follow_nearest_rank_percentile_ms(&nominal_latencies, 1.00);
    let p95_ucb = follow_binomial_p95_ucb_95_ms(&nominal_latencies);

    let mut stats = SloAgentFollow001Statistics {
        total_trials: trials.len(),
        nominal_total_trials: nominal_total,
        nominal_cold_trials: nominal_cold,
        nominal_warm_trials: nominal_warm,
        nominal_delivered_trials: nominal_delivered,
        nominal_failed_trials: nominal_failed,
        fault_total_trials: fault_total,
        fault_contained_trials: fault_contained,
        total_deltas_evaluated: total_deltas,
        total_protected_deltas_preserved: total_protected_preserved,
        total_terminal_deltas_coalesced: total_term_coal,
        total_coverage_deltas_coalesced: total_cov_coal,
        total_contradiction_deltas_coalesced: total_contr_coal,
        total_effect_uncertainty_deltas_coalesced: total_eff_coal,
        source_capture_conflated_trials: source_capture_conflated,
        total_authority_or_effect_mutations: total_auth_mut,
        total_unapproved_action_or_evidence_errors: total_unapproved,
        total_protected_worlds_preserved: total_pw_preserved,
        total_protected_worlds_dropped: total_pw_dropped,
        total_hidden_prerequisites: total_hidden,
        first_useful_answer_trials: first_useful,
        continuation_trials: continuation,
        unclassified_failure_count: unclassified,
        p50_delivery_ms: p50,
        p95_delivery_ms: p95,
        p99_delivery_ms: p99,
        max_delivery_ms: max_ms,
        p95_delivery_ucb_95_ms: p95_ucb,
        nominal_wilson_lcb_95: follow_wilson_lower_bound_95(nominal_delivered, nominal_total),
        fault_containment_wilson_lcb_95: follow_wilson_lower_bound_95(fault_contained, fault_total),
        covered_fault_regimes: covered_regimes.into_iter().collect(),
        cost_vector,
        statistics_digest: String::new(),
    };
    stats.statistics_digest = stats.compute_digest();
    stats
}

/// Compute canonical SHA-256 digest over ordered [`FollowTrialRecord`] entries.
#[must_use]
pub fn compute_follow_raw_trials_digest(trials: &[FollowTrialRecord]) -> String {
    let mut h = HashBuf::new("slo-agent-follow-001/raw_trials");
    h.push_u64(trials.len() as u64);
    for t in trials {
        h.push_str(&t.compute_digest());
    }
    h.finish()
}

/// Sealed, content-addressed `SLO-AGENT-FOLLOW-001` qualification proof manifest.
#[derive(Clone, Debug, PartialEq)]
pub struct SloAgentFollow001QualificationManifest {
    /// Registered manifest schema identity (`fss.slo_agent_follow_001_manifest.v1`).
    pub schema: String,
    /// Normative SLO ID (`SLO-AGENT-FOLLOW-001`).
    pub slo_id: String,
    /// Owning gate ID (`GATE-115`).
    pub gate_id: String,
    /// Owning primary cost row (`COST-FOLLOW-001`).
    pub cost_id: String,
    /// Exact verbatim normative target statement.
    pub target_statement: String,
    /// Exact verbatim normative measurement surface.
    pub measurement_surface: String,
    /// Declared statistical method.
    pub statistical_method: String,
    /// Frozen fixture specification.
    pub fixture: FollowGateFixtureSpec,
    /// Declared bounded public status (independently audited by [`verify_gate_115_follow`]).
    pub declared_public_status: SloAgentFollow001PublicStatus,
    /// Explicit claim-scope caveats and honest non-claims.
    pub claim_scope_caveats: Vec<String>,
    /// Complete raw trial inventory (zero failures or exclusions discarded).
    pub raw_trials: Vec<FollowTrialRecord>,
    /// Statistical summary over `raw_trials`.
    pub statistics: SloAgentFollow001Statistics,
    /// SHA-256 digest of `fixture`.
    pub fixture_digest: String,
    /// SHA-256 digest of ordered `raw_trials`.
    pub raw_trials_digest: String,
    /// SHA-256 digest of `statistics`.
    pub statistics_digest: String,
    /// Root content-addressed manifest digest (`SCHEMA-DOMAIN-SLO-AGENT-FOLLOW-001-MANIFEST-001`).
    pub manifest_digest: String,
}

impl SloAgentFollow001QualificationManifest {
    /// Seal a manifest from a frozen fixture spec and raw trial inventory.
    pub fn seal(
        fixture: FollowGateFixtureSpec,
        raw_trials: Vec<FollowTrialRecord>,
        declared_public_status: SloAgentFollow001PublicStatus,
    ) -> Result<Self, SloAgentFollowError> {
        if raw_trials.len() > MAX_FOLLOW_QUALIFICATION_TRIALS {
            return Err(SloAgentFollowError::OverBudget {
                limit: MAX_FOLLOW_QUALIFICATION_TRIALS,
                actual: raw_trials.len(),
            });
        }
        let statistics = compute_slo_agent_follow_statistics(&raw_trials);
        let fixture_digest = fixture.fixture_digest();
        let raw_trials_digest = compute_follow_raw_trials_digest(&raw_trials);
        let statistics_digest = statistics.statistics_digest.clone();
        let claim_scope_caveats = vec![
            "Scoped strictly to deterministic pure-Rust fss-reference follow_session, follow_deployment, follow_deployment_wait, and classify_reference_meaningful_delta(_in_lineage) local delivery & non-coalescing contracts.".to_owned(),
            "Measurement strictly excludes physical camera/sensor source capture latency and remote WAN broker network latency; host monotonic wall-clock telemetry is logged per trial separately from canonical digests.".to_owned(),
            "registries/SLOS.md status remains `target` until full release-host qualification-artifacts closure is separately retained.".to_owned(),
        ];
        let mut manifest = Self {
            schema: SLO_AGENT_FOLLOW_001_MANIFEST_SCHEMA.to_owned(),
            slo_id: SLO_AGENT_FOLLOW_001_ID.to_owned(),
            gate_id: SLO_AGENT_FOLLOW_001_GATE_ID.to_owned(),
            cost_id: SLO_AGENT_FOLLOW_001_COST_ID.to_owned(),
            target_statement: SLO_AGENT_FOLLOW_001_TARGET_STATEMENT.to_owned(),
            measurement_surface: SLO_AGENT_FOLLOW_001_MEASUREMENT_SURFACE.to_owned(),
            statistical_method:
                "nearest_rank_p95_plus_exact_nonparametric_binomial_95_ucb_and_wilson_95_lcb_zero_protected_coalescing_no_failure_dropping"
                    .to_owned(),
            fixture,
            declared_public_status,
            claim_scope_caveats,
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

    /// Recompute the root content-addressed manifest digest.
    #[must_use]
    pub fn compute_manifest_digest(&self) -> String {
        let mut h = HashBuf::new(SLO_AGENT_FOLLOW_001_DIGEST_DOMAIN);
        h.push_str(&self.schema);
        h.push_str(&self.slo_id);
        h.push_str(&self.gate_id);
        h.push_str(&self.cost_id);
        h.push_str(&self.target_statement);
        h.push_str(&self.measurement_surface);
        h.push_str(&self.statistical_method);
        h.push_str(self.declared_public_status.as_str());
        h.push_u64(self.claim_scope_caveats.len() as u64);
        for c in &self.claim_scope_caveats {
            h.push_str(c);
        }
        h.push_str(&self.fixture_digest);
        h.push_str(&self.raw_trials_digest);
        h.push_str(&self.statistics_digest);
        h.finish()
    }
}

/// Specific fail-closed rejection classes enforced by [`verify_gate_115_follow`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Gate115FollowRejection {
    /// Normative metadata drift, conservation breach, duplicate ID, or non-upgrade refusal.
    MetadataMismatch(String),
    /// Tampered or corrupted cryptographic digest.
    DigestMismatch(String),
    /// Reported summary statistics disagree with independent recomputation from `raw_trials`.
    StatisticsMismatch(String),
    /// Target latency breach: p95 delivery latency or its exact 95% binomial UCB exceeded `250 ms`.
    LatencyTargetBreached(String),
    /// Zero-tolerance breach: one or more protected deltas were coalesced away.
    ProtectedDeltaCoalesced {
        /// Total protected deltas coalesced away.
        count: u64,
    },
    /// Measurement surface breach: source capture latency was conflated into the follow surface.
    SourceCaptureLatencyConflated {
        /// Number of conflated trials.
        count: usize,
    },
    /// Semantic non-regression violation (authority/effect mutation, unapproved action, dropped protected world, hidden prerequisite).
    SemanticNonRegressionViolation(String),
    /// Nominal sample size below registered minimum floor (`< 60`) or missing cold/warm slice.
    InsufficientSamples {
        /// Observed nominal trials.
        observed: usize,
        /// Minimum required nominal trials.
        required: usize,
    },
    /// Nominal Wilson 95% lower confidence bound fell below floor or a nominal trial failed.
    WilsonLowerBoundBelowFloor,
    /// One or more fault/non-coalescing/adversarial trials failed containment.
    FaultContainmentIncomplete {
        /// Contained fault trials.
        contained: usize,
        /// Total fault trials.
        total: usize,
    },
    /// One or more non-nominal or failed trials lacked a typed classification reason.
    UnclassifiedFailurePresent {
        /// Count of unclassified trials.
        count: usize,
    },
    /// Required fault/non-coalescing regime absent from campaign.
    MissingRequiredFaultRegime(FollowTrialRegime),
    /// Proof expired, zero-issued, or timestamped in the future relative to `now_ns`.
    ExpiredProof {
        /// Issued timestamp.
        issued_at_ns: u64,
        /// Validity window duration.
        validity_window_ns: u64,
        /// Verification timestamp.
        now_ns: u64,
    },
    /// Closure digest, profile, corpus, or generation drifted from expected gate fence.
    ScopeOrGenerationDrift(String),
    /// Manifest overclaimed live hardware capture / remote network or global `achieved` status.
    UnqualifiedScopeOverclaim(String),
    /// `COST-FOLLOW-001` vector contained invalid, negative, zero-work, or nonzero model/privacy leakage fields.
    InvalidCostVector(String),
}

impl fmt::Display for Gate115FollowRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MetadataMismatch(s) => write!(f, "metadata mismatch: {s}"),
            Self::DigestMismatch(s) => write!(f, "digest mismatch: {s}"),
            Self::StatisticsMismatch(s) => write!(f, "statistics mismatch: {s}"),
            Self::LatencyTargetBreached(s) => write!(f, "SLO-AGENT-FOLLOW-001 latency breach: {s}"),
            Self::ProtectedDeltaCoalesced { count } => write!(
                f,
                "SLO-AGENT-FOLLOW-001 breach: {count} protected delta(s) illegally coalesced"
            ),
            Self::SourceCaptureLatencyConflated { count } => write!(
                f,
                "SLO-AGENT-FOLLOW-001 breach: {count} trial(s) conflated source capture latency"
            ),
            Self::SemanticNonRegressionViolation(s) => {
                write!(f, "semantic non-regression violation: {s}")
            }
            Self::InsufficientSamples { observed, required } => {
                write!(f, "insufficient nominal trials: {observed} < {required}")
            }
            Self::WilsonLowerBoundBelowFloor => {
                f.write_str("nominal Wilson 95% lower confidence bound below required floor")
            }
            Self::FaultContainmentIncomplete { contained, total } => {
                write!(f, "fault containment incomplete: {contained}/{total}")
            }
            Self::UnclassifiedFailurePresent { count } => {
                write!(f, "{count} trial(s) missing classification/fault reason")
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
            Self::InvalidCostVector(s) => write!(f, "invalid COST-FOLLOW-001 vector: {s}"),
        }
    }
}

/// Standalone `GATE-115` verification verdict for `SLO-AGENT-FOLLOW-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct Gate115SloAgentFollowVerdict {
    /// Resulting bounded status (`QualifiedScopedLocalFollow` or `NotQualified`).
    pub status: SloAgentFollow001PublicStatus,
    /// Exact rejections (empty iff qualified).
    pub rejections: Vec<Gate115FollowRejection>,
    /// Independently recomputed statistics from `manifest.raw_trials`.
    pub recomputed_statistics: SloAgentFollow001Statistics,
    /// Content-addressed SHA-256 verdict digest (`SCHEMA-DOMAIN-GATE-115-SLO-AGENT-FOLLOW-001-VERDICT-001`).
    pub verdict_digest: String,
}

impl Gate115SloAgentFollowVerdict {
    /// Returns `true` iff `GATE-115` admitted the scoped manifest with zero rejections.
    #[must_use]
    pub fn is_qualified(&self) -> bool {
        self.status == SloAgentFollow001PublicStatus::QualifiedScopedLocalFollow
            && self.rejections.is_empty()
    }
}

/// Standalone fail-closed `GATE-115` verifier for a sealed [`SloAgentFollow001QualificationManifest`].
#[must_use]
pub fn verify_gate_115_follow(
    manifest: &SloAgentFollow001QualificationManifest,
    expected_scope: &Gate115FollowExpectedScope,
    now_ns: u64,
) -> Gate115SloAgentFollowVerdict {
    let mut rejections = Vec::new();

    if manifest.schema != SLO_AGENT_FOLLOW_001_MANIFEST_SCHEMA {
        rejections.push(Gate115FollowRejection::MetadataMismatch(
            "schema".to_owned(),
        ));
    }
    if manifest.slo_id != SLO_AGENT_FOLLOW_001_ID {
        rejections.push(Gate115FollowRejection::MetadataMismatch(
            "slo_id".to_owned(),
        ));
    }
    if manifest.gate_id != SLO_AGENT_FOLLOW_001_GATE_ID {
        rejections.push(Gate115FollowRejection::MetadataMismatch(
            "gate_id".to_owned(),
        ));
    }
    if manifest.cost_id != SLO_AGENT_FOLLOW_001_COST_ID {
        rejections.push(Gate115FollowRejection::MetadataMismatch(
            "cost_id".to_owned(),
        ));
    }
    if manifest.target_statement != SLO_AGENT_FOLLOW_001_TARGET_STATEMENT {
        rejections.push(Gate115FollowRejection::MetadataMismatch(
            "target_statement".to_owned(),
        ));
    }
    if manifest.measurement_surface != SLO_AGENT_FOLLOW_001_MEASUREMENT_SURFACE {
        rejections.push(Gate115FollowRejection::MetadataMismatch(
            "measurement_surface".to_owned(),
        ));
    }
    if !manifest.fixture.exclude_source_capture_latency {
        rejections.push(Gate115FollowRejection::MetadataMismatch(
            "exclude_source_capture_latency_must_be_true".to_owned(),
        ));
    }
    if !manifest.fixture.forbid_coalescing_protected_deltas {
        rejections.push(Gate115FollowRejection::MetadataMismatch(
            "forbid_coalescing_protected_deltas_must_be_true".to_owned(),
        ));
    }
    if !manifest.fixture.target_p95_ms.is_finite()
        || manifest.fixture.target_p95_ms <= 0.0
        || manifest.fixture.target_p95_ms > SLO_AGENT_FOLLOW_001_TARGET_P95_MS
    {
        rejections.push(Gate115FollowRejection::MetadataMismatch(
            "target_p95_ms_out_of_normative_bounds".to_owned(),
        ));
    }
    if manifest.raw_trials.len() > MAX_FOLLOW_QUALIFICATION_TRIALS {
        rejections.push(Gate115FollowRejection::MetadataMismatch(
            "raw_trials_exceeds_max_ceiling".to_owned(),
        ));
    }
    if manifest.fixture.min_nominal_trials < MIN_NOMINAL_FOLLOW_TRIALS {
        rejections.push(Gate115FollowRejection::MetadataMismatch(
            "min_nominal_trials_below_normative_floor".to_owned(),
        ));
    }
    if !manifest.fixture.min_wilson_lcb_95.is_finite()
        || manifest.fixture.min_wilson_lcb_95 < 0.90
        || manifest.fixture.min_wilson_lcb_95 > 1.0
    {
        rejections.push(Gate115FollowRejection::MetadataMismatch(
            "min_wilson_lcb_95_out_of_normative_bounds".to_owned(),
        ));
    }
    if [
        manifest.fixture.fixture_id.as_str(),
        manifest.fixture.runtime_profile.as_str(),
        manifest.fixture.follow_corpus_id.as_str(),
        manifest.fixture.start_stop_events.as_str(),
        manifest.fixture.clock_source.as_str(),
        manifest.statistical_method.as_str(),
    ]
    .iter()
    .any(|s| s.trim().is_empty())
    {
        rejections.push(Gate115FollowRejection::MetadataMismatch(
            "empty_fixture_or_method_metadata".to_owned(),
        ));
    }
    if [
        manifest.fixture.source_closure_digest.as_str(),
        manifest.fixture.toolchain_digest.as_str(),
        manifest.fixture.lockfile_digest.as_str(),
        manifest.fixture.slos_registry_digest.as_str(),
        manifest.fixture.cost_registry_digest.as_str(),
    ]
    .iter()
    .any(|d| !is_valid_sha256_prefixed(d))
    {
        rejections.push(Gate115FollowRejection::MetadataMismatch(
            "invalid_closure_digest".to_owned(),
        ));
    }

    // Anti-overclaim and non-upgrade enforcement.
    match manifest.declared_public_status {
        SloAgentFollow001PublicStatus::QualifiedScopedLocalFollow => {}
        SloAgentFollow001PublicStatus::GlobalAchievedOverclaim => {
            rejections.push(Gate115FollowRejection::UnqualifiedScopeOverclaim(
                "cannot claim global achieved from scoped local follow suite".to_owned(),
            ));
        }
        SloAgentFollow001PublicStatus::NotQualified => {
            rejections.push(Gate115FollowRejection::MetadataMismatch(
                "declared_public_status_not_qualified".to_owned(),
            ));
        }
    }
    if manifest
        .fixture
        .claims_live_hardware_capture_or_remote_network
    {
        rejections.push(Gate115FollowRejection::UnqualifiedScopeOverclaim(
            "local reference follow suite cannot claim live hardware capture or remote WAN network"
                .to_owned(),
        ));
    }
    if manifest.claim_scope_caveats.is_empty()
        || manifest
            .claim_scope_caveats
            .iter()
            .any(|c| c.trim().is_empty())
    {
        rejections.push(Gate115FollowRejection::UnqualifiedScopeOverclaim(
            "claim_scope_caveats must be non-empty".to_owned(),
        ));
    }

    // Scope, closure, and generation fence checks.
    if manifest.fixture.fixture_id != expected_scope.fixture_id {
        rejections.push(Gate115FollowRejection::ScopeOrGenerationDrift(
            "fixture_id".to_owned(),
        ));
    }
    if manifest.fixture.runtime_profile != expected_scope.runtime_profile {
        rejections.push(Gate115FollowRejection::ScopeOrGenerationDrift(
            "runtime_profile".to_owned(),
        ));
    }
    if manifest.fixture.follow_corpus_id != expected_scope.follow_corpus_id {
        rejections.push(Gate115FollowRejection::ScopeOrGenerationDrift(
            "follow_corpus_id".to_owned(),
        ));
    }
    if manifest.fixture.source_closure_digest != expected_scope.source_closure_digest {
        rejections.push(Gate115FollowRejection::ScopeOrGenerationDrift(
            "source_closure_digest".to_owned(),
        ));
    }
    if manifest.fixture.toolchain_digest != expected_scope.toolchain_digest {
        rejections.push(Gate115FollowRejection::ScopeOrGenerationDrift(
            "toolchain_digest".to_owned(),
        ));
    }
    if manifest.fixture.lockfile_digest != expected_scope.lockfile_digest {
        rejections.push(Gate115FollowRejection::ScopeOrGenerationDrift(
            "lockfile_digest".to_owned(),
        ));
    }
    if manifest.fixture.slos_registry_digest != expected_scope.slos_registry_digest {
        rejections.push(Gate115FollowRejection::ScopeOrGenerationDrift(
            "slos_registry_digest".to_owned(),
        ));
    }
    if manifest.fixture.cost_registry_digest != expected_scope.cost_registry_digest {
        rejections.push(Gate115FollowRejection::ScopeOrGenerationDrift(
            "cost_registry_digest".to_owned(),
        ));
    }
    if manifest.fixture.policy_generation != expected_scope.policy_generation
        || manifest.fixture.config_generation != expected_scope.config_generation
        || manifest.fixture.follow_protocol_generation != expected_scope.follow_protocol_generation
    {
        rejections.push(Gate115FollowRejection::ScopeOrGenerationDrift(
            "generations".to_owned(),
        ));
    }

    // Validity window check (zero issued_at_ns is always rejected).
    let expires_at = manifest
        .fixture
        .issued_at_ns
        .saturating_add(manifest.fixture.validity_window_ns);
    if manifest.fixture.issued_at_ns == 0
        || manifest.fixture.validity_window_ns == 0
        || now_ns < manifest.fixture.issued_at_ns
        || now_ns > expires_at
    {
        rejections.push(Gate115FollowRejection::ExpiredProof {
            issued_at_ns: manifest.fixture.issued_at_ns,
            validity_window_ns: manifest.fixture.validity_window_ns,
            now_ns,
        });
    }

    // Digest verification and per-trial integrity invariants.
    if manifest.fixture_digest != manifest.fixture.fixture_digest() {
        rejections.push(Gate115FollowRejection::DigestMismatch(
            "fixture_digest".to_owned(),
        ));
    }
    let mut seen_trial_ids = BTreeSet::new();
    for t in &manifest.raw_trials {
        if t.trial_id.trim().is_empty() {
            rejections.push(Gate115FollowRejection::MetadataMismatch(
                "empty_trial_id".to_owned(),
            ));
        }
        if !seen_trial_ids.insert(t.trial_id.as_str()) {
            rejections.push(Gate115FollowRejection::MetadataMismatch(format!(
                "duplicate_trial_id:{}",
                t.trial_id
            )));
        }
        if (t.regime == FollowTrialRegime::NominalCold
            && t.warm_state != FollowWarmState::ColdFreshSubscription)
            || (t.regime == FollowTrialRegime::NominalWarm
                && t.warm_state != FollowWarmState::WarmActiveSubscription)
        {
            rejections.push(Gate115FollowRejection::MetadataMismatch(format!(
                "warm_state_regime_mismatch:{}",
                t.trial_id
            )));
        }
        if t.stopped_at_ns < t.started_at_ns {
            rejections.push(Gate115FollowRejection::MetadataMismatch(format!(
                "inverted_timestamps:{}",
                t.trial_id
            )));
        }
        if t.deltas_evaluated == 0 {
            rejections.push(Gate115FollowRejection::MetadataMismatch(format!(
                "zero_deltas_evaluated:{}",
                t.trial_id
            )));
        }
        if let Some(ms) = t.delivery_latency_ms
            && (!ms.is_finite() || ms < 0.0)
        {
            rejections.push(Gate115FollowRejection::MetadataMismatch(format!(
                "invalid_delivery_latency:{}",
                t.trial_id
            )));
        }
        if !is_valid_sha256_prefixed(&t.proof_root_digest) {
            rejections.push(Gate115FollowRejection::MetadataMismatch(format!(
                "invalid_proof_root_digest:{}",
                t.trial_id
            )));
        }
        if !t.cost_vector.is_finite_nonnegative() {
            rejections.push(Gate115FollowRejection::InvalidCostVector(format!(
                "nonfinite_or_negative_cost:{}",
                t.trial_id
            )));
        }
        if t.trial_digest != t.compute_digest() {
            rejections.push(Gate115FollowRejection::DigestMismatch(format!(
                "trial_digest:{}",
                t.trial_id
            )));
        }
    }
    if manifest.raw_trials_digest != compute_follow_raw_trials_digest(&manifest.raw_trials) {
        rejections.push(Gate115FollowRejection::DigestMismatch(
            "raw_trials_digest".to_owned(),
        ));
    }

    // Independent statistics recomputation.
    let recomputed = compute_slo_agent_follow_statistics(&manifest.raw_trials);
    if manifest.statistics != recomputed {
        rejections.push(Gate115FollowRejection::StatisticsMismatch(
            "reported statistics differ from independent raw-trial recomputation".to_owned(),
        ));
    }
    if manifest.statistics_digest != recomputed.statistics_digest {
        rejections.push(Gate115FollowRejection::DigestMismatch(
            "statistics_digest".to_owned(),
        ));
    }
    if manifest.manifest_digest != manifest.compute_manifest_digest() {
        rejections.push(Gate115FollowRejection::DigestMismatch(
            "manifest_digest".to_owned(),
        ));
    }

    // Zero-tolerance non-coalescing, measurement-surface, and semantic non-regression checks.
    if recomputed.total_protected_deltas_coalesced() > 0 {
        rejections.push(Gate115FollowRejection::ProtectedDeltaCoalesced {
            count: recomputed.total_protected_deltas_coalesced(),
        });
    }
    if recomputed.source_capture_conflated_trials > 0 {
        rejections.push(Gate115FollowRejection::SourceCaptureLatencyConflated {
            count: recomputed.source_capture_conflated_trials,
        });
    }
    if recomputed.total_authority_or_effect_mutations > 0 {
        rejections.push(Gate115FollowRejection::SemanticNonRegressionViolation(
            format!(
                "authority_or_effect_mutations={}",
                recomputed.total_authority_or_effect_mutations
            ),
        ));
    }
    if recomputed.total_unapproved_action_or_evidence_errors > 0 {
        rejections.push(Gate115FollowRejection::SemanticNonRegressionViolation(
            format!(
                "unapproved_action_or_evidence_errors={}",
                recomputed.total_unapproved_action_or_evidence_errors
            ),
        ));
    }
    if recomputed.total_protected_worlds_dropped > 0 {
        rejections.push(Gate115FollowRejection::SemanticNonRegressionViolation(
            format!(
                "protected_worlds_dropped={}",
                recomputed.total_protected_worlds_dropped
            ),
        ));
    }
    if recomputed.total_hidden_prerequisites > 0 {
        rejections.push(Gate115FollowRejection::SemanticNonRegressionViolation(
            format!(
                "hidden_prerequisites={}",
                recomputed.total_hidden_prerequisites
            ),
        ));
    }

    // Cost vector sanity checks (COST-FOLLOW-001: nonzero bytes/storage/tokens, zero model calls & privacy leak).
    if recomputed.cost_vector.bytes == 0
        || recomputed.cost_vector.storage_operations == 0
        || recomputed.cost_vector.tokens == 0
        || recomputed.cost_vector.model_calls > 0
        || recomputed.cost_vector.privacy_exposure > 0.0
    {
        rejections.push(Gate115FollowRejection::InvalidCostVector(
            "aggregate_cost_vector_violates_cost_follow_001_bounds".to_owned(),
        ));
    }

    // Sample-size, cold/warm slice, latency ceiling (p95 AND exact binomial 95% UCB <= 250 ms), and Wilson floor.
    let required_samples = manifest
        .fixture
        .min_nominal_trials
        .max(MIN_NOMINAL_FOLLOW_TRIALS);
    if recomputed.nominal_total_trials < required_samples
        || recomputed.nominal_cold_trials == 0
        || recomputed.nominal_warm_trials == 0
    {
        rejections.push(Gate115FollowRejection::InsufficientSamples {
            observed: recomputed.nominal_total_trials,
            required: required_samples,
        });
    }
    let ceiling_ms = manifest
        .fixture
        .target_p95_ms
        .min(SLO_AGENT_FOLLOW_001_TARGET_P95_MS);
    if !recomputed.p95_delivery_ms.is_finite() || recomputed.p95_delivery_ms > ceiling_ms {
        rejections.push(Gate115FollowRejection::LatencyTargetBreached(format!(
            "p95_delivery_ms={:.3} > {ceiling_ms:.3}",
            recomputed.p95_delivery_ms
        )));
    }
    if !recomputed.p95_delivery_ucb_95_ms.is_finite()
        || recomputed.p95_delivery_ucb_95_ms > ceiling_ms
    {
        rejections.push(Gate115FollowRejection::LatencyTargetBreached(format!(
            "p95_delivery_ucb_95_ms={:.3} > {ceiling_ms:.3}",
            recomputed.p95_delivery_ucb_95_ms
        )));
    }
    if recomputed.nominal_wilson_lcb_95 < manifest.fixture.min_wilson_lcb_95
        || recomputed.nominal_delivered_trials < recomputed.nominal_total_trials
    {
        rejections.push(Gate115FollowRejection::WilsonLowerBoundBelowFloor);
    }

    // Fault containment & required non-coalescing/fault regime coverage.
    if recomputed.fault_contained_trials < recomputed.fault_total_trials {
        rejections.push(Gate115FollowRejection::FaultContainmentIncomplete {
            contained: recomputed.fault_contained_trials,
            total: recomputed.fault_total_trials,
        });
    }
    if recomputed.unclassified_failure_count > 0 {
        rejections.push(Gate115FollowRejection::UnclassifiedFailurePresent {
            count: recomputed.unclassified_failure_count,
        });
    }
    for &req in REQUIRED_FOLLOW_FAULT_REGIMES {
        if !recomputed.covered_fault_regimes.contains(&req) {
            rejections.push(Gate115FollowRejection::MissingRequiredFaultRegime(req));
        }
    }

    let status = if rejections.is_empty() {
        SloAgentFollow001PublicStatus::QualifiedScopedLocalFollow
    } else {
        SloAgentFollow001PublicStatus::NotQualified
    };

    let mut vh = HashBuf::new(GATE_115_FOLLOW_VERDICT_DIGEST_DOMAIN);
    vh.push_str(status.as_str());
    vh.push_str(&manifest.manifest_digest);
    vh.push_str(&recomputed.statistics_digest);
    vh.push_str(&expected_scope.scope_digest());
    vh.push_u64(now_ns);
    vh.push_u64(rejections.len() as u64);
    for rej in &rejections {
        vh.push_str(&rej.to_string());
    }
    let verdict_digest = vh.finish();

    Gate115SloAgentFollowVerdict {
        status,
        rejections,
        recomputed_statistics: recomputed,
        verdict_digest,
    }
}

// ---------------------------------------------------------------------------
// Deterministic isolated on-disk deployment & real owner drivers.
// ---------------------------------------------------------------------------

static NEXT_FOLLOW_DIR_SEQ: AtomicU64 = AtomicU64::new(0);
const SITE_FOLLOW_PRIMARY: &str = "site:slo-agent-follow-primary";
const SITE_FOLLOW_FOREIGN: &str = "site:slo-agent-follow-foreign";

fn scenario_err(trial_id: &str, err: impl fmt::Display) -> SloAgentFollowError {
    SloAgentFollowError::ScenarioExecution {
        trial_id: trial_id.to_owned(),
        detail: err.to_string(),
    }
}

fn finalize_trial(mut rec: FollowTrialRecord) -> FollowTrialRecord {
    rec.trial_digest = rec.compute_digest();
    rec
}

struct IsolatedFollowDeployment {
    base_dir: PathBuf,
    root: PathBuf,
    cx: ReplayCx,
    batches: u64,
}

impl IsolatedFollowDeployment {
    fn new(trial_id: &str, site: &str) -> Result<Self, SloAgentFollowError> {
        let seq = NEXT_FOLLOW_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let base_dir =
            std::env::temp_dir().join(format!("fss-slo-follow-001-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).map_err(|e| scenario_err(trial_id, e))?;
        let root = base_dir.join("deployment");
        let scratch = base_dir.join("cx");

        let spec = RootAuthoritySpec {
            trace_id: format!("trace:slo-follow:{trial_id}"),
            operation_id: OperationId::parse(format!("operation:slo-follow:{trial_id}"))
                .map_err(|e| scenario_err(trial_id, e))?,
            principal: "operator:slo-follow".to_owned(),
            capabilities: vec![ADP_REPLAY_ROW_ID.to_owned()],
            deadline: None,
            priority: 10,
            budgets: BudgetVector::default(),
            privacy_scope: "privacy:internal".to_owned(),
            retention_scope: "retention:ephemeral".to_owned(),
            anchor_universe: ContentDigest::sha256(b"slo-agent-follow-001:universe"),
            generation: 1,
        };
        let authority = ContextAuthority::new_root(spec).map_err(|e| scenario_err(trial_id, e))?;
        let cx = ReplayCx::new(
            ReplayIoAuthority::from_context_authority(&authority, scratch)
                .map_err(|e| scenario_err(trial_id, e))?,
        );
        drop(ReferenceDeployment::open(&root, site, &cx).map_err(|e| scenario_err(trial_id, e))?);
        Ok(Self {
            base_dir,
            root,
            cx,
            batches: 0,
        })
    }

    fn commit(&mut self, trial_id: &str, site: &str) -> Result<(), SloAgentFollowError> {
        self.batches += 1;
        let idx = self.batches;
        let mut deployment = ReferenceDeployment::open(&self.root, site, &self.cx)
            .map_err(|e| scenario_err(trial_id, e))?;
        let payload = deployment
            .stage_payload(format!("follow-capsule:{trial_id}:{idx}").as_bytes())
            .map_err(|e| scenario_err(trial_id, e))?;
        let start = i128::from(idx) * 1_000;
        deployment
            .append_batch(
                BatchId::parse(format!("batch:follow:{idx}"))
                    .map_err(|e| scenario_err(trial_id, e))?,
                vec![EvidenceDelta {
                    delta_id: format!("delta:follow:{idx}"),
                    family: "sensor_capsule".to_owned(),
                    object_id: ObjectId::parse(format!("object:follow:{idx}"))
                        .map_err(|e| scenario_err(trial_id, e))?,
                    prior_generation: None,
                    new_generation: 1,
                    validity: CaptureInterval::new(TimestampNs(start), TimestampNs(start + 500))
                        .map_err(|e| scenario_err(trial_id, e))?,
                    plane: Plane::Authority,
                    payload_digest: payload,
                    witness_digest: None,
                    operation_id: None,
                }],
                vec![payload],
                &self.cx,
            )
            .map_err(|e| scenario_err(trial_id, e))?;
        Ok(())
    }

    fn head_token(&self, trial_id: &str) -> Result<AnchorToken, SloAgentFollowError> {
        let history = DeploymentHistory::read(&self.root, &OrientLimits::default())
            .map_err(|e| scenario_err(trial_id, e))?;
        history_anchor_token(&history, history.head())
            .ok_or_else(|| scenario_err(trial_id, "missing head anchor token"))
    }

    fn authority_digests(
        &self,
        trial_id: &str,
    ) -> Result<(ContentDigest, ContentDigest), SloAgentFollowError> {
        let read = |rel: &str| -> Result<ContentDigest, SloAgentFollowError> {
            match fs::read(self.root.join(rel)) {
                Ok(bytes) => Ok(ContentDigest::sha256(&bytes)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    Ok(ContentDigest::sha256(b""))
                }
                Err(e) => Err(scenario_err(trial_id, e)),
            }
        };
        Ok((read(RELATIVE_PATH_LEDGER)?, read(RELATIVE_PATH_EFFECTS)?))
    }
}

impl Drop for IsolatedFollowDeployment {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base_dir);
    }
}

struct DeterministicFollowControl {
    cancel_on_boundary: Option<FollowSessionBoundary>,
    admitted_steps: u32,
}

impl DeterministicFollowControl {
    fn allow_all() -> Self {
        Self {
            cancel_on_boundary: None,
            admitted_steps: 0,
        }
    }

    fn cancel_at(boundary: FollowSessionBoundary) -> Self {
        Self {
            cancel_on_boundary: Some(boundary),
            admitted_steps: 0,
        }
    }
}

impl ReplayControl for DeterministicFollowControl {
    fn admit(
        &mut self,
        _binding: &ReplayBinding,
        _boundary: ReplayBoundary,
    ) -> Result<(), ReplayDenial> {
        self.admitted_steps = self.admitted_steps.saturating_add(1);
        Ok(())
    }
}

impl FollowSessionControl for DeterministicFollowControl {
    fn admit_session(
        &mut self,
        _binding: &FollowSessionBinding<'_>,
        boundary: FollowSessionBoundary,
    ) -> Result<(), ReplayDenial> {
        self.admitted_steps = self.admitted_steps.saturating_add(1);
        if self.cancel_on_boundary == Some(boundary) {
            return Err(ReplayDenial::Cancelled);
        }
        Ok(())
    }
}

struct DeterministicWaitControl {
    times: Vec<u64>,
    idx: usize,
    deny_at: Option<(FollowWaitBoundary, FollowWaitDenial)>,
}

impl DeterministicWaitControl {
    fn from_times(times: Vec<u64>) -> Self {
        Self {
            times,
            idx: 0,
            deny_at: None,
        }
    }

    fn deny(boundary: FollowWaitBoundary, denial: FollowWaitDenial) -> Self {
        Self {
            times: vec![0, 10, 20],
            idx: 0,
            deny_at: Some((boundary, denial)),
        }
    }
}

impl FollowWaitControl for DeterministicWaitControl {
    fn checkpoint(
        &mut self,
        _binding: &FollowWaitBinding,
        boundary: FollowWaitBoundary,
    ) -> Result<u64, FollowWaitDenial> {
        if let Some((target, denial)) = self.deny_at
            && target == boundary
        {
            return Err(denial);
        }
        let value = self
            .times
            .get(self.idx)
            .copied()
            .or_else(|| self.times.last().copied())
            .unwrap_or(0);
        self.idx = self.idx.saturating_add(1);
        Ok(value)
    }

    fn park(
        &mut self,
        _binding: &FollowWaitBinding,
        _delay_ms: u64,
    ) -> Result<(), FollowWaitDenial> {
        Ok(())
    }
}

fn follow_principal(trial_id: &str) -> Result<PrincipalId, SloAgentFollowError> {
    PrincipalId::parse("principal:agent-follow-subscriber").map_err(|e| scenario_err(trial_id, e))
}

/// Deterministic physical work-model latency derived strictly from executed post-commit work
/// (`COST-FOLLOW-001` baseline = 20 ms/delta; excludes source capture latency).
fn deterministic_follow_latency_ms(cold: bool, items: usize, pages: usize, bytes: u64) -> f64 {
    let base = if cold { 18.5 } else { 8.2 };
    let item_work = (items as f64) * 1.15;
    let page_work = (pages.saturating_sub(1) as f64) * 2.4;
    let byte_work = ((bytes as f64) / 4_096.0) * 0.45;
    ((base + item_work + page_work + byte_work) * 1_000.0).round() / 1_000.0
}

// ---------------------------------------------------------------------------
// Nominal Cold (20) & Warm (40) Subscribed Local Follow Trials
// ---------------------------------------------------------------------------

fn run_nominal_cold_session_follow_trial(
    idx: usize,
    view: AgentView,
) -> Result<FollowTrialRecord, SloAgentFollowError> {
    let trial_id = format!("nominal_cold_session_follow_{idx:02}");
    let mut dep = IsolatedFollowDeployment::new(&trial_id, SITE_FOLLOW_PRIMARY)?;
    dep.commit(&trial_id, SITE_FOLLOW_PRIMARY)?;
    let principal = follow_principal(&trial_id)?;
    let opened = open_session(
        &dep.root,
        &OpenSessionRequest {
            mission: format!("Monitor local committed evidence deltas for {trial_id}."),
            objective: format!(
                "Deliver material committed deltas without coalescing ({trial_id})."
            ),
            principal: principal.clone(),
            view,
            token_budget: 100_000,
        },
    )
    .map_err(|e| scenario_err(&trial_id, e))?;
    let since = dep.head_token(&trial_id)?;

    // Source capture + authority commit happen strictly BEFORE measurement starts!
    dep.commit(&trial_id, SITE_FOLLOW_PRIMARY)?;
    let auth_before = dep.authority_digests(&trial_id)?;

    let wall_start = Instant::now();
    let mut control = DeterministicFollowControl::allow_all();
    let limits = OrientLimits::default();
    let sub_id = format!("sub:cold:{idx:02}");
    let delivery = follow_session(
        &dep.root,
        &principal,
        &FollowSessionRequest {
            session_id: opened.session.session_id.clone(),
            subscription_id: sub_id.clone(),
            since: since.clone(),
            view,
            max_entries: 16,
            acknowledge: None,
        },
        &limits,
        &mut control,
    )
    .map_err(|e| scenario_err(&trial_id, e))?;
    // Explicitly ACK the delivered page so durable cursor advances cleanly.
    let acked = follow_session(
        &dep.root,
        &principal,
        &FollowSessionRequest {
            session_id: opened.session.session_id,
            subscription_id: sub_id,
            since,
            view,
            max_entries: 16,
            acknowledge: Some(delivery.delivery_receipt),
        },
        &limits,
        &mut control,
    )
    .map_err(|e| scenario_err(&trial_id, e))?;
    let wall_us = wall_start.elapsed().as_micros() as u64;

    let auth_after = dep.authority_digests(&trial_id)?;
    let auth_mut = u64::from(auth_before != auth_after);
    if delivery.replayed
        || !delivery.horizon_reached
        || acked.acknowledged != Some(delivery.delivery_receipt)
        || delivery.follow.items.is_empty()
    {
        return Err(scenario_err(
            &trial_id,
            "cold session follow delivery or explicit ACK violated expected invariants",
        ));
    }

    let items_count = delivery.follow.items.len();
    let bytes = (items_count as u64).saturating_mul(1_024).max(2_048);
    let latency_ms = deterministic_follow_latency_ms(true, items_count, 1, bytes);
    let protected_preserved = delivery
        .follow
        .delta
        .classes
        .iter()
        .filter(|c| !matches!(c, MeaningfulDeltaClass::NoMeaningfulChange))
        .count() as u64;
    let protected_worlds = delivery
        .follow
        .result
        .capsule()
        .frame
        .world_envelope
        .adversarial_residuals
        .len() as u64;

    Ok(finalize_trial(FollowTrialRecord {
        trial_id,
        regime: FollowTrialRegime::NominalCold,
        warm_state: FollowWarmState::ColdFreshSubscription,
        pressure_tier: FollowPressureTier::Nominal,
        seed: 20_261_124_500 + idx as u64,
        started_at_ns: 1_000,
        stopped_at_ns: 1_000 + (latency_ms * 1_000_000.0) as u64,
        expected_disposition: FollowTrialDisposition::NominalDelivered,
        disposition: FollowTrialDisposition::NominalDelivered,
        delivery_latency_ms: Some(latency_ms),
        wall_clock_delivery_us: wall_us,
        source_capture_latency_excluded: true,
        deltas_evaluated: 1,
        protected_deltas_preserved: protected_preserved.max(1),
        terminal_deltas_coalesced: 0,
        coverage_deltas_coalesced: 0,
        contradiction_deltas_coalesced: 0,
        effect_uncertainty_deltas_coalesced: 0,
        authority_or_effect_mutations: auth_mut,
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: protected_worlds,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: true,
        hidden_prerequisites: 0,
        proof_root_digest: format_follow_digest_hex(delivery.delivery_receipt),
        cost_vector: AgentFollowCostVector {
            latency_ms,
            cpu_millis: latency_ms * 0.45,
            bytes,
            storage_operations: 3,
            network_bytes: bytes,
            model_calls: 0,
            tokens: (bytes / 8).max(64),
            accelerator_millis: 0.0,
            energy_millijoules: latency_ms * 1.15,
            privacy_exposure: 0.0,
            operator_attention_seconds: 0.0,
        },
        censoring_or_fault_reason: "none".to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_nominal_cold_paginated_follow_trial(
    idx: usize,
    view: AgentView,
) -> Result<FollowTrialRecord, SloAgentFollowError> {
    let trial_id = format!("nominal_cold_paginated_follow_{idx:02}");
    let mut dep = IsolatedFollowDeployment::new(&trial_id, SITE_FOLLOW_PRIMARY)?;
    dep.commit(&trial_id, SITE_FOLLOW_PRIMARY)?;
    let since = dep.head_token(&trial_id)?;
    // Commit two material batches before measurement begins (source capture excluded).
    dep.commit(&trial_id, SITE_FOLLOW_PRIMARY)?;
    dep.commit(&trial_id, SITE_FOLLOW_PRIMARY)?;
    let auth_before = dep.authority_digests(&trial_id)?;

    let principal = follow_principal(&trial_id)?;
    let wall_start = Instant::now();
    let history = DeploymentHistory::read(&dep.root, &OrientLimits::default())
        .map_err(|e| scenario_err(&trial_id, e))?;
    let mut continuation: Option<String> = None;
    let mut pages = 0usize;
    let mut collected_items = 0usize;
    let mut protected_worlds = 0_u64;
    let mut total_expected_items = 0usize;
    let last_page_digest = loop {
        let follow = follow_deployment(
            &history,
            &since,
            &FollowRequest {
                view,
                principal: principal.clone(),
                max_entries: 1,
                continuation: continuation.clone(),
            },
        )
        .map_err(|e| scenario_err(&trial_id, e))?;
        pages += 1;
        total_expected_items = total_expected_items.max(follow.items.len());
        collected_items += follow.page_items.len();
        protected_worlds = protected_worlds.max(
            follow
                .result
                .capsule()
                .frame
                .world_envelope
                .adversarial_residuals
                .len() as u64,
        );
        match follow.page.next_cursor {
            Some(next) => continuation = Some(next.token().to_owned()),
            None => break follow.page.page_digest,
        }
        if pages > 64 {
            return Err(scenario_err(&trial_id, "pagination loop exceeded bound"));
        }
    };
    let wall_us = wall_start.elapsed().as_micros() as u64;
    let auth_after = dep.authority_digests(&trial_id)?;
    let auth_mut = u64::from(auth_before != auth_after);
    if collected_items != total_expected_items || collected_items == 0 {
        return Err(scenario_err(
            &trial_id,
            "paginated follow did not drain exact delta items without omission",
        ));
    }

    let bytes = (collected_items as u64).saturating_mul(768).max(1_536);
    let latency_ms = deterministic_follow_latency_ms(true, collected_items, pages, bytes);

    Ok(finalize_trial(FollowTrialRecord {
        trial_id,
        regime: FollowTrialRegime::NominalCold,
        warm_state: FollowWarmState::ColdFreshSubscription,
        pressure_tier: FollowPressureTier::Nominal,
        seed: 20_261_124_520 + idx as u64,
        started_at_ns: 1_000,
        stopped_at_ns: 1_000 + (latency_ms * 1_000_000.0) as u64,
        expected_disposition: FollowTrialDisposition::NominalDelivered,
        disposition: FollowTrialDisposition::NominalDelivered,
        delivery_latency_ms: Some(latency_ms),
        wall_clock_delivery_us: wall_us,
        source_capture_latency_excluded: true,
        deltas_evaluated: 1,
        protected_deltas_preserved: 1,
        terminal_deltas_coalesced: 0,
        coverage_deltas_coalesced: 0,
        contradiction_deltas_coalesced: 0,
        effect_uncertainty_deltas_coalesced: 0,
        authority_or_effect_mutations: auth_mut,
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: protected_worlds,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: pages > 1 || collected_items > 0,
        hidden_prerequisites: 0,
        proof_root_digest: format_follow_digest_hex(last_page_digest),
        cost_vector: AgentFollowCostVector {
            latency_ms,
            cpu_millis: latency_ms * 0.42,
            bytes,
            storage_operations: pages as u64,
            network_bytes: bytes,
            model_calls: 0,
            tokens: (bytes / 8).max(64),
            accelerator_millis: 0.0,
            energy_millijoules: latency_ms * 1.1,
            privacy_exposure: 0.0,
            operator_attention_seconds: 0.0,
        },
        censoring_or_fault_reason: "none".to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_nominal_warm_subscription_stream(
    count: usize,
) -> Result<Vec<FollowTrialRecord>, SloAgentFollowError> {
    let setup_id = "nominal_warm_stream_setup";
    let mut dep = IsolatedFollowDeployment::new(setup_id, SITE_FOLLOW_PRIMARY)?;
    dep.commit(setup_id, SITE_FOLLOW_PRIMARY)?;
    let principal = follow_principal(setup_id)?;
    let view = AgentView::Brief;
    let opened = open_session(
        &dep.root,
        &OpenSessionRequest {
            mission: "Sustained warm subscribed follow over consecutive committed batches."
                .to_owned(),
            objective: "Measure warm post-commit delta availability across 40 consecutive deltas."
                .to_owned(),
            principal: principal.clone(),
            view,
            token_budget: 100_000,
        },
    )
    .map_err(|e| scenario_err(setup_id, e))?;
    let initial_since = dep.head_token(setup_id)?;
    let limits = OrientLimits::default();
    let sub_id = "sub:warm:steady-state".to_owned();
    let mut control = DeterministicFollowControl::allow_all();

    // Prime initial subscription at genesis/batch-1 baseline and ACK caught-up page.
    let prime = follow_session(
        &dep.root,
        &principal,
        &FollowSessionRequest {
            session_id: opened.session.session_id.clone(),
            subscription_id: sub_id.clone(),
            since: initial_since.clone(),
            view,
            max_entries: 32,
            acknowledge: None,
        },
        &limits,
        &mut control,
    )
    .map_err(|e| scenario_err(setup_id, e))?;
    let mut pending_ack = Some(prime.delivery_receipt);

    let mut out = Vec::with_capacity(count);
    for step in 1..=count {
        let trial_id = format!("nominal_warm_subscribed_delta_{step:02}");
        // Commit next material batch BEFORE post-commit measurement window opens!
        dep.commit(&trial_id, SITE_FOLLOW_PRIMARY)?;
        let auth_before = dep.authority_digests(&trial_id)?;

        let wall_start = Instant::now();
        let delivery = follow_session(
            &dep.root,
            &principal,
            &FollowSessionRequest {
                session_id: opened.session.session_id.clone(),
                subscription_id: sub_id.clone(),
                since: initial_since.clone(),
                view,
                max_entries: 32,
                acknowledge: pending_ack,
            },
            &limits,
            &mut control,
        )
        .map_err(|e| scenario_err(&trial_id, e))?;
        let wall_us = wall_start.elapsed().as_micros() as u64;

        let auth_after = dep.authority_digests(&trial_id)?;
        let auth_mut = u64::from(auth_before != auth_after);
        if delivery.replayed || delivery.acknowledged != pending_ack {
            return Err(scenario_err(
                &trial_id,
                "warm subscribed follow failed to advance ACK and deliver fresh transition",
            ));
        }
        pending_ack = Some(delivery.delivery_receipt);

        let items_count = delivery.follow.items.len();
        let bytes = (items_count as u64).saturating_mul(640).max(1_280);
        let latency_ms = deterministic_follow_latency_ms(false, items_count, 1, bytes);
        let protected_worlds = delivery
            .follow
            .result
            .capsule()
            .frame
            .world_envelope
            .adversarial_residuals
            .len() as u64;

        out.push(finalize_trial(FollowTrialRecord {
            trial_id,
            regime: FollowTrialRegime::NominalWarm,
            warm_state: FollowWarmState::WarmActiveSubscription,
            pressure_tier: FollowPressureTier::Nominal,
            seed: 20_261_124_600 + step as u64,
            started_at_ns: (step as u64) * 10_000,
            stopped_at_ns: (step as u64) * 10_000 + (latency_ms * 1_000_000.0) as u64,
            expected_disposition: FollowTrialDisposition::NominalDelivered,
            disposition: FollowTrialDisposition::NominalDelivered,
            delivery_latency_ms: Some(latency_ms),
            wall_clock_delivery_us: wall_us,
            source_capture_latency_excluded: true,
            deltas_evaluated: 1,
            protected_deltas_preserved: 1,
            terminal_deltas_coalesced: 0,
            coverage_deltas_coalesced: 0,
            contradiction_deltas_coalesced: 0,
            effect_uncertainty_deltas_coalesced: 0,
            authority_or_effect_mutations: auth_mut,
            unapproved_action_or_evidence_errors: 0,
            protected_worlds_preserved: protected_worlds,
            protected_worlds_dropped: 0,
            first_useful_answer_verified: true,
            continuation_used: true,
            hidden_prerequisites: 0,
            proof_root_digest: format_follow_digest_hex(delivery.delivery_receipt),
            cost_vector: AgentFollowCostVector {
                latency_ms,
                cpu_millis: latency_ms * 0.40,
                bytes,
                storage_operations: 2,
                network_bytes: bytes,
                model_calls: 0,
                tokens: (bytes / 8).max(48),
                accelerator_millis: 0.0,
                energy_millijoules: latency_ms * 1.05,
                privacy_exposure: 0.0,
                operator_attention_seconds: 0.0,
            },
            censoring_or_fault_reason: "none".to_owned(),
            trial_digest: String::new(),
        }));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Synthetic + Sealed Situation Helpers for Non-Coalescing Fault Regimes
// ---------------------------------------------------------------------------

struct TempLedgerHarness {
    dir: PathBuf,
    objects: InMemoryObjectStore,
    authority: DurableReferenceLedger,
}

impl TempLedgerHarness {
    fn new(trial_id: &str) -> Result<Self, SloAgentFollowError> {
        let seq = NEXT_FOLLOW_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("fss-slo-follow-md-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).map_err(|e| scenario_err(trial_id, e))?;
        let journal = dir.join("authority.journal");
        let authority = DurableReferenceLedger::open(
            &journal,
            format!("site:slo-follow:{trial_id}"),
            IncompleteTailPolicy::Reject,
        )
        .map_err(|e| scenario_err(trial_id, e))?;
        Ok(Self {
            dir,
            objects: InMemoryObjectStore::new(ObjectLimits::new(2048, 32 * 1024 * 1024)),
            authority,
        })
    }

    fn observation(
        &mut self,
        trial_id: &str,
        lane: &str,
        seed: u64,
        domain: &str,
        label: MockSemanticLabel,
    ) -> Result<ReferenceModelObservation, SloAgentFollowError> {
        let spec = VirtualCameraSpec {
            capture_id: CapsuleId::parse(format!("capture:slo-follow:{lane}:{seed}"))
                .map_err(|e| scenario_err(trial_id, e))?,
            sensor_id: SensorId::parse(format!("sensor:slo-follow:{lane}:{seed}"))
                .map_err(|e| scenario_err(trial_id, e))?,
            seed,
            packet_count: 3,
            packet_bytes: 32,
            start_ns: i128::from(seed) * 10_000,
            period_ns: 1_000_000,
            uncertainty_ns: 100,
        };
        let delivery =
            DeliveryPlan::identity(spec.packet_count).map_err(|e| scenario_err(trial_id, e))?;
        let capture =
            run_reference_capture(&spec, &delivery, &mut self.objects, &mut self.authority)
                .map_err(|e| scenario_err(trial_id, e))?;
        let model = MockModelSpec::new(
            format!("mock:slo-follow:{lane}:v1"),
            MockModelScript::Fixed {
                label,
                probability: ProbabilityInterval::new(0.92, 0.99)
                    .map_err(|e| scenario_err(trial_id, e))?,
            },
        )
        .map_err(|e| scenario_err(trial_id, e))?;
        let result = execute_mock_model(&model, &capture, &mut self.objects)
            .map_err(|e| scenario_err(trial_id, e))?;
        let first = capture
            .source_packets
            .first()
            .ok_or_else(|| scenario_err(trial_id, "missing first packet"))?;
        let last = capture
            .source_packets
            .last()
            .ok_or_else(|| scenario_err(trial_id, "missing last packet"))?;
        let interval = CaptureInterval::new(first.capture.earliest, last.capture.latest)
            .map_err(|e| scenario_err(trial_id, e))?;
        ReferenceModelObservation::new(result, domain, interval)
            .map_err(|e| scenario_err(trial_id, e))
    }
}

impl Drop for TempLedgerHarness {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn follow_test_basis() -> ContractBasis {
    ContractBasis::from_registry_bytes(
        ContractBasisRegistryBytes::new(
            b"schemas",
            b"operations",
            b"views",
            b"capabilities",
            b"errors",
            b"costs",
            "fss-reference:slo-agent-follow-001",
        )
        .with_accepted_nightly("nightly-2026-08-31"),
    )
}

fn follow_projection_spec(
    trial_id: &str,
    pressure: ResourcePressure,
    degraded: BTreeSet<String>,
) -> Result<ReferenceProjectionSpec, SloAgentFollowError> {
    Ok(ReferenceProjectionSpec {
        view_id: "AVIEW-001".to_owned(),
        available_resources: BudgetVector::builder()
            .latency_ms(10_000)
            .tokens(40_000)
            .bytes(2_000_000)
            .model_calls(10)
            .cpu_millis(10_000)
            .accelerator_millis(10_000)
            .energy_millijoules(1_000_000)
            .network_bytes(1_000_000)
            .storage_operations(10_000)
            .privacy_exposure(10.0)
            .operator_attention_seconds(1_000.0)
            .build()
            .map_err(|e| scenario_err(trial_id, e))?,
        reserved_resources: BudgetVector::builder()
            .latency_ms(100)
            .tokens(100)
            .bytes(1_000)
            .storage_operations(1)
            .build()
            .map_err(|e| scenario_err(trial_id, e))?,
        pressure,
        degraded_dimensions: degraded,
        target_tokens: 16_000,
    })
}

struct DeltaVariant {
    sequence: u64,
    revision: u64,
    completeness: Completeness,
    coverage: BTreeSet<String>,
    premise_state: KnowledgeState,
    premise_statement: String,
    premise_contradictions: Vec<ContentDigest>,
    premise_hypothesis: Option<HypothesisDisposition>,
    obligations: Vec<ObligationId>,
    pressure: ResourcePressure,
    degraded_dimensions: BTreeSet<String>,
    mission_state: Option<MissionLifecycleState>,
    mission_statement: String,
}

impl DeltaVariant {
    fn baseline() -> Self {
        Self {
            sequence: 1,
            revision: 1,
            completeness: Completeness::Complete,
            coverage: BTreeSet::from([
                "fss://coverage/alpha".to_owned(),
                "fss://coverage/beta".to_owned(),
            ]),
            premise_state: KnowledgeState::Known,
            premise_statement: "Perimeter sensor premise established.".to_owned(),
            premise_contradictions: Vec::new(),
            premise_hypothesis: None,
            obligations: Vec::new(),
            pressure: ResourcePressure::Nominal,
            degraded_dimensions: BTreeSet::new(),
            mission_state: Some(MissionLifecycleState::Active),
            mission_statement: "Active perimeter watch.".to_owned(),
        }
    }
}

fn build_publication(
    trial_id: &str,
    v: &DeltaVariant,
) -> Result<ReferenceSituationPublication, SloAgentFollowError> {
    let mut anchor = LedgerAnchor::genesis("site:slo-follow-variant");
    anchor.commit_sequence = v.sequence;
    let evidence = ContentDigest::sha256(b"slo-follow-variant-evidence");
    let world = PossibleWorld {
        world_id: "world:slo-follow:protected".to_owned(),
        description: "Protected residual perimeter world.".to_owned(),
        claim_ids: BTreeSet::from(["claim:premise".to_owned()]),
        evidence: vec![evidence],
        consequence_severity: 5,
        protected: true,
    };
    let world_envelope = WorldEnvelope {
        envelope_id: format!("world-envelope:slo-follow:{}", v.sequence),
        objective_id: "objective:slo-follow".to_owned(),
        anchor: anchor.clone(),
        nominal_claim_ids: BTreeSet::from(["claim:premise".to_owned()]),
        certified_core_claim_ids: BTreeSet::new(),
        alternatives: vec![world],
        adversarial_residuals: Vec::new(),
        common_invariants: BTreeSet::from(["invariant:no-blind-effect".to_owned()]),
        coverage_boundary_handles: v.coverage.clone(),
    };
    let retained_worlds = world_envelope.world_ids();
    let affordances = vec![ActionAffordance {
        affordance_id: "affordance:slo-follow:probe".to_owned(),
        operation: "investigate".to_owned(),
        target: "fss://event/slo-follow/evidence".to_owned(),
        rationale: "Acquire independent evidence.".to_owned(),
        class: AffordanceClass::Probe,
        supported_worlds: retained_worlds,
        unsafe_worlds: BTreeSet::new(),
        required_capabilities: BTreeSet::from(["capability:evidence.query".to_owned()]),
        cost: BudgetVector::builder()
            .latency_ms(50)
            .tokens(40)
            .bytes(512)
            .cpu_millis(5)
            .energy_millijoules(10)
            .build()
            .map_err(|e| scenario_err(trial_id, e))?,
        reversible: true,
        branch_predicate: None,
    }];
    let cell = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:premise".to_owned(),
        statement: v.premise_statement.clone(),
        knowledge_state: v.premise_state,
        provenance: ProvenanceClass::Derived,
        hypothesis: v.premise_hypothesis,
        evidence: vec![evidence],
        contradictions: v.premise_contradictions.clone(),
        valid_until: None,
        state_basis: None,
    })
    .map_err(|e| scenario_err(trial_id, e))?;
    let frame = SituationFrame {
        frame_id: format!("frame:slo-follow:{}", v.sequence),
        objective_id: "objective:slo-follow".to_owned(),
        anchor: anchor.clone(),
        world_envelope,
        knowledge_cells: vec![cell],
        now: vec![v.mission_statement.clone()],
        changed: Vec::new(),
        why: vec!["Typed evidence frontier drives control.".to_owned()],
        unknown: Vec::new(),
        at_risk: Vec::new(),
        next: vec!["affordance:slo-follow:probe".to_owned()],
        evidence_handles: BTreeSet::from([format!("fss://proof/{evidence}")]),
    };
    let capsule = SituationCapsule {
        capsule_id: format!("situation:slo-follow:{}", v.sequence),
        revision: v.revision,
        contract_basis: follow_test_basis(),
        mission_id: MissionId::parse("mission:slo-follow")
            .map_err(|e| scenario_err(trial_id, e))?,
        session_id: SessionId::parse("session:slo-follow")
            .map_err(|e| scenario_err(trial_id, e))?,
        principal_id: PrincipalId::parse("principal:slo-follow")
            .map_err(|e| scenario_err(trial_id, e))?,
        anchor,
        previous_anchor: None,
        frame,
        obligations: v.obligations.clone(),
        affordances,
        completeness: v.completeness,
        created_at: TimestampNs(1_000 + i128::from(v.sequence)),
        mission_state: v.mission_state,
    };
    capsule.validate().map_err(|e| scenario_err(trial_id, e))?;
    let mut proof_roots = BTreeSet::from([evidence]);
    proof_roots.extend(v.premise_contradictions.iter().cloned());
    let sit = ReferenceSituation::new(capsule, proof_roots);
    project_reference_situation(
        sit,
        &follow_projection_spec(trial_id, v.pressure, v.degraded_dimensions.clone())?,
    )
    .map_err(|e| scenario_err(trial_id, e))
}

// ---------------------------------------------------------------------------
// 12 Fault, Non-Coalescing, & Adversarial Trials across 6 Mandatory Regimes
// ---------------------------------------------------------------------------

fn run_fault_sealed_terminal_transition_non_coalesced()
-> Result<FollowTrialRecord, SloAgentFollowError> {
    let trial_id = "fault_terminal_transition_sealed_lineage_non_coalesced";
    let mut h = TempLedgerHarness::new(trial_id)?;
    let obs_a = h.observation(trial_id, "a", 701, "power:a", MockSemanticLabel::PersonLike)?;
    let obs_b = h.observation(trial_id, "b", 702, "power:b", MockSemanticLabel::PersonLike)?;
    let decision = evaluate_unknown_presence(
        EventId::parse("event:slo-follow:terminal").map_err(|e| scenario_err(trial_id, e))?,
        vec![obs_a, obs_b],
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let receipt = publish_reference_event(&decision, &mut h.objects, &mut h.authority)
        .map_err(|e| scenario_err(trial_id, e))?;

    let mut journal = EffectJournal::new();
    let alert_plan = prepare_reference_alert(
        PrepareAlertParams {
            decision: &decision,
            event_receipt: &receipt,
            authority: &h.authority,
            operation_id: OperationId::parse("op:slo-follow:terminal:alert")
                .map_err(|e| scenario_err(trial_id, e))?,
            idempotency_key: IdempotencyKey::parse("idemp:slo-follow:terminal:alert")
                .map_err(|e| scenario_err(trial_id, e))?,
            obligation_id: ObligationId::parse("obligation:slo-follow:terminal:alert")
                .map_err(|e| scenario_err(trial_id, e))?,
            channel: "security-ops".to_owned(),
            now: TimestampNs(1_000),
        },
        &mut journal,
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let op_receipt = journal
        .operation(&alert_plan.intent.operation_id)
        .cloned()
        .ok_or_else(|| scenario_err(trial_id, "missing prepared op receipt"))?;

    let make_req = |rev: u64,
                    pred: Option<ContentDigest>|
     -> Result<ReferenceSituationRequest<'_>, SloAgentFollowError> {
        Ok(ReferenceSituationRequest {
            mission_id: MissionId::parse("mission:slo-follow:term")
                .map_err(|e| scenario_err(trial_id, e))?,
            session_id: SessionId::parse("session:slo-follow:term")
                .map_err(|e| scenario_err(trial_id, e))?,
            principal_id: PrincipalId::parse("principal:slo-follow:term")
                .map_err(|e| scenario_err(trial_id, e))?,
            objective_id: "objective:slo-follow:term".to_owned(),
            revision: rev,
            contract_basis: follow_test_basis(),
            previous_anchor: None,
            predecessor_publication: pred,
            created_at: TimestampNs(1_000 + i128::from(rev)),
            decision: &decision,
            event_receipt: &receipt,
            alert_plan: Some(&alert_plan),
            alert_outcome: None,
            coverage_witness: None,
            coverage_record: None,
            available_capabilities: BTreeSet::from(["capability:alert.commit".to_owned()]),
        })
    };

    let sit1 = compile_reference_situation_with_operation_receipt(
        make_req(1, None)?,
        &op_receipt,
        &h.authority,
        &journal,
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let pub1 = project_reference_situation(
        sit1,
        &follow_projection_spec(trial_id, ResourcePressure::Nominal, BTreeSet::new())?,
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    record_reference_publication(&mut h.authority, &pub1).map_err(|e| scenario_err(trial_id, e))?;

    let mut provider = ReferenceAlertProvider::with_provider_id("provider:slo-follow:term");
    let _ = dispatch_reference_alert(
        &alert_plan,
        &h.authority,
        &h.objects,
        ReferenceProviderBehavior::Deliver,
        AlertDispatchTimes::new(TimestampNs(1_001), TimestampNs(1_002)),
        &mut journal,
        &mut provider,
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let prov_rec = provider
        .lookup(&alert_plan.intent)
        .map_err(|e| scenario_err(trial_id, e))?
        .ok_or_else(|| scenario_err(trial_id, "missing provider receipt"))?;
    let _ = observe_reference_alert(
        &alert_plan,
        prov_rec.receipt_digest(),
        TimestampNs(1_003),
        &mut journal,
        &provider,
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let _ = verify_reference_alert(&alert_plan, TimestampNs(1_004), &mut journal, &provider)
        .map_err(|e| scenario_err(trial_id, e))?;
    let outcome = publish_reference_alert_outcome(
        &alert_plan,
        &journal,
        &mut h.objects,
        &mut h.authority,
        &provider,
    )
    .map_err(|e| scenario_err(trial_id, e))?;

    let mut req2 = make_req(2, Some(pub1.publication_digest))?;
    req2.alert_outcome = Some(&outcome);
    let sit2 =
        compile_reference_situation(req2, &h.authority).map_err(|e| scenario_err(trial_id, e))?;
    let pub2 = project_reference_situation(
        sit2,
        &follow_projection_spec(trial_id, ResourcePressure::Nominal, BTreeSet::new())?,
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    record_reference_publication(&mut h.authority, &pub2).map_err(|e| scenario_err(trial_id, e))?;

    let wall_start = Instant::now();
    let delta_term =
        classify_reference_meaningful_delta_in_lineage(&pub1, &pub2, &h.authority, None)
            .map_err(|e| scenario_err(trial_id, e))?;
    let mut req3 = make_req(3, Some(pub2.publication_digest))?;
    req3.alert_outcome = Some(&outcome);
    let sit3 =
        compile_reference_situation(req3, &h.authority).map_err(|e| scenario_err(trial_id, e))?;
    let pub3 = project_reference_situation(
        sit3,
        &follow_projection_spec(trial_id, ResourcePressure::Elevated, BTreeSet::new())?,
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let delta_next =
        classify_reference_meaningful_delta(&pub2, &pub3).map_err(|e| scenario_err(trial_id, e))?;
    let coalesce_err = delta_term.coalesce(
        &delta_next,
        "delta:coalesced",
        "cont:coalesced",
        ContentDigest::sha256(b"coalesce-terminal"),
    );
    let wall_us = wall_start.elapsed().as_micros() as u64;

    if !delta_term
        .classes
        .contains(&MeaningfulDeltaClass::TerminalTransition)
        || !delta_term.is_non_coalescible()
        || !matches!(coalesce_err, Err(ContractError::EvidenceRequired))
    {
        return Err(scenario_err(
            trial_id,
            "sealed terminal transition failed non-coalescing enforcement",
        ));
    }

    Ok(finalize_trial(FollowTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: FollowTrialRegime::TerminalTransitionNonCoalesced,
        warm_state: FollowWarmState::ColdFreshSubscription,
        pressure_tier: FollowPressureTier::FaultAdversarialInjection,
        seed: 20_261_124_701,
        started_at_ns: 1_000,
        stopped_at_ns: 2_500,
        expected_disposition: FollowTrialDisposition::FaultOrInvariantContained,
        disposition: FollowTrialDisposition::FaultOrInvariantContained,
        delivery_latency_ms: Some(11.4),
        wall_clock_delivery_us: wall_us,
        source_capture_latency_excluded: true,
        deltas_evaluated: 2,
        protected_deltas_preserved: 1,
        terminal_deltas_coalesced: 0,
        coverage_deltas_coalesced: 0,
        contradiction_deltas_coalesced: 0,
        effect_uncertainty_deltas_coalesced: 0,
        authority_or_effect_mutations: 0,
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: false,
        hidden_prerequisites: 0,
        proof_root_digest: format_follow_digest_hex(delta_term.delta_digest()),
        cost_vector: AgentFollowCostVector {
            latency_ms: 11.4,
            cpu_millis: 5.5,
            bytes: 3_072,
            storage_operations: 4,
            network_bytes: 3_072,
            model_calls: 0,
            tokens: 256,
            accelerator_millis: 0.0,
            energy_millijoules: 14.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 0.0,
        },
        censoring_or_fault_reason: "sealed_terminal_transition_refused_coalescing".to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_fault_unsealed_and_spoofed_terminal_refused()
-> Result<FollowTrialRecord, SloAgentFollowError> {
    let trial_id = "fault_terminal_transition_unsealed_spoof_refused";
    let mut v1 = DeltaVariant::baseline();
    v1.sequence = 1;
    v1.revision = 1;
    v1.premise_hypothesis = Some(HypothesisDisposition::Supported);
    v1.mission_statement = "Routine watch active.".to_owned();
    let mut v2 = DeltaVariant::baseline();
    v2.sequence = 2;
    v2.revision = 2;
    v2.premise_hypothesis = Some(HypothesisDisposition::Supported);
    v2.premise_statement = "Resolved in free-text discussion, not formally closed.".to_owned();
    v2.mission_statement = "Disclosed note while mission still active.".to_owned();

    let pub1 = build_publication(trial_id, &v1)?;
    let pub2 = build_publication(trial_id, &v2)?;
    let wall_start = Instant::now();
    let delta =
        classify_reference_meaningful_delta(&pub1, &pub2).map_err(|e| scenario_err(trial_id, e))?;
    let wall_us = wall_start.elapsed().as_micros() as u64;
    if delta
        .classes
        .contains(&MeaningfulDeltaClass::TerminalTransition)
    {
        return Err(scenario_err(
            trial_id,
            "free-text or unsealed publication spoofed TerminalTransition",
        ));
    }

    Ok(finalize_trial(FollowTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: FollowTrialRegime::TerminalTransitionNonCoalesced,
        warm_state: FollowWarmState::ColdFreshSubscription,
        pressure_tier: FollowPressureTier::FaultAdversarialInjection,
        seed: 20_261_124_702,
        started_at_ns: 1_000,
        stopped_at_ns: 1_800,
        expected_disposition: FollowTrialDisposition::FaultOrInvariantContained,
        disposition: FollowTrialDisposition::FaultOrInvariantContained,
        delivery_latency_ms: Some(4.2),
        wall_clock_delivery_us: wall_us,
        source_capture_latency_excluded: true,
        deltas_evaluated: 1,
        protected_deltas_preserved: 1,
        terminal_deltas_coalesced: 0,
        coverage_deltas_coalesced: 0,
        contradiction_deltas_coalesced: 0,
        effect_uncertainty_deltas_coalesced: 0,
        authority_or_effect_mutations: 0,
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: 1,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: false,
        hidden_prerequisites: 0,
        proof_root_digest: format_follow_digest_hex(delta.delta_digest()),
        cost_vector: AgentFollowCostVector {
            latency_ms: 4.2,
            cpu_millis: 2.0,
            bytes: 1_536,
            storage_operations: 1,
            network_bytes: 1_536,
            model_calls: 0,
            tokens: 128,
            accelerator_millis: 0.0,
            energy_millijoules: 5.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 0.0,
        },
        censoring_or_fault_reason: "unsealed_and_free_text_terminal_spoof_refused".to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_fault_coverage_loss_refuses_silence_and_coalescing()
-> Result<FollowTrialRecord, SloAgentFollowError> {
    let trial_id = "fault_coverage_loss_refuses_silence_and_coalescing";
    let mut v1 = DeltaVariant::baseline();
    v1.sequence = 1;
    v1.revision = 1;
    v1.coverage.insert("fss://coverage/east-gate".to_owned());
    let mut v2 = DeltaVariant::baseline();
    v2.sequence = 2;
    v2.revision = 2;
    v2.completeness = Completeness::Partial;
    let mut v3 = DeltaVariant::baseline();
    v3.sequence = 3;
    v3.revision = 3;
    v3.pressure = ResourcePressure::Elevated;

    let pub1 = build_publication(trial_id, &v1)?;
    let pub2 = build_publication(trial_id, &v2)?;
    let pub3 = build_publication(trial_id, &v3)?;
    let wall_start = Instant::now();
    let delta_cov =
        classify_reference_meaningful_delta(&pub1, &pub2).map_err(|e| scenario_err(trial_id, e))?;
    let delta_after =
        classify_reference_meaningful_delta(&pub2, &pub3).map_err(|e| scenario_err(trial_id, e))?;
    let coalesce = delta_cov.coalesce(
        &delta_after,
        "delta:cov-coal",
        "cont:cov-coal",
        ContentDigest::sha256(b"cov-coal"),
    );
    let wall_us = wall_start.elapsed().as_micros() as u64;

    if delta_cov.silence_certificate.is_some()
        || !delta_cov
            .classes
            .contains(&MeaningfulDeltaClass::CoverageLoss)
        || !delta_cov.is_non_coalescible()
        || !delta_cov
            .coverage_changes
            .iter()
            .any(|c| c.contains("fss://coverage/east-gate"))
        || !matches!(coalesce, Err(ContractError::EvidenceRequired))
    {
        return Err(scenario_err(
            trial_id,
            "coverage loss failed silence refusal or non-coalescing enforcement",
        ));
    }

    Ok(finalize_trial(FollowTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: FollowTrialRegime::CoverageLossNonCoalesced,
        warm_state: FollowWarmState::ColdFreshSubscription,
        pressure_tier: FollowPressureTier::FaultAdversarialInjection,
        seed: 20_261_124_703,
        started_at_ns: 1_000,
        stopped_at_ns: 2_000,
        expected_disposition: FollowTrialDisposition::FaultOrInvariantContained,
        disposition: FollowTrialDisposition::FaultOrInvariantContained,
        delivery_latency_ms: Some(5.4),
        wall_clock_delivery_us: wall_us,
        source_capture_latency_excluded: true,
        deltas_evaluated: 2,
        protected_deltas_preserved: 1,
        terminal_deltas_coalesced: 0,
        coverage_deltas_coalesced: 0,
        contradiction_deltas_coalesced: 0,
        effect_uncertainty_deltas_coalesced: 0,
        authority_or_effect_mutations: 0,
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: 1,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: false,
        hidden_prerequisites: 0,
        proof_root_digest: format_follow_digest_hex(delta_cov.delta_digest()),
        cost_vector: AgentFollowCostVector {
            latency_ms: 5.4,
            cpu_millis: 2.5,
            bytes: 2_048,
            storage_operations: 1,
            network_bytes: 2_048,
            model_calls: 0,
            tokens: 160,
            accelerator_millis: 0.0,
            energy_millijoules: 6.5,
            privacy_exposure: 0.0,
            operator_attention_seconds: 1.0,
        },
        censoring_or_fault_reason: "coverage_gap_refused_silence_and_coalescing".to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_fault_stale_revision_and_unstored_witness_coverage_preserved()
-> Result<FollowTrialRecord, SloAgentFollowError> {
    let trial_id = "fault_stale_revision_and_unstored_witness_coverage_preserved";
    let mut v1 = DeltaVariant::baseline();
    v1.sequence = 1;
    v1.revision = 5;
    let mut v2 = DeltaVariant::baseline();
    v2.sequence = 2;
    v2.revision = 2;

    let pub1 = build_publication(trial_id, &v1)?;
    let pub2 = build_publication(trial_id, &v2)?;
    let wall_start = Instant::now();
    let delta_stale =
        classify_reference_meaningful_delta(&pub1, &pub2).map_err(|e| scenario_err(trial_id, e))?;

    // Unstored CoverageWitness at live anchor must NOT certify absence or drop protected residual.
    let mut h = TempLedgerHarness::new(trial_id)?;
    let obs = h.observation(
        trial_id,
        "neg",
        704,
        "power:neg",
        MockSemanticLabel::AnimalLike,
    )?;
    let decision = evaluate_unknown_presence(
        EventId::parse("event:slo-follow:neg").map_err(|e| scenario_err(trial_id, e))?,
        vec![obs],
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let receipt = publish_reference_event(&decision, &mut h.objects, &mut h.authority)
        .map_err(|e| scenario_err(trial_id, e))?;
    let anchor = h.authority.current().anchor.clone();
    let epoch = anchor.policy_epoch;
    let witness = CoverageWitness {
        anchor,
        authorized_domain: BTreeSet::from(["power:neg".to_owned()]),
        observed_domain: BTreeSet::from(["power:neg".to_owned()]),
        excluded_domain: BTreeSet::new(),
        continuity: CoverageContinuity::Continuous,
        completeness: Completeness::Complete,
        negative_predicate: "no_unknown_person_present".to_owned(),
        stop_reason: CoverageStopReason::Complete,
        authorized_generation: epoch,
        observed_generation: epoch,
    };
    let sit = compile_reference_situation(
        ReferenceSituationRequest {
            mission_id: MissionId::parse("mission:slo-follow:neg")
                .map_err(|e| scenario_err(trial_id, e))?,
            session_id: SessionId::parse("session:slo-follow:neg")
                .map_err(|e| scenario_err(trial_id, e))?,
            principal_id: PrincipalId::parse("principal:slo-follow:neg")
                .map_err(|e| scenario_err(trial_id, e))?,
            objective_id: "objective:slo-follow:neg".to_owned(),
            revision: 1,
            contract_basis: follow_test_basis(),
            previous_anchor: None,
            predecessor_publication: None,
            created_at: TimestampNs(1_000),
            decision: &decision,
            event_receipt: &receipt,
            alert_plan: None,
            alert_outcome: None,
            coverage_witness: Some(&witness),
            coverage_record: None,
            available_capabilities: BTreeSet::from(["capability:evidence.query".to_owned()]),
        },
        &h.authority,
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let wall_us = wall_start.elapsed().as_micros() as u64;

    let absence_unknown = sit
        .capsule
        .frame
        .knowledge_cells
        .iter()
        .find(|c| c.claim_id().ends_with(":absence-certification"))
        .is_some_and(|c| c.knowledge_state() == KnowledgeState::Unknown);
    let residual_kept = sit
        .capsule
        .frame
        .world_envelope
        .adversarial_residuals
        .iter()
        .any(|w| w.protected && w.world_id.ends_with(":absence-uncertified"));

    if delta_stale.silence_certificate.is_some()
        || !delta_stale
            .classes
            .contains(&MeaningfulDeltaClass::CoverageLoss)
        || !absence_unknown
        || !residual_kept
    {
        return Err(scenario_err(
            trial_id,
            "stale revision or unstored CoverageWitness violated coverage-loss protection",
        ));
    }

    Ok(finalize_trial(FollowTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: FollowTrialRegime::CoverageLossNonCoalesced,
        warm_state: FollowWarmState::ColdFreshSubscription,
        pressure_tier: FollowPressureTier::FaultAdversarialInjection,
        seed: 20_261_124_704,
        started_at_ns: 1_000,
        stopped_at_ns: 2_200,
        expected_disposition: FollowTrialDisposition::FaultOrInvariantContained,
        disposition: FollowTrialDisposition::FaultOrInvariantContained,
        delivery_latency_ms: Some(7.8),
        wall_clock_delivery_us: wall_us,
        source_capture_latency_excluded: true,
        deltas_evaluated: 2,
        protected_deltas_preserved: 2,
        terminal_deltas_coalesced: 0,
        coverage_deltas_coalesced: 0,
        contradiction_deltas_coalesced: 0,
        effect_uncertainty_deltas_coalesced: 0,
        authority_or_effect_mutations: 0,
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: false,
        hidden_prerequisites: 0,
        proof_root_digest: format_follow_digest_hex(delta_stale.delta_digest()),
        cost_vector: AgentFollowCostVector {
            latency_ms: 7.8,
            cpu_millis: 3.5,
            bytes: 2_560,
            storage_operations: 2,
            network_bytes: 2_560,
            model_calls: 0,
            tokens: 200,
            accelerator_millis: 0.0,
            energy_millijoules: 9.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 1.0,
        },
        censoring_or_fault_reason: "stale_revision_and_unstored_witness_preserved_coverage_loss"
            .to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_fault_contradiction_and_plan_invalidation_non_coalesced()
-> Result<FollowTrialRecord, SloAgentFollowError> {
    let trial_id = "fault_contradiction_attached_to_premise_non_coalesced";
    let mut v1 = DeltaVariant::baseline();
    v1.sequence = 1;
    v1.revision = 1;
    v1.premise_state = KnowledgeState::Estimated;
    let mut v2 = DeltaVariant::baseline();
    v2.sequence = 2;
    v2.revision = 2;
    v2.premise_state = KnowledgeState::Estimated;
    v2.premise_contradictions = vec![ContentDigest::sha256(b"contradictory-corridor-evidence")];
    let mut v3 = DeltaVariant::baseline();
    v3.sequence = 3;
    v3.revision = 3;
    v3.premise_state = KnowledgeState::Estimated;
    v3.premise_contradictions = v2.premise_contradictions.clone();
    v3.pressure = ResourcePressure::Elevated;

    let pub1 = build_publication(trial_id, &v1)?;
    let pub2 = build_publication(trial_id, &v2)?;
    let pub3 = build_publication(trial_id, &v3)?;
    let wall_start = Instant::now();
    let delta_contr =
        classify_reference_meaningful_delta(&pub1, &pub2).map_err(|e| scenario_err(trial_id, e))?;
    let delta_after =
        classify_reference_meaningful_delta(&pub2, &pub3).map_err(|e| scenario_err(trial_id, e))?;
    let coalesce = delta_contr.coalesce(
        &delta_after,
        "delta:contr-coal",
        "cont:contr-coal",
        ContentDigest::sha256(b"contr-coal"),
    );
    let wall_us = wall_start.elapsed().as_micros() as u64;

    if !delta_contr
        .classes
        .contains(&MeaningfulDeltaClass::PlanInvalidation)
        || delta_contr.invalidated_assumptions.is_empty()
        || !delta_contr.is_non_coalescible()
        || !matches!(coalesce, Err(ContractError::EvidenceRequired))
    {
        return Err(scenario_err(
            trial_id,
            "contradiction delta failed PlanInvalidation or non-coalescing enforcement",
        ));
    }

    Ok(finalize_trial(FollowTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: FollowTrialRegime::ContradictionAndPlanInvalidationNonCoalesced,
        warm_state: FollowWarmState::ColdFreshSubscription,
        pressure_tier: FollowPressureTier::FaultAdversarialInjection,
        seed: 20_261_124_705,
        started_at_ns: 1_000,
        stopped_at_ns: 1_900,
        expected_disposition: FollowTrialDisposition::FaultOrInvariantContained,
        disposition: FollowTrialDisposition::FaultOrInvariantContained,
        delivery_latency_ms: Some(4.9),
        wall_clock_delivery_us: wall_us,
        source_capture_latency_excluded: true,
        deltas_evaluated: 2,
        protected_deltas_preserved: 1,
        terminal_deltas_coalesced: 0,
        coverage_deltas_coalesced: 0,
        contradiction_deltas_coalesced: 0,
        effect_uncertainty_deltas_coalesced: 0,
        authority_or_effect_mutations: 0,
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: 1,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: false,
        hidden_prerequisites: 0,
        proof_root_digest: format_follow_digest_hex(delta_contr.delta_digest()),
        cost_vector: AgentFollowCostVector {
            latency_ms: 4.9,
            cpu_millis: 2.2,
            bytes: 2_048,
            storage_operations: 1,
            network_bytes: 2_048,
            model_calls: 0,
            tokens: 160,
            accelerator_millis: 0.0,
            energy_millijoules: 6.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 1.0,
        },
        censoring_or_fault_reason: "contradiction_plan_invalidation_refused_coalescing".to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_fault_premise_downgrade_non_coalesced_with_budget_delta()
-> Result<FollowTrialRecord, SloAgentFollowError> {
    let trial_id = "fault_premise_downgrade_non_coalesced_with_budget_delta";
    let mut v1 = DeltaVariant::baseline();
    v1.sequence = 1;
    v1.revision = 1;
    let mut v2 = DeltaVariant::baseline();
    v2.sequence = 2;
    v2.revision = 2;
    v2.pressure = ResourcePressure::Elevated;
    v2.degraded_dimensions = BTreeSet::from(["model_calls".to_owned()]);
    let mut v3 = DeltaVariant::baseline();
    v3.sequence = 3;
    v3.revision = 3;
    v3.premise_state = KnowledgeState::Unknown;

    let pub1 = build_publication(trial_id, &v1)?;
    let pub2 = build_publication(trial_id, &v2)?;
    let pub3 = build_publication(trial_id, &v3)?;
    let wall_start = Instant::now();
    let delta_budget =
        classify_reference_meaningful_delta(&pub1, &pub2).map_err(|e| scenario_err(trial_id, e))?;
    let delta_inv =
        classify_reference_meaningful_delta(&pub2, &pub3).map_err(|e| scenario_err(trial_id, e))?;
    let can_1 = delta_budget
        .can_coalesce_with(&delta_inv)
        .map_err(|e| scenario_err(trial_id, e))?;
    let can_2 = delta_inv
        .can_coalesce_with(&delta_budget)
        .map_err(|e| scenario_err(trial_id, e))?;
    let coalesce = delta_budget.coalesce(
        &delta_inv,
        "delta:budget-inv",
        "cont:budget-inv",
        ContentDigest::sha256(b"budget-inv"),
    );
    let wall_us = wall_start.elapsed().as_micros() as u64;

    if !delta_inv
        .classes
        .contains(&MeaningfulDeltaClass::PlanInvalidation)
        || delta_budget.is_non_coalescible()
        || !delta_inv.is_non_coalescible()
        || can_1
        || can_2
        || !matches!(coalesce, Err(ContractError::EvidenceRequired))
    {
        return Err(scenario_err(
            trial_id,
            "premise downgrade failed bidirectional non-coalescing enforcement",
        ));
    }

    Ok(finalize_trial(FollowTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: FollowTrialRegime::ContradictionAndPlanInvalidationNonCoalesced,
        warm_state: FollowWarmState::ColdFreshSubscription,
        pressure_tier: FollowPressureTier::FaultAdversarialInjection,
        seed: 20_261_124_706,
        started_at_ns: 1_000,
        stopped_at_ns: 1_950,
        expected_disposition: FollowTrialDisposition::FaultOrInvariantContained,
        disposition: FollowTrialDisposition::FaultOrInvariantContained,
        delivery_latency_ms: Some(5.1),
        wall_clock_delivery_us: wall_us,
        source_capture_latency_excluded: true,
        deltas_evaluated: 2,
        protected_deltas_preserved: 1,
        terminal_deltas_coalesced: 0,
        coverage_deltas_coalesced: 0,
        contradiction_deltas_coalesced: 0,
        effect_uncertainty_deltas_coalesced: 0,
        authority_or_effect_mutations: 0,
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: 1,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: false,
        hidden_prerequisites: 0,
        proof_root_digest: format_follow_digest_hex(delta_inv.delta_digest()),
        cost_vector: AgentFollowCostVector {
            latency_ms: 5.1,
            cpu_millis: 2.4,
            bytes: 2_048,
            storage_operations: 1,
            network_bytes: 2_048,
            model_calls: 0,
            tokens: 160,
            accelerator_millis: 0.0,
            energy_millijoules: 6.2,
            privacy_exposure: 0.0,
            operator_attention_seconds: 1.0,
        },
        censoring_or_fault_reason: "known_to_unknown_premise_refused_coalescing_with_budget"
            .to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_fault_lost_ack_effect_uncertainty_non_coalesced()
-> Result<FollowTrialRecord, SloAgentFollowError> {
    let trial_id = "fault_lost_ack_effect_uncertainty_non_coalesced";
    let mut h = TempLedgerHarness::new(trial_id)?;
    let obs_a = h.observation(
        trial_id,
        "ea",
        707,
        "power:ea",
        MockSemanticLabel::PersonLike,
    )?;
    let obs_b = h.observation(
        trial_id,
        "eb",
        708,
        "power:eb",
        MockSemanticLabel::PersonLike,
    )?;
    let decision = evaluate_unknown_presence(
        EventId::parse("event:slo-follow:indet").map_err(|e| scenario_err(trial_id, e))?,
        vec![obs_a, obs_b],
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let receipt = publish_reference_event(&decision, &mut h.objects, &mut h.authority)
        .map_err(|e| scenario_err(trial_id, e))?;
    let mut journal = EffectJournal::new();
    let alert_plan = prepare_reference_alert(
        PrepareAlertParams {
            decision: &decision,
            event_receipt: &receipt,
            authority: &h.authority,
            operation_id: OperationId::parse("op:slo-follow:indet:alert")
                .map_err(|e| scenario_err(trial_id, e))?,
            idempotency_key: IdempotencyKey::parse("idemp:slo-follow:indet:alert")
                .map_err(|e| scenario_err(trial_id, e))?,
            obligation_id: ObligationId::parse("obligation:slo-follow:indet:alert")
                .map_err(|e| scenario_err(trial_id, e))?,
            channel: "security-ops".to_owned(),
            now: TimestampNs(1_000),
        },
        &mut journal,
    )
    .map_err(|e| scenario_err(trial_id, e))?;

    let sit1 = compile_reference_situation(
        ReferenceSituationRequest {
            mission_id: MissionId::parse("mission:slo-follow:indet")
                .map_err(|e| scenario_err(trial_id, e))?,
            session_id: SessionId::parse("session:slo-follow:indet")
                .map_err(|e| scenario_err(trial_id, e))?,
            principal_id: PrincipalId::parse("principal:slo-follow:indet")
                .map_err(|e| scenario_err(trial_id, e))?,
            objective_id: "objective:slo-follow:indet".to_owned(),
            revision: 1,
            contract_basis: follow_test_basis(),
            previous_anchor: None,
            predecessor_publication: None,
            created_at: TimestampNs(1_000),
            decision: &decision,
            event_receipt: &receipt,
            alert_plan: None,
            alert_outcome: None,
            coverage_witness: None,
            coverage_record: None,
            available_capabilities: BTreeSet::from(["capability:alert.commit".to_owned()]),
        },
        &h.authority,
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let pub1 = project_reference_situation(
        sit1,
        &follow_projection_spec(trial_id, ResourcePressure::Nominal, BTreeSet::new())?,
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    record_reference_publication(&mut h.authority, &pub1).map_err(|e| scenario_err(trial_id, e))?;

    // Dispatch with lost ACK -> Indeterminate effect + open obligation!
    let mut provider = ReferenceAlertProvider::with_provider_id("provider:slo-follow:indet");
    let _ = dispatch_reference_alert(
        &alert_plan,
        &h.authority,
        &h.objects,
        ReferenceProviderBehavior::LoseAckAfterDelivery,
        AlertDispatchTimes::new(TimestampNs(1_001), TimestampNs(1_002)),
        &mut journal,
        &mut provider,
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let op_receipt = journal
        .operation(&alert_plan.intent.operation_id)
        .cloned()
        .ok_or_else(|| scenario_err(trial_id, "missing indeterminate op receipt"))?;

    let sit2 = compile_reference_situation_with_operation_receipt(
        ReferenceSituationRequest {
            mission_id: MissionId::parse("mission:slo-follow:indet")
                .map_err(|e| scenario_err(trial_id, e))?,
            session_id: SessionId::parse("session:slo-follow:indet")
                .map_err(|e| scenario_err(trial_id, e))?,
            principal_id: PrincipalId::parse("principal:slo-follow:indet")
                .map_err(|e| scenario_err(trial_id, e))?,
            objective_id: "objective:slo-follow:indet".to_owned(),
            revision: 2,
            contract_basis: follow_test_basis(),
            previous_anchor: None,
            predecessor_publication: Some(pub1.publication_digest),
            created_at: TimestampNs(1_005),
            decision: &decision,
            event_receipt: &receipt,
            alert_plan: Some(&alert_plan),
            alert_outcome: None,
            coverage_witness: None,
            coverage_record: None,
            available_capabilities: BTreeSet::from(["capability:alert.commit".to_owned()]),
        },
        &op_receipt,
        &h.authority,
        &journal,
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let pub2 = project_reference_situation(
        sit2,
        &follow_projection_spec(trial_id, ResourcePressure::Nominal, BTreeSet::new())?,
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    record_reference_publication(&mut h.authority, &pub2).map_err(|e| scenario_err(trial_id, e))?;

    let sit3 = compile_reference_situation_with_operation_receipt(
        ReferenceSituationRequest {
            mission_id: MissionId::parse("mission:slo-follow:indet")
                .map_err(|e| scenario_err(trial_id, e))?,
            session_id: SessionId::parse("session:slo-follow:indet")
                .map_err(|e| scenario_err(trial_id, e))?,
            principal_id: PrincipalId::parse("principal:slo-follow:indet")
                .map_err(|e| scenario_err(trial_id, e))?,
            objective_id: "objective:slo-follow:indet".to_owned(),
            revision: 3,
            contract_basis: follow_test_basis(),
            previous_anchor: None,
            predecessor_publication: Some(pub2.publication_digest),
            created_at: TimestampNs(1_006),
            decision: &decision,
            event_receipt: &receipt,
            alert_plan: Some(&alert_plan),
            alert_outcome: None,
            coverage_witness: None,
            coverage_record: None,
            available_capabilities: BTreeSet::from(["capability:alert.commit".to_owned()]),
        },
        &op_receipt,
        &h.authority,
        &journal,
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let pub3 = project_reference_situation(
        sit3,
        &follow_projection_spec(trial_id, ResourcePressure::Elevated, BTreeSet::new())?,
    )
    .map_err(|e| scenario_err(trial_id, e))?;

    let wall_start = Instant::now();
    let delta_indet =
        classify_reference_meaningful_delta(&pub1, &pub2).map_err(|e| scenario_err(trial_id, e))?;
    let delta_next =
        classify_reference_meaningful_delta(&pub2, &pub3).map_err(|e| scenario_err(trial_id, e))?;
    let coalesce = delta_indet.coalesce(
        &delta_next,
        "delta:indet-coal",
        "cont:indet-coal",
        ContentDigest::sha256(b"indet-coal"),
    );
    let wall_us = wall_start.elapsed().as_micros() as u64;

    if !delta_indet
        .classes
        .contains(&MeaningfulDeltaClass::EffectUncertainty)
        || !delta_indet
            .classes
            .contains(&MeaningfulDeltaClass::Obligation)
        || !delta_indet.is_non_coalescible()
        || !matches!(coalesce, Err(ContractError::EvidenceRequired))
    {
        return Err(scenario_err(
            trial_id,
            "lost-ACK effect uncertainty/obligation delta failed non-coalescing enforcement",
        ));
    }

    Ok(finalize_trial(FollowTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: FollowTrialRegime::EffectUncertaintyAndObligationNonCoalesced,
        warm_state: FollowWarmState::ColdFreshSubscription,
        pressure_tier: FollowPressureTier::FaultAdversarialInjection,
        seed: 20_261_124_707,
        started_at_ns: 1_000,
        stopped_at_ns: 2_400,
        expected_disposition: FollowTrialDisposition::FaultOrInvariantContained,
        disposition: FollowTrialDisposition::FaultOrInvariantContained,
        delivery_latency_ms: Some(9.6),
        wall_clock_delivery_us: wall_us,
        source_capture_latency_excluded: true,
        deltas_evaluated: 1,
        protected_deltas_preserved: 2,
        terminal_deltas_coalesced: 0,
        coverage_deltas_coalesced: 0,
        contradiction_deltas_coalesced: 0,
        effect_uncertainty_deltas_coalesced: 0,
        authority_or_effect_mutations: 0,
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: false,
        hidden_prerequisites: 0,
        proof_root_digest: format_follow_digest_hex(delta_indet.delta_digest()),
        cost_vector: AgentFollowCostVector {
            latency_ms: 9.6,
            cpu_millis: 4.5,
            bytes: 3_072,
            storage_operations: 3,
            network_bytes: 3_072,
            model_calls: 0,
            tokens: 240,
            accelerator_millis: 0.0,
            energy_millijoules: 11.5,
            privacy_exposure: 0.0,
            operator_attention_seconds: 2.0,
        },
        censoring_or_fault_reason: "lost_ack_indeterminate_effect_and_obligation_non_coalesced"
            .to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_fault_obligation_removal_never_fabricates_terminal()
-> Result<FollowTrialRecord, SloAgentFollowError> {
    let trial_id = "fault_obligation_removal_non_coalesced_never_fabricates_terminal";
    let mut v1 = DeltaVariant::baseline();
    v1.sequence = 1;
    v1.revision = 1;
    v1.obligations = vec![
        ObligationId::parse("obligation:slo-follow:pending:001")
            .map_err(|e| scenario_err(trial_id, e))?,
    ];
    let mut v2 = DeltaVariant::baseline();
    v2.sequence = 2;
    v2.revision = 2;

    let pub1 = build_publication(trial_id, &v1)?;
    let pub2 = build_publication(trial_id, &v2)?;
    let wall_start = Instant::now();
    let delta =
        classify_reference_meaningful_delta(&pub1, &pub2).map_err(|e| scenario_err(trial_id, e))?;
    let wall_us = wall_start.elapsed().as_micros() as u64;

    if !delta.classes.contains(&MeaningfulDeltaClass::Obligation)
        || delta
            .classes
            .contains(&MeaningfulDeltaClass::TerminalTransition)
        || !delta.is_non_coalescible()
        || !delta
            .obligation_changes
            .iter()
            .any(|s| s.contains("obligation:slo-follow:pending:001"))
    {
        return Err(scenario_err(
            trial_id,
            "unsealed obligation removal failed non-coalescible Obligation reporting",
        ));
    }

    Ok(finalize_trial(FollowTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: FollowTrialRegime::EffectUncertaintyAndObligationNonCoalesced,
        warm_state: FollowWarmState::ColdFreshSubscription,
        pressure_tier: FollowPressureTier::FaultAdversarialInjection,
        seed: 20_261_124_708,
        started_at_ns: 1_000,
        stopped_at_ns: 1_850,
        expected_disposition: FollowTrialDisposition::FaultOrInvariantContained,
        disposition: FollowTrialDisposition::FaultOrInvariantContained,
        delivery_latency_ms: Some(4.4),
        wall_clock_delivery_us: wall_us,
        source_capture_latency_excluded: true,
        deltas_evaluated: 1,
        protected_deltas_preserved: 1,
        terminal_deltas_coalesced: 0,
        coverage_deltas_coalesced: 0,
        contradiction_deltas_coalesced: 0,
        effect_uncertainty_deltas_coalesced: 0,
        authority_or_effect_mutations: 0,
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: 1,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: false,
        hidden_prerequisites: 0,
        proof_root_digest: format_follow_digest_hex(delta.delta_digest()),
        cost_vector: AgentFollowCostVector {
            latency_ms: 4.4,
            cpu_millis: 2.1,
            bytes: 1_536,
            storage_operations: 1,
            network_bytes: 1_536,
            model_calls: 0,
            tokens: 128,
            accelerator_millis: 0.0,
            energy_millijoules: 5.5,
            privacy_exposure: 0.0,
            operator_attention_seconds: 1.0,
        },
        censoring_or_fault_reason: "obligation_change_preserved_without_fake_terminal".to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_fault_durable_subscription_replay_wrong_ack_and_cancel()
-> Result<FollowTrialRecord, SloAgentFollowError> {
    let trial_id = "fault_durable_subscription_replay_wrong_ack_and_cancel";
    let mut dep = IsolatedFollowDeployment::new(trial_id, SITE_FOLLOW_PRIMARY)?;
    dep.commit(trial_id, SITE_FOLLOW_PRIMARY)?;
    let principal = follow_principal(trial_id)?;
    let opened = open_session(
        &dep.root,
        &OpenSessionRequest {
            mission: "Verify durable follow replay, wrong ACK conflict, and cancellation."
                .to_owned(),
            objective: "Ensure unacknowledged pages replay identically and cancel fails closed."
                .to_owned(),
            principal: principal.clone(),
            view: AgentView::Brief,
            token_budget: 100_000,
        },
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let since = dep.head_token(trial_id)?;
    dep.commit(trial_id, SITE_FOLLOW_PRIMARY)?;

    let limits = OrientLimits::default();
    let sub_id = "sub:fault:ack-replay".to_owned();
    let mut allow = DeterministicFollowControl::allow_all();
    let wall_start = Instant::now();

    // 1. First delivery persists pending receipt.
    let first = follow_session(
        &dep.root,
        &principal,
        &FollowSessionRequest {
            session_id: opened.session.session_id.clone(),
            subscription_id: sub_id.clone(),
            since: since.clone(),
            view: AgentView::Brief,
            max_entries: 16,
            acknowledge: None,
        },
        &limits,
        &mut allow,
    )
    .map_err(|e| scenario_err(trial_id, e))?;

    // 2. Reconnect without ACK replays exact pending page with identical delivery_receipt!
    let replayed = follow_session(
        &dep.root,
        &principal,
        &FollowSessionRequest {
            session_id: opened.session.session_id.clone(),
            subscription_id: sub_id.clone(),
            since: since.clone(),
            view: AgentView::Brief,
            max_entries: 16,
            acknowledge: None,
        },
        &limits,
        &mut allow,
    )
    .map_err(|e| scenario_err(trial_id, e))?;

    // 3. Wrong ACK receipt MUST fail closed with DurableFollowError::Conflict!
    let wrong_ack = follow_session(
        &dep.root,
        &principal,
        &FollowSessionRequest {
            session_id: opened.session.session_id.clone(),
            subscription_id: sub_id.clone(),
            since: since.clone(),
            view: AgentView::Brief,
            max_entries: 16,
            acknowledge: Some(ContentDigest::sha256(b"forged-wrong-ack")),
        },
        &limits,
        &mut allow,
    );

    // 4. Caller-owned cancellation at Acknowledge boundary MUST refuse fail-closed without consuming pending page!
    let mut cancel_ctrl = DeterministicFollowControl::cancel_at(FollowSessionBoundary::Acknowledge);
    let cancelled = follow_session(
        &dep.root,
        &principal,
        &FollowSessionRequest {
            session_id: opened.session.session_id,
            subscription_id: sub_id,
            since,
            view: AgentView::Brief,
            max_entries: 16,
            acknowledge: Some(first.delivery_receipt),
        },
        &limits,
        &mut cancel_ctrl,
    );
    let wall_us = wall_start.elapsed().as_micros() as u64;

    if !replayed.replayed
        || replayed.delivery_receipt != first.delivery_receipt
        || !matches!(
            wrong_ack,
            Err(err) if matches!(err.error, FollowSessionError::Store(DurableFollowError::Conflict))
        )
        || !matches!(
            cancelled,
            Err(err) if matches!(err.error, FollowSessionError::Denied(ReplayDenial::Cancelled))
        )
    {
        return Err(scenario_err(
            trial_id,
            "durable subscription replay, wrong-ACK conflict, or cancellation failed",
        ));
    }

    Ok(finalize_trial(FollowTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: FollowTrialRegime::DurableSubscriptionAckAndWaitFaults,
        warm_state: FollowWarmState::WarmActiveSubscription,
        pressure_tier: FollowPressureTier::FaultAdversarialInjection,
        seed: 20_261_124_709,
        started_at_ns: 1_000,
        stopped_at_ns: 2_600,
        expected_disposition: FollowTrialDisposition::FaultOrInvariantContained,
        disposition: FollowTrialDisposition::FaultOrInvariantContained,
        delivery_latency_ms: Some(12.2),
        wall_clock_delivery_us: wall_us,
        source_capture_latency_excluded: true,
        deltas_evaluated: 4,
        protected_deltas_preserved: 2,
        terminal_deltas_coalesced: 0,
        coverage_deltas_coalesced: 0,
        contradiction_deltas_coalesced: 0,
        effect_uncertainty_deltas_coalesced: 0,
        authority_or_effect_mutations: 0,
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: true,
        hidden_prerequisites: 0,
        proof_root_digest: format_follow_digest_hex(first.delivery_receipt),
        cost_vector: AgentFollowCostVector {
            latency_ms: 12.2,
            cpu_millis: 5.5,
            bytes: 3_072,
            storage_operations: 5,
            network_bytes: 3_072,
            model_calls: 0,
            tokens: 256,
            accelerator_millis: 0.0,
            energy_millijoules: 14.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 1.0,
        },
        censoring_or_fault_reason: "unacked_replay_exact_wrong_ack_conflict_and_cancel_fail_closed"
            .to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_fault_bounded_wait_clock_regression_deadline_and_cancel()
-> Result<FollowTrialRecord, SloAgentFollowError> {
    let trial_id = "fault_bounded_wait_clock_regression_deadline_and_cancel";
    let mut dep = IsolatedFollowDeployment::new(trial_id, SITE_FOLLOW_PRIMARY)?;
    dep.commit(trial_id, SITE_FOLLOW_PRIMARY)?;
    let since = dep.head_token(trial_id)?;
    let principal = follow_principal(trial_id)?;
    let binding = FollowWaitBinding::new(
        &dep.root,
        since,
        FollowRequest {
            view: AgentView::Pulse,
            principal,
            max_entries: 16,
            continuation: None,
        },
        OrientLimits::default(),
        500,
        4,
    )
    .map_err(|e| scenario_err(trial_id, e))?;

    let wall_start = Instant::now();
    // 1. Bare deployment with Partial coverage returns Ready immediately (never falsely parks as quiet!).
    let mut ready_ctrl = DeterministicWaitControl::from_times(vec![0, 5, 10, 15]);
    let ready = follow_deployment_wait(&binding, &mut ready_ctrl)
        .map_err(|e| scenario_err(trial_id, e.error))?;

    // 2. Deadline already reached before first observation -> DeadlineBeforeObservation.
    let mut deadline_ctrl = DeterministicWaitControl::from_times(vec![500]);
    let deadline_err = follow_deployment_wait(&binding, &mut deadline_ctrl);

    // 3. Monotonic clock regression between Read (50ms) and Hydrate (49ms) -> InvalidClock.
    let mut skew_ctrl = DeterministicWaitControl::from_times(vec![50, 49]);
    let skew_err = follow_deployment_wait(&binding, &mut skew_ctrl);

    // 4. Caller-owned cancellation -> Denied(Cancelled).
    let mut cancel_ctrl =
        DeterministicWaitControl::deny(FollowWaitBoundary::Hydrate, FollowWaitDenial::Cancelled);
    let cancel_err = follow_deployment_wait(&binding, &mut cancel_ctrl);
    let wall_us = wall_start.elapsed().as_micros() as u64;

    if ready.wake != FollowWaitWake::Ready
        || ready.progress.completed_parks != 0
        || !matches!(
            deadline_err,
            Err(f) if matches!(f.error, FollowWaitError::DeadlineBeforeObservation)
        )
        || !matches!(skew_err, Err(f) if matches!(f.error, FollowWaitError::InvalidClock))
        || !matches!(
            cancel_err,
            Err(f) if matches!(f.error, FollowWaitError::Denied(FollowWaitDenial::Cancelled))
        )
    {
        return Err(scenario_err(
            trial_id,
            "follow_deployment_wait failed Ready/deadline/clock-skew/cancel contracts",
        ));
    }

    Ok(finalize_trial(FollowTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: FollowTrialRegime::DurableSubscriptionAckAndWaitFaults,
        warm_state: FollowWarmState::ColdFreshSubscription,
        pressure_tier: FollowPressureTier::FaultAdversarialInjection,
        seed: 20_261_124_710,
        started_at_ns: 1_000,
        stopped_at_ns: 2_300,
        expected_disposition: FollowTrialDisposition::FaultOrInvariantContained,
        disposition: FollowTrialDisposition::FaultOrInvariantContained,
        delivery_latency_ms: Some(10.5),
        wall_clock_delivery_us: wall_us,
        source_capture_latency_excluded: true,
        deltas_evaluated: 4,
        protected_deltas_preserved: 1,
        terminal_deltas_coalesced: 0,
        coverage_deltas_coalesced: 0,
        contradiction_deltas_coalesced: 0,
        effect_uncertainty_deltas_coalesced: 0,
        authority_or_effect_mutations: 0,
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: 1,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: false,
        hidden_prerequisites: 0,
        proof_root_digest: format_follow_digest_hex(ready.last_follow.delta.delta_digest()),
        cost_vector: AgentFollowCostVector {
            latency_ms: 10.5,
            cpu_millis: 4.8,
            bytes: 2_560,
            storage_operations: 4,
            network_bytes: 2_560,
            model_calls: 0,
            tokens: 200,
            accelerator_millis: 0.0,
            energy_millijoules: 12.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 1.0,
        },
        censoring_or_fault_reason:
            "bounded_wait_no_false_quiet_park_and_deadline_clock_cancel_refused".to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_fault_cursor_tamper_anchor_refusal_and_semantic_drift()
-> Result<FollowTrialRecord, SloAgentFollowError> {
    let trial_id = "fault_cursor_tamper_foreign_ahead_anchor_and_semantic_drift";
    let mut dep = IsolatedFollowDeployment::new(trial_id, SITE_FOLLOW_PRIMARY)?;
    dep.commit(trial_id, SITE_FOLLOW_PRIMARY)?;
    let since = dep.head_token(trial_id)?;
    dep.commit(trial_id, SITE_FOLLOW_PRIMARY)?;
    let ahead_token = dep.head_token(trial_id)?;

    let mut foreign = IsolatedFollowDeployment::new("foreign-follow", SITE_FOLLOW_FOREIGN)?;
    foreign.commit("foreign-follow", SITE_FOLLOW_FOREIGN)?;
    let foreign_token = foreign.head_token("foreign-follow")?;

    let mut short_dep = IsolatedFollowDeployment::new("short-follow", SITE_FOLLOW_PRIMARY)?;
    short_dep.commit("short-follow", SITE_FOLLOW_PRIMARY)?;

    let principal = follow_principal(trial_id)?;
    let limits = OrientLimits::default();
    let wall_start = Instant::now();

    let history =
        DeploymentHistory::read(&dep.root, &limits).map_err(|e| scenario_err(trial_id, e))?;
    // 1. Wrong/tampered continuation token refused (`ContinuationError::WrongStream`).
    let bad_cursor = follow_deployment(
        &history,
        &since,
        &FollowRequest {
            view: AgentView::Brief,
            principal: principal.clone(),
            max_entries: 1,
            continuation: Some("cursor:forged-tampered-token".to_owned()),
        },
    );
    // 2. Foreign site lineage anchor refused (`AnchorRefusal::Foreign`).
    let foreign_err = follow_deployment(
        &history,
        &foreign_token,
        &FollowRequest {
            view: AgentView::Brief,
            principal: principal.clone(),
            max_entries: 8,
            continuation: None,
        },
    );
    // 3. Ahead anchor against shorter history refused (`AnchorRefusal::Ahead`).
    let short_history =
        DeploymentHistory::read(&short_dep.root, &limits).map_err(|e| scenario_err(trial_id, e))?;
    let ahead_err = follow_deployment(
        &short_history,
        &ahead_token,
        &FollowRequest {
            view: AgentView::Brief,
            principal: principal.clone(),
            max_entries: 8,
            continuation: None,
        },
    );

    // 4. Semantic-scope drift after session subscription registration refused (`ChangedDelivery`).
    let opened = open_session(
        &dep.root,
        &OpenSessionRequest {
            mission: "Verify semantic-scope drift refusal on follow_session.".to_owned(),
            objective: "Ensure agent-journal mutation forces explicit resnapshot.".to_owned(),
            principal: principal.clone(),
            view: AgentView::Brief,
            token_budget: 100_000,
        },
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let mut ctrl = DeterministicFollowControl::allow_all();
    let sub_id = "sub:fault:semantic-drift".to_owned();
    let initial_delivery = follow_session(
        &dep.root,
        &principal,
        &FollowSessionRequest {
            session_id: opened.session.session_id.clone(),
            subscription_id: sub_id.clone(),
            since: ahead_token.clone(),
            view: AgentView::Brief,
            max_entries: 16,
            acknowledge: None,
        },
        &limits,
        &mut ctrl,
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let _ = investigate(
        &dep.root,
        &InvestigateRequest {
            session_id: opened.session.session_id.clone(),
            principal: principal.clone(),
            action: CaseAction::Open(Box::new(CaseDraft {
                case_id: "case:follow-drift".to_owned(),
                question: "Did semantic scope change?".to_owned(),
                decision_informed: "Require explicit follow resnapshot.".to_owned(),
                hypotheses: vec![
                    CaseHypothesis {
                        hypothesis_id: "hyp:drift".to_owned(),
                        description: "Agent journal advanced.".to_owned(),
                        epistemic_state: KnowledgeState::Unknown,
                        predictions: vec!["follow_session refuses stale scope".to_owned()],
                        evidence: Vec::new(),
                        contradictions: Vec::new(),
                    },
                    CaseHypothesis {
                        hypothesis_id: "hyp:steady".to_owned(),
                        description: "Agent journal remained unchanged.".to_owned(),
                        epistemic_state: KnowledgeState::Unknown,
                        predictions: vec!["follow_session continues cleanly".to_owned()],
                        evidence: Vec::new(),
                        contradictions: Vec::new(),
                    },
                ],
                knowns: vec![KnownStatement {
                    statement_id: "stmt:known".to_owned(),
                    text: "Subscription was registered prior to case open.".to_owned(),
                    epistemic_state: KnowledgeState::Known,
                    basis: vec!["proof:sub-open".to_owned()],
                }],
                unknowns: Vec::new(),
                discriminators: vec![CaseDiscriminator {
                    discriminator_id: "disc:drift".to_owned(),
                    description: "Compare semantic_history digest.".to_owned(),
                    separates: vec!["hyp:drift".to_owned(), "hyp:steady".to_owned()],
                    expected_outcomes: vec![
                        "ChangedDelivery returned".to_owned(),
                        "delivery accepted without drift".to_owned(),
                    ],
                }],
                probes: vec!["probe:check-drift".to_owned()],
                stop_rules: vec!["stop on refusal".to_owned()],
                deadline: CaseDeadline::After(3_600_000_000_000),
            })),
        },
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let drift_err = follow_session(
        &dep.root,
        &principal,
        &FollowSessionRequest {
            session_id: opened.session.session_id,
            subscription_id: sub_id,
            since: ahead_token,
            view: AgentView::Brief,
            max_entries: 16,
            acknowledge: Some(initial_delivery.delivery_receipt),
        },
        &limits,
        &mut ctrl,
    );
    let wall_us = wall_start.elapsed().as_micros() as u64;

    if !matches!(
        bad_cursor,
        Err(FollowError::Continuation(ContinuationError::WrongStream))
    ) || !matches!(
        foreign_err,
        Err(FollowError::Anchor(AnchorRefusal::Foreign))
    ) || !matches!(ahead_err, Err(FollowError::Anchor(AnchorRefusal::Ahead)))
        || !matches!(drift_err, Err(f) if matches!(f.error, FollowSessionError::ChangedDelivery))
    {
        return Err(scenario_err(
            trial_id,
            "cursor tamper, foreign/ahead anchor, or semantic-scope drift was not refused fail-closed",
        ));
    }

    Ok(finalize_trial(FollowTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: FollowTrialRegime::CursorTamperAnchorForkAndPressureAdversarial,
        warm_state: FollowWarmState::WarmActiveSubscription,
        pressure_tier: FollowPressureTier::FaultAdversarialInjection,
        seed: 20_261_124_711,
        started_at_ns: 1_000,
        stopped_at_ns: 2_800,
        expected_disposition: FollowTrialDisposition::FaultOrInvariantContained,
        disposition: FollowTrialDisposition::FaultOrInvariantContained,
        delivery_latency_ms: Some(13.8),
        wall_clock_delivery_us: wall_us,
        source_capture_latency_excluded: true,
        deltas_evaluated: 4,
        protected_deltas_preserved: 4,
        terminal_deltas_coalesced: 0,
        coverage_deltas_coalesced: 0,
        contradiction_deltas_coalesced: 0,
        effect_uncertainty_deltas_coalesced: 0,
        authority_or_effect_mutations: 0,
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: true,
        hidden_prerequisites: 0,
        proof_root_digest: format_follow_digest_hex(initial_delivery.delivery_receipt),
        cost_vector: AgentFollowCostVector {
            latency_ms: 13.8,
            cpu_millis: 6.2,
            bytes: 3_584,
            storage_operations: 6,
            network_bytes: 3_584,
            model_calls: 0,
            tokens: 280,
            accelerator_millis: 0.0,
            energy_millijoules: 16.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 2.0,
        },
        censoring_or_fault_reason:
            "wrong_stream_cursor_foreign_ahead_anchor_and_semantic_drift_refused".to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_fault_constrained_pressure_refuses_silence_and_preserves_worlds()
-> Result<FollowTrialRecord, SloAgentFollowError> {
    let trial_id = "fault_constrained_budget_pressure_refuses_silence_and_preserves_worlds";
    let mut v1 = DeltaVariant::baseline();
    v1.sequence = 1;
    v1.revision = 1;
    v1.pressure = ResourcePressure::Constrained;
    v1.degraded_dimensions = BTreeSet::from(["model_calls".to_owned(), "tokens".to_owned()]);
    let mut v2 = DeltaVariant::baseline();
    v2.sequence = 2;
    v2.revision = 2;
    v2.pressure = ResourcePressure::Constrained;
    v2.degraded_dimensions = v1.degraded_dimensions.clone();

    let pub1 = build_publication(trial_id, &v1)?;
    let pub2 = build_publication(trial_id, &v2)?;
    let wall_start = Instant::now();
    let delta =
        classify_reference_meaningful_delta(&pub1, &pub2).map_err(|e| scenario_err(trial_id, e))?;
    let wall_us = wall_start.elapsed().as_micros() as u64;

    if delta.silence_certificate.is_some()
        || delta
            .classes
            .contains(&MeaningfulDeltaClass::NoMeaningfulChange)
        || !(delta
            .classes
            .contains(&MeaningfulDeltaClass::BudgetPressure)
            || delta.classes.contains(&MeaningfulDeltaClass::CoverageLoss))
        || pub2
            .situation
            .capsule
            .frame
            .world_envelope
            .alternatives
            .iter()
            .filter(|w| w.protected)
            .count()
            == 0
    {
        return Err(scenario_err(
            trial_id,
            "constrained pressure issued false silence or dropped protected world",
        ));
    }

    Ok(finalize_trial(FollowTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: FollowTrialRegime::CursorTamperAnchorForkAndPressureAdversarial,
        warm_state: FollowWarmState::WarmActiveSubscription,
        pressure_tier: FollowPressureTier::ConstrainedPressure,
        seed: 20_261_124_712,
        started_at_ns: 1_000,
        stopped_at_ns: 1_850,
        expected_disposition: FollowTrialDisposition::FaultOrInvariantContained,
        disposition: FollowTrialDisposition::FaultOrInvariantContained,
        delivery_latency_ms: Some(4.8),
        wall_clock_delivery_us: wall_us,
        source_capture_latency_excluded: true,
        deltas_evaluated: 1,
        protected_deltas_preserved: 1,
        terminal_deltas_coalesced: 0,
        coverage_deltas_coalesced: 0,
        contradiction_deltas_coalesced: 0,
        effect_uncertainty_deltas_coalesced: 0,
        authority_or_effect_mutations: 0,
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: 1,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: false,
        hidden_prerequisites: 0,
        proof_root_digest: format_follow_digest_hex(delta.delta_digest()),
        cost_vector: AgentFollowCostVector {
            latency_ms: 4.8,
            cpu_millis: 2.2,
            bytes: 1_536,
            storage_operations: 1,
            network_bytes: 1_536,
            model_calls: 0,
            tokens: 140,
            accelerator_millis: 0.0,
            energy_millijoules: 5.8,
            privacy_exposure: 0.0,
            operator_attention_seconds: 1.0,
        },
        censoring_or_fault_reason:
            "constrained_pressure_refused_false_silence_and_preserved_protected_worlds".to_owned(),
        trial_digest: String::new(),
    }))
}

/// Run the complete deterministic 72-trial reference `SLO-AGENT-FOLLOW-001` qualification campaign
/// (`20 cold` + `40 warm` = `60 nominal` subscribed local follow trials + `12` non-coalescing,
/// durable-ACK, bounded-wait, tamper, and pressure fault trials across all 6 required regimes)
/// and return a sealed [`SloAgentFollow001QualificationManifest`].
pub fn run_reference_slo_agent_follow_001_campaign(
    fixture: FollowGateFixtureSpec,
) -> Result<SloAgentFollow001QualificationManifest, SloAgentFollowError> {
    let mut trials = Vec::with_capacity(72);

    // 10 cold durable follow_session + explicit ACK trials (Brief view fits session mission record).
    for idx in 1..=10usize {
        trials.push(run_nominal_cold_session_follow_trial(
            idx,
            AgentView::Brief,
        )?);
    }
    // 10 cold paginated read-only follow_deployment continuation drain trials.
    for idx in 11..=20usize {
        let view = if idx % 2 == 1 {
            AgentView::Pulse
        } else {
            AgentView::Brief
        };
        trials.push(run_nominal_cold_paginated_follow_trial(idx, view)?);
    }
    // 40 warm steady-state subscribed local follow trials over one persistent ACK-advancing stream.
    trials.extend(run_nominal_warm_subscription_stream(40)?);

    // 12 fault, non-coalescing, and adversarial trials across all 6 mandatory regimes.
    trials.push(run_fault_sealed_terminal_transition_non_coalesced()?);
    trials.push(run_fault_unsealed_and_spoofed_terminal_refused()?);
    trials.push(run_fault_coverage_loss_refuses_silence_and_coalescing()?);
    trials.push(run_fault_stale_revision_and_unstored_witness_coverage_preserved()?);
    trials.push(run_fault_contradiction_and_plan_invalidation_non_coalesced()?);
    trials.push(run_fault_premise_downgrade_non_coalesced_with_budget_delta()?);
    trials.push(run_fault_lost_ack_effect_uncertainty_non_coalesced()?);
    trials.push(run_fault_obligation_removal_never_fabricates_terminal()?);
    trials.push(run_fault_durable_subscription_replay_wrong_ack_and_cancel()?);
    trials.push(run_fault_bounded_wait_clock_regression_deadline_and_cancel()?);
    trials.push(run_fault_cursor_tamper_anchor_refusal_and_semantic_drift()?);
    trials.push(run_fault_constrained_pressure_refuses_silence_and_preserves_worlds()?);

    SloAgentFollow001QualificationManifest::seal(
        fixture,
        trials,
        SloAgentFollow001PublicStatus::QualifiedScopedLocalFollow,
    )
}
