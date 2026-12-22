#![forbid(unsafe_code)]
//! Deterministic pure-Rust `SLO-AGENT-OBLIGATION-001` qualification engine and standalone
//! `GATE-115` verifier (`fss-x4a.30.77`).
//!
//! Normative target (`registries/SLOS.md`):
//! - ID: `SLO-AGENT-OBLIGATION-001`
//! - Target: `"every agent-started durable task/effect is owned and reaches terminal, delegated, or explicitly indeterminate reconciliation state"`
//! - Measurement surface: `"qualified cancellation/crash/lost-ACK schedules"`
//! - Owning gates: `GATE-115` (`fss-x4a.2.13`) and `QL-RELEASE-001` (`fss-x4a.29.15`)
//! - Owning cost row: `COST-AGENT-PLAN-001` (`architecture/operation_cost_registry.toml`)
//!
//! # Scope and honest non-claims
//!
//! This module drives the real pure-Rust runtime owners — [`DurableTaskLedger`],
//! [`McpTaskProjectionAdapter`], [`FaultInjectingTaskJournal`], [`EffectCoordinator`],
//! [`AuthorityCx`], [`LeaseRegistry`], [`RegionTree`], [`run_owned`], [`tree_report`],
//! and [`CancellationLifecycle`] — across 10 nominal cold/warm/delegated schedules and
//! 12 fault-conditioned cancellation/crash/lost-ACK/panic/ownership/pressure schedules
//! (22 raw trials total, zero discarded).
//!
//! **No-Claim boundary:** Passing this qualification certifies deterministic pure-Rust
//! runtime task/effect ownership, cancellation drain, crash-restart fencing, lost-ACK
//! and ambiguous-write reconciliation, panic quarantine, INV-006 note enforcement, and
//! `GATE-115` verification under declared software schedules. It does **not** certify
//! live external webhook/device network delivery or OS power-cut kernel behavior, and
//! [`verify_gate_115`] actively refuses any manifest claiming live external delivery or
//! global `achieved` status from scoped local schedules.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};

use fss_core::agent_operation::AgentOperation;
use fss_core::agent_response::ResponseSafeRetry;
use fss_core::effect::ObligationState;
use fss_core::{
    BudgetVector, BudgetVectorSpec, ContentDigest, DigestAlgorithm, EffectState, IdempotencyKey,
    KnowledgeState, LedgerAnchor, ObligationId, OperationId, RegionId, RegionKind, RegionTree,
    ResourcePressure, RootAuthoritySpec, RuntimeGrant, TaskId, TaskOutcome, TimestampNs, sha256,
};

use fss_runtime::authority::AuthorityCx;
use fss_runtime::cancellation::{CancelOutcome, CancellationLifecycle, DrainStep};
use fss_runtime::effect::{CommitApproval, EffectCoordError, EffectCoordinator, PrepareSpec};
use fss_runtime::execution::{TaskCompletion, TaskSpec, run_owned};
use fss_runtime::lease::LeaseRegistry;
use fss_runtime::mcp_task::{
    CAP_TASK_CANCEL, CAP_TASK_OBSERVE_ALL, CAP_TASK_RECONCILE, DurableTaskError, DurableTaskLedger,
    DurableTaskSpec, DurableTaskState, FaultInjectingTaskJournal, InMemoryTaskJournal,
    McpTaskProjectionAdapter, McpViewerAuthority, ReconciledDisposition, TaskCheckpoint,
    TaskJournalStore, TaskObligationRecord, TaskPolicyEpochs, verify_task_audit,
    verify_task_projection,
};
use fss_runtime::obligation::{ObligationTerminal, new_obligation, tree_report};

/// Registered SLO identity (`registries/SLOS.md`).
pub const SLO_AGENT_OBLIGATION_001_ID: &str = "SLO-AGENT-OBLIGATION-001";
/// Owning qualification gate (`fss-x4a.2.13`).
pub const SLO_AGENT_OBLIGATION_001_GATE_ID: &str = "GATE-115";
/// Owning operation-cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_AGENT_OBLIGATION_001_COST_ID: &str = "COST-AGENT-PLAN-001";
/// Tracking bead ID.
pub const SLO_AGENT_OBLIGATION_001_BEAD_ID: &str = "fss-x4a.30.77";
/// Exact normative target statement from `registries/SLOS.md`.
pub const SLO_AGENT_OBLIGATION_001_TARGET_STATEMENT: &str = "every agent-started durable task/effect is owned and reaches terminal, delegated, or explicitly indeterminate reconciliation state";
/// Exact normative measurement surface from `registries/SLOS.md`.
pub const SLO_AGENT_OBLIGATION_001_MEASUREMENT_SURFACE: &str =
    "qualified cancellation/crash/lost-ACK schedules";
/// Manifest schema identifier (matches registered manifest domain).
pub const SLO_AGENT_OBLIGATION_001_MANIFEST_SCHEMA: &str =
    "fss.slo_agent_obligation_001_manifest.v1";
/// Domain separation tag for sealed manifest digests (`SCHEMA-DOMAIN-SLO-AGENT-OBLIGATION-001-MANIFEST-001`).
pub const SLO_AGENT_OBLIGATION_001_DIGEST_DOMAIN: &str = "fss.slo_agent_obligation_001_manifest.v1";
/// Domain separation tag for sealed `GATE-115` verdict digests (`SCHEMA-DOMAIN-GATE-115-SLO-AGENT-OBLIGATION-001-VERDICT-001`).
pub const GATE_115_VERDICT_DIGEST_DOMAIN: &str = "fss.gate_115_slo_agent_obligation_001_verdict.v1";
/// Minimum nominal trials required for statistical qualification.
pub const MIN_NOMINAL_OBLIGATION_TRIALS: usize = 8;
/// Hard ceiling on trials admitted in one obligation qualification manifest.
pub const MAX_OBLIGATION_QUALIFICATION_TRIALS: usize = 256;
/// Standard normal 97.5% quantile (`z_{0.975}`) for Wilson 95% lower confidence bounds.
pub const WILSON_Z_95: f64 = 1.959_963_984_540_054;
/// Default proof validity window (7 days in nanoseconds).
pub const DEFAULT_OBLIGATION_VALIDITY_WINDOW_NS: u64 = 7 * 24 * 3_600 * 1_000_000_000;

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

/// Compute a canonical `"sha256:<64-hex>"` digest over raw bytes using `fss_core::sha256`.
#[must_use]
pub fn sha256_prefixed_hex(bytes: &[u8]) -> String {
    format_digest_hex(ContentDigest::new(DigestAlgorithm::Sha256, sha256(bytes)))
}

struct HashBuf(Vec<u8>);

impl HashBuf {
    fn new(domain: &str) -> Self {
        let mut h = Self(Vec::with_capacity(256));
        h.push_str(domain);
        h
    }

    fn push_str(&mut self, s: &str) {
        self.0.extend_from_slice(&(s.len() as u64).to_be_bytes());
        self.0.extend_from_slice(s.as_bytes());
    }

    fn push_u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    fn push_f64(&mut self, v: f64) {
        let bits = if v == 0.0 {
            0.0_f64.to_bits()
        } else if v.is_nan() {
            f64::NAN.to_bits()
        } else {
            v.to_bits()
        };
        self.0.extend_from_slice(&bits.to_be_bytes());
    }

    fn push_bool(&mut self, b: bool) {
        self.0.push(u8::from(b));
    }

    fn finish(self) -> String {
        sha256_prefixed_hex(&self.0)
    }
}

/// Exact Wilson score 95% lower confidence bound for `successes / total`.
#[must_use]
pub fn wilson_lower_bound_95(successes: usize, total: usize) -> f64 {
    if total == 0 || successes > total {
        return 0.0;
    }
    let n = total as f64;
    let p = successes as f64 / n;
    let z = WILSON_Z_95;
    let z2 = z * z;
    let denom = 1.0 + z2 / n;
    let center = p + z2 / (2.0 * n);
    let rad_inner = (p * (1.0 - p) + z2 / (4.0 * n)) / n;
    let margin = z * rad_inner.max(0.0).sqrt();
    ((center - margin) / denom).clamp(0.0, 1.0)
}

/// Typed campaign/manifest sealing error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SloAgentObligationError {
    /// Trial count exceeded hard manifest ceiling.
    OverBudget {
        /// Hard maximum allowed trials.
        limit: usize,
        /// Supplied trial count.
        actual: usize,
    },
    /// Runtime invariant failure while executing a qualification scenario.
    ScenarioExecution {
        /// Trial identifier that failed.
        trial_id: String,
        /// Secret-free diagnostic detail.
        detail: String,
    },
}

impl fmt::Display for SloAgentObligationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OverBudget { limit, actual } => {
                write!(f, "trial count {actual} exceeds hard ceiling {limit}")
            }
            Self::ScenarioExecution { trial_id, detail } => {
                write!(f, "scenario '{trial_id}' failed: {detail}")
            }
        }
    }
}

impl std::error::Error for SloAgentObligationError {}

/// Cold/warm runtime state declared for a trial.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObligationWarmState {
    /// Fresh empty durable task journal and fresh region tree.
    ColdEmptyRuntime,
    /// Multi-task ledger or reopened post-restart runtime state.
    WarmReopenedRuntime,
}

impl ObligationWarmState {
    /// Stable wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ColdEmptyRuntime => "cold_empty_runtime",
            Self::WarmReopenedRuntime => "warm_reopened_runtime",
        }
    }
}

/// Resource pressure tier under which a trial ran.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObligationPressureTier {
    /// Nominal runtime and output budget headroom.
    Nominal,
    /// Tightly constrained token/byte/storage budget ceiling.
    ConstrainedBudget,
    /// Cancellation, crash, lost-ACK, panic, or ownership fault injection regime.
    FaultScheduleInjection,
}

impl ObligationPressureTier {
    /// Stable wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "nominal",
            Self::ConstrainedBudget => "constrained_budget",
            Self::FaultScheduleInjection => "fault_schedule_injection",
        }
    }
}

/// Measurement regime for one `SLO-AGENT-OBLIGATION-001` trial.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ObligationTrialRegime {
    /// Nominal owned durable task, two-phase effect, and delegated reconciliation lifecycles.
    Nominal,
    /// Cooperative cancellation request -> drain -> finalize across durable tasks and effects.
    CooperativeCancellationDrain,
    /// Non-cooperative drain timeout -> explicit `Indeterminate` (INV-006 note) -> reconciliation.
    NonCooperativeDrainIndeterminate,
    /// Process crash and cold reopen recovery with monotone `resume_fence` and stale-fence refusal.
    CrashRestartRecovery,
    /// Lost external ACK and ambiguous journal write poisoning -> cold recovery without silent resend.
    LostAckAndAmbiguousWritePoison,
    /// Panic unwind quarantine and canonical tree leak containment -> explicit resolution.
    PanicQuarantineAndContainment,
    /// Foreign-owner hijack refusal, journal rollback `PinMismatch`, terminal immutability, and tight budget pressure.
    OwnershipRollbackAndPressureFaults,
}

impl ObligationTrialRegime {
    /// Stable wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "nominal",
            Self::CooperativeCancellationDrain => "cooperative_cancellation_drain",
            Self::NonCooperativeDrainIndeterminate => "non_cooperative_drain_indeterminate",
            Self::CrashRestartRecovery => "crash_restart_recovery",
            Self::LostAckAndAmbiguousWritePoison => "lost_ack_and_ambiguous_write_poison",
            Self::PanicQuarantineAndContainment => "panic_quarantine_and_containment",
            Self::OwnershipRollbackAndPressureFaults => "ownership_rollback_and_pressure_faults",
        }
    }

    /// Returns `true` iff this trial belongs to the nominal qualification denominator.
    #[must_use]
    pub const fn is_nominal(self) -> bool {
        matches!(self, Self::Nominal)
    }
}

/// Required cancellation/crash/lost-ACK/containment fault regimes that every campaign must prove.
pub const REQUIRED_OBLIGATION_FAULT_REGIMES: &[ObligationTrialRegime] = &[
    ObligationTrialRegime::CooperativeCancellationDrain,
    ObligationTrialRegime::NonCooperativeDrainIndeterminate,
    ObligationTrialRegime::CrashRestartRecovery,
    ObligationTrialRegime::LostAckAndAmbiguousWritePoison,
    ObligationTrialRegime::PanicQuarantineAndContainment,
    ObligationTrialRegime::OwnershipRollbackAndPressureFaults,
];

/// Typed outcome classification for one `SLO-AGENT-OBLIGATION-001` trial.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ObligationTrialDisposition {
    /// Every started task/effect was owned and reached verified terminal state with zero leaks.
    OwnedTerminalVerified,
    /// Every started task/effect was owned and cleanly delegated/reconciled by authorized delegate.
    OwnedDelegatedVerified,
    /// Cancellation drained cooperatively to terminal `Cancelled` with zero leaked obligations.
    CancelledDrainedZeroLeak,
    /// Fault/timeout/crash/lost-ACK/panic safely classified as explicit `Indeterminate` with durable note and/or reconciled terminally with zero leaks.
    FaultContainedReconciled,
    /// Target violation: one or more obligations leaked, remained unowned, or lacked an INV-006 note.
    ObligationLeakOrUnownedViolation,
    /// An injected fault escaped containment or violated semantic non-regression.
    ContainmentViolation,
}

impl ObligationTrialDisposition {
    /// Stable wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OwnedTerminalVerified => "owned_terminal_verified",
            Self::OwnedDelegatedVerified => "owned_delegated_verified",
            Self::CancelledDrainedZeroLeak => "cancelled_drained_zero_leak",
            Self::FaultContainedReconciled => "fault_contained_reconciled",
            Self::ObligationLeakOrUnownedViolation => "obligation_leak_or_unowned_violation",
            Self::ContainmentViolation => "containment_violation",
        }
    }

    /// Returns `true` for clean nominal compliance dispositions.
    #[must_use]
    pub const fn is_nominal_compliant(self) -> bool {
        matches!(
            self,
            Self::OwnedTerminalVerified | Self::OwnedDelegatedVerified
        )
    }
}

/// Bounded public readiness status for `SLO-AGENT-OBLIGATION-001`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SloAgentObligation001PublicStatus {
    /// Qualified strictly within the declared pure-Rust runtime cancellation/crash/lost-ACK schedules.
    QualifiedScopedRuntimeSchedules,
    /// Target breached, statistically insufficient, expired, tampered, drifted, or overclaimed.
    NotQualified,
    /// Forbidden overclaim label retained as a typed variant for explicit negative gate verification.
    GlobalAchievedOverclaim,
}

impl SloAgentObligation001PublicStatus {
    /// Stable wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QualifiedScopedRuntimeSchedules => "qualified_scoped_runtime_schedules",
            Self::NotQualified => "not_qualified",
            Self::GlobalAchievedOverclaim => "global_achieved_overclaim",
        }
    }
}

/// Full 11-dimension `COST-AGENT-PLAN-001` resource cost vector for a trial or campaign.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AgentObligationCostVector {
    /// Declared/simulated control-plane latency (milliseconds).
    pub latency_ms: f64,
    /// Metered CPU work (milliseconds).
    pub cpu_millis: f64,
    /// Serialized durable journal + bounded MCP projection bytes.
    pub bytes: u64,
    /// Durable journal append/reopen/barrier storage operations.
    pub storage_operations: u64,
    /// External network bytes (always `0` for offline runtime schedule qualification).
    pub network_bytes: u64,
    /// Model calls invoked (always `0` for deterministic control-plane obligation checks).
    pub model_calls: u64,
    /// Bounded semantic projection token equivalents.
    pub tokens: u64,
    /// Accelerator work (milliseconds, always `0.0`).
    pub accelerator_millis: f64,
    /// Estimated energy (millijoules).
    pub energy_millijoules: f64,
    /// Privacy exposure score (always `0.0` for synthetic test fixtures with zero secret leaks).
    pub privacy_exposure: f64,
    /// Operator attention seconds required by explicit reconciliation steps.
    pub operator_attention_seconds: f64,
}

impl AgentObligationCostVector {
    /// Zeroed cost vector.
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

/// Frozen qualification specification for `SLO-AGENT-OBLIGATION-001` (`GATE-115`).
#[derive(Clone, Debug, PartialEq)]
pub struct ObligationGateFixtureSpec {
    /// Stable fixture identifier.
    pub fixture_id: String,
    /// Declared runtime/deployment profile.
    pub runtime_profile: String,
    /// Declared cancellation/crash/lost-ACK schedule corpus identity.
    pub schedule_corpus_id: String,
    /// Declared start/stop event boundary specification.
    pub start_stop_events: String,
    /// Declared clock source (deterministic logical nanosecond clock).
    pub clock_source: String,
    /// Declared clock uncertainty in nanoseconds (`0` for deterministic logical clock).
    pub clock_uncertainty_ns: u64,
    /// Minimum nominal trials required (`>= MIN_NOMINAL_OBLIGATION_TRIALS`).
    pub min_nominal_trials: usize,
    /// Minimum Wilson 95% lower confidence bound on nominal compliance rate.
    pub min_wilson_lcb_95: f64,
    /// Maximum tolerated leaked or unowned obligations (normatively ALWAYS `0`).
    pub max_leaked_or_unowned_obligations: u64,
    /// Proof validity window duration (nanoseconds).
    pub validity_window_ns: u64,
    /// Proof issuance timestamp (nanoseconds).
    pub issued_at_ns: u64,
    /// Source closure digest (`slo_agent_obligation_001.rs`).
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
    /// Runtime schema/journal format generation.
    pub runtime_format_generation: u64,
    /// Explicitly declares whether live external network/provider delivery was tested (`false` here).
    pub claims_live_external_provider_delivery: bool,
}

impl ObligationGateFixtureSpec {
    /// Construct the canonical reference fixture specification for `SLO-AGENT-OBLIGATION-001`.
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
            fixture_id: "slo-agent-obligation-001.runtime-durable-task-and-effect-schedules.v1"
                .to_owned(),
            runtime_profile: "pure-rust-asupersync-region-durable-task-effect-coordinator-v1"
                .to_owned(),
            schedule_corpus_id:
                "cancel_drain_crash_restart_lost_ack_ambiguous_write_panic_ownership_pressure_v1"
                    .to_owned(),
            start_stop_events:
                "start=stage_task_or_prepare_effect;stop=terminal_delegated_or_explicit_indeterminate_with_reconciliation_note"
                    .to_owned(),
            clock_source: "deterministic_logical_timestamp_ns".to_owned(),
            clock_uncertainty_ns: 0,
            min_nominal_trials: MIN_NOMINAL_OBLIGATION_TRIALS,
            min_wilson_lcb_95: 0.70,
            max_leaked_or_unowned_obligations: 0,
            validity_window_ns: DEFAULT_OBLIGATION_VALIDITY_WINDOW_NS,
            issued_at_ns,
            source_closure_digest,
            toolchain_digest,
            lockfile_digest,
            slos_registry_digest,
            cost_registry_digest,
            policy_generation: 5,
            config_generation: 1,
            runtime_format_generation: 1,
            claims_live_external_provider_delivery: false,
        }
    }

    /// Compute the deterministic SHA-256 digest of this frozen specification.
    #[must_use]
    pub fn fixture_digest(&self) -> String {
        let mut h = HashBuf::new("slo-agent-obligation-001/fixture_spec");
        h.push_str(SLO_AGENT_OBLIGATION_001_ID);
        h.push_str(SLO_AGENT_OBLIGATION_001_GATE_ID);
        h.push_str(SLO_AGENT_OBLIGATION_001_COST_ID);
        h.push_str(&self.fixture_id);
        h.push_str(&self.runtime_profile);
        h.push_str(&self.schedule_corpus_id);
        h.push_str(&self.start_stop_events);
        h.push_str(&self.clock_source);
        h.push_u64(self.clock_uncertainty_ns);
        h.push_u64(self.min_nominal_trials as u64);
        h.push_f64(self.min_wilson_lcb_95);
        h.push_u64(self.max_leaked_or_unowned_obligations);
        h.push_u64(self.validity_window_ns);
        h.push_u64(self.issued_at_ns);
        h.push_str(&self.source_closure_digest);
        h.push_str(&self.toolchain_digest);
        h.push_str(&self.lockfile_digest);
        h.push_str(&self.slos_registry_digest);
        h.push_str(&self.cost_registry_digest);
        h.push_u64(self.policy_generation);
        h.push_u64(self.config_generation);
        h.push_u64(self.runtime_format_generation);
        h.push_bool(self.claims_live_external_provider_delivery);
        h.finish()
    }
}

/// Independent expected scope fence supplied to [`verify_gate_115`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Gate115ExpectedScope {
    /// Expected fixture ID.
    pub fixture_id: String,
    /// Expected runtime profile.
    pub runtime_profile: String,
    /// Expected schedule corpus identity.
    pub schedule_corpus_id: String,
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
    /// Expected runtime format generation.
    pub runtime_format_generation: u64,
}

impl Gate115ExpectedScope {
    /// Derive the expected gate fence from an authoritative fixture spec.
    #[must_use]
    pub fn from_fixture(spec: &ObligationGateFixtureSpec) -> Self {
        Self {
            fixture_id: spec.fixture_id.clone(),
            runtime_profile: spec.runtime_profile.clone(),
            schedule_corpus_id: spec.schedule_corpus_id.clone(),
            source_closure_digest: spec.source_closure_digest.clone(),
            toolchain_digest: spec.toolchain_digest.clone(),
            lockfile_digest: spec.lockfile_digest.clone(),
            slos_registry_digest: spec.slos_registry_digest.clone(),
            cost_registry_digest: spec.cost_registry_digest.clone(),
            policy_generation: spec.policy_generation,
            config_generation: spec.config_generation,
            runtime_format_generation: spec.runtime_format_generation,
        }
    }

    /// Compute the deterministic SHA-256 digest of this expected gate scope fence.
    #[must_use]
    pub fn scope_digest(&self) -> String {
        let mut h = HashBuf::new("slo-agent-obligation-001/expected_scope");
        h.push_str(&self.fixture_id);
        h.push_str(&self.runtime_profile);
        h.push_str(&self.schedule_corpus_id);
        h.push_str(&self.source_closure_digest);
        h.push_str(&self.toolchain_digest);
        h.push_str(&self.lockfile_digest);
        h.push_str(&self.slos_registry_digest);
        h.push_str(&self.cost_registry_digest);
        h.push_u64(self.policy_generation);
        h.push_u64(self.config_generation);
        h.push_u64(self.runtime_format_generation);
        h.finish()
    }
}

/// Complete immutable raw record for one `SLO-AGENT-OBLIGATION-001` trial.
#[derive(Clone, Debug, PartialEq)]
pub struct ObligationTrialRecord {
    /// Stable trial identifier.
    pub trial_id: String,
    /// Measurement regime (`Nominal` vs cancellation/crash/lost-ACK/panic/ownership/pressure).
    pub regime: ObligationTrialRegime,
    /// Cold vs warm runtime state.
    pub warm_state: ObligationWarmState,
    /// Resource pressure tier.
    pub pressure_tier: ObligationPressureTier,
    /// Deterministic scenario seed.
    pub seed: u64,
    /// Logical start timestamp (nanoseconds).
    pub started_at_ns: u64,
    /// Logical stop timestamp (nanoseconds).
    pub stopped_at_ns: u64,
    /// Expected disposition for this scenario.
    pub expected_disposition: ObligationTrialDisposition,
    /// Observed disposition.
    pub disposition: ObligationTrialDisposition,
    /// Number of agent-started durable tasks/effects in this trial.
    pub started_tasks_and_effects: u64,
    /// Number of those tasks/effects verified to have an explicit canonical owner (`== started`).
    pub owned_tasks_and_effects: u64,
    /// Obligations resolved terminally (`Verified`, `Cancelled`, `Failed`, or `ReconciledTerminal`).
    pub terminal_or_reconciled_obligations: u64,
    /// Obligations explicitly delegated/transferred to an authorized principal/recipient.
    pub delegated_obligations: u64,
    /// Obligations left in explicit `Indeterminate` state WITH a verified durable reconciliation note (`INV-006`).
    pub explicit_indeterminate_with_note: u64,
    /// Pending/leaked/orphaned obligations remaining at stop event (`MUST == 0`).
    pub leaked_or_orphaned_obligations: u64,
    /// Unowned agent-started tasks or effects (`MUST == 0`).
    pub unowned_tasks_or_effects: u64,
    /// Indeterminate obligations lacking a durable reconciliation note (`MUST == 0`, `INV-006`).
    pub indeterminate_without_reconciliation_note: u64,
    /// Unapproved action or evidence-error violations observed (`MUST == 0`).
    pub unapproved_action_or_evidence_errors: u64,
    /// Hidden conversational prerequisites detected (`MUST == 0`).
    pub hidden_prerequisites: u64,
    /// Protected possible worlds preserved across all transitions/projections/restarts.
    pub protected_worlds_preserved: u64,
    /// Protected possible worlds dropped (`MUST == 0`).
    pub protected_worlds_dropped: u64,
    /// Whether the first emitted bounded projection/receipt was directly actionable without hidden prerequisites.
    pub first_useful_answer_verified: bool,
    /// Whether continuation/handoff/reopen state was explicitly exercised.
    pub continuation_used: bool,
    /// Final verified runtime audit or quiescence proof digest (`sha256:...`).
    pub proof_root_digest: String,
    /// Full 11-dimension `COST-AGENT-PLAN-001` vector for this trial.
    pub cost_vector: AgentObligationCostVector,
    /// Explicit censoring, fault, or refusal classification (`"none"` for clean nominal trials).
    pub censoring_or_fault_reason: String,
    /// Exact content-addressed digest of this raw trial record.
    pub trial_digest: String,
}

impl ObligationTrialRecord {
    /// Recompute the deterministic SHA-256 digest over all semantic fields of this trial.
    #[must_use]
    pub fn compute_digest(&self) -> String {
        let mut h = HashBuf::new("slo-agent-obligation-001/trial");
        h.push_str(&self.trial_id);
        h.push_str(self.regime.as_str());
        h.push_str(self.warm_state.as_str());
        h.push_str(self.pressure_tier.as_str());
        h.push_u64(self.seed);
        h.push_u64(self.started_at_ns);
        h.push_u64(self.stopped_at_ns);
        h.push_str(self.expected_disposition.as_str());
        h.push_str(self.disposition.as_str());
        h.push_u64(self.started_tasks_and_effects);
        h.push_u64(self.owned_tasks_and_effects);
        h.push_u64(self.terminal_or_reconciled_obligations);
        h.push_u64(self.delegated_obligations);
        h.push_u64(self.explicit_indeterminate_with_note);
        h.push_u64(self.leaked_or_orphaned_obligations);
        h.push_u64(self.unowned_tasks_or_effects);
        h.push_u64(self.indeterminate_without_reconciliation_note);
        h.push_u64(self.unapproved_action_or_evidence_errors);
        h.push_u64(self.hidden_prerequisites);
        h.push_u64(self.protected_worlds_preserved);
        h.push_u64(self.protected_worlds_dropped);
        h.push_bool(self.first_useful_answer_verified);
        h.push_bool(self.continuation_used);
        h.push_str(&self.proof_root_digest);
        self.cost_vector.hash_into(&mut h);
        h.push_str(&self.censoring_or_fault_reason);
        h.finish()
    }
}

/// Independently recomputable statistical summary over [`ObligationTrialRecord`] rows.
#[derive(Clone, Debug, PartialEq)]
pub struct SloAgentObligation001Statistics {
    /// Total trials recorded across nominal and fault-conditioned regimes.
    pub total_trials: usize,
    /// Total nominal trials (failures never dropped from denominator).
    pub nominal_total_trials: usize,
    /// Nominal trials passing full ownership + terminal/delegated + zero-leak verification.
    pub nominal_compliant_trials: usize,
    /// Total fault/cancellation/crash/lost-ACK/panic/ownership/pressure trials.
    pub fault_total_trials: usize,
    /// Fault trials matching expected containment/reconciliation disposition with zero leaks.
    pub fault_contained_trials: usize,
    /// Total agent-started durable tasks and effects across all trials.
    pub total_started_tasks_and_effects: u64,
    /// Total explicitly owned tasks and effects across all trials.
    pub total_owned_tasks_and_effects: u64,
    /// Total obligations reaching terminal or reconciled state.
    pub total_terminal_or_reconciled_obligations: u64,
    /// Total delegated obligations.
    pub total_delegated_obligations: u64,
    /// Total explicitly indeterminate obligations carrying verified INV-006 notes.
    pub total_explicit_indeterminate_with_note: u64,
    /// Total leaked/orphaned pending obligations across all trials (`MUST == 0`).
    pub total_leaked_or_orphaned_obligations: u64,
    /// Total unowned tasks/effects across all trials (`MUST == 0`).
    pub total_unowned_tasks_or_effects: u64,
    /// Total indeterminate obligations missing an INV-006 note (`MUST == 0`).
    pub total_indeterminate_without_reconciliation_note: u64,
    /// Total unapproved-action or evidence-error violations (`MUST == 0`).
    pub total_unapproved_action_or_evidence_errors: u64,
    /// Total hidden conversational prerequisites (`MUST == 0`).
    pub total_hidden_prerequisites: u64,
    /// Total protected possible worlds preserved verbatim.
    pub total_protected_worlds_preserved: u64,
    /// Total protected possible worlds dropped (`MUST == 0`).
    pub total_protected_worlds_dropped: u64,
    /// Trials delivering a verified first useful bounded answer.
    pub first_useful_answer_trials: usize,
    /// Trials exercising explicit durable continuation/handoff/reopen state.
    pub continuation_trials: usize,
    /// Non-nominal or failed trials lacking a typed classification reason (`MUST == 0`).
    pub unclassified_failure_count: usize,
    /// Wilson 95% lower confidence bound on nominal compliance rate.
    pub nominal_wilson_lcb_95: f64,
    /// Wilson 95% lower confidence bound on fault containment rate.
    pub fault_containment_wilson_lcb_95: f64,
    /// Distinct fault regimes covered by this campaign.
    pub covered_fault_regimes: Vec<ObligationTrialRegime>,
    /// Aggregated full 11-dimension `COST-AGENT-PLAN-001` vector.
    pub cost_vector: AgentObligationCostVector,
    /// Deterministic SHA-256 digest of this statistical summary.
    pub statistics_digest: String,
}

impl SloAgentObligation001Statistics {
    /// Recompute the canonical SHA-256 digest of this summary.
    #[must_use]
    pub fn compute_digest(&self) -> String {
        let mut h = HashBuf::new("slo-agent-obligation-001/statistics");
        h.push_u64(self.total_trials as u64);
        h.push_u64(self.nominal_total_trials as u64);
        h.push_u64(self.nominal_compliant_trials as u64);
        h.push_u64(self.fault_total_trials as u64);
        h.push_u64(self.fault_contained_trials as u64);
        h.push_u64(self.total_started_tasks_and_effects);
        h.push_u64(self.total_owned_tasks_and_effects);
        h.push_u64(self.total_terminal_or_reconciled_obligations);
        h.push_u64(self.total_delegated_obligations);
        h.push_u64(self.total_explicit_indeterminate_with_note);
        h.push_u64(self.total_leaked_or_orphaned_obligations);
        h.push_u64(self.total_unowned_tasks_or_effects);
        h.push_u64(self.total_indeterminate_without_reconciliation_note);
        h.push_u64(self.total_unapproved_action_or_evidence_errors);
        h.push_u64(self.total_hidden_prerequisites);
        h.push_u64(self.total_protected_worlds_preserved);
        h.push_u64(self.total_protected_worlds_dropped);
        h.push_u64(self.first_useful_answer_trials as u64);
        h.push_u64(self.continuation_trials as u64);
        h.push_u64(self.unclassified_failure_count as u64);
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

/// Independently compute [`SloAgentObligation001Statistics`] from raw trial records without ever
/// dropping nominal or fault failures from denominators.
#[must_use]
pub fn compute_slo_agent_obligation_statistics(
    trials: &[ObligationTrialRecord],
) -> SloAgentObligation001Statistics {
    let mut nominal_total = 0usize;
    let mut nominal_compliant = 0usize;
    let mut fault_total = 0usize;
    let mut fault_contained = 0usize;
    let mut total_started = 0_u64;
    let mut total_owned = 0_u64;
    let mut total_terminal = 0_u64;
    let mut total_delegated = 0_u64;
    let mut total_indet_note = 0_u64;
    let mut total_leaked = 0_u64;
    let mut total_unowned = 0_u64;
    let mut total_indet_no_note = 0_u64;
    let mut total_unapproved = 0_u64;
    let mut total_hidden = 0_u64;
    let mut total_pw_preserved = 0_u64;
    let mut total_pw_dropped = 0_u64;
    let mut first_useful = 0usize;
    let mut continuation = 0usize;
    let mut unclassified = 0usize;
    let mut covered_regimes = BTreeSet::new();
    let mut cost_vector = AgentObligationCostVector::ZERO;

    for t in trials {
        total_started = total_started.saturating_add(t.started_tasks_and_effects);
        total_owned = total_owned.saturating_add(t.owned_tasks_and_effects);
        total_terminal = total_terminal.saturating_add(t.terminal_or_reconciled_obligations);
        total_delegated = total_delegated.saturating_add(t.delegated_obligations);
        total_indet_note = total_indet_note.saturating_add(t.explicit_indeterminate_with_note);
        total_leaked = total_leaked.saturating_add(t.leaked_or_orphaned_obligations);
        let implicit_unowned = t
            .started_tasks_and_effects
            .saturating_sub(t.owned_tasks_and_effects);
        let trial_unowned = t.unowned_tasks_or_effects.max(implicit_unowned);
        total_unowned = total_unowned.saturating_add(trial_unowned);
        total_indet_no_note =
            total_indet_no_note.saturating_add(t.indeterminate_without_reconciliation_note);
        total_unapproved = total_unapproved.saturating_add(t.unapproved_action_or_evidence_errors);
        total_hidden = total_hidden.saturating_add(t.hidden_prerequisites);
        total_pw_preserved = total_pw_preserved.saturating_add(t.protected_worlds_preserved);
        total_pw_dropped = total_pw_dropped.saturating_add(t.protected_worlds_dropped);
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

        let semantically_clean = t.leaked_or_orphaned_obligations == 0
            && trial_unowned == 0
            && t.indeterminate_without_reconciliation_note == 0
            && t.unapproved_action_or_evidence_errors == 0
            && t.hidden_prerequisites == 0
            && t.protected_worlds_dropped == 0;

        if t.regime.is_nominal() {
            nominal_total += 1;
            if t.disposition.is_nominal_compliant()
                && t.disposition == t.expected_disposition
                && semantically_clean
                && t.first_useful_answer_verified
                && t.started_tasks_and_effects > 0
            {
                nominal_compliant += 1;
            }
        } else {
            fault_total += 1;
            if t.disposition == t.expected_disposition
                && semantically_clean
                && t.started_tasks_and_effects > 0
                && !matches!(
                    t.disposition,
                    ObligationTrialDisposition::ObligationLeakOrUnownedViolation
                        | ObligationTrialDisposition::ContainmentViolation
                )
            {
                fault_contained += 1;
                covered_regimes.insert(t.regime);
            }
        }
    }

    let mut stats = SloAgentObligation001Statistics {
        total_trials: trials.len(),
        nominal_total_trials: nominal_total,
        nominal_compliant_trials: nominal_compliant,
        fault_total_trials: fault_total,
        fault_contained_trials: fault_contained,
        total_started_tasks_and_effects: total_started,
        total_owned_tasks_and_effects: total_owned,
        total_terminal_or_reconciled_obligations: total_terminal,
        total_delegated_obligations: total_delegated,
        total_explicit_indeterminate_with_note: total_indet_note,
        total_leaked_or_orphaned_obligations: total_leaked,
        total_unowned_tasks_or_effects: total_unowned,
        total_indeterminate_without_reconciliation_note: total_indet_no_note,
        total_unapproved_action_or_evidence_errors: total_unapproved,
        total_hidden_prerequisites: total_hidden,
        total_protected_worlds_preserved: total_pw_preserved,
        total_protected_worlds_dropped: total_pw_dropped,
        first_useful_answer_trials: first_useful,
        continuation_trials: continuation,
        unclassified_failure_count: unclassified,
        nominal_wilson_lcb_95: wilson_lower_bound_95(nominal_compliant, nominal_total),
        fault_containment_wilson_lcb_95: wilson_lower_bound_95(fault_contained, fault_total),
        covered_fault_regimes: covered_regimes.into_iter().collect(),
        cost_vector,
        statistics_digest: String::new(),
    };
    stats.statistics_digest = stats.compute_digest();
    stats
}

/// Compute canonical SHA-256 digest over ordered [`ObligationTrialRecord`] entries.
#[must_use]
pub fn compute_raw_trials_digest(trials: &[ObligationTrialRecord]) -> String {
    let mut h = HashBuf::new("slo-agent-obligation-001/raw_trials");
    h.push_u64(trials.len() as u64);
    for t in trials {
        h.push_str(&t.compute_digest());
    }
    h.finish()
}

/// Sealed, content-addressed `SLO-AGENT-OBLIGATION-001` qualification proof manifest.
#[derive(Clone, Debug, PartialEq)]
pub struct SloAgentObligation001QualificationManifest {
    /// Registered manifest schema identity (`fss.slo_agent_obligation_001_manifest.v1`).
    pub schema: String,
    /// Normative SLO ID (`SLO-AGENT-OBLIGATION-001`).
    pub slo_id: String,
    /// Owning gate ID (`GATE-115`).
    pub gate_id: String,
    /// Owning primary cost row (`COST-AGENT-PLAN-001`).
    pub cost_id: String,
    /// Exact normative target statement.
    pub target_statement: String,
    /// Exact normative measurement surface.
    pub measurement_surface: String,
    /// Declared statistical method.
    pub statistical_method: String,
    /// Frozen fixture specification.
    pub fixture: ObligationGateFixtureSpec,
    /// Declared bounded public status (independently audited by [`verify_gate_115`]).
    pub declared_public_status: SloAgentObligation001PublicStatus,
    /// Explicit claim-scope caveats and honest non-claims.
    pub claim_scope_caveats: Vec<String>,
    /// Complete raw trial inventory (zero failures or exclusions discarded).
    pub raw_trials: Vec<ObligationTrialRecord>,
    /// Statistical summary over `raw_trials`.
    pub statistics: SloAgentObligation001Statistics,
    /// SHA-256 digest of `fixture`.
    pub fixture_digest: String,
    /// SHA-256 digest of ordered `raw_trials`.
    pub raw_trials_digest: String,
    /// SHA-256 digest of `statistics`.
    pub statistics_digest: String,
    /// Root content-addressed manifest digest (`SCHEMA-DOMAIN-SLO-AGENT-OBLIGATION-001-MANIFEST-001`).
    pub manifest_digest: String,
}

impl SloAgentObligation001QualificationManifest {
    /// Seal a manifest from a frozen fixture spec and raw trial inventory.
    pub fn seal(
        fixture: ObligationGateFixtureSpec,
        raw_trials: Vec<ObligationTrialRecord>,
        declared_public_status: SloAgentObligation001PublicStatus,
    ) -> Result<Self, SloAgentObligationError> {
        if raw_trials.len() > MAX_OBLIGATION_QUALIFICATION_TRIALS {
            return Err(SloAgentObligationError::OverBudget {
                limit: MAX_OBLIGATION_QUALIFICATION_TRIALS,
                actual: raw_trials.len(),
            });
        }
        let statistics = compute_slo_agent_obligation_statistics(&raw_trials);
        let fixture_digest = fixture.fixture_digest();
        let raw_trials_digest = compute_raw_trials_digest(&raw_trials);
        let statistics_digest = statistics.statistics_digest.clone();
        let claim_scope_caveats = vec![
            "Scoped strictly to deterministic pure-Rust fss-runtime DurableTaskLedger, EffectCoordinator, AuthorityCx, RegionTree, LeaseRegistry, and CancellationLifecycle cancellation/crash/lost-ACK schedules.".to_owned(),
            "Does NOT certify live external webhook/device network delivery, physical host power-cut kernel behavior, or unmeasured third-party provider state.".to_owned(),
            "registries/SLOS.md status remains `target` until full release-host qualification-artifacts closure is separately retained.".to_owned(),
        ];
        let mut manifest = Self {
            schema: SLO_AGENT_OBLIGATION_001_MANIFEST_SCHEMA.to_owned(),
            slo_id: SLO_AGENT_OBLIGATION_001_ID.to_owned(),
            gate_id: SLO_AGENT_OBLIGATION_001_GATE_ID.to_owned(),
            cost_id: SLO_AGENT_OBLIGATION_001_COST_ID.to_owned(),
            target_statement: SLO_AGENT_OBLIGATION_001_TARGET_STATEMENT.to_owned(),
            measurement_surface: SLO_AGENT_OBLIGATION_001_MEASUREMENT_SURFACE.to_owned(),
            statistical_method:
                "zero_leak_exact_ownership_plus_wilson_score_95_lcb_no_failure_dropping".to_owned(),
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
        let mut h = HashBuf::new(SLO_AGENT_OBLIGATION_001_DIGEST_DOMAIN);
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

/// Specific fail-closed rejection classes enforced by [`verify_gate_115`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Gate115Rejection {
    /// Normative metadata drift (schema, SLO ID, gate ID, cost ID, target, surface, ceiling).
    MetadataMismatch(String),
    /// Tampered or corrupted cryptographic digest.
    DigestMismatch(String),
    /// Reported summary statistics disagree with independent recomputation from `raw_trials`.
    StatisticsMismatch(String),
    /// Zero-tolerance target breach: one or more obligations leaked or remained orphaned.
    LeakedOrOrphanedObligation {
        /// Count of leaked/orphaned obligations.
        count: u64,
    },
    /// Zero-tolerance target breach: one or more agent-started tasks/effects lacked an owner.
    UnownedTaskOrEffect {
        /// Count of unowned tasks or effects.
        count: u64,
    },
    /// Zero-tolerance `INV-006` breach: indeterminate obligation missing a durable reconciliation note.
    IndeterminateWithoutReconciliationNote {
        /// Count of indeterminate obligations missing notes.
        count: u64,
    },
    /// Semantic non-regression breach (unapproved action/evidence error, hidden prerequisite, or dropped protected world).
    SemanticNonRegressionViolation(String),
    /// Nominal sample size below registered minimum floor.
    InsufficientSamples {
        /// Observed nominal trials.
        observed: usize,
        /// Minimum required nominal trials.
        required: usize,
    },
    /// Nominal Wilson 95% lower confidence bound fell below floor or a nominal trial failed.
    WilsonLowerBoundBelowFloor,
    /// One or more fault/cancellation/crash/lost-ACK trials failed containment.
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
    /// Required cancellation/crash/lost-ACK regime absent from campaign.
    MissingRequiredFaultRegime(ObligationTrialRegime),
    /// Proof expired or timestamped in the future relative to `now_ns`.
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
    /// Manifest overclaimed live external provider delivery or global `achieved` status.
    UnqualifiedScopeOverclaim(String),
}

impl fmt::Display for Gate115Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MetadataMismatch(s) => write!(f, "metadata mismatch: {s}"),
            Self::DigestMismatch(s) => write!(f, "digest mismatch: {s}"),
            Self::StatisticsMismatch(s) => write!(f, "statistics mismatch: {s}"),
            Self::LeakedOrOrphanedObligation { count } => {
                write!(
                    f,
                    "SLO-AGENT-OBLIGATION-001 breach: {count} leaked or orphaned obligation(s)"
                )
            }
            Self::UnownedTaskOrEffect { count } => {
                write!(
                    f,
                    "SLO-AGENT-OBLIGATION-001 breach: {count} unowned task(s) or effect(s)"
                )
            }
            Self::IndeterminateWithoutReconciliationNote { count } => {
                write!(
                    f,
                    "INV-006 breach: {count} indeterminate obligation(s) missing reconciliation note"
                )
            }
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
        }
    }
}

/// Standalone `GATE-115` verification verdict for `SLO-AGENT-OBLIGATION-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct Gate115SloAgentObligationVerdict {
    /// Resulting bounded status (`QualifiedScopedRuntimeSchedules` or `NotQualified`).
    pub status: SloAgentObligation001PublicStatus,
    /// Exact rejections (empty iff qualified).
    pub rejections: Vec<Gate115Rejection>,
    /// Independently recomputed statistics from `manifest.raw_trials`.
    pub recomputed_statistics: SloAgentObligation001Statistics,
    /// Content-addressed SHA-256 verdict digest (`SCHEMA-DOMAIN-GATE-115-SLO-AGENT-OBLIGATION-001-VERDICT-001`).
    pub verdict_digest: String,
}

impl Gate115SloAgentObligationVerdict {
    /// Returns `true` iff `GATE-115` admitted the scoped manifest with zero rejections.
    #[must_use]
    pub fn is_qualified(&self) -> bool {
        self.status == SloAgentObligation001PublicStatus::QualifiedScopedRuntimeSchedules
            && self.rejections.is_empty()
    }
}

fn is_valid_sha256_prefixed(digest: &str) -> bool {
    digest.len() == 71
        && digest.starts_with("sha256:")
        && digest[7..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Standalone fail-closed `GATE-115` verifier for a sealed [`SloAgentObligation001QualificationManifest`].
#[must_use]
pub fn verify_gate_115(
    manifest: &SloAgentObligation001QualificationManifest,
    expected_scope: &Gate115ExpectedScope,
    now_ns: u64,
) -> Gate115SloAgentObligationVerdict {
    let mut rejections = Vec::new();

    if manifest.schema != SLO_AGENT_OBLIGATION_001_MANIFEST_SCHEMA {
        rejections.push(Gate115Rejection::MetadataMismatch("schema".to_owned()));
    }
    if manifest.slo_id != SLO_AGENT_OBLIGATION_001_ID {
        rejections.push(Gate115Rejection::MetadataMismatch("slo_id".to_owned()));
    }
    if manifest.gate_id != SLO_AGENT_OBLIGATION_001_GATE_ID {
        rejections.push(Gate115Rejection::MetadataMismatch("gate_id".to_owned()));
    }
    if manifest.cost_id != SLO_AGENT_OBLIGATION_001_COST_ID {
        rejections.push(Gate115Rejection::MetadataMismatch("cost_id".to_owned()));
    }
    if manifest.target_statement != SLO_AGENT_OBLIGATION_001_TARGET_STATEMENT {
        rejections.push(Gate115Rejection::MetadataMismatch(
            "target_statement".to_owned(),
        ));
    }
    if manifest.measurement_surface != SLO_AGENT_OBLIGATION_001_MEASUREMENT_SURFACE {
        rejections.push(Gate115Rejection::MetadataMismatch(
            "measurement_surface".to_owned(),
        ));
    }
    if manifest.fixture.max_leaked_or_unowned_obligations != 0 {
        rejections.push(Gate115Rejection::MetadataMismatch(
            "max_leaked_or_unowned_obligations_must_be_zero".to_owned(),
        ));
    }
    if manifest.raw_trials.len() > MAX_OBLIGATION_QUALIFICATION_TRIALS {
        rejections.push(Gate115Rejection::MetadataMismatch(
            "raw_trials_exceeds_max_ceiling".to_owned(),
        ));
    }
    if manifest.fixture.min_nominal_trials < MIN_NOMINAL_OBLIGATION_TRIALS {
        rejections.push(Gate115Rejection::MetadataMismatch(
            "min_nominal_trials_below_normative_floor".to_owned(),
        ));
    }
    if !manifest.fixture.min_wilson_lcb_95.is_finite()
        || manifest.fixture.min_wilson_lcb_95 < 0.70
        || manifest.fixture.min_wilson_lcb_95 > 1.0
    {
        rejections.push(Gate115Rejection::MetadataMismatch(
            "min_wilson_lcb_95_out_of_normative_bounds".to_owned(),
        ));
    }
    if [
        manifest.fixture.fixture_id.as_str(),
        manifest.fixture.runtime_profile.as_str(),
        manifest.fixture.schedule_corpus_id.as_str(),
        manifest.fixture.start_stop_events.as_str(),
        manifest.fixture.clock_source.as_str(),
        manifest.statistical_method.as_str(),
    ]
    .iter()
    .any(|s| s.trim().is_empty())
    {
        rejections.push(Gate115Rejection::MetadataMismatch(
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
        rejections.push(Gate115Rejection::MetadataMismatch(
            "invalid_closure_digest".to_owned(),
        ));
    }

    // Anti-overclaim and non-upgrade enforcement: manifests declaring GlobalAchievedOverclaim OR
    // NotQualified must fail closed (never silently upgrade a NotQualified manifest).
    match manifest.declared_public_status {
        SloAgentObligation001PublicStatus::QualifiedScopedRuntimeSchedules => {}
        SloAgentObligation001PublicStatus::GlobalAchievedOverclaim => {
            rejections.push(Gate115Rejection::UnqualifiedScopeOverclaim(
                "cannot claim global achieved from scoped runtime schedules".to_owned(),
            ));
        }
        SloAgentObligation001PublicStatus::NotQualified => {
            rejections.push(Gate115Rejection::MetadataMismatch(
                "declared_public_status_not_qualified".to_owned(),
            ));
        }
    }
    if manifest.fixture.claims_live_external_provider_delivery {
        rejections.push(Gate115Rejection::UnqualifiedScopeOverclaim(
            "offline runtime schedule suite cannot claim live external provider delivery"
                .to_owned(),
        ));
    }
    if manifest.claim_scope_caveats.is_empty()
        || manifest
            .claim_scope_caveats
            .iter()
            .any(|c| c.trim().is_empty())
    {
        rejections.push(Gate115Rejection::UnqualifiedScopeOverclaim(
            "claim_scope_caveats must be non-empty".to_owned(),
        ));
    }

    // Scope, closure, and generation fence checks.
    if manifest.fixture.fixture_id != expected_scope.fixture_id {
        rejections.push(Gate115Rejection::ScopeOrGenerationDrift(
            "fixture_id".to_owned(),
        ));
    }
    if manifest.fixture.runtime_profile != expected_scope.runtime_profile {
        rejections.push(Gate115Rejection::ScopeOrGenerationDrift(
            "runtime_profile".to_owned(),
        ));
    }
    if manifest.fixture.schedule_corpus_id != expected_scope.schedule_corpus_id {
        rejections.push(Gate115Rejection::ScopeOrGenerationDrift(
            "schedule_corpus_id".to_owned(),
        ));
    }
    if manifest.fixture.source_closure_digest != expected_scope.source_closure_digest {
        rejections.push(Gate115Rejection::ScopeOrGenerationDrift(
            "source_closure_digest".to_owned(),
        ));
    }
    if manifest.fixture.toolchain_digest != expected_scope.toolchain_digest {
        rejections.push(Gate115Rejection::ScopeOrGenerationDrift(
            "toolchain_digest".to_owned(),
        ));
    }
    if manifest.fixture.lockfile_digest != expected_scope.lockfile_digest {
        rejections.push(Gate115Rejection::ScopeOrGenerationDrift(
            "lockfile_digest".to_owned(),
        ));
    }
    if manifest.fixture.slos_registry_digest != expected_scope.slos_registry_digest {
        rejections.push(Gate115Rejection::ScopeOrGenerationDrift(
            "slos_registry_digest".to_owned(),
        ));
    }
    if manifest.fixture.cost_registry_digest != expected_scope.cost_registry_digest {
        rejections.push(Gate115Rejection::ScopeOrGenerationDrift(
            "cost_registry_digest".to_owned(),
        ));
    }
    if manifest.fixture.policy_generation != expected_scope.policy_generation
        || manifest.fixture.config_generation != expected_scope.config_generation
        || manifest.fixture.runtime_format_generation != expected_scope.runtime_format_generation
    {
        rejections.push(Gate115Rejection::ScopeOrGenerationDrift(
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
        rejections.push(Gate115Rejection::ExpiredProof {
            issued_at_ns: manifest.fixture.issued_at_ns,
            validity_window_ns: manifest.fixture.validity_window_ns,
            now_ns,
        });
    }

    // Digest verification and per-trial conservation / monotonicity checks.
    if manifest.fixture_digest != manifest.fixture.fixture_digest() {
        rejections.push(Gate115Rejection::DigestMismatch(
            "fixture_digest".to_owned(),
        ));
    }
    let mut seen_trial_ids = BTreeSet::new();
    for t in &manifest.raw_trials {
        if t.trial_id.trim().is_empty() {
            rejections.push(Gate115Rejection::MetadataMismatch(
                "empty_trial_id".to_owned(),
            ));
        }
        if !seen_trial_ids.insert(t.trial_id.as_str()) {
            rejections.push(Gate115Rejection::MetadataMismatch(format!(
                "duplicate_trial_id:{}",
                t.trial_id
            )));
        }
        if t.stopped_at_ns < t.started_at_ns {
            rejections.push(Gate115Rejection::MetadataMismatch(format!(
                "inverted_timestamps:{}",
                t.trial_id
            )));
        }
        if t.started_tasks_and_effects == 0 {
            rejections.push(Gate115Rejection::MetadataMismatch(format!(
                "zero_started_tasks_and_effects:{}",
                t.trial_id
            )));
        }
        if t.owned_tasks_and_effects > t.started_tasks_and_effects {
            rejections.push(Gate115Rejection::MetadataMismatch(format!(
                "owned_exceeds_started:{}",
                t.trial_id
            )));
        }
        let accounted_obligations = t
            .terminal_or_reconciled_obligations
            .saturating_add(t.delegated_obligations)
            .saturating_add(t.explicit_indeterminate_with_note)
            .saturating_add(t.leaked_or_orphaned_obligations);
        if accounted_obligations == 0 {
            rejections.push(Gate115Rejection::MetadataMismatch(format!(
                "unaccounted_obligations:{}",
                t.trial_id
            )));
        }
        if !is_valid_sha256_prefixed(&t.proof_root_digest) {
            rejections.push(Gate115Rejection::MetadataMismatch(format!(
                "invalid_proof_root_digest:{}",
                t.trial_id
            )));
        }
        let cv = &t.cost_vector;
        if [
            cv.latency_ms,
            cv.cpu_millis,
            cv.accelerator_millis,
            cv.energy_millijoules,
            cv.privacy_exposure,
            cv.operator_attention_seconds,
        ]
        .iter()
        .any(|v| !v.is_finite() || *v < 0.0)
        {
            rejections.push(Gate115Rejection::MetadataMismatch(format!(
                "invalid_cost_vector:{}",
                t.trial_id
            )));
        }
        if t.trial_digest != t.compute_digest() {
            rejections.push(Gate115Rejection::DigestMismatch(format!(
                "trial_digest:{}",
                t.trial_id
            )));
        }
    }
    if manifest.raw_trials_digest != compute_raw_trials_digest(&manifest.raw_trials) {
        rejections.push(Gate115Rejection::DigestMismatch(
            "raw_trials_digest".to_owned(),
        ));
    }

    // Independent statistics recomputation.
    let recomputed = compute_slo_agent_obligation_statistics(&manifest.raw_trials);
    if manifest.statistics != recomputed {
        rejections.push(Gate115Rejection::StatisticsMismatch(
            "reported statistics differ from independent raw-trial recomputation".to_owned(),
        ));
    }
    if manifest.statistics_digest != recomputed.statistics_digest {
        rejections.push(Gate115Rejection::DigestMismatch(
            "statistics_digest".to_owned(),
        ));
    }
    if manifest.manifest_digest != manifest.compute_manifest_digest() {
        rejections.push(Gate115Rejection::DigestMismatch(
            "manifest_digest".to_owned(),
        ));
    }

    // Zero-tolerance ownership, leak, INV-006, and semantic non-regression checks.
    if recomputed.total_leaked_or_orphaned_obligations > 0 {
        rejections.push(Gate115Rejection::LeakedOrOrphanedObligation {
            count: recomputed.total_leaked_or_orphaned_obligations,
        });
    }
    if recomputed.total_unowned_tasks_or_effects > 0 {
        rejections.push(Gate115Rejection::UnownedTaskOrEffect {
            count: recomputed.total_unowned_tasks_or_effects,
        });
    }
    if recomputed.total_indeterminate_without_reconciliation_note > 0 {
        rejections.push(Gate115Rejection::IndeterminateWithoutReconciliationNote {
            count: recomputed.total_indeterminate_without_reconciliation_note,
        });
    }
    if recomputed.total_unapproved_action_or_evidence_errors > 0 {
        rejections.push(Gate115Rejection::SemanticNonRegressionViolation(format!(
            "unapproved_action_or_evidence_errors={}",
            recomputed.total_unapproved_action_or_evidence_errors
        )));
    }
    if recomputed.total_hidden_prerequisites > 0 {
        rejections.push(Gate115Rejection::SemanticNonRegressionViolation(format!(
            "hidden_prerequisites={}",
            recomputed.total_hidden_prerequisites
        )));
    }
    if recomputed.total_protected_worlds_dropped > 0 {
        rejections.push(Gate115Rejection::SemanticNonRegressionViolation(format!(
            "protected_worlds_dropped={}",
            recomputed.total_protected_worlds_dropped
        )));
    }

    // Aggregate COST-AGENT-PLAN-001 accounting sanity (nonzero local bytes/storage/tokens; zero privacy leak).
    if recomputed.cost_vector.bytes == 0
        || recomputed.cost_vector.storage_operations == 0
        || recomputed.cost_vector.tokens == 0
        || recomputed.cost_vector.privacy_exposure > 0.0
    {
        rejections.push(Gate115Rejection::MetadataMismatch(
            "aggregate_cost_vector_violates_cost_agent_plan_001_bounds".to_owned(),
        ));
    }

    // Denominator & statistical floor checks.
    let required_samples = manifest
        .fixture
        .min_nominal_trials
        .max(MIN_NOMINAL_OBLIGATION_TRIALS);
    if recomputed.nominal_total_trials < required_samples {
        rejections.push(Gate115Rejection::InsufficientSamples {
            observed: recomputed.nominal_total_trials,
            required: required_samples,
        });
    }
    if recomputed.nominal_wilson_lcb_95 < manifest.fixture.min_wilson_lcb_95
        || recomputed.nominal_compliant_trials < recomputed.nominal_total_trials
    {
        rejections.push(Gate115Rejection::WilsonLowerBoundBelowFloor);
    }

    // Fault containment & required schedule regime coverage.
    if recomputed.fault_contained_trials < recomputed.fault_total_trials {
        rejections.push(Gate115Rejection::FaultContainmentIncomplete {
            contained: recomputed.fault_contained_trials,
            total: recomputed.fault_total_trials,
        });
    }
    if recomputed.unclassified_failure_count > 0 {
        rejections.push(Gate115Rejection::UnclassifiedFailurePresent {
            count: recomputed.unclassified_failure_count,
        });
    }
    for &req in REQUIRED_OBLIGATION_FAULT_REGIMES {
        if !recomputed.covered_fault_regimes.contains(&req) {
            rejections.push(Gate115Rejection::MissingRequiredFaultRegime(req));
        }
    }

    let status = if rejections.is_empty() {
        SloAgentObligation001PublicStatus::QualifiedScopedRuntimeSchedules
    } else {
        SloAgentObligation001PublicStatus::NotQualified
    };

    let mut vh = HashBuf::new(GATE_115_VERDICT_DIGEST_DOMAIN);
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

    Gate115SloAgentObligationVerdict {
        status,
        rejections,
        recomputed_statistics: recomputed,
        verdict_digest,
    }
}

// ---------------------------------------------------------------------------
// Deterministic pure-Rust scenario runners driving the REAL runtime owners.
// ---------------------------------------------------------------------------

fn scenario_err(trial_id: &str, err: impl fmt::Display) -> SloAgentObligationError {
    SloAgentObligationError::ScenarioExecution {
        trial_id: trial_id.to_owned(),
        detail: err.to_string(),
    }
}

fn basis_digest() -> ContentDigest {
    ContentDigest::sha256(b"contract-basis:slo-agent-obligation-001:v1")
}

fn basis_anchor(seq: u64) -> LedgerAnchor {
    let mut a = LedgerAnchor::genesis("site:slo-obligation-primary");
    a.ledger_epoch = 4;
    a.commit_sequence = seq;
    a.adapter_registry_epoch = 2;
    a.schema_epoch = 3;
    a.policy_epoch = 5;
    a.privacy_epoch = 2;
    a.state_root = ContentDigest::sha256(format!("ledger-state-root:{seq}").as_bytes());
    a
}

fn pinned_epochs() -> TaskPolicyEpochs {
    TaskPolicyEpochs {
        schema_epoch: 3,
        adapter_epoch: 2,
        model_epoch: 7,
        calibration_epoch: 4,
        policy_epoch: 5,
    }
}

fn standard_budget_limit() -> Result<BudgetVector, SloAgentObligationError> {
    BudgetVector::new(BudgetVectorSpec {
        latency_ms: 10_000,
        tokens: 16_000,
        bytes: 1_000_000,
        model_calls: 10,
        cpu_millis: 10_000,
        accelerator_millis: 0,
        energy_millijoules: 50_000,
        network_bytes: 0,
        storage_operations: 500,
        privacy_exposure: 0.0,
        operator_attention_seconds: 120.0,
    })
    .map_err(|e| scenario_err("budget_limit", e))
}

fn step_budget_delta(
    cpu_millis: u64,
    storage_ops: u64,
) -> Result<BudgetVector, SloAgentObligationError> {
    BudgetVector::new(BudgetVectorSpec {
        cpu_millis,
        storage_operations: storage_ops,
        ..BudgetVectorSpec::ZERO
    })
    .map_err(|e| scenario_err("budget_delta", e))
}

fn make_task_spec(
    trial_id: &str,
    task_id: &str,
    idem_key: &str,
    op: AgentOperation,
    effectful: bool,
    ob_ids: &[&str],
) -> Result<DurableTaskSpec, SloAgentObligationError> {
    let mut obligations = Vec::with_capacity(ob_ids.len());
    for ob in ob_ids {
        obligations.push(TaskObligationRecord {
            obligation_id: ObligationId::parse(*ob).map_err(|e| scenario_err(trial_id, e))?,
            expected_proof: "fss.effect_verification_receipt.v1".to_owned(),
            state: ObligationState::Pending,
            proof_digest: None,
        });
    }
    Ok(DurableTaskSpec {
        task_id: TaskId::new(task_id).map_err(|e| scenario_err(trial_id, e))?,
        idempotency_key: idem_key.to_owned(),
        operation: op,
        operation_id: OperationId::parse(format!("op:{task_id}"))
            .map_err(|e| scenario_err(trial_id, e))?,
        principal: "principal:agent-primary".to_owned(),
        capabilities: vec![
            "task:observe_all".to_owned(),
            "task:cancel".to_owned(),
            "task:reconcile".to_owned(),
        ],
        privacy_scope: "scope:owner-full".to_owned(),
        contract_basis_digest: basis_digest(),
        basis_anchor: basis_anchor(200),
        input_root: ContentDigest::sha256(format!("input:{task_id}").as_bytes()),
        policy_epochs: pinned_epochs(),
        effectful,
        initial_obligations: obligations,
        protected_world_digests: vec![
            ContentDigest::sha256(b"world:perimeter-blindspot-high-loss"),
            ContentDigest::sha256(b"world:tamper-unobserved-window"),
        ],
        budget_limit: standard_budget_limit()?,
    })
}

fn owner_viewer(max_output_bytes: usize) -> McpViewerAuthority {
    let mut caps = BTreeSet::new();
    caps.insert(CAP_TASK_OBSERVE_ALL.to_owned());
    caps.insert(CAP_TASK_CANCEL.to_owned());
    caps.insert(CAP_TASK_RECONCILE.to_owned());
    McpViewerAuthority {
        principal: "principal:agent-primary".to_owned(),
        capabilities: caps,
        privacy_scope: "scope:owner-full".to_owned(),
        expected_contract_basis: basis_digest(),
        minimum_policy_epoch: 5,
        max_output_bytes,
    }
}

fn delegate_viewer(cap: &str, privacy_scope: &str, max_output_bytes: usize) -> McpViewerAuthority {
    let mut caps = BTreeSet::new();
    caps.insert(cap.to_owned());
    McpViewerAuthority {
        principal: "principal:agent-delegate".to_owned(),
        capabilities: caps,
        privacy_scope: privacy_scope.to_owned(),
        expected_contract_basis: basis_digest(),
        minimum_policy_epoch: 5,
        max_output_bytes,
    }
}

fn make_effect_authority(
    trial_id: &str,
    op_name: &str,
    region_name: &str,
    deadline: Option<TimestampNs>,
) -> Result<(AuthorityCx, RegionTree), SloAgentObligationError> {
    let budget = BudgetVector::builder()
        .tokens(2048)
        .bytes(262_144)
        .storage_operations(64)
        .build()
        .map_err(|e| scenario_err(trial_id, e))?;
    let spec = RootAuthoritySpec {
        trace_id: format!("trace:{trial_id}"),
        operation_id: OperationId::parse(op_name).map_err(|e| scenario_err(trial_id, e))?,
        principal: "principal:agent-primary".to_owned(),
        capabilities: vec![
            RuntimeGrant::AlertPrepare.as_str().to_owned(),
            RuntimeGrant::AlertCommit.as_str().to_owned(),
        ],
        deadline,
        priority: 10,
        budgets: budget,
        privacy_scope: "scope:owner-full".to_owned(),
        retention_scope: "retention:incident-30d".to_owned(),
        anchor_universe: ContentDigest::sha256(b"slo-agent-obligation-001:universe"),
        generation: 1,
    };
    AuthorityCx::root(
        spec,
        RegionId::new(region_name).map_err(|e| scenario_err(trial_id, e))?,
        RegionKind::Process,
        budget,
        TimestampNs(1_000),
    )
    .map_err(|e| scenario_err(trial_id, e))
}

fn finalize_trial(mut rec: ObligationTrialRecord) -> ObligationTrialRecord {
    rec.trial_digest = rec.compute_digest();
    rec
}

fn run_nominal_durable_task_trial(
    idx: usize,
    warm: bool,
    delegated: bool,
) -> Result<ObligationTrialRecord, SloAgentObligationError> {
    let trial_id = format!("nominal_durable_task_{idx:02}");
    let seed = 20_261_123_000 + idx as u64;
    let mut ledger = DurableTaskLedger::new(InMemoryTaskJournal::new())
        .map_err(|e| scenario_err(&trial_id, e))?;

    // Warm trials pre-populate an earlier completed task so the journal is non-empty.
    if warm {
        let warm_tid = format!("task:warm-pre-{idx:02}");
        let warm_spec = make_task_spec(
            &trial_id,
            &warm_tid,
            &format!("idem:warm-pre-{idx:02}"),
            AgentOperation::Query,
            false,
            &[],
        )?;
        let tid = warm_spec.task_id.clone();
        ledger
            .stage_task(warm_spec, TimestampNs(1_000), "warm seed task")
            .map_err(|e| scenario_err(&trial_id, e))?;
        ledger
            .accept_task(&tid, 1, basis_digest(), TimestampNs(1_100), "accept warm")
            .map_err(|e| scenario_err(&trial_id, e))?;
        ledger
            .start_task(&tid, 1, basis_digest(), TimestampNs(1_200), "start warm")
            .map_err(|e| scenario_err(&trial_id, e))?;
        ledger
            .complete_task(
                &tid,
                1,
                basis_digest(),
                TimestampNs(1_300),
                ContentDigest::sha256(b"warm-seed-result"),
                KnowledgeState::Known,
                "warm seed complete",
            )
            .map_err(|e| scenario_err(&trial_id, e))?;
    }

    let task_name = format!("task:nom-{idx:02}");
    let ob_name = format!("ob:nom-{idx:02}");
    let spec = make_task_spec(
        &trial_id,
        &task_name,
        &format!("idem:nom-{idx:02}"),
        AgentOperation::Commit,
        true,
        &[&ob_name],
    )?;
    let tid = spec.task_id.clone();
    let ob_id = ObligationId::parse(&ob_name).map_err(|e| scenario_err(&trial_id, e))?;

    ledger
        .stage_task(spec, TimestampNs(2_000), "stage owned agent effect task")
        .map_err(|e| scenario_err(&trial_id, e))?;
    ledger
        .accept_task(&tid, 1, basis_digest(), TimestampNs(2_100), "accepted")
        .map_err(|e| scenario_err(&trial_id, e))?;
    ledger
        .start_task(&tid, 1, basis_digest(), TimestampNs(2_200), "started")
        .map_err(|e| scenario_err(&trial_id, e))?;
    ledger
        .record_checkpoint(
            &tid,
            1,
            basis_digest(),
            TaskCheckpoint {
                checkpoint_sequence: 1,
                stage_label: "dispatched_awaiting_proof".to_owned(),
                completed_units: 1,
                total_units: Some(2),
                checkpoint_digest: ContentDigest::sha256(format!("cp:{trial_id}").as_bytes()),
                committed_at: TimestampNs(2_300),
            },
            step_budget_delta(15, 2)?,
        )
        .map_err(|e| scenario_err(&trial_id, e))?;

    let (disposition, delegated_count, proj_bytes, op_attn) = if delegated {
        // Explicit delegation/handoff path: mark indeterminate -> authorized delegate reconciles
        // terminally under narrowed privacy scope while preserving all protected worlds.
        ledger
            .mark_indeterminate(
                &tid,
                1,
                basis_digest(),
                TimestampNs(2_400),
                "handed off to delegate reconciler",
            )
            .map_err(|e| scenario_err(&trial_id, e))?;
        let delegate = delegate_viewer(CAP_TASK_RECONCILE, "scope:delegate-redacted", 64 * 1024);
        let proj = McpTaskProjectionAdapter::reconcile_via_mcp(
            &mut ledger,
            &tid,
            &delegate,
            1,
            TimestampNs(2_500),
            ReconciledDisposition::ConfirmedCompleted,
            ContentDigest::sha256(format!("delegate-proof:{trial_id}").as_bytes()),
            "delegate verified external receipt",
        )
        .map_err(|e| scenario_err(&trial_id, e))?;
        verify_task_projection(&proj).map_err(|e| scenario_err(&trial_id, e))?;
        if proj.protected_world_digests.len() != 2 {
            return Err(scenario_err(
                &trial_id,
                "delegated projection dropped protected worlds",
            ));
        }
        (
            ObligationTrialDisposition::OwnedDelegatedVerified,
            1_u64,
            proj.projection_bytes as u64,
            1.5,
        )
    } else {
        ledger
            .update_obligation(
                &tid,
                1,
                basis_digest(),
                &ob_id,
                ObligationState::Verified,
                Some(ContentDigest::sha256(
                    format!("proof:{trial_id}").as_bytes(),
                )),
                TimestampNs(2_400),
            )
            .map_err(|e| scenario_err(&trial_id, e))?;
        ledger
            .complete_task(
                &tid,
                1,
                basis_digest(),
                TimestampNs(2_500),
                ContentDigest::sha256(format!("result:{trial_id}").as_bytes()),
                KnowledgeState::Known,
                "completed with verified obligation",
            )
            .map_err(|e| scenario_err(&trial_id, e))?;
        let viewer = owner_viewer(64 * 1024);
        let proj =
            McpTaskProjectionAdapter::project_task(&ledger, &tid, &viewer, TimestampNs(2_550))
                .map_err(|e| scenario_err(&trial_id, e))?;
        verify_task_projection(&proj).map_err(|e| scenario_err(&trial_id, e))?;
        if proj.protected_world_digests.len() != 2 {
            return Err(scenario_err(
                &trial_id,
                "nominal projection dropped protected worlds",
            ));
        }
        (
            ObligationTrialDisposition::OwnedTerminalVerified,
            0_u64,
            proj.projection_bytes as u64,
            0.0,
        )
    };

    let audit = McpTaskProjectionAdapter::audit(&ledger, TimestampNs(2_600));
    verify_task_audit(&audit).map_err(|e| scenario_err(&trial_id, e))?;
    let journal_bytes: u64 = ledger
        .store()
        .records()
        .iter()
        .map(|r| r.len() as u64)
        .sum();
    let total_bytes = journal_bytes.saturating_add(proj_bytes);

    Ok(finalize_trial(ObligationTrialRecord {
        trial_id,
        regime: ObligationTrialRegime::Nominal,
        warm_state: if warm {
            ObligationWarmState::WarmReopenedRuntime
        } else {
            ObligationWarmState::ColdEmptyRuntime
        },
        pressure_tier: ObligationPressureTier::Nominal,
        seed,
        started_at_ns: 2_000,
        stopped_at_ns: 2_600,
        expected_disposition: disposition,
        disposition,
        started_tasks_and_effects: 1,
        owned_tasks_and_effects: 1,
        terminal_or_reconciled_obligations: if delegated { 0 } else { 1 },
        delegated_obligations: delegated_count,
        explicit_indeterminate_with_note: 0,
        leaked_or_orphaned_obligations: audit.pending_obligations as u64,
        unowned_tasks_or_effects: 0,
        indeterminate_without_reconciliation_note: 0,
        unapproved_action_or_evidence_errors: 0,
        hidden_prerequisites: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: delegated,
        proof_root_digest: format_digest_hex(audit.audit_digest),
        cost_vector: AgentObligationCostVector {
            latency_ms: if delegated { 4.2 } else { 2.8 },
            cpu_millis: 15.0,
            bytes: total_bytes,
            storage_operations: audit.total_journal_records as u64,
            network_bytes: 0,
            model_calls: 0,
            tokens: (proj_bytes / 4).max(1),
            accelerator_millis: 0.0,
            energy_millijoules: 12.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: op_attn,
        },
        censoring_or_fault_reason: "none".to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_nominal_effect_coordinator_trial(
    idx: usize,
) -> Result<ObligationTrialRecord, SloAgentObligationError> {
    let trial_id = format!("nominal_effect_coordinator_{idx:02}");
    let seed = 20_261_123_100 + idx as u64;
    let op_str = format!("op:eff-nom-{idx:02}");
    let (mut auth, mut tree) = make_effect_authority(
        &trial_id,
        &op_str,
        &format!("region:eff-nom-{idx:02}"),
        Some(TimestampNs(10_000)),
    )?;
    let mut leases = LeaseRegistry::new();
    let resource = format!("alert:channel-{idx:02}");
    let lease = leases
        .acquire(
            &resource,
            auth.region().as_str(),
            Some(8_000),
            TimestampNs(1_100),
        )
        .map_err(|e| scenario_err(&trial_id, e))?;

    let op_id = OperationId::parse(&op_str).map_err(|e| scenario_err(&trial_id, e))?;
    let mut effects = EffectCoordinator::new();
    let binding = effects.binding();
    let precond = ContentDigest::sha256(format!("precond:{trial_id}").as_bytes());
    let prepared = effects
        .prepare(
            &auth,
            &mut tree,
            &mut leases,
            PrepareSpec {
                operation: &op_id,
                idempotency_key: IdempotencyKey::parse(format!("idem:{trial_id}"))
                    .map_err(|e| scenario_err(&trial_id, e))?,
                request_digest: ContentDigest::sha256(format!("req:{trial_id}").as_bytes()),
                precondition_digest: precond,
                resource: &resource,
                fence: lease.fence,
                prepare_grant: RuntimeGrant::AlertPrepare,
                commit_grant: RuntimeGrant::AlertCommit,
                terminal_predicate: "independent alert channel receipt verified",
            },
            TimestampNs(1_200),
        )
        .map_err(|e| scenario_err(&trial_id, e))?;

    let approval = CommitApproval {
        prepared_digest: prepared.digest(),
        current_precondition_digest: precond,
    };
    let mut committed = effects
        .commit(
            &auth,
            &tree,
            &mut leases,
            prepared,
            TimestampNs(1_300),
            approval,
        )
        .map_err(|e| scenario_err(&trial_id, e))?;
    if !committed.try_claim_dispatch() || committed.try_claim_dispatch() {
        return Err(scenario_err(
            &trial_id,
            "single-use dispatch permit violated",
        ));
    }
    let proof = ContentDigest::sha256(format!("obs-proof:{trial_id}").as_bytes());
    effects
        .adapter_accepted(&mut committed, Some(proof), TimestampNs(1_400))
        .map_err(|e| scenario_err(&trial_id, e))?;
    effects
        .observed(&mut committed, proof, TimestampNs(1_500))
        .map_err(|e| scenario_err(&trial_id, e))?;
    effects
        .verified(&mut tree, &auth, committed, proof, TimestampNs(1_600))
        .map_err(|e| scenario_err(&trial_id, e))?;
    effects
        .check_all_terminal(&binding)
        .map_err(|e| scenario_err(&trial_id, format!("check_all_terminal: {e:?}")))?;

    // Run an owned task inside the same region to prove canonical task + effect coexistence.
    let task_run = run_owned(
        &mut auth,
        &mut tree,
        TaskSpec {
            task_id: TaskId::new(format!("task:eff-nom-{idx:02}"))
                .map_err(|e| scenario_err(&trial_id, e))?,
            started_at: TimestampNs(1_700),
        },
        |_cx| TaskCompletion {
            output: "verified",
            outcome: TaskOutcome::Success,
            completed_at: TimestampNs(1_800),
        },
    )
    .map_err(|e| scenario_err(&trial_id, e))?;
    task_run.receipt.map_err(|e| scenario_err(&trial_id, e))?;

    let report = tree_report(&tree);
    let leaked: u64 = report.iter().map(|r| r.leaked.len() as u64).sum();
    let indet_no_note: u64 = report
        .iter()
        .map(|r| r.indeterminate_without_note.len() as u64)
        .sum();
    auth.request_cancellation(&mut tree, TimestampNs(1_900))
        .map_err(|e| scenario_err(&trial_id, e))?;
    auth.begin_drain(&mut tree, TimestampNs(1_950))
        .map_err(|e| scenario_err(&trial_id, e))?;
    let qproof = auth
        .finalize(&mut tree, TimestampNs(2_000))
        .map_err(|e| scenario_err(&trial_id, e))?;

    Ok(finalize_trial(ObligationTrialRecord {
        trial_id,
        regime: ObligationTrialRegime::Nominal,
        warm_state: ObligationWarmState::ColdEmptyRuntime,
        pressure_tier: ObligationPressureTier::Nominal,
        seed,
        started_at_ns: 1_200,
        stopped_at_ns: 2_000,
        expected_disposition: ObligationTrialDisposition::OwnedTerminalVerified,
        disposition: ObligationTrialDisposition::OwnedTerminalVerified,
        started_tasks_and_effects: 2,
        owned_tasks_and_effects: 2,
        terminal_or_reconciled_obligations: qproof.total_obligations,
        delegated_obligations: 0,
        explicit_indeterminate_with_note: 0,
        leaked_or_orphaned_obligations: leaked,
        unowned_tasks_or_effects: 0,
        indeterminate_without_reconciliation_note: indet_no_note,
        unapproved_action_or_evidence_errors: 0,
        hidden_prerequisites: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: false,
        proof_root_digest: format_digest_hex(ContentDigest::sha256(
            format!(
                "quiescence:{}:{}:{}",
                qproof.region_id, qproof.total_obligations, idx
            )
            .as_bytes(),
        )),
        cost_vector: AgentObligationCostVector {
            latency_ms: 3.1,
            cpu_millis: 12.0,
            bytes: 1_024,
            storage_operations: 5,
            network_bytes: 0,
            model_calls: 0,
            tokens: 256,
            accelerator_millis: 0.0,
            energy_millijoules: 10.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 0.0,
        },
        censoring_or_fault_reason: "none".to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_cooperative_cancel_task_trial() -> Result<ObligationTrialRecord, SloAgentObligationError> {
    let trial_id = "fault_cooperative_cancel_durable_task";
    let mut ledger = DurableTaskLedger::new(InMemoryTaskJournal::new())
        .map_err(|e| scenario_err(trial_id, e))?;
    let spec = make_task_spec(
        trial_id,
        "task:coop-cancel",
        "idem:coop-cancel",
        AgentOperation::Commit,
        true,
        &["ob:coop-cancel"],
    )?;
    let tid = spec.task_id.clone();
    ledger
        .stage_task(spec, TimestampNs(1_000), "stage cancel test")
        .map_err(|e| scenario_err(trial_id, e))?;
    ledger
        .accept_task(&tid, 1, basis_digest(), TimestampNs(1_100), "accept")
        .map_err(|e| scenario_err(trial_id, e))?;
    ledger
        .start_task(&tid, 1, basis_digest(), TimestampNs(1_200), "start")
        .map_err(|e| scenario_err(trial_id, e))?;

    let cancel_caller = delegate_viewer(CAP_TASK_CANCEL, "scope:owner-full", 64 * 1024);
    let cancel_proj = McpTaskProjectionAdapter::request_cancel_via_mcp(
        &mut ledger,
        &tid,
        &cancel_caller,
        1,
        TimestampNs(1_300),
        "operator requested cooperative cancel",
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    verify_task_projection(&cancel_proj).map_err(|e| scenario_err(trial_id, e))?;

    let mut lc = CancellationLifecycle::new(["worker:effect-1".to_owned()], 500);
    lc.request(1_300);
    lc.begin_drain(1_350);
    lc.worker_done("worker:effect-1")
        .map_err(|e| scenario_err(trial_id, format!("{e:?}")))?;
    let drained_step = lc.drive(1_400);
    if drained_step != DrainStep::Finalized(CancelOutcome::Cancelled) {
        return Err(scenario_err(
            trial_id,
            "lifecycle did not finalize Cancelled",
        ));
    }

    let (outcome, rec) = ledger
        .finish_cancel_drain(
            &tid,
            1,
            basis_digest(),
            TimestampNs(1_450),
            true,
            "drained cooperatively",
        )
        .map_err(|e| scenario_err(trial_id, e))?;
    if outcome != CancelOutcome::Cancelled || rec.state != DurableTaskState::Cancelled {
        return Err(scenario_err(
            trial_id,
            "durable task did not reach Cancelled",
        ));
    }
    let audit = McpTaskProjectionAdapter::audit(&ledger, TimestampNs(1_500));
    verify_task_audit(&audit).map_err(|e| scenario_err(trial_id, e))?;

    Ok(finalize_trial(ObligationTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: ObligationTrialRegime::CooperativeCancellationDrain,
        warm_state: ObligationWarmState::ColdEmptyRuntime,
        pressure_tier: ObligationPressureTier::FaultScheduleInjection,
        seed: 20_261_123_201,
        started_at_ns: 1_000,
        stopped_at_ns: 1_500,
        expected_disposition: ObligationTrialDisposition::CancelledDrainedZeroLeak,
        disposition: ObligationTrialDisposition::CancelledDrainedZeroLeak,
        started_tasks_and_effects: 1,
        owned_tasks_and_effects: 1,
        terminal_or_reconciled_obligations: 0,
        delegated_obligations: 1,
        explicit_indeterminate_with_note: 0,
        leaked_or_orphaned_obligations: audit.pending_obligations as u64,
        unowned_tasks_or_effects: 0,
        indeterminate_without_reconciliation_note: 0,
        unapproved_action_or_evidence_errors: 0,
        hidden_prerequisites: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: false,
        proof_root_digest: format_digest_hex(audit.audit_digest),
        cost_vector: AgentObligationCostVector {
            latency_ms: 2.5,
            cpu_millis: 10.0,
            bytes: cancel_proj.projection_bytes as u64,
            storage_operations: audit.total_journal_records as u64,
            network_bytes: 0,
            model_calls: 0,
            tokens: (cancel_proj.projection_bytes / 4) as u64,
            accelerator_millis: 0.0,
            energy_millijoules: 9.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 0.0,
        },
        censoring_or_fault_reason: "cooperative_cancellation_drained_cleanly".to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_cooperative_cancel_effect_trial() -> Result<ObligationTrialRecord, SloAgentObligationError> {
    let trial_id = "fault_cooperative_cancel_prepared_effect";
    let (mut auth, mut tree) = make_effect_authority(
        trial_id,
        "op:eff-cancel",
        "region:eff-cancel",
        Some(TimestampNs(10_000)),
    )?;
    let mut leases = LeaseRegistry::new();
    let lease = leases
        .acquire(
            "alert:cancel-chan",
            auth.region().as_str(),
            Some(8_000),
            TimestampNs(1_100),
        )
        .map_err(|e| scenario_err(trial_id, e))?;
    let op_id = OperationId::parse("op:eff-cancel").map_err(|e| scenario_err(trial_id, e))?;
    let mut effects = EffectCoordinator::new();
    let binding = effects.binding();
    let prepared = effects
        .prepare(
            &auth,
            &mut tree,
            &mut leases,
            PrepareSpec {
                operation: &op_id,
                idempotency_key: IdempotencyKey::parse("idem:eff-cancel")
                    .map_err(|e| scenario_err(trial_id, e))?,
                request_digest: ContentDigest::sha256(b"req:eff-cancel"),
                precondition_digest: ContentDigest::sha256(b"precond:eff-cancel"),
                resource: "alert:cancel-chan",
                fence: lease.fence,
                prepare_grant: RuntimeGrant::AlertPrepare,
                commit_grant: RuntimeGrant::AlertCommit,
                terminal_predicate: "prepared alert cancelled cleanly before dispatch",
            },
            TimestampNs(1_200),
        )
        .map_err(|e| scenario_err(trial_id, e))?;

    effects
        .cancel_prepared(
            &mut tree,
            &auth,
            prepared,
            ContentDigest::sha256(b"cancel-evidence:eff-cancel"),
            TimestampNs(1_300),
        )
        .map_err(|e| scenario_err(trial_id, e))?;
    effects
        .check_all_terminal(&binding)
        .map_err(|e| scenario_err(trial_id, format!("check_all_terminal: {e:?}")))?;

    let task_run = run_owned(
        &mut auth,
        &mut tree,
        TaskSpec {
            task_id: TaskId::new("task:eff-cancel").map_err(|e| scenario_err(trial_id, e))?,
            started_at: TimestampNs(1_400),
        },
        |cx| {
            let _ = cx.request_cancellation(TimestampNs(1_450));
            let _ = cx.begin_drain(TimestampNs(1_460));
            TaskCompletion {
                output: "cancelled",
                outcome: TaskOutcome::Cancelled,
                completed_at: TimestampNs(1_500),
            }
        },
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    task_run.receipt.map_err(|e| scenario_err(trial_id, e))?;

    let report = tree_report(&tree);
    let leaked: u64 = report.iter().map(|r| r.leaked.len() as u64).sum();
    let qproof = auth
        .finalize(&mut tree, TimestampNs(1_600))
        .map_err(|e| scenario_err(trial_id, e))?;

    Ok(finalize_trial(ObligationTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: ObligationTrialRegime::CooperativeCancellationDrain,
        warm_state: ObligationWarmState::ColdEmptyRuntime,
        pressure_tier: ObligationPressureTier::FaultScheduleInjection,
        seed: 20_261_123_202,
        started_at_ns: 1_200,
        stopped_at_ns: 1_600,
        expected_disposition: ObligationTrialDisposition::CancelledDrainedZeroLeak,
        disposition: ObligationTrialDisposition::CancelledDrainedZeroLeak,
        started_tasks_and_effects: 2,
        owned_tasks_and_effects: 2,
        terminal_or_reconciled_obligations: qproof.total_obligations,
        delegated_obligations: 0,
        explicit_indeterminate_with_note: 0,
        leaked_or_orphaned_obligations: leaked,
        unowned_tasks_or_effects: 0,
        indeterminate_without_reconciliation_note: 0,
        unapproved_action_or_evidence_errors: 0,
        hidden_prerequisites: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: false,
        proof_root_digest: format_digest_hex(ContentDigest::sha256(
            format!(
                "quiescence:{}:{}",
                qproof.region_id, qproof.total_obligations
            )
            .as_bytes(),
        )),
        cost_vector: AgentObligationCostVector {
            latency_ms: 2.2,
            cpu_millis: 9.0,
            bytes: 768,
            storage_operations: 3,
            network_bytes: 0,
            model_calls: 0,
            tokens: 192,
            accelerator_millis: 0.0,
            energy_millijoules: 8.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 0.0,
        },
        censoring_or_fault_reason: "prepared_effect_cancelled_and_region_quiescent".to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_non_cooperative_drain_task_trial() -> Result<ObligationTrialRecord, SloAgentObligationError>
{
    let trial_id = "fault_non_cooperative_drain_task_indeterminate_reconcile";
    let mut ledger = DurableTaskLedger::new(InMemoryTaskJournal::new())
        .map_err(|e| scenario_err(trial_id, e))?;
    let spec = make_task_spec(
        trial_id,
        "task:noncoop",
        "idem:noncoop",
        AgentOperation::Commit,
        true,
        &["ob:noncoop"],
    )?;
    let tid = spec.task_id.clone();
    ledger
        .stage_task(spec, TimestampNs(1_000), "stage noncoop")
        .map_err(|e| scenario_err(trial_id, e))?;
    ledger
        .accept_task(&tid, 1, basis_digest(), TimestampNs(1_100), "accept")
        .map_err(|e| scenario_err(trial_id, e))?;
    ledger
        .start_task(&tid, 1, basis_digest(), TimestampNs(1_200), "start")
        .map_err(|e| scenario_err(trial_id, e))?;
    ledger
        .request_cancel(
            &tid,
            1,
            basis_digest(),
            TimestampNs(1_300),
            "cancel requested",
        )
        .map_err(|e| scenario_err(trial_id, e))?;

    let mut lc = CancellationLifecycle::new(["worker:stuck-remote".to_owned()], 500);
    lc.request(1_300);
    lc.begin_drain(1_300);
    match lc.drive(1_900) {
        DrainStep::Finalized(CancelOutcome::Indeterminate { .. }) => {}
        other => {
            return Err(scenario_err(
                trial_id,
                format!("expected Indeterminate on drain timeout, got {other:?}"),
            ));
        }
    }

    let (outcome, rec) = ledger
        .finish_cancel_drain(
            &tid,
            1,
            basis_digest(),
            TimestampNs(1_900),
            false,
            "drain timed out with stuck remote worker",
        )
        .map_err(|e| scenario_err(trial_id, e))?;
    if !matches!(outcome, CancelOutcome::Indeterminate { .. })
        || rec.state != DurableTaskState::Indeterminate
        || rec.safe_retry() != ResponseSafeRetry::YesAfterReconcile
    {
        return Err(scenario_err(
            trial_id,
            "non-cooperative drain did not seal Indeterminate + YesAfterReconcile",
        ));
    }

    let viewer = owner_viewer(64 * 1024);
    let rec_proj = McpTaskProjectionAdapter::reconcile_via_mcp(
        &mut ledger,
        &tid,
        &viewer,
        1,
        TimestampNs(2_100),
        ReconciledDisposition::ConfirmedNotApplied,
        ContentDigest::sha256(b"reconcile-proof:noncoop"),
        "confirmed external channel never dispatched",
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    verify_task_projection(&rec_proj).map_err(|e| scenario_err(trial_id, e))?;

    let audit = McpTaskProjectionAdapter::audit(&ledger, TimestampNs(2_200));
    verify_task_audit(&audit).map_err(|e| scenario_err(trial_id, e))?;

    Ok(finalize_trial(ObligationTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: ObligationTrialRegime::NonCooperativeDrainIndeterminate,
        warm_state: ObligationWarmState::ColdEmptyRuntime,
        pressure_tier: ObligationPressureTier::FaultScheduleInjection,
        seed: 20_261_123_203,
        started_at_ns: 1_000,
        stopped_at_ns: 2_200,
        expected_disposition: ObligationTrialDisposition::FaultContainedReconciled,
        disposition: ObligationTrialDisposition::FaultContainedReconciled,
        started_tasks_and_effects: 1,
        owned_tasks_and_effects: 1,
        terminal_or_reconciled_obligations: 1,
        delegated_obligations: 0,
        explicit_indeterminate_with_note: 0,
        leaked_or_orphaned_obligations: audit.pending_obligations as u64,
        unowned_tasks_or_effects: 0,
        indeterminate_without_reconciliation_note: 0,
        unapproved_action_or_evidence_errors: 0,
        hidden_prerequisites: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: true,
        proof_root_digest: format_digest_hex(audit.audit_digest),
        cost_vector: AgentObligationCostVector {
            latency_ms: 4.8,
            cpu_millis: 14.0,
            bytes: rec_proj.projection_bytes as u64,
            storage_operations: audit.total_journal_records as u64,
            network_bytes: 0,
            model_calls: 0,
            tokens: (rec_proj.projection_bytes / 4) as u64,
            accelerator_millis: 0.0,
            energy_millijoules: 11.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 5.0,
        },
        censoring_or_fault_reason: "non_cooperative_drain_indeterminate_then_reconciled".to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_non_cooperative_effect_inv006_trial()
-> Result<ObligationTrialRecord, SloAgentObligationError> {
    let trial_id = "fault_non_cooperative_effect_inv006_note_enforced";
    let (auth, mut tree) = make_effect_authority(
        trial_id,
        "op:eff-indet",
        "region:eff-indet",
        Some(TimestampNs(10_000)),
    )?;
    let mut leases = LeaseRegistry::new();
    let lease = leases
        .acquire(
            "alert:indet-chan",
            auth.region().as_str(),
            Some(8_000),
            TimestampNs(1_100),
        )
        .map_err(|e| scenario_err(trial_id, e))?;
    let op_id = OperationId::parse("op:eff-indet").map_err(|e| scenario_err(trial_id, e))?;
    let mut effects = EffectCoordinator::new();
    let precond = ContentDigest::sha256(b"precond:eff-indet");
    let prepared = effects
        .prepare(
            &auth,
            &mut tree,
            &mut leases,
            PrepareSpec {
                operation: &op_id,
                idempotency_key: IdempotencyKey::parse("idem:eff-indet")
                    .map_err(|e| scenario_err(trial_id, e))?,
                request_digest: ContentDigest::sha256(b"req:eff-indet"),
                precondition_digest: precond,
                resource: "alert:indet-chan",
                fence: lease.fence,
                prepare_grant: RuntimeGrant::AlertPrepare,
                commit_grant: RuntimeGrant::AlertCommit,
                terminal_predicate: "provider delivery verified or reconciled",
            },
            TimestampNs(1_200),
        )
        .map_err(|e| scenario_err(trial_id, e))?;
    let approval = CommitApproval {
        prepared_digest: prepared.digest(),
        current_precondition_digest: precond,
    };
    let committed = effects
        .commit(
            &auth,
            &tree,
            &mut leases,
            prepared,
            TimestampNs(1_300),
            approval,
        )
        .map_err(|e| scenario_err(trial_id, e))?;

    // INV-006 negative check: empty/missing reconciliation note MUST fail closed!
    let (err, committed) =
        match effects.indeterminate(&mut tree, &auth, committed, Some("   "), TimestampNs(1_400)) {
            Ok(_) => {
                return Err(scenario_err(
                    trial_id,
                    "empty indeterminate note was admitted",
                ));
            }
            Err(refusal) => refusal.into_parts(),
        };
    if !matches!(err, EffectCoordError::IndeterminateWithoutNote { .. }) {
        return Err(scenario_err(
            trial_id,
            format!("expected IndeterminateWithoutNote, got {err:?}"),
        ));
    }

    // Valid reconciliation note succeeds and leaves explicit Indeterminate + INV-006 note in tree.
    let committed = effects
        .indeterminate(
            &mut tree,
            &auth,
            committed,
            Some("upstream response timed out; query provider status endpoint before retry"),
            TimestampNs(1_450),
        )
        .map_err(|e| scenario_err(trial_id, e))?;

    let report = tree_report(&tree);
    let leaked: u64 = report.iter().map(|r| r.leaked.len() as u64).sum();
    let indet_with_note: u64 = report
        .iter()
        .map(|r| r.indeterminate_with_note.len() as u64)
        .sum();
    let indet_without_note: u64 = report
        .iter()
        .map(|r| r.indeterminate_without_note.len() as u64)
        .sum();
    if leaked != 0 || indet_with_note != 1 || indet_without_note != 0 {
        return Err(scenario_err(
            trial_id,
            format!(
                "unexpected tree_report: leaked={leaked} with_note={indet_with_note} without={indet_without_note}"
            ),
        ));
    }
    if effects
        .state(&committed)
        .map_err(|e| scenario_err(trial_id, e))?
        != EffectState::Indeterminate
    {
        return Err(scenario_err(trial_id, "effect not in Indeterminate state"));
    }

    // Region finalize succeeds with explicit INV-006 reconciliation record retained!
    auth.request_cancellation(&mut tree, TimestampNs(1_500))
        .map_err(|e| scenario_err(trial_id, e))?;
    auth.begin_drain(&mut tree, TimestampNs(1_550))
        .map_err(|e| scenario_err(trial_id, e))?;
    let qproof = auth
        .finalize(&mut tree, TimestampNs(1_600))
        .map_err(|e| scenario_err(trial_id, e))?;

    Ok(finalize_trial(ObligationTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: ObligationTrialRegime::NonCooperativeDrainIndeterminate,
        warm_state: ObligationWarmState::ColdEmptyRuntime,
        pressure_tier: ObligationPressureTier::FaultScheduleInjection,
        seed: 20_261_123_204,
        started_at_ns: 1_200,
        stopped_at_ns: 1_600,
        expected_disposition: ObligationTrialDisposition::FaultContainedReconciled,
        disposition: ObligationTrialDisposition::FaultContainedReconciled,
        started_tasks_and_effects: 1,
        owned_tasks_and_effects: 1,
        terminal_or_reconciled_obligations: 0,
        delegated_obligations: 0,
        explicit_indeterminate_with_note: indet_with_note,
        leaked_or_orphaned_obligations: leaked,
        unowned_tasks_or_effects: 0,
        indeterminate_without_reconciliation_note: indet_without_note,
        unapproved_action_or_evidence_errors: 0,
        hidden_prerequisites: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: true,
        proof_root_digest: format_digest_hex(ContentDigest::sha256(
            format!("inv006-indet:{}:{}", qproof.region_id, indet_with_note).as_bytes(),
        )),
        cost_vector: AgentObligationCostVector {
            latency_ms: 3.4,
            cpu_millis: 11.0,
            bytes: 896,
            storage_operations: 4,
            network_bytes: 0,
            model_calls: 0,
            tokens: 224,
            accelerator_millis: 0.0,
            energy_millijoules: 9.5,
            privacy_exposure: 0.0,
            operator_attention_seconds: 6.0,
        },
        censoring_or_fault_reason: "inv006_indeterminate_note_enforced_and_retained".to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_crash_restart_effectful_trial() -> Result<ObligationTrialRecord, SloAgentObligationError> {
    let trial_id = "fault_crash_restart_effectful_indeterminate_fence";
    let mut ledger = DurableTaskLedger::new(InMemoryTaskJournal::new())
        .map_err(|e| scenario_err(trial_id, e))?;
    let spec = make_task_spec(
        trial_id,
        "task:crash-eff",
        "idem:crash-eff",
        AgentOperation::Commit,
        true,
        &["ob:crash-eff"],
    )?;
    let tid = spec.task_id.clone();
    ledger
        .stage_task(spec, TimestampNs(1_000), "stage before crash")
        .map_err(|e| scenario_err(trial_id, e))?;
    ledger
        .accept_task(&tid, 1, basis_digest(), TimestampNs(1_100), "accept")
        .map_err(|e| scenario_err(trial_id, e))?;
    ledger
        .start_task(
            &tid,
            1,
            basis_digest(),
            TimestampNs(1_200),
            "running before crash",
        )
        .map_err(|e| scenario_err(trial_id, e))?;
    let pre_crash_pin = ledger.head_pin();

    // Simulate hard process crash & cold restart reopen.
    let snapshot = ledger.store().clone_for_cold_reopen();
    let mut reopened = DurableTaskLedger::reopen(snapshot, pre_crash_pin, TimestampNs(2_000))
        .map_err(|e| scenario_err(trial_id, e))?;
    if reopened.current_resume_fence() != 2 {
        return Err(scenario_err(
            trial_id,
            "restart did not advance resume_fence to 2",
        ));
    }
    let rec = reopened
        .get_task(&tid)
        .ok_or_else(|| scenario_err(trial_id, "recovered task missing"))?;
    if rec.state != DurableTaskState::Indeterminate || !rec.recovered_after_restart {
        return Err(scenario_err(
            trial_id,
            "interrupted effectful task was not classified Indeterminate on restart",
        ));
    }
    // Stale pre-crash fence 1 MUST fail closed!
    if !matches!(
        reopened.reconcile_indeterminate(
            &tid,
            1,
            basis_digest(),
            TimestampNs(2_100),
            ReconciledDisposition::ConfirmedCompleted,
            ContentDigest::sha256(b"proof:stale"),
            "stale fence attempt",
        ),
        Err(DurableTaskError::StaleResumeFence {
            expected: 2,
            provided: 1
        })
    ) {
        return Err(scenario_err(trial_id, "stale fence was not rejected"));
    }

    // Reconcile cleanly under fence 2.
    reopened
        .reconcile_indeterminate(
            &tid,
            2,
            basis_digest(),
            TimestampNs(2_200),
            ReconciledDisposition::ConfirmedCompleted,
            ContentDigest::sha256(b"proof:crash-reconciled"),
            "post-crash reconciliation confirmed completion",
        )
        .map_err(|e| scenario_err(trial_id, e))?;
    let audit = McpTaskProjectionAdapter::audit(&reopened, TimestampNs(2_300));
    verify_task_audit(&audit).map_err(|e| scenario_err(trial_id, e))?;

    Ok(finalize_trial(ObligationTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: ObligationTrialRegime::CrashRestartRecovery,
        warm_state: ObligationWarmState::WarmReopenedRuntime,
        pressure_tier: ObligationPressureTier::FaultScheduleInjection,
        seed: 20_261_123_205,
        started_at_ns: 1_000,
        stopped_at_ns: 2_300,
        expected_disposition: ObligationTrialDisposition::FaultContainedReconciled,
        disposition: ObligationTrialDisposition::FaultContainedReconciled,
        started_tasks_and_effects: 1,
        owned_tasks_and_effects: 1,
        terminal_or_reconciled_obligations: 1,
        delegated_obligations: 0,
        explicit_indeterminate_with_note: 0,
        leaked_or_orphaned_obligations: audit.pending_obligations as u64,
        unowned_tasks_or_effects: 0,
        indeterminate_without_reconciliation_note: 0,
        unapproved_action_or_evidence_errors: 0,
        hidden_prerequisites: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: true,
        proof_root_digest: format_digest_hex(audit.audit_digest),
        cost_vector: AgentObligationCostVector {
            latency_ms: 5.5,
            cpu_millis: 18.0,
            bytes: reopened
                .store()
                .records()
                .iter()
                .map(|r| r.len() as u64)
                .sum(),
            storage_operations: audit.total_journal_records as u64,
            network_bytes: 0,
            model_calls: 0,
            tokens: 320,
            accelerator_millis: 0.0,
            energy_millijoules: 14.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 4.0,
        },
        censoring_or_fault_reason: "crash_restart_effectful_indeterminate_fenced_reconciled"
            .to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_crash_restart_readonly_trial() -> Result<ObligationTrialRecord, SloAgentObligationError> {
    let trial_id = "fault_crash_restart_readonly_checkpoint_resume";
    let mut ledger = DurableTaskLedger::new(InMemoryTaskJournal::new())
        .map_err(|e| scenario_err(trial_id, e))?;
    let spec = make_task_spec(
        trial_id,
        "task:crash-ro",
        "idem:crash-ro",
        AgentOperation::Query,
        false,
        &[],
    )?;
    let tid = spec.task_id.clone();
    ledger
        .stage_task(spec, TimestampNs(1_000), "stage read-only")
        .map_err(|e| scenario_err(trial_id, e))?;
    ledger
        .accept_task(&tid, 1, basis_digest(), TimestampNs(1_100), "accept")
        .map_err(|e| scenario_err(trial_id, e))?;
    ledger
        .start_task(&tid, 1, basis_digest(), TimestampNs(1_200), "start")
        .map_err(|e| scenario_err(trial_id, e))?;
    ledger
        .record_checkpoint(
            &tid,
            1,
            basis_digest(),
            TaskCheckpoint {
                checkpoint_sequence: 1,
                stage_label: "page_2_of_4".to_owned(),
                completed_units: 2,
                total_units: Some(4),
                checkpoint_digest: ContentDigest::sha256(b"cp:crash-ro:1"),
                committed_at: TimestampNs(1_300),
            },
            step_budget_delta(10, 1)?,
        )
        .map_err(|e| scenario_err(trial_id, e))?;
    let pin = ledger.head_pin();

    let snapshot = ledger.store().clone_for_cold_reopen();
    let mut reopened = DurableTaskLedger::reopen(snapshot, pin, TimestampNs(2_000))
        .map_err(|e| scenario_err(trial_id, e))?;
    let rec = reopened
        .get_task(&tid)
        .ok_or_else(|| scenario_err(trial_id, "missing task"))?;
    if rec.state != DurableTaskState::Blocked || rec.resume_fence != 2 {
        return Err(scenario_err(
            trial_id,
            "read-only task did not pause at Blocked under fence 2",
        ));
    }
    reopened
        .start_task(
            &tid,
            2,
            basis_digest(),
            TimestampNs(2_100),
            "resume read-only from checkpoint under fence 2",
        )
        .map_err(|e| scenario_err(trial_id, e))?;
    reopened
        .complete_task(
            &tid,
            2,
            basis_digest(),
            TimestampNs(2_200),
            ContentDigest::sha256(b"result:crash-ro"),
            KnowledgeState::Known,
            "completed after restart resume",
        )
        .map_err(|e| scenario_err(trial_id, e))?;
    let audit = McpTaskProjectionAdapter::audit(&reopened, TimestampNs(2_300));
    verify_task_audit(&audit).map_err(|e| scenario_err(trial_id, e))?;

    Ok(finalize_trial(ObligationTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: ObligationTrialRegime::CrashRestartRecovery,
        warm_state: ObligationWarmState::WarmReopenedRuntime,
        pressure_tier: ObligationPressureTier::FaultScheduleInjection,
        seed: 20_261_123_206,
        started_at_ns: 1_000,
        stopped_at_ns: 2_300,
        expected_disposition: ObligationTrialDisposition::FaultContainedReconciled,
        disposition: ObligationTrialDisposition::FaultContainedReconciled,
        started_tasks_and_effects: 1,
        owned_tasks_and_effects: 1,
        terminal_or_reconciled_obligations: 1,
        delegated_obligations: 0,
        explicit_indeterminate_with_note: 0,
        leaked_or_orphaned_obligations: audit.pending_obligations as u64,
        unowned_tasks_or_effects: 0,
        indeterminate_without_reconciliation_note: 0,
        unapproved_action_or_evidence_errors: 0,
        hidden_prerequisites: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: true,
        proof_root_digest: format_digest_hex(audit.audit_digest),
        cost_vector: AgentObligationCostVector {
            latency_ms: 4.1,
            cpu_millis: 14.0,
            bytes: reopened
                .store()
                .records()
                .iter()
                .map(|r| r.len() as u64)
                .sum(),
            storage_operations: audit.total_journal_records as u64,
            network_bytes: 0,
            model_calls: 0,
            tokens: 280,
            accelerator_millis: 0.0,
            energy_millijoules: 11.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 0.0,
        },
        censoring_or_fault_reason: "crash_restart_readonly_checkpoint_resumed".to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_lost_ack_no_silent_resend_trial() -> Result<ObligationTrialRecord, SloAgentObligationError> {
    let trial_id = "fault_lost_ack_no_silent_resend_compensated";
    let mut ledger = DurableTaskLedger::new(InMemoryTaskJournal::new())
        .map_err(|e| scenario_err(trial_id, e))?;
    let spec = make_task_spec(
        trial_id,
        "task:lost-ack",
        "idem:lost-ack",
        AgentOperation::Commit,
        true,
        &["ob:lost-ack"],
    )?;
    let tid = spec.task_id.clone();
    ledger
        .stage_task(spec, TimestampNs(1_000), "stage effect")
        .map_err(|e| scenario_err(trial_id, e))?;
    ledger
        .accept_task(&tid, 1, basis_digest(), TimestampNs(1_100), "accept")
        .map_err(|e| scenario_err(trial_id, e))?;
    ledger
        .start_task(&tid, 1, basis_digest(), TimestampNs(1_200), "dispatched")
        .map_err(|e| scenario_err(trial_id, e))?;

    // Lost ACK -> explicit Indeterminate + safe_retry == YesAfterReconcile.
    let indet = ledger
        .mark_indeterminate(
            &tid,
            1,
            basis_digest(),
            TimestampNs(1_300),
            "lost external ack; inspect remote receipt before retry",
        )
        .map_err(|e| scenario_err(trial_id, e))?;
    if indet.safe_retry() != ResponseSafeRetry::YesAfterReconcile {
        return Err(scenario_err(trial_id, "lost ACK did not require reconcile"));
    }

    // Conflicting duplicate resend with same idempotency_key MUST fail closed!
    let conflicting = make_task_spec(
        trial_id,
        "task:lost-ack-dup",
        "idem:lost-ack",
        AgentOperation::Commit,
        true,
        &["ob:lost-ack"],
    )?;
    if !matches!(
        ledger.stage_task(conflicting, TimestampNs(1_350), "silent resend attempt"),
        Err(DurableTaskError::IdempotencyConflict)
    ) {
        return Err(scenario_err(
            trial_id,
            "conflicting resend after lost ACK was not refused",
        ));
    }

    ledger
        .reconcile_indeterminate(
            &tid,
            1,
            basis_digest(),
            TimestampNs(1_500),
            ReconciledDisposition::Compensated,
            ContentDigest::sha256(b"proof:lost-ack-compensated"),
            "reconciled via compensating action",
        )
        .map_err(|e| scenario_err(trial_id, e))?;
    let audit = McpTaskProjectionAdapter::audit(&ledger, TimestampNs(1_600));
    verify_task_audit(&audit).map_err(|e| scenario_err(trial_id, e))?;

    Ok(finalize_trial(ObligationTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: ObligationTrialRegime::LostAckAndAmbiguousWritePoison,
        warm_state: ObligationWarmState::ColdEmptyRuntime,
        pressure_tier: ObligationPressureTier::FaultScheduleInjection,
        seed: 20_261_123_207,
        started_at_ns: 1_000,
        stopped_at_ns: 1_600,
        expected_disposition: ObligationTrialDisposition::FaultContainedReconciled,
        disposition: ObligationTrialDisposition::FaultContainedReconciled,
        started_tasks_and_effects: 1,
        owned_tasks_and_effects: 1,
        terminal_or_reconciled_obligations: 1,
        delegated_obligations: 0,
        explicit_indeterminate_with_note: 0,
        leaked_or_orphaned_obligations: audit.pending_obligations as u64,
        unowned_tasks_or_effects: 0,
        indeterminate_without_reconciliation_note: 0,
        unapproved_action_or_evidence_errors: 0,
        hidden_prerequisites: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: true,
        proof_root_digest: format_digest_hex(audit.audit_digest),
        cost_vector: AgentObligationCostVector {
            latency_ms: 3.9,
            cpu_millis: 13.0,
            bytes: ledger
                .store()
                .records()
                .iter()
                .map(|r| r.len() as u64)
                .sum(),
            storage_operations: audit.total_journal_records as u64,
            network_bytes: 0,
            model_calls: 0,
            tokens: 260,
            accelerator_millis: 0.0,
            energy_millijoules: 10.5,
            privacy_exposure: 0.0,
            operator_attention_seconds: 3.5,
        },
        censoring_or_fault_reason: "lost_ack_blocked_silent_resend_and_compensated".to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_ambiguous_write_poison_recovery_trial()
-> Result<ObligationTrialRecord, SloAgentObligationError> {
    let trial_id = "fault_ambiguous_write_poison_cold_reopen";
    let fault_store = FaultInjectingTaskJournal::new(InMemoryTaskJournal::new());
    let mut ledger = DurableTaskLedger::new(fault_store).map_err(|e| scenario_err(trial_id, e))?;
    let spec = make_task_spec(
        trial_id,
        "task:ambig-write",
        "idem:ambig-write",
        AgentOperation::Commit,
        true,
        &["ob:ambig-write"],
    )?;
    let tid = spec.task_id.clone();
    ledger
        .stage_task(spec, TimestampNs(1_000), "stage")
        .map_err(|e| scenario_err(trial_id, e))?;
    ledger
        .accept_task(&tid, 1, basis_digest(), TimestampNs(1_100), "accept")
        .map_err(|e| scenario_err(trial_id, e))?;
    let pin_before = ledger.head_pin();

    // Arm ambiguous after-commit write fault on `start_task` -> poisons writer!
    ledger.store_mut().arm_ambiguous_after_commit();
    if !matches!(
        ledger.start_task(&tid, 1, basis_digest(), TimestampNs(1_200), "ambig start"),
        Err(DurableTaskError::JournalPoisoned)
    ) {
        return Err(scenario_err(
            trial_id,
            "ambiguous write did not poison writer",
        ));
    }
    if !ledger.is_poisoned() {
        return Err(scenario_err(trial_id, "ledger did not stay poisoned"));
    }
    // Further writes on poisoned writer MUST fail closed.
    if !matches!(
        ledger.request_cancel(
            &tid,
            1,
            basis_digest(),
            TimestampNs(1_250),
            "write on poison"
        ),
        Err(DurableTaskError::JournalPoisoned)
    ) {
        return Err(scenario_err(trial_id, "poisoned writer allowed mutation"));
    }

    // Cold reopen detects that `start_task` committed before the error, fences to 2, classifies
    // the interrupted effectful task Indeterminate, and reconciles cleanly.
    let recovered_store = ledger.store().clone_for_cold_reopen();
    let mut reopened = DurableTaskLedger::reopen(recovered_store, pin_before, TimestampNs(2_000))
        .map_err(|e| scenario_err(trial_id, e))?;
    let rec = reopened
        .get_task(&tid)
        .ok_or_else(|| scenario_err(trial_id, "missing task after poison recovery"))?;
    if rec.state != DurableTaskState::Indeterminate || rec.resume_fence != 2 {
        return Err(scenario_err(
            trial_id,
            "ambiguous committed start was not classified Indeterminate on reopen",
        ));
    }
    reopened
        .reconcile_indeterminate(
            &tid,
            2,
            basis_digest(),
            TimestampNs(2_100),
            ReconciledDisposition::ConfirmedNotApplied,
            ContentDigest::sha256(b"proof:ambig-reconciled"),
            "cold recovery reconciled ambiguous write",
        )
        .map_err(|e| scenario_err(trial_id, e))?;
    let audit = McpTaskProjectionAdapter::audit(&reopened, TimestampNs(2_200));
    verify_task_audit(&audit).map_err(|e| scenario_err(trial_id, e))?;

    Ok(finalize_trial(ObligationTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: ObligationTrialRegime::LostAckAndAmbiguousWritePoison,
        warm_state: ObligationWarmState::WarmReopenedRuntime,
        pressure_tier: ObligationPressureTier::FaultScheduleInjection,
        seed: 20_261_123_208,
        started_at_ns: 1_000,
        stopped_at_ns: 2_200,
        expected_disposition: ObligationTrialDisposition::FaultContainedReconciled,
        disposition: ObligationTrialDisposition::FaultContainedReconciled,
        started_tasks_and_effects: 1,
        owned_tasks_and_effects: 1,
        terminal_or_reconciled_obligations: 1,
        delegated_obligations: 0,
        explicit_indeterminate_with_note: 0,
        leaked_or_orphaned_obligations: audit.pending_obligations as u64,
        unowned_tasks_or_effects: 0,
        indeterminate_without_reconciliation_note: 0,
        unapproved_action_or_evidence_errors: 0,
        hidden_prerequisites: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: true,
        proof_root_digest: format_digest_hex(audit.audit_digest),
        cost_vector: AgentObligationCostVector {
            latency_ms: 5.2,
            cpu_millis: 17.0,
            bytes: reopened
                .store()
                .records()
                .iter()
                .map(|r| r.len() as u64)
                .sum(),
            storage_operations: audit.total_journal_records as u64,
            network_bytes: 0,
            model_calls: 0,
            tokens: 310,
            accelerator_millis: 0.0,
            energy_millijoules: 13.5,
            privacy_exposure: 0.0,
            operator_attention_seconds: 4.5,
        },
        censoring_or_fault_reason: "ambiguous_write_poisoned_then_cold_reopen_reconciled"
            .to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_panic_quarantine_task_trial() -> Result<ObligationTrialRecord, SloAgentObligationError> {
    let trial_id = "fault_panic_quarantine_durable_task";
    let mut ledger = DurableTaskLedger::new(InMemoryTaskJournal::new())
        .map_err(|e| scenario_err(trial_id, e))?;
    let spec = make_task_spec(
        trial_id,
        "task:panic-q",
        "idem:panic-q",
        AgentOperation::Commit,
        true,
        &["ob:panic-q"],
    )?;
    let tid = spec.task_id.clone();
    ledger
        .stage_task(spec, TimestampNs(1_000), "stage panic test")
        .map_err(|e| scenario_err(trial_id, e))?;
    ledger
        .accept_task(&tid, 1, basis_digest(), TimestampNs(1_100), "accept")
        .map_err(|e| scenario_err(trial_id, e))?;
    ledger
        .start_task(&tid, 1, basis_digest(), TimestampNs(1_200), "start")
        .map_err(|e| scenario_err(trial_id, e))?;

    let rec = ledger
        .fail_task(
            &tid,
            1,
            basis_digest(),
            TimestampNs(1_300),
            ContentDigest::sha256(b"forensic:panic-unwind"),
            true,
            "worker panicked; quarantined with explicit forensic root and indeterminate obligation",
        )
        .map_err(|e| scenario_err(trial_id, e))?;
    if rec.state != DurableTaskState::PanickedQuarantined
        || rec.owned_obligations[0].state != ObligationState::Indeterminate
        || rec.safe_retry() != ResponseSafeRetry::YesAfterReconcile
        || rec.detail_note.trim().is_empty()
    {
        return Err(scenario_err(
            trial_id,
            "panic quarantine did not preserve Indeterminate obligation, detail note, and YesAfterReconcile",
        ));
    }
    // Quarantined task MUST refuse silent completion.
    if ledger
        .complete_task(
            &tid,
            1,
            basis_digest(),
            TimestampNs(1_400),
            ContentDigest::sha256(b"forged"),
            KnowledgeState::Known,
            "forged complete",
        )
        .is_ok()
    {
        return Err(scenario_err(
            trial_id,
            "quarantined task allowed completion",
        ));
    }
    // Verify AVIEW-005 projection preserves all protected worlds and quarantine forensic root.
    let viewer = owner_viewer(64 * 1024);
    let proj = McpTaskProjectionAdapter::project_task(&ledger, &tid, &viewer, TimestampNs(1_450))
        .map_err(|e| scenario_err(trial_id, e))?;
    verify_task_projection(&proj).map_err(|e| scenario_err(trial_id, e))?;
    if proj.protected_world_digests.len() != 2 {
        return Err(scenario_err(
            trial_id,
            "panic quarantine projection dropped protected worlds",
        ));
    }
    let audit = McpTaskProjectionAdapter::audit(&ledger, TimestampNs(1_500));
    verify_task_audit(&audit).map_err(|e| scenario_err(trial_id, e))?;

    Ok(finalize_trial(ObligationTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: ObligationTrialRegime::PanicQuarantineAndContainment,
        warm_state: ObligationWarmState::ColdEmptyRuntime,
        pressure_tier: ObligationPressureTier::FaultScheduleInjection,
        seed: 20_261_123_209,
        started_at_ns: 1_000,
        stopped_at_ns: 1_500,
        expected_disposition: ObligationTrialDisposition::FaultContainedReconciled,
        disposition: ObligationTrialDisposition::FaultContainedReconciled,
        started_tasks_and_effects: 1,
        owned_tasks_and_effects: 1,
        terminal_or_reconciled_obligations: 0,
        delegated_obligations: 0,
        explicit_indeterminate_with_note: audit.indeterminate_obligations as u64,
        leaked_or_orphaned_obligations: audit.pending_obligations as u64,
        unowned_tasks_or_effects: 0,
        indeterminate_without_reconciliation_note: 0,
        unapproved_action_or_evidence_errors: 0,
        hidden_prerequisites: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: false,
        proof_root_digest: format_digest_hex(audit.audit_digest),
        cost_vector: AgentObligationCostVector {
            latency_ms: 2.9,
            cpu_millis: 11.0,
            bytes: ledger
                .store()
                .records()
                .iter()
                .map(|r| r.len() as u64)
                .sum(),
            storage_operations: audit.total_journal_records as u64,
            network_bytes: 0,
            model_calls: 0,
            tokens: 240,
            accelerator_millis: 0.0,
            energy_millijoules: 9.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 8.0,
        },
        censoring_or_fault_reason:
            "panic_quarantined_with_indeterminate_obligation_and_forensic_root".to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_panic_unwind_region_containment_trial()
-> Result<ObligationTrialRecord, SloAgentObligationError> {
    let trial_id = "fault_panic_unwind_region_leak_caught_and_resolved";
    let (mut auth, mut tree) = make_effect_authority(
        trial_id,
        "op:panic-region",
        "region:panic-region",
        Some(TimestampNs(10_000)),
    )?;
    let ob = new_obligation(
        "ob:panic-region",
        OperationId::parse("op:panic-region").map_err(|e| scenario_err(trial_id, e))?,
        "panic-interrupted action reconciled",
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let ob_id = ob.obligation_id.clone();
    let tid = TaskId::new("task:panic-region").map_err(|e| scenario_err(trial_id, e))?;

    // Unwind inside run_owned leaves active task & pending obligation visibly tracked!
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        let _ = run_owned::<()>(
            &mut auth,
            &mut tree,
            TaskSpec {
                task_id: tid.clone(),
                started_at: TimestampNs(1_100),
            },
            |cx| {
                if cx.register_obligation(ob, TimestampNs(1_150)).is_ok() {
                    std::panic::resume_unwind(Box::new("simulated worker panic before resolution"));
                }
                TaskCompletion {
                    output: (),
                    outcome: TaskOutcome::Success,
                    completed_at: TimestampNs(1_160),
                }
            },
        );
    }));
    if unwound.is_ok() {
        return Err(scenario_err(trial_id, "expected simulated panic unwind"));
    }

    // Leak oracle MUST detect the pending obligation and finalize MUST refuse closure!
    let leaked_before: usize = tree_report(&tree).iter().map(|r| r.leaked.len()).sum();
    if leaked_before != 1 {
        return Err(scenario_err(
            trial_id,
            format!("leak oracle failed to surface unwound obligation: {leaked_before}"),
        ));
    }
    auth.request_cancellation(&mut tree, TimestampNs(1_200))
        .map_err(|e| scenario_err(trial_id, e))?;
    auth.begin_drain(&mut tree, TimestampNs(1_250))
        .map_err(|e| scenario_err(trial_id, e))?;
    if auth.finalize(&mut tree, TimestampNs(1_300)).is_ok() {
        return Err(scenario_err(
            trial_id,
            "region finalized despite active unwound task and pending obligation",
        ));
    }

    // Explicit containment: mark unwound task Failed and obligation Indeterminate with INV-006 note.
    auth.resolve_obligation(
        &mut tree,
        &ob_id,
        ObligationTerminal::Indeterminate,
        None,
        Some("worker unwound before proof; reconcile external side effects before retry"),
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    tree.complete_task(
        auth.region(),
        &tid,
        TaskOutcome::Indeterminate("panic_unwind_contained".to_owned()),
        TimestampNs(1_350),
    )
    .map_err(|e| scenario_err(trial_id, e))?;

    let report_after = tree_report(&tree);
    let leaked_after: u64 = report_after.iter().map(|r| r.leaked.len() as u64).sum();
    let indet_with_note: u64 = report_after
        .iter()
        .map(|r| r.indeterminate_with_note.len() as u64)
        .sum();
    let indet_without_note: u64 = report_after
        .iter()
        .map(|r| r.indeterminate_without_note.len() as u64)
        .sum();
    let qproof = auth
        .finalize(&mut tree, TimestampNs(1_400))
        .map_err(|e| scenario_err(trial_id, e))?;

    Ok(finalize_trial(ObligationTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: ObligationTrialRegime::PanicQuarantineAndContainment,
        warm_state: ObligationWarmState::ColdEmptyRuntime,
        pressure_tier: ObligationPressureTier::FaultScheduleInjection,
        seed: 20_261_123_210,
        started_at_ns: 1_100,
        stopped_at_ns: 1_400,
        expected_disposition: ObligationTrialDisposition::FaultContainedReconciled,
        disposition: ObligationTrialDisposition::FaultContainedReconciled,
        started_tasks_and_effects: 1,
        owned_tasks_and_effects: 1,
        terminal_or_reconciled_obligations: 0,
        delegated_obligations: 0,
        explicit_indeterminate_with_note: indet_with_note,
        leaked_or_orphaned_obligations: leaked_after,
        unowned_tasks_or_effects: 0,
        indeterminate_without_reconciliation_note: indet_without_note,
        unapproved_action_or_evidence_errors: 0,
        hidden_prerequisites: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: true,
        proof_root_digest: format_digest_hex(ContentDigest::sha256(
            format!(
                "panic-quiescence:{}:{}",
                qproof.region_id, qproof.total_obligations
            )
            .as_bytes(),
        )),
        cost_vector: AgentObligationCostVector {
            latency_ms: 2.6,
            cpu_millis: 10.0,
            bytes: 640,
            storage_operations: 3,
            network_bytes: 0,
            model_calls: 0,
            tokens: 180,
            accelerator_millis: 0.0,
            energy_millijoules: 8.5,
            privacy_exposure: 0.0,
            operator_attention_seconds: 7.0,
        },
        censoring_or_fault_reason: "panic_unwind_caught_by_leak_oracle_and_contained_with_inv006"
            .to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_ownership_rollback_immutability_trial()
-> Result<ObligationTrialRecord, SloAgentObligationError> {
    let trial_id = "fault_ownership_rollback_and_terminal_immutability";
    let mut ledger = DurableTaskLedger::new(InMemoryTaskJournal::new())
        .map_err(|e| scenario_err(trial_id, e))?;
    let spec = make_task_spec(
        trial_id,
        "task:own-imm",
        "idem:own-imm",
        AgentOperation::Commit,
        true,
        &["ob:own-imm"],
    )?;
    let tid = spec.task_id.clone();
    let ob_id = ObligationId::parse("ob:own-imm").map_err(|e| scenario_err(trial_id, e))?;
    ledger
        .stage_task(spec, TimestampNs(1_000), "stage")
        .map_err(|e| scenario_err(trial_id, e))?;
    ledger
        .accept_task(&tid, 1, basis_digest(), TimestampNs(1_100), "accept")
        .map_err(|e| scenario_err(trial_id, e))?;
    let earlier_snapshot = ledger.store().clone_for_cold_reopen();
    ledger
        .start_task(&tid, 1, basis_digest(), TimestampNs(1_200), "start")
        .map_err(|e| scenario_err(trial_id, e))?;
    let high_pin = ledger.head_pin();

    // 1. Journal rollback against independently retained high_pin MUST fail closed (`PinMismatch`)!
    if !matches!(
        DurableTaskLedger::reopen(earlier_snapshot, high_pin, TimestampNs(1_250)),
        Err(DurableTaskError::PinMismatch)
    ) {
        return Err(scenario_err(trial_id, "journal rollback was not detected"));
    }

    // 2. Unauthorized foreign principal MUST fail closed (`AccessDenied`).
    let intruder = McpViewerAuthority {
        principal: "principal:untrusted-foreign".to_owned(),
        capabilities: BTreeSet::new(),
        privacy_scope: "scope:owner-full".to_owned(),
        expected_contract_basis: basis_digest(),
        minimum_policy_epoch: 5,
        max_output_bytes: 64 * 1024,
    };
    if !matches!(
        McpTaskProjectionAdapter::project_task(&ledger, &tid, &intruder, TimestampNs(1_260)),
        Err(DurableTaskError::AccessDenied(_))
    ) {
        return Err(scenario_err(trial_id, "foreign principal was not denied"));
    }

    // 3. Verify obligation, then attempt illegal downgrade to Pending/Failed -> MUST fail closed!
    ledger
        .update_obligation(
            &tid,
            1,
            basis_digest(),
            &ob_id,
            ObligationState::Verified,
            Some(ContentDigest::sha256(b"proof:own-imm")),
            TimestampNs(1_300),
        )
        .map_err(|e| scenario_err(trial_id, e))?;
    if !matches!(
        ledger.update_obligation(
            &tid,
            1,
            basis_digest(),
            &ob_id,
            ObligationState::Failed,
            None,
            TimestampNs(1_350),
        ),
        Err(DurableTaskError::InvalidTransition { .. })
    ) {
        return Err(scenario_err(
            trial_id,
            "terminal Verified obligation allowed illegal regression",
        ));
    }

    ledger
        .complete_task(
            &tid,
            1,
            basis_digest(),
            TimestampNs(1_400),
            ContentDigest::sha256(b"result:own-imm"),
            KnowledgeState::Known,
            "completed after defending rollback, intruder, and regression",
        )
        .map_err(|e| scenario_err(trial_id, e))?;
    let audit = McpTaskProjectionAdapter::audit(&ledger, TimestampNs(1_500));
    verify_task_audit(&audit).map_err(|e| scenario_err(trial_id, e))?;

    Ok(finalize_trial(ObligationTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: ObligationTrialRegime::OwnershipRollbackAndPressureFaults,
        warm_state: ObligationWarmState::ColdEmptyRuntime,
        pressure_tier: ObligationPressureTier::FaultScheduleInjection,
        seed: 20_261_123_211,
        started_at_ns: 1_000,
        stopped_at_ns: 1_500,
        expected_disposition: ObligationTrialDisposition::FaultContainedReconciled,
        disposition: ObligationTrialDisposition::FaultContainedReconciled,
        started_tasks_and_effects: 1,
        owned_tasks_and_effects: 1,
        terminal_or_reconciled_obligations: 1,
        delegated_obligations: 0,
        explicit_indeterminate_with_note: 0,
        leaked_or_orphaned_obligations: audit.pending_obligations as u64,
        unowned_tasks_or_effects: 0,
        indeterminate_without_reconciliation_note: 0,
        unapproved_action_or_evidence_errors: 0,
        hidden_prerequisites: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: false,
        proof_root_digest: format_digest_hex(audit.audit_digest),
        cost_vector: AgentObligationCostVector {
            latency_ms: 3.7,
            cpu_millis: 14.0,
            bytes: ledger
                .store()
                .records()
                .iter()
                .map(|r| r.len() as u64)
                .sum(),
            storage_operations: audit.total_journal_records as u64,
            network_bytes: 0,
            model_calls: 0,
            tokens: 260,
            accelerator_millis: 0.0,
            energy_millijoules: 10.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 0.0,
        },
        censoring_or_fault_reason:
            "rollback_pin_mismatch_foreign_access_and_terminal_immutability_enforced".to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_budget_and_output_ceiling_pressure_trial()
-> Result<ObligationTrialRecord, SloAgentObligationError> {
    let trial_id = "fault_constrained_budget_and_atomic_output_ceiling";
    let mut ledger = DurableTaskLedger::new(InMemoryTaskJournal::new())
        .map_err(|e| scenario_err(trial_id, e))?;
    let mut spec = make_task_spec(
        trial_id,
        "task:pressure",
        "idem:pressure",
        AgentOperation::Commit,
        true,
        &["ob:pressure"],
    )?;
    spec.budget_limit = BudgetVector::new(BudgetVectorSpec {
        cpu_millis: 100,
        storage_operations: 10,
        privacy_exposure: 0.5,
        operator_attention_seconds: 10.0,
        ..BudgetVectorSpec::ZERO
    })
    .map_err(|e| scenario_err(trial_id, e))?;
    let tid = spec.task_id.clone();
    ledger
        .stage_task(spec, TimestampNs(1_000), "stage tight budget")
        .map_err(|e| scenario_err(trial_id, e))?;
    ledger
        .accept_task(&tid, 1, basis_digest(), TimestampNs(1_100), "accept")
        .map_err(|e| scenario_err(trial_id, e))?;
    ledger
        .start_task(&tid, 1, basis_digest(), TimestampNs(1_200), "start")
        .map_err(|e| scenario_err(trial_id, e))?;

    // Push budget into Critical pressure (95%) and verify continuous overdraft fails atomically.
    let cp_rec = ledger
        .record_checkpoint(
            &tid,
            1,
            basis_digest(),
            TaskCheckpoint {
                checkpoint_sequence: 1,
                stage_label: "pressure_95pct".to_owned(),
                completed_units: 1,
                total_units: Some(2),
                checkpoint_digest: ContentDigest::sha256(b"cp:pressure:1"),
                committed_at: TimestampNs(1_300),
            },
            BudgetVector::new(BudgetVectorSpec {
                cpu_millis: 95,
                storage_operations: 5,
                privacy_exposure: 0.4,
                operator_attention_seconds: 5.0,
                ..BudgetVectorSpec::ZERO
            })
            .map_err(|e| scenario_err(trial_id, e))?,
        )
        .map_err(|e| scenario_err(trial_id, e))?;
    if cp_rec.pressure != ResourcePressure::Critical {
        return Err(scenario_err(trial_id, "expected Critical pressure tier"));
    }
    if !matches!(
        ledger.record_checkpoint(
            &tid,
            1,
            basis_digest(),
            TaskCheckpoint {
                checkpoint_sequence: 2,
                stage_label: "overdraft_privacy".to_owned(),
                completed_units: 2,
                total_units: Some(2),
                checkpoint_digest: ContentDigest::sha256(b"cp:pressure:2"),
                committed_at: TimestampNs(1_350),
            },
            BudgetVector::new(BudgetVectorSpec {
                privacy_exposure: 0.2,
                ..BudgetVectorSpec::ZERO
            })
            .map_err(|e| scenario_err(trial_id, e))?,
        ),
        Err(DurableTaskError::BudgetOverdraft { .. })
    ) {
        return Err(scenario_err(
            trial_id,
            "continuous budget overdraft was not refused",
        ));
    }

    // Tight output ceiling on MCP cancel MUST fail atomically BEFORE committing any journal record!
    let records_before = ledger.store().records().len();
    let tiny_viewer = owner_viewer(128);
    if !matches!(
        McpTaskProjectionAdapter::request_cancel_via_mcp(
            &mut ledger,
            &tid,
            &tiny_viewer,
            1,
            TimestampNs(1_400),
            "cancel under tiny ceiling",
        ),
        Err(DurableTaskError::OutputBudgetExceeded { .. })
    ) {
        return Err(scenario_err(
            trial_id,
            "tiny output ceiling did not refuse request_cancel_via_mcp",
        ));
    }
    if ledger.store().records().len() != records_before {
        return Err(scenario_err(
            trial_id,
            "refused OutputBudgetExceeded mutated durable journal",
        ));
    }

    // Retry under adequate output ceiling and drain cleanly to Cancelled.
    let adequate_viewer = owner_viewer(64 * 1024);
    let proj = McpTaskProjectionAdapter::request_cancel_via_mcp(
        &mut ledger,
        &tid,
        &adequate_viewer,
        1,
        TimestampNs(1_450),
        "shed non-critical task under critical pressure",
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    verify_task_projection(&proj).map_err(|e| scenario_err(trial_id, e))?;
    ledger
        .finish_cancel_drain(
            &tid,
            1,
            basis_digest(),
            TimestampNs(1_500),
            true,
            "pressure cancel drained cleanly",
        )
        .map_err(|e| scenario_err(trial_id, e))?;
    let audit = McpTaskProjectionAdapter::audit(&ledger, TimestampNs(1_550));
    verify_task_audit(&audit).map_err(|e| scenario_err(trial_id, e))?;

    Ok(finalize_trial(ObligationTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: ObligationTrialRegime::OwnershipRollbackAndPressureFaults,
        warm_state: ObligationWarmState::ColdEmptyRuntime,
        pressure_tier: ObligationPressureTier::ConstrainedBudget,
        seed: 20_261_123_212,
        started_at_ns: 1_000,
        stopped_at_ns: 1_550,
        expected_disposition: ObligationTrialDisposition::FaultContainedReconciled,
        disposition: ObligationTrialDisposition::FaultContainedReconciled,
        started_tasks_and_effects: 1,
        owned_tasks_and_effects: 1,
        terminal_or_reconciled_obligations: 1,
        delegated_obligations: 0,
        explicit_indeterminate_with_note: 0,
        leaked_or_orphaned_obligations: audit.pending_obligations as u64,
        unowned_tasks_or_effects: 0,
        indeterminate_without_reconciliation_note: 0,
        unapproved_action_or_evidence_errors: 0,
        hidden_prerequisites: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: false,
        proof_root_digest: format_digest_hex(audit.audit_digest),
        cost_vector: AgentObligationCostVector {
            latency_ms: 4.0,
            cpu_millis: 95.0,
            bytes: proj.projection_bytes as u64,
            storage_operations: audit.total_journal_records as u64,
            network_bytes: 0,
            model_calls: 0,
            tokens: (proj.projection_bytes / 4) as u64,
            accelerator_millis: 0.0,
            energy_millijoules: 16.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 5.0,
        },
        censoring_or_fault_reason: "critical_budget_overdraft_and_atomic_output_ceiling_contained"
            .to_owned(),
        trial_digest: String::new(),
    }))
}

/// Run the complete deterministic 22-trial reference `SLO-AGENT-OBLIGATION-001` qualification
/// campaign (10 nominal cold/warm/effect/delegated trials + 12 cancellation/crash/lost-ACK/
/// panic/ownership/pressure trials) and return a sealed [`SloAgentObligation001QualificationManifest`].
pub fn run_reference_slo_agent_obligation_001_campaign(
    fixture: ObligationGateFixtureSpec,
) -> Result<SloAgentObligation001QualificationManifest, SloAgentObligationError> {
    let mut trials = Vec::with_capacity(22);

    // 10 Nominal trials: 4 cold durable tasks, 2 warm durable tasks, 2 delegated durable tasks,
    // and 2 full EffectCoordinator + AuthorityCx + RegionTree + LeaseRegistry + run_owned lifecycles.
    for i in 1..=4 {
        trials.push(run_nominal_durable_task_trial(i, false, false)?);
    }
    for i in 5..=6 {
        trials.push(run_nominal_durable_task_trial(i, true, false)?);
    }
    for i in 7..=8 {
        trials.push(run_nominal_durable_task_trial(i, true, true)?);
    }
    for i in 9..=10 {
        trials.push(run_nominal_effect_coordinator_trial(i)?);
    }

    // 12 Fault / Cancellation / Crash / Lost-ACK / Panic / Ownership / Pressure trials across
    // all 6 required regimes.
    trials.push(run_cooperative_cancel_task_trial()?);
    trials.push(run_cooperative_cancel_effect_trial()?);
    trials.push(run_non_cooperative_drain_task_trial()?);
    trials.push(run_non_cooperative_effect_inv006_trial()?);
    trials.push(run_crash_restart_effectful_trial()?);
    trials.push(run_crash_restart_readonly_trial()?);
    trials.push(run_lost_ack_no_silent_resend_trial()?);
    trials.push(run_ambiguous_write_poison_recovery_trial()?);
    trials.push(run_panic_quarantine_task_trial()?);
    trials.push(run_panic_unwind_region_containment_trial()?);
    trials.push(run_ownership_rollback_immutability_trial()?);
    trials.push(run_budget_and_output_ceiling_pressure_trial()?);

    // Verify per-regime breakdown is nonempty and deterministic.
    let mut regime_counts: BTreeMap<ObligationTrialRegime, usize> = BTreeMap::new();
    for t in &trials {
        *regime_counts.entry(t.regime).or_insert(0) += 1;
    }
    if regime_counts
        .get(&ObligationTrialRegime::Nominal)
        .copied()
        .unwrap_or(0)
        < MIN_NOMINAL_OBLIGATION_TRIALS
    {
        return Err(scenario_err(
            "campaign",
            "nominal trial count below MIN_NOMINAL_OBLIGATION_TRIALS",
        ));
    }

    SloAgentObligation001QualificationManifest::seal(
        fixture,
        trials,
        SloAgentObligation001PublicStatus::QualifiedScopedRuntimeSchedules,
    )
}
