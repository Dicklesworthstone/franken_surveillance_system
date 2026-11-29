#![forbid(unsafe_code)]
//! CPU thermal/pressure-aware model scheduler with hard floors (FSS-150, `fss-x4a.14.21`).
//!
//! Governs deterministic admission, bounded priority queueing, thermal/memory/CPU pressure
//! throttling, privacy-isolated batching, safe scalar fallback routing (`DEC-MODEL-ROUTE-001`),
//! hard resource envelopes (`MODEL-INV-008`), cooperative cancellation drain, and crash-induced
//! indeterminate reconciliation for pure-Rust model execution.
//!
//! Key guarantees:
//! - **Hard floors:** Thermal or pressure degradation never starves `SafetyCritical` jobs below
//!   `HardFloorPolicy::min_safety_threads`, `reserved_safety_queue_slots`, or
//!   `reserved_safety_memory_bytes`.
//! - **Fail-safe telemetry:** Missing, stale, or clock-skewed thermal telemetry is never treated
//!   as `Nominal`; the scheduler clamps to conservative safe baseline (`batch_size = 1`,
//!   `min_safety_threads`, background work deferred) and records explicit degradation reasons.
//! - **Privacy-isolated batching:** Jobs share a batch only when model, generation, preprocess
//!   generation, privacy class, and explicit compatibility key all match, telemetry is fresh, and
//!   deadline/memory bounds hold. Urgent `SafetyCritical` jobs bypass background queues.
//! - **Distinct epistemic & lifecycle states:** `Queued`, `Dispatched`, `Completed`, `Abstained`,
//!   `Rejected`, `Deferred`, `Cancelled`, `Failed`, `Quarantined`, and `Indeterminate` remain
//!   strictly distinct; abstention or throttling never becomes negative evidence.
//! - **Zero ambient authority or state:** All time, telemetry, and generations are explicit inputs;
//!   every decision seals into a verifiable canonical [`SchedulerDecisionReceipt`] under
//!   [`MODEL_SCHEDULER_RECEIPT_DOMAIN`] (`SCHEMA-DOMAIN-MODEL-SCHEDULER-RECEIPT-001`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use fss_core::{CanonicalEncoder, ContentDigest, Generation, ResourcePressure, TimestampNs};

/// Registered digest domain for model scheduler decision receipts
/// (`SCHEMA-DOMAIN-MODEL-SCHEDULER-RECEIPT-001`).
pub const MODEL_SCHEDULER_RECEIPT_DOMAIN: &str = "fss.model_scheduler_receipt.v1";

/// Maximum CPU worker threads permitted by any scheduler policy (matches `MAX_EXEC_THREADS`).
pub const MAX_SCHEDULER_THREADS: usize = 64;

/// Maximum bounded queue depth permitted by any scheduler policy.
pub const MAX_SCHEDULER_QUEUE_DEPTH: usize = 10_000;

/// Maximum batch size permitted by any scheduler policy.
pub const MAX_SCHEDULER_BATCH_SIZE: usize = 64;

/// Maximum byte length of a job identifier.
pub const MAX_JOB_ID_BYTES: usize = 128;

/// Maximum byte length of a privacy class tag.
pub const MAX_PRIVACY_CLASS_BYTES: usize = 64;

/// Maximum byte length of a diagnostic/abstention/failure reason string.
pub const MAX_SCHEDULER_REASON_BYTES: usize = 256;

/// Hard bound on retained historical terminal job records to prevent unbounded map growth.
pub const MAX_RETAINED_JOB_RECORDS: usize = 65_536;

/// Coarse CPU thermal operating band derived from integer millidegrees Celsius.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum ThermalBand {
    /// CPU temperature is comfortably within steady-state thermal limits.
    Nominal,
    /// CPU temperature is elevated; tighten concurrency and throttle background enrichment.
    Warm,
    /// CPU temperature is near thermal throttling; shed background work and preserve floors.
    Hot,
    /// CPU temperature is critical; admit/dispatch only hard-floor safety-critical work.
    Critical,
}

impl ThermalBand {
    /// Stable canonical spelling for receipts and structured logs.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::Nominal => "nominal",
            Self::Warm => "warm",
            Self::Hot => "hot",
            Self::Critical => "critical",
        }
    }
}

/// Strictly increasing CPU temperature band thresholds in millidegrees Celsius (`mC`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ThermalThresholds {
    /// Temperature (`mC`) at or above which the host enters [`ThermalBand::Warm`].
    pub warm_mc: i32,
    /// Temperature (`mC`) at or above which the host enters [`ThermalBand::Hot`].
    pub hot_mc: i32,
    /// Temperature (`mC`) at or above which the host enters [`ThermalBand::Critical`].
    pub critical_mc: i32,
}

impl Default for ThermalThresholds {
    fn default() -> Self {
        Self {
            warm_mc: 70_000,
            hot_mc: 82_000,
            critical_mc: 92_000,
        }
    }
}

impl ThermalThresholds {
    /// Validates threshold ordering and physical bounds (`-40C ..= 125C`).
    pub fn validate(self) -> Result<(), SchedulerError> {
        if self.warm_mc < -40_000
            || self.critical_mc > 125_000
            || !(self.warm_mc < self.hot_mc && self.hot_mc < self.critical_mc)
        {
            return Err(SchedulerError::InvalidPolicy(
                "thermal thresholds must satisfy -40_000 <= warm < hot < critical <= 125_000 mC"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    /// Classifies an integer millidegree Celsius reading into a [`ThermalBand`].
    #[must_use]
    pub const fn classify(self, temp_mc: i32) -> ThermalBand {
        if temp_mc >= self.critical_mc {
            ThermalBand::Critical
        } else if temp_mc >= self.hot_mc {
            ThermalBand::Hot
        } else if temp_mc >= self.warm_mc {
            ThermalBand::Warm
        } else {
            ThermalBand::Nominal
        }
    }
}

/// Freshness and integrity status of the host thermal/pressure telemetry snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum TelemetryHealth {
    /// Telemetry is fresh, non-skewed, and backed by an available thermal sensor.
    Fresh,
    /// Telemetry age exceeded `HardFloorPolicy::max_telemetry_age_ns`.
    Stale,
    /// Thermal sensor reading is unavailable (`thermal_sensor_available == false` or `None`).
    MissingSensor,
    /// Telemetry timestamp lies in the future relative to the scheduler clock (`now < observed_at`).
    ClockSkewed,
}

impl TelemetryHealth {
    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::Stale => "stale",
            Self::MissingSensor => "missing_sensor",
            Self::ClockSkewed => "clock_skewed",
        }
    }
}

/// Caller-supplied host thermal and resource pressure observation at an explicit timestamp.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostPressureSnapshot {
    /// Timestamp when the telemetry sample was captured.
    pub observed_at: TimestampNs,
    /// Optional CPU temperature reading in millidegrees Celsius.
    pub cpu_temp_mc: Option<i32>,
    /// Whether the host thermal sensor was readable at `observed_at`.
    pub thermal_sensor_available: bool,
    /// Current memory pressure class.
    pub memory_pressure: ResourcePressure,
    /// Current CPU load/contention pressure class.
    pub cpu_pressure: ResourcePressure,
    /// Reported available scratch/arena memory bytes on the host.
    pub available_memory_bytes: u64,
}

/// Total-ordered priority classes for model scheduling.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum JobPriorityClass {
    /// Urgent security / perimeter / sentinel inference protected by hard floors.
    SafetyCritical = 0,
    /// Interactive operator or agent investigation verification.
    InteractiveAlert = 1,
    /// Standard routine camera detection cadence.
    StandardDetection = 2,
    /// Background / retrospective enrichment shed first under thermal or resource pressure.
    BackgroundEnrichment = 3,
}

impl JobPriorityClass {
    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::SafetyCritical => "safety_critical",
            Self::InteractiveAlert => "interactive_alert",
            Self::StandardDetection => "standard_detection",
            Self::BackgroundEnrichment => "background_enrichment",
        }
    }

    /// Numeric priority rank (smaller is higher priority).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::SafetyCritical => 0,
            Self::InteractiveAlert => 1,
            Self::StandardDetection => 2,
            Self::BackgroundEnrichment => 3,
        }
    }
}

/// Selected CPU execution route recorded on every dispatch (`DEC-MODEL-ROUTE-001`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum BackendRoute {
    /// Safe packed/tiled CPU optimized backend (`OptimizedCpuV1`).
    OptimizedCpuV1,
    /// Safe deterministic scalar reference fallback (`ScalarReference`).
    ScalarReferenceFallback,
}

impl BackendRoute {
    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::OptimizedCpuV1 => "optimized_cpu.v1",
            Self::ScalarReferenceFallback => "scalar_reference_fallback.v1",
        }
    }
}

/// Explicit degradation or clamping factor active during a scheduling decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum DegradationReason {
    /// CPU thermal band is `Warm`.
    ThermalWarm,
    /// CPU thermal band is `Hot`.
    ThermalHot,
    /// CPU thermal band is `Critical`.
    ThermalCritical,
    /// Memory pressure is `Elevated`.
    MemoryPressureElevated,
    /// Memory pressure is `Constrained`.
    MemoryPressureConstrained,
    /// Memory pressure is `Critical`.
    MemoryPressureCritical,
    /// CPU pressure is `Elevated`.
    CpuPressureElevated,
    /// CPU pressure is `Constrained`.
    CpuPressureConstrained,
    /// CPU pressure is `Critical`.
    CpuPressureCritical,
    /// Telemetry exceeded `max_telemetry_age_ns`; clamped to safe baseline.
    StaleTelemetry,
    /// Thermal sensor was unavailable; clamped to safe baseline.
    MissingThermalSensor,
    /// Telemetry timestamp was ahead of scheduler time; clamped to safe baseline.
    ClockSkewedTelemetry,
    /// Routed from `OptimizedCpuV1` to `ScalarReferenceFallback` to stay inside memory ceiling.
    ScalarFallbackUnderPressure,
    /// Batch size clamped to 1 due to pressure, priority, or non-fresh telemetry.
    BatchClampedToSingle,
}

impl DegradationReason {
    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::ThermalWarm => "thermal_warm",
            Self::ThermalHot => "thermal_hot",
            Self::ThermalCritical => "thermal_critical",
            Self::MemoryPressureElevated => "memory_pressure_elevated",
            Self::MemoryPressureConstrained => "memory_pressure_constrained",
            Self::MemoryPressureCritical => "memory_pressure_critical",
            Self::CpuPressureElevated => "cpu_pressure_elevated",
            Self::CpuPressureConstrained => "cpu_pressure_constrained",
            Self::CpuPressureCritical => "cpu_pressure_critical",
            Self::StaleTelemetry => "stale_telemetry",
            Self::MissingThermalSensor => "missing_thermal_sensor",
            Self::ClockSkewedTelemetry => "clock_skewed_telemetry",
            Self::ScalarFallbackUnderPressure => "scalar_fallback_under_pressure",
            Self::BatchClampedToSingle => "batch_clamped_to_single",
        }
    }
}

/// Explicit model job lifecycle state (non-collapsed per `PURE_RUST_MODEL_RUNTIME.md` §10).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum JobState {
    /// Admitted to the bounded priority queue with reserved memory and slot.
    Queued,
    /// Actively dispatched to an execution backend with assigned threads and scratch reservation.
    Dispatched,
    /// Execution succeeded and validated output digest was sealed.
    Completed,
    /// Model/policy abstained; never becomes negative evidence.
    Abstained,
    /// Refused before execution (invalid spec, stale generation, deadline, hard memory ceiling).
    Rejected,
    /// Non-urgent job explicitly deferred under thermal/pressure/telemetry clamp.
    Deferred,
    /// Cooperatively cancelled with full reservation drain and release.
    Cancelled,
    /// Expected runtime or kernel execution error.
    Failed,
    /// Output violated schema/numeric/invariant contract and was quarantined.
    Quarantined,
    /// In-flight job interrupted by crash/lost-ACK; requires explicit reconciliation.
    Indeterminate,
}

impl JobState {
    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Dispatched => "dispatched",
            Self::Completed => "completed",
            Self::Abstained => "abstained",
            Self::Rejected => "rejected",
            Self::Deferred => "deferred",
            Self::Cancelled => "cancelled",
            Self::Failed => "failed",
            Self::Quarantined => "quarantined",
            Self::Indeterminate => "indeterminate",
        }
    }

    /// Returns whether this state is terminal (holds no active queue or execution reservation).
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed
                | Self::Abstained
                | Self::Rejected
                | Self::Deferred
                | Self::Cancelled
                | Self::Failed
                | Self::Quarantined
        )
    }
}

/// Safe structured recovery guidance returned alongside every scheduler decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum RecoveryGuidance {
    /// No retry needed (admitted, dispatched, or clean terminal completion).
    NoneTerminal,
    /// Safe to retry after thermal/pressure backoff or fresh telemetry arrives.
    RetryAfterBackoff,
    /// Rebase request onto the pinned active model generation before resubmitting.
    RebaseGeneration,
    /// Reduce requested memory/batch footprint or allow safe scalar fallback.
    ReduceMemoryOrScalarFallback,
    /// Reconcile the indeterminate in-flight job explicitly before retrying.
    ReconcileIndeterminate,
    /// Escalate quarantined output or persistent hard-floor exhaustion to operator.
    EscalateOperator,
}

impl RecoveryGuidance {
    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::NoneTerminal => "none_terminal",
            Self::RetryAfterBackoff => "retry_after_backoff",
            Self::RebaseGeneration => "rebase_generation",
            Self::ReduceMemoryOrScalarFallback => "reduce_memory_or_scalar_fallback",
            Self::ReconcileIndeterminate => "reconcile_indeterminate",
            Self::EscalateOperator => "escalate_operator",
        }
    }
}

/// Hard-floor and thermal/pressure envelope policy for [`ModelScheduler`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HardFloorPolicy {
    /// Maximum threads across any dispatch (`1..=MAX_SCHEDULER_THREADS`).
    pub max_total_threads: usize,
    /// Hard floor of threads always preserved for `SafetyCritical` jobs (`1..=max_total_threads`).
    pub min_safety_threads: usize,
    /// Thread ceiling when thermal band is `Warm` (or CPU pressure `Elevated`).
    pub warm_thread_cap: usize,
    /// Thread ceiling when thermal band is `Hot` (or CPU pressure `Constrained`).
    pub hot_thread_cap: usize,
    /// Thread ceiling when thermal band is `Critical` (or CPU pressure `Critical`).
    pub critical_thread_cap: usize,
    /// Hard bound on total queued jobs (`1..=MAX_SCHEDULER_QUEUE_DEPTH`).
    pub max_queue_depth: usize,
    /// Queue slots strictly reserved for `SafetyCritical` jobs (`1..=max_queue_depth`).
    pub reserved_safety_queue_slots: usize,
    /// Hard ceiling on total reserved scratch/arena bytes (`MODEL-INV-008`).
    pub max_memory_bytes: u64,
    /// Memory bytes strictly reserved for `SafetyCritical` jobs (`<= max_memory_bytes`).
    pub reserved_safety_memory_bytes: u64,
    /// Minimum batch size (`>= 1`).
    pub min_batch_size: usize,
    /// Maximum batch size (`min_batch_size..=MAX_SCHEDULER_BATCH_SIZE`).
    pub max_batch_size: usize,
    /// Maximum age in nanoseconds before telemetry is classified as [`TelemetryHealth::Stale`].
    pub max_telemetry_age_ns: u64,
    /// Whether `DEC-MODEL-ROUTE-001` may route to `ScalarReferenceFallback` when optimized
    /// memory exceeds remaining headroom under pressure.
    pub allow_scalar_fallback_under_pressure: bool,
    /// Millidegree Celsius thermal classification thresholds.
    pub thermal_thresholds: ThermalThresholds,
}

impl HardFloorPolicy {
    /// Validates every hard floor, monotonicity invariant, and envelope ceiling.
    pub fn validate(&self) -> Result<(), SchedulerError> {
        self.thermal_thresholds.validate()?;
        if self.max_total_threads == 0 || self.max_total_threads > MAX_SCHEDULER_THREADS {
            return Err(SchedulerError::InvalidPolicy(format!(
                "max_total_threads must be in 1..={MAX_SCHEDULER_THREADS}"
            )));
        }
        if self.min_safety_threads == 0 || self.min_safety_threads > self.max_total_threads {
            return Err(SchedulerError::InvalidPolicy(
                "min_safety_threads must be in 1..=max_total_threads".to_owned(),
            ));
        }
        if !(self.max_total_threads >= self.warm_thread_cap
            && self.warm_thread_cap >= self.hot_thread_cap
            && self.hot_thread_cap >= self.critical_thread_cap
            && self.critical_thread_cap >= self.min_safety_threads)
        {
            return Err(SchedulerError::InvalidPolicy(
                "thread caps must be monotone: max >= warm >= hot >= critical >= min_safety_threads"
                    .to_owned(),
            ));
        }
        if self.max_queue_depth == 0 || self.max_queue_depth > MAX_SCHEDULER_QUEUE_DEPTH {
            return Err(SchedulerError::InvalidPolicy(format!(
                "max_queue_depth must be in 1..={MAX_SCHEDULER_QUEUE_DEPTH}"
            )));
        }
        if self.reserved_safety_queue_slots == 0
            || self.reserved_safety_queue_slots > self.max_queue_depth
        {
            return Err(SchedulerError::InvalidPolicy(
                "reserved_safety_queue_slots must be in 1..=max_queue_depth".to_owned(),
            ));
        }
        if self.max_memory_bytes == 0 || self.reserved_safety_memory_bytes > self.max_memory_bytes {
            return Err(SchedulerError::InvalidPolicy(
                "max_memory_bytes must be > 0 and >= reserved_safety_memory_bytes".to_owned(),
            ));
        }
        if self.min_batch_size == 0
            || self.min_batch_size > self.max_batch_size
            || self.max_batch_size > MAX_SCHEDULER_BATCH_SIZE
        {
            return Err(SchedulerError::InvalidPolicy(format!(
                "batch sizes must satisfy 1 <= min_batch_size <= max_batch_size <= {MAX_SCHEDULER_BATCH_SIZE}"
            )));
        }
        if self.max_telemetry_age_ns == 0 {
            return Err(SchedulerError::InvalidPolicy(
                "max_telemetry_age_ns must be > 0".to_owned(),
            ));
        }
        Ok(())
    }

    /// Canonical SHA-256 digest of this hard-floor policy.
    #[must_use]
    pub fn policy_digest(&self) -> ContentDigest {
        let mut e = CanonicalEncoder::new();
        e.text("fss.model_scheduler_policy.v1");
        e.u64(self.max_total_threads as u64);
        e.u64(self.min_safety_threads as u64);
        e.u64(self.warm_thread_cap as u64);
        e.u64(self.hot_thread_cap as u64);
        e.u64(self.critical_thread_cap as u64);
        e.u64(self.max_queue_depth as u64);
        e.u64(self.reserved_safety_queue_slots as u64);
        e.u64(self.max_memory_bytes);
        e.u64(self.reserved_safety_memory_bytes);
        e.u64(self.min_batch_size as u64);
        e.u64(self.max_batch_size as u64);
        e.u64(self.max_telemetry_age_ns);
        e.bool(self.allow_scalar_fallback_under_pressure);
        e.i128(i128::from(self.thermal_thresholds.warm_mc));
        e.i128(i128::from(self.thermal_thresholds.hot_mc));
        e.i128(i128::from(self.thermal_thresholds.critical_mc));
        ContentDigest::sha256(&e.finish())
    }
}

/// Immutable specification of one model execution job submitted to [`ModelScheduler`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelJobSpec {
    /// Stable idempotency identifier for this job.
    pub job_id: String,
    /// Immutable model package root digest.
    pub model_root: ContentDigest,
    /// Immutable model generation.
    pub model_generation: Generation,
    /// Canonical preprocessing pipeline generation digest.
    pub preprocess_generation: ContentDigest,
    /// Optional calibration table generation digest.
    pub calibration_generation: Option<ContentDigest>,
    /// Privacy/capability isolation class; jobs with distinct classes never share a batch.
    pub privacy_class: String,
    /// Priority tier determining queue order and hard-floor protection.
    pub priority: JobPriorityClass,
    /// Required arena + scratch memory bytes for `OptimizedCpuV1` execution.
    pub optimized_memory_bytes: u64,
    /// Required arena + scratch memory bytes for `ScalarReferenceFallback` execution.
    pub scalar_memory_bytes: u64,
    /// Estimated operator node count for accounting.
    pub estimated_work_nodes: u64,
    /// Timestamp when the job was submitted.
    pub submitted_at: TimestampNs,
    /// Hard deadline timestamp after which the job must not execute.
    pub deadline_at: TimestampNs,
    /// Caller's preferred worker thread count (`>= 1`).
    pub preferred_threads: usize,
    /// Optional batch-compatibility key (e.g., frozen shape/layout digest). `None` forbids batching.
    pub batch_compatible_key: Option<ContentDigest>,
}

impl ModelJobSpec {
    /// Validates job bounds, non-laboratory digests, and timestamp consistency.
    pub fn validate(&self) -> Result<(), SchedulerError> {
        if self.job_id.trim().is_empty() || self.job_id.len() > MAX_JOB_ID_BYTES {
            return Err(SchedulerError::InvalidJobSpec(format!(
                "job_id must be non-blank and 1..={MAX_JOB_ID_BYTES} bytes"
            )));
        }
        if self.privacy_class.trim().is_empty()
            || self.privacy_class.len() > MAX_PRIVACY_CLASS_BYTES
        {
            return Err(SchedulerError::InvalidJobSpec(format!(
                "privacy_class must be non-blank and 1..={MAX_PRIVACY_CLASS_BYTES} bytes"
            )));
        }
        if self.model_root.is_laboratory()
            || self.preprocess_generation.is_laboratory()
            || self
                .calibration_generation
                .is_some_and(ContentDigest::is_laboratory)
            || self
                .batch_compatible_key
                .is_some_and(ContentDigest::is_laboratory)
        {
            return Err(SchedulerError::InvalidJobSpec(
                "laboratory digests are forbidden in production model scheduling".to_owned(),
            ));
        }
        if self.optimized_memory_bytes == 0 || self.scalar_memory_bytes == 0 {
            return Err(SchedulerError::InvalidJobSpec(
                "optimized_memory_bytes and scalar_memory_bytes must be > 0".to_owned(),
            ));
        }
        if self.preferred_threads == 0 || self.preferred_threads > MAX_SCHEDULER_THREADS {
            return Err(SchedulerError::InvalidJobSpec(format!(
                "preferred_threads must be in 1..={MAX_SCHEDULER_THREADS}"
            )));
        }
        if self.deadline_at < self.submitted_at {
            return Err(SchedulerError::InvalidJobSpec(
                "deadline_at must be >= submitted_at".to_owned(),
            ));
        }
        Ok(())
    }

    /// Canonical SHA-256 digest of this job specification for exact idempotency checking.
    #[must_use]
    pub fn spec_digest(&self) -> ContentDigest {
        let mut e = CanonicalEncoder::new();
        e.text("fss.model_scheduler_job_spec.v1");
        e.text(&self.job_id);
        e.digest(self.model_root);
        e.u64(self.model_generation.get());
        e.digest(self.preprocess_generation);
        match self.calibration_generation {
            Some(d) => {
                e.u8(1);
                e.digest(d);
            }
            None => e.u8(0),
        }
        e.text(&self.privacy_class);
        e.u8(self.priority.rank());
        e.u64(self.optimized_memory_bytes);
        e.u64(self.scalar_memory_bytes);
        e.u64(self.estimated_work_nodes);
        e.i128(self.submitted_at.0);
        e.i128(self.deadline_at.0);
        e.u64(self.preferred_threads as u64);
        match self.batch_compatible_key {
            Some(k) => {
                e.u8(1);
                e.digest(k);
            }
            None => e.u8(0),
        }
        ContentDigest::sha256(&e.finish())
    }
}

/// Terminal outcome supplied when completing or reconciling a dispatched job.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TerminalOutcome {
    /// Execution succeeded and produced a verified output root digest.
    Completed {
        /// Canonical output digest bound to this run.
        output_digest: ContentDigest,
    },
    /// Execution abstained; never becomes negative evidence.
    Abstained {
        /// Bounded secret-free abstention reason.
        reason: String,
    },
    /// Expected execution failure.
    Failed {
        /// Bounded secret-free error reason.
        reason: String,
    },
    /// Output failed numeric/invariant/schema checks and was quarantined.
    Quarantined {
        /// Bounded secret-free quarantine reason.
        reason: String,
    },
}

/// Typed fail-closed error returned by [`ModelScheduler`] operations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SchedulerError {
    /// Policy configuration violated hard-floor or monotonicity invariants.
    InvalidPolicy(String),
    /// Job specification violated structural bounds or timestamp consistency.
    InvalidJobSpec(String),
    /// Same `job_id` was submitted again with a different specification digest.
    DuplicateJobConflict {
        /// Conflicting job identifier.
        job_id: String,
    },
    /// Referenced `job_id` is unknown to the scheduler.
    UnknownJob {
        /// Unknown job identifier.
        job_id: String,
    },
    /// Requested state transition is invalid for the job's current state.
    InvalidTransition {
        /// Job identifier.
        job_id: String,
        /// Current job state.
        current: JobState,
        /// Attempted transition description.
        attempted: &'static str,
    },
    /// Receipt digest verification failed (tamper or corruption detected).
    ReceiptTampered,
    /// Diagnostic reason exceeded `MAX_SCHEDULER_REASON_BYTES`.
    ReasonTooLong,
}

impl fmt::Display for SchedulerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy(msg) => write!(f, "invalid scheduler policy: {msg}"),
            Self::InvalidJobSpec(msg) => write!(f, "invalid model job spec: {msg}"),
            Self::DuplicateJobConflict { job_id } => {
                write!(f, "conflicting duplicate submission for job '{job_id}'")
            }
            Self::UnknownJob { job_id } => write!(f, "unknown scheduler job '{job_id}'"),
            Self::InvalidTransition {
                job_id,
                current,
                attempted,
            } => write!(
                f,
                "invalid transition '{attempted}' for job '{job_id}' in state '{}'",
                current.stable_id()
            ),
            Self::ReceiptTampered => {
                write!(f, "scheduler decision receipt digest verification failed")
            }
            Self::ReasonTooLong => write!(
                f,
                "scheduler reason exceeds maximum {MAX_SCHEDULER_REASON_BYTES} bytes"
            ),
        }
    }
}

impl std::error::Error for SchedulerError {}

/// Canonical, independently verifiable receipt emitted on every scheduler decision.
///
/// Sealed under [`MODEL_SCHEDULER_RECEIPT_DOMAIN`] (`SCHEMA-DOMAIN-MODEL-SCHEDULER-RECEIPT-001`).
/// Grants no model activation, retention, or physical effect authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SchedulerDecisionReceipt {
    /// Monotone per-scheduler decision sequence number.
    pub sequence: u64,
    /// Canonical digest of the governing [`HardFloorPolicy`].
    pub policy_digest: ContentDigest,
    /// Explicit scheduler clock timestamp at decision time.
    pub decided_at: TimestampNs,
    /// Assessed freshness/validity of the host telemetry snapshot.
    pub telemetry_health: TelemetryHealth,
    /// Effective thermal band applied to this decision.
    pub effective_thermal_band: ThermalBand,
    /// Observed memory pressure class.
    pub memory_pressure: ResourcePressure,
    /// Observed CPU pressure class.
    pub cpu_pressure: ResourcePressure,
    /// Ordered job identifiers covered by this decision (single job or batch).
    pub job_ids: Vec<String>,
    /// Priority class of the covered job(s), if applicable.
    pub priority: Option<JobPriorityClass>,
    /// Resulting explicit job state.
    pub resulting_state: JobState,
    /// Selected execution backend route when dispatched.
    pub backend_route: Option<BackendRoute>,
    /// Assigned CPU worker threads (`0` when not dispatched).
    pub assigned_threads: usize,
    /// Batch size (`0` when not dispatched; `1..=max_batch_size` when dispatched).
    pub batch_size: usize,
    /// Memory bytes reserved for this specific job/batch (`0` when refused/terminal).
    pub reserved_memory_bytes: u64,
    /// Aggregate scheduler reserved memory bytes immediately after this decision.
    pub active_reserved_memory_bytes: u64,
    /// Number of queued jobs immediately after this decision.
    pub queued_count: usize,
    /// Number of actively dispatched jobs immediately after this decision.
    pub active_count: usize,
    /// Explicit set of active degradation / clamping reasons.
    pub degradations: BTreeSet<DegradationReason>,
    /// Structured safe recovery guidance.
    pub recovery_guidance: RecoveryGuidance,
    /// Bounded secret-free explanation string.
    pub reason: String,
    /// Optional output digest (only populated for `JobState::Completed`).
    pub output_digest: Option<ContentDigest>,
    /// Canonical SHA-256 digest over every field above under [`MODEL_SCHEDULER_RECEIPT_DOMAIN`].
    pub receipt_digest: ContentDigest,
}

impl SchedulerDecisionReceipt {
    /// Recomputes and verifies [`Self::receipt_digest`] independently.
    pub fn verify(&self) -> Result<(), SchedulerError> {
        let expected = compute_receipt_digest(self);
        if expected != self.receipt_digest {
            return Err(SchedulerError::ReceiptTampered);
        }
        Ok(())
    }
}

fn compute_receipt_digest(r: &SchedulerDecisionReceipt) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(MODEL_SCHEDULER_RECEIPT_DOMAIN);
    e.u64(r.sequence);
    e.digest(r.policy_digest);
    e.i128(r.decided_at.0);
    e.text(r.telemetry_health.stable_id());
    e.text(r.effective_thermal_band.stable_id());
    e.text(r.memory_pressure.as_str());
    e.text(r.cpu_pressure.as_str());
    e.u64(r.job_ids.len() as u64);
    for id in &r.job_ids {
        e.text(id);
    }
    match r.priority {
        Some(p) => {
            e.u8(1);
            e.text(p.stable_id());
        }
        None => e.u8(0),
    }
    e.text(r.resulting_state.stable_id());
    match r.backend_route {
        Some(route) => {
            e.u8(1);
            e.text(route.stable_id());
        }
        None => e.u8(0),
    }
    e.u64(r.assigned_threads as u64);
    e.u64(r.batch_size as u64);
    e.u64(r.reserved_memory_bytes);
    e.u64(r.active_reserved_memory_bytes);
    e.u64(r.queued_count as u64);
    e.u64(r.active_count as u64);
    e.u64(r.degradations.len() as u64);
    for deg in &r.degradations {
        e.text(deg.stable_id());
    }
    e.text(r.recovery_guidance.stable_id());
    e.text(&r.reason);
    match r.output_digest {
        Some(d) => {
            e.u8(1);
            e.digest(d);
        }
        None => e.u8(0),
    }
    ContentDigest::sha256(&e.finish())
}

/// Result returned by [`ModelScheduler::dispatch_next`] naming the exact dispatched batch,
/// backend route, worker thread assignment, and sealed decision receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DispatchedBatch {
    /// Ordered specifications of the jobs dispatched in this batch (length `>= 1`).
    pub jobs: Vec<ModelJobSpec>,
    /// Selected execution backend (`OptimizedCpuV1` or `ScalarReferenceFallback`).
    pub backend_route: BackendRoute,
    /// Exact bounded CPU worker threads assigned for this dispatch (`>= 1`).
    pub assigned_threads: usize,
    /// Total scratch/arena memory reserved for this dispatched batch.
    pub reserved_memory_bytes: u64,
    /// Sealed canonical scheduler decision receipt.
    pub receipt: SchedulerDecisionReceipt,
}

#[derive(Clone, Debug)]
struct JobRecord {
    spec: ModelJobSpec,
    spec_digest: ContentDigest,
    state: JobState,
    reserved_bytes: u64,
    last_receipt: SchedulerDecisionReceipt,
}

#[derive(Clone, Debug)]
struct TelemetryAssessment {
    health: TelemetryHealth,
    thermal_band: ThermalBand,
    thread_cap: usize,
    max_batch: usize,
    degradations: BTreeSet<DegradationReason>,
}

/// Deterministic CPU thermal/pressure-aware model scheduler with hard floors.
#[derive(Clone, Debug)]
pub struct ModelScheduler {
    policy: HardFloorPolicy,
    policy_digest: ContentDigest,
    active_generations: BTreeMap<ContentDigest, Generation>,
    jobs: BTreeMap<String, JobRecord>,
    reserved_memory_bytes: u64,
    queued_count: usize,
    active_count: usize,
    indeterminate_count: usize,
    next_sequence: u64,
}

impl ModelScheduler {
    /// Creates a new bounded scheduler after validating all hard-floor invariants.
    pub fn new(policy: HardFloorPolicy) -> Result<Self, SchedulerError> {
        policy.validate()?;
        let policy_digest = policy.policy_digest();
        Ok(Self {
            policy,
            policy_digest,
            active_generations: BTreeMap::new(),
            jobs: BTreeMap::new(),
            reserved_memory_bytes: 0,
            queued_count: 0,
            active_count: 0,
            indeterminate_count: 0,
            next_sequence: 1,
        })
    }

    /// Returns the immutable hard-floor policy.
    #[must_use]
    pub const fn policy(&self) -> HardFloorPolicy {
        self.policy
    }

    /// Returns the canonical digest of the governing policy.
    #[must_use]
    pub const fn policy_digest(&self) -> ContentDigest {
        self.policy_digest
    }

    /// Pins a monotone minimum active generation floor for `model_root`.
    /// Older generations submitted afterward are refused fail-closed.
    pub fn pin_active_generation(&mut self, model_root: ContentDigest, generation: Generation) {
        self.active_generations
            .entry(model_root)
            .and_modify(|existing| {
                if generation > *existing {
                    *existing = generation;
                }
            })
            .or_insert(generation);
    }

    /// Total scratch/arena memory currently reserved by queued and in-flight jobs.
    #[must_use]
    pub const fn reserved_memory_bytes(&self) -> u64 {
        self.reserved_memory_bytes
    }

    /// Number of currently queued jobs.
    #[must_use]
    pub const fn queued_count(&self) -> usize {
        self.queued_count
    }

    /// Number of currently dispatched (in-flight) jobs.
    #[must_use]
    pub const fn active_count(&self) -> usize {
        self.active_count
    }

    /// Number of jobs currently awaiting explicit reconciliation after crash/lost-ACK.
    #[must_use]
    pub const fn indeterminate_count(&self) -> usize {
        self.indeterminate_count
    }

    /// Returns the current explicit [`JobState`] for `job_id`, if known.
    #[must_use]
    pub fn job_state(&self, job_id: &str) -> Option<JobState> {
        self.jobs.get(job_id).map(|rec| rec.state)
    }

    /// Submits a model job for bounded admission under the current host pressure snapshot.
    ///
    /// Exact duplicate submissions with identical `spec_digest` are idempotent and return the
    /// prior receipt without double-reserving. Conflicting specs for an existing `job_id` return
    /// [`SchedulerError::DuplicateJobConflict`].
    pub fn submit(
        &mut self,
        spec: ModelJobSpec,
        snapshot: &HostPressureSnapshot,
        now: TimestampNs,
    ) -> Result<SchedulerDecisionReceipt, SchedulerError> {
        spec.validate()?;
        let spec_digest = spec.spec_digest();
        if let Some(existing) = self.jobs.get(&spec.job_id) {
            if existing.spec_digest != spec_digest {
                return Err(SchedulerError::DuplicateJobConflict {
                    job_id: spec.job_id,
                });
            }
            // Deferred jobs may be retried after backoff once thermal/pressure recovers.
            if existing.state != JobState::Deferred {
                return Ok(existing.last_receipt.clone());
            }
        }
        self.evict_oldest_terminal_if_full();

        let assessment = self.assess_telemetry(snapshot, now);

        // 1. Stale generation check (never admit superseded model generations).
        if let Some(&min_gen) = self.active_generations.get(&spec.model_root)
            && spec.model_generation < min_gen
        {
            let actual_gen = spec.model_generation.get();
            return Ok(self.record_terminal_submission(
                spec,
                spec_digest,
                snapshot,
                &assessment,
                now,
                JobState::Rejected,
                RecoveryGuidance::RebaseGeneration,
                format!(
                    "stale model generation {} < active floor {}",
                    actual_gen,
                    min_gen.get()
                ),
            ));
        }

        // 2. Deadline already expired at admission time.
        if now > spec.deadline_at {
            return Ok(self.record_terminal_submission(
                spec,
                spec_digest,
                snapshot,
                &assessment,
                now,
                JobState::Rejected,
                RecoveryGuidance::NoneTerminal,
                "job deadline already expired at submission".to_owned(),
            ));
        }

        // 3. Thermal/pressure/telemetry admission gate for non-safety-critical work.
        if let Some((state, guidance, reason)) =
            self.check_pressure_admission(&spec, snapshot, &assessment)
        {
            return Ok(self.record_terminal_submission(
                spec,
                spec_digest,
                snapshot,
                &assessment,
                now,
                state,
                guidance,
                reason,
            ));
        }

        // 4. Hard queue capacity check preserving reserved_safety_queue_slots.
        let queue_limit_for_priority = if spec.priority == JobPriorityClass::SafetyCritical {
            self.policy.max_queue_depth
        } else {
            self.policy
                .max_queue_depth
                .saturating_sub(self.policy.reserved_safety_queue_slots)
        };
        let non_safety_queued = self
            .jobs
            .values()
            .filter(|r| {
                r.state == JobState::Queued && r.spec.priority != JobPriorityClass::SafetyCritical
            })
            .count();
        let queue_blocked = if spec.priority == JobPriorityClass::SafetyCritical {
            self.queued_count >= self.policy.max_queue_depth
        } else {
            self.queued_count >= self.policy.max_queue_depth
                || non_safety_queued >= queue_limit_for_priority
        };
        if queue_blocked {
            let (state, guidance) = if spec.priority == JobPriorityClass::SafetyCritical {
                (JobState::Rejected, RecoveryGuidance::EscalateOperator)
            } else {
                (JobState::Deferred, RecoveryGuidance::RetryAfterBackoff)
            };
            return Ok(self.record_terminal_submission(
                spec,
                spec_digest,
                snapshot,
                &assessment,
                now,
                state,
                guidance,
                "bounded queue ceiling reached while preserving safety-critical floor".to_owned(),
            ));
        }

        // 5. Hard memory envelope reservation check (MODEL-INV-008).
        let effective_memory_ceiling = self.policy.max_memory_bytes.min(
            self.reserved_memory_bytes
                .saturating_add(snapshot.available_memory_bytes),
        );
        let memory_budget_for_priority = if spec.priority == JobPriorityClass::SafetyCritical {
            effective_memory_ceiling
        } else {
            effective_memory_ceiling.saturating_sub(self.policy.reserved_safety_memory_bytes)
        };
        let requested_reservation =
            self.select_admission_reservation(&spec, memory_budget_for_priority);
        let Some(reserve_bytes) = requested_reservation else {
            let guidance = if spec.priority == JobPriorityClass::SafetyCritical {
                RecoveryGuidance::EscalateOperator
            } else {
                RecoveryGuidance::ReduceMemoryOrScalarFallback
            };
            return Ok(self.record_terminal_submission(
                spec,
                spec_digest,
                snapshot,
                &assessment,
                now,
                JobState::Rejected,
                guidance,
                "hard memory envelope refused job before execution".to_owned(),
            ));
        };

        // Admit into bounded queue with reserved memory.
        self.reserved_memory_bytes = self.reserved_memory_bytes.saturating_add(reserve_bytes);
        self.queued_count += 1;
        let receipt = self.seal_receipt(
            snapshot,
            &assessment,
            now,
            vec![spec.job_id.clone()],
            Some(spec.priority),
            JobState::Queued,
            None,
            0,
            0,
            reserve_bytes,
            assessment.degradations.clone(),
            RecoveryGuidance::NoneTerminal,
            "admitted to bounded priority queue with memory reservation".to_owned(),
            None,
        );
        self.jobs.insert(
            spec.job_id.clone(),
            JobRecord {
                spec,
                spec_digest,
                state: JobState::Queued,
                reserved_bytes: reserve_bytes,
                last_receipt: receipt.clone(),
            },
        );
        Ok(receipt)
    }

    /// Dispatches the highest-priority eligible queued job (or safe compatible batch) under
    /// live thermal/pressure telemetry and hard floors.
    ///
    /// First expires any queued jobs whose deadline has passed (`now > deadline_at`), releasing
    /// their reserved memory cleanly. Returns `Ok(None)` if no eligible job can be dispatched
    /// under current pressure (e.g., only background work remains queued while host is `Hot`).
    pub fn dispatch_next(
        &mut self,
        snapshot: &HostPressureSnapshot,
        now: TimestampNs,
    ) -> Result<Option<DispatchedBatch>, SchedulerError> {
        let assessment = self.assess_telemetry(snapshot, now);

        // 1. Expire any queued jobs whose deadline has already passed, releasing reservations.
        let expired_ids: Vec<String> = self
            .jobs
            .iter()
            .filter(|(_, rec)| rec.state == JobState::Queued && now > rec.spec.deadline_at)
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired_ids {
            if let Some(rec) = self.jobs.get_mut(&id) {
                let released = rec.reserved_bytes;
                rec.reserved_bytes = 0;
                rec.state = JobState::Rejected;
                self.reserved_memory_bytes = self.reserved_memory_bytes.saturating_sub(released);
                self.queued_count = self.queued_count.saturating_sub(1);
            }
            let priority = self.jobs.get(&id).map(|r| r.spec.priority);
            let receipt = self.seal_receipt(
                snapshot,
                &assessment,
                now,
                vec![id.clone()],
                priority,
                JobState::Rejected,
                None,
                0,
                0,
                0,
                assessment.degradations.clone(),
                RecoveryGuidance::NoneTerminal,
                "queued job deadline expired before dispatch".to_owned(),
                None,
            );
            if let Some(rec) = self.jobs.get_mut(&id) {
                rec.last_receipt = receipt;
            }
        }

        // 1b. Reject any queued jobs whose model generation was superseded after submission
        //     (via pin_active_generation), releasing their reservations cleanly.
        let stale_ids: Vec<(String, u64, u64)> = self
            .jobs
            .iter()
            .filter_map(|(id, rec)| {
                if rec.state != JobState::Queued {
                    return None;
                }
                let &min_gen = self.active_generations.get(&rec.spec.model_root)?;
                (rec.spec.model_generation < min_gen)
                    .then(|| (id.clone(), rec.spec.model_generation.get(), min_gen.get()))
            })
            .collect();
        for (id, actual_gen, min_gen) in stale_ids {
            if let Some(rec) = self.jobs.get_mut(&id) {
                let released = rec.reserved_bytes;
                rec.reserved_bytes = 0;
                rec.state = JobState::Rejected;
                self.reserved_memory_bytes = self.reserved_memory_bytes.saturating_sub(released);
                self.queued_count = self.queued_count.saturating_sub(1);
            }
            let priority = self.jobs.get(&id).map(|r| r.spec.priority);
            let receipt = self.seal_receipt(
                snapshot,
                &assessment,
                now,
                vec![id.clone()],
                priority,
                JobState::Rejected,
                None,
                0,
                0,
                0,
                assessment.degradations.clone(),
                RecoveryGuidance::RebaseGeneration,
                format!(
                    "queued job superseded by pinned generation floor ({actual_gen} < {min_gen})"
                ),
                None,
            );
            if let Some(rec) = self.jobs.get_mut(&id) {
                rec.last_receipt = receipt;
            }
        }

        // 2. Order eligible queued jobs canonically: (priority_rank, deadline_at, submitted_at, job_id).
        let mut candidates: Vec<(u8, TimestampNs, TimestampNs, String)> = self
            .jobs
            .iter()
            .filter(|(_, rec)| rec.state == JobState::Queued)
            .filter(|(_, rec)| {
                self.check_pressure_admission(&rec.spec, snapshot, &assessment)
                    .is_none()
            })
            .map(|(id, rec)| {
                (
                    rec.spec.priority.rank(),
                    rec.spec.deadline_at,
                    rec.spec.submitted_at,
                    id.clone(),
                )
            })
            .collect();
        candidates.sort();

        let Some((_, _, _, lead_id)) = candidates.first().cloned() else {
            return Ok(None);
        };
        let lead_spec = self.jobs[&lead_id].spec.clone();
        let lead_reserved = self.jobs[&lead_id].reserved_bytes;

        // 3. Determine backend route (OptimizedCpuV1 vs safe ScalarReferenceFallback under pressure).
        let mut degradations = assessment.degradations.clone();
        let under_pressure = assessment.thermal_band >= ThermalBand::Hot
            || snapshot.memory_pressure >= ResourcePressure::Constrained
            || assessment.health != TelemetryHealth::Fresh;

        let pressure_forces_scalar = under_pressure
            && self.policy.allow_scalar_fallback_under_pressure
            && lead_spec.scalar_memory_bytes < lead_spec.optimized_memory_bytes
            && (snapshot.memory_pressure == ResourcePressure::Critical
                || (snapshot.memory_pressure == ResourcePressure::Constrained
                    && lead_spec.optimized_memory_bytes > snapshot.available_memory_bytes));

        let (backend_route, lead_exec_bytes) =
            if lead_reserved >= lead_spec.optimized_memory_bytes && !pressure_forces_scalar {
                (
                    BackendRoute::OptimizedCpuV1,
                    lead_spec.optimized_memory_bytes,
                )
            } else if self.policy.allow_scalar_fallback_under_pressure
                && lead_spec.scalar_memory_bytes <= lead_reserved
            {
                degradations.insert(DegradationReason::ScalarFallbackUnderPressure);
                (
                    BackendRoute::ScalarReferenceFallback,
                    lead_spec.scalar_memory_bytes,
                )
            } else {
                (BackendRoute::OptimizedCpuV1, lead_reserved)
            };

        // 4. Compute thread assignment honoring hard floor for SafetyCritical.
        let raw_threads = lead_spec
            .preferred_threads
            .min(assessment.thread_cap)
            .max(1);
        let assigned_threads = if lead_spec.priority == JobPriorityClass::SafetyCritical {
            raw_threads
                .max(self.policy.min_safety_threads)
                .min(self.policy.max_total_threads)
        } else if lead_spec.priority == JobPriorityClass::BackgroundEnrichment
            && (assessment.thermal_band >= ThermalBand::Warm
                || snapshot.cpu_pressure >= ResourcePressure::Elevated)
        {
            1
        } else {
            raw_threads
        };

        // 5. Form deterministic privacy-isolated batch only when telemetry is fresh and permitted.
        let mut batch_ids = vec![lead_id.clone()];
        let allow_batching = assessment.health == TelemetryHealth::Fresh
            && assessment.max_batch > 1
            && lead_spec.priority != JobPriorityClass::SafetyCritical
            && backend_route == BackendRoute::OptimizedCpuV1
            && lead_spec.batch_compatible_key.is_some();

        if allow_batching {
            for (_, _, _, peer_id) in candidates.iter().skip(1) {
                if batch_ids.len() >= assessment.max_batch {
                    break;
                }
                let peer_rec = &self.jobs[peer_id];
                let peer = &peer_rec.spec;
                if peer_rec.reserved_bytes >= peer.optimized_memory_bytes
                    && peer.model_root == lead_spec.model_root
                    && peer.model_generation == lead_spec.model_generation
                    && peer.preprocess_generation == lead_spec.preprocess_generation
                    && peer.calibration_generation == lead_spec.calibration_generation
                    && peer.privacy_class == lead_spec.privacy_class
                    && peer.batch_compatible_key == lead_spec.batch_compatible_key
                    && peer.priority == lead_spec.priority
                {
                    batch_ids.push(peer_id.clone());
                }
            }
        } else if assessment.max_batch == 1 || assessment.health != TelemetryHealth::Fresh {
            degradations.insert(DegradationReason::BatchClampedToSingle);
        }

        // 6. Transition batch from Queued -> Dispatched, releasing any memory surplus if routed to scalar.
        let mut jobs_out = Vec::with_capacity(batch_ids.len());
        let mut total_batch_reserved = 0_u64;
        for (idx, id) in batch_ids.iter().enumerate() {
            let rec = self
                .jobs
                .get_mut(id)
                .ok_or_else(|| SchedulerError::UnknownJob { job_id: id.clone() })?;
            let target_bytes = if idx == 0 {
                lead_exec_bytes
            } else {
                rec.reserved_bytes
            };
            if rec.reserved_bytes > target_bytes {
                let refund = rec.reserved_bytes - target_bytes;
                self.reserved_memory_bytes = self.reserved_memory_bytes.saturating_sub(refund);
                rec.reserved_bytes = target_bytes;
            }
            rec.state = JobState::Dispatched;
            total_batch_reserved = total_batch_reserved.saturating_add(rec.reserved_bytes);
            self.queued_count = self.queued_count.saturating_sub(1);
            self.active_count += 1;
            jobs_out.push(rec.spec.clone());
        }

        let receipt = self.seal_receipt(
            snapshot,
            &assessment,
            now,
            batch_ids.clone(),
            Some(lead_spec.priority),
            JobState::Dispatched,
            Some(backend_route),
            assigned_threads,
            jobs_out.len(),
            total_batch_reserved,
            degradations,
            RecoveryGuidance::NoneTerminal,
            format!(
                "dispatched {} job(s) on {} with {} thread(s)",
                jobs_out.len(),
                backend_route.stable_id(),
                assigned_threads
            ),
            None,
        );
        for id in &batch_ids {
            if let Some(rec) = self.jobs.get_mut(id) {
                rec.last_receipt = receipt.clone();
            }
        }

        Ok(Some(DispatchedBatch {
            jobs: jobs_out,
            backend_route,
            assigned_threads,
            reserved_memory_bytes: total_batch_reserved,
            receipt,
        }))
    }

    /// Completes an actively dispatched job with an explicit terminal outcome, releasing 100% of
    /// its reserved memory and active execution slot.
    pub fn complete(
        &mut self,
        job_id: &str,
        outcome: TerminalOutcome,
        snapshot: &HostPressureSnapshot,
        now: TimestampNs,
    ) -> Result<SchedulerDecisionReceipt, SchedulerError> {
        let current = self
            .jobs
            .get(job_id)
            .ok_or_else(|| SchedulerError::UnknownJob {
                job_id: job_id.to_owned(),
            })?
            .state;
        if current != JobState::Dispatched {
            return Err(SchedulerError::InvalidTransition {
                job_id: job_id.to_owned(),
                current,
                attempted: "complete",
            });
        }
        self.finalize_job(job_id, outcome, snapshot, now, false)
    }

    /// Cooperatively cancels a `Queued` or `Dispatched` job (request -> drain -> finalize),
    /// releasing all reserved memory and slots with zero leakage.
    pub fn cancel(
        &mut self,
        job_id: &str,
        snapshot: &HostPressureSnapshot,
        now: TimestampNs,
    ) -> Result<SchedulerDecisionReceipt, SchedulerError> {
        let rec = self
            .jobs
            .get_mut(job_id)
            .ok_or_else(|| SchedulerError::UnknownJob {
                job_id: job_id.to_owned(),
            })?;
        match rec.state {
            JobState::Queued => {
                self.queued_count = self.queued_count.saturating_sub(1);
            }
            JobState::Dispatched => {
                self.active_count = self.active_count.saturating_sub(1);
            }
            other => {
                return Err(SchedulerError::InvalidTransition {
                    job_id: job_id.to_owned(),
                    current: other,
                    attempted: "cancel",
                });
            }
        }
        let released = rec.reserved_bytes;
        rec.reserved_bytes = 0;
        rec.state = JobState::Cancelled;
        let priority = rec.spec.priority;
        self.reserved_memory_bytes = self.reserved_memory_bytes.saturating_sub(released);

        let assessment = self.assess_telemetry(snapshot, now);
        let receipt = self.seal_receipt(
            snapshot,
            &assessment,
            now,
            vec![job_id.to_owned()],
            Some(priority),
            JobState::Cancelled,
            None,
            0,
            0,
            0,
            assessment.degradations.clone(),
            RecoveryGuidance::NoneTerminal,
            "job cancelled and drained; all reservations released".to_owned(),
            None,
        );
        if let Some(rec) = self.jobs.get_mut(job_id) {
            rec.last_receipt = receipt.clone();
        }
        Ok(receipt)
    }

    /// Models an abrupt host/worker crash or lost-ACK boundary:
    /// - Every in-flight `Dispatched` job transitions to [`JobState::Indeterminate`] with
    ///   [`RecoveryGuidance::ReconcileIndeterminate`] (never silently retried or marked complete).
    /// - Every `Queued` (not yet started) job transitions to [`JobState::Deferred`] with
    ///   [`RecoveryGuidance::RetryAfterBackoff`] and releases its queued reservation cleanly.
    pub fn record_host_crash(
        &mut self,
        snapshot: &HostPressureSnapshot,
        now: TimestampNs,
    ) -> Vec<SchedulerDecisionReceipt> {
        let assessment = self.assess_telemetry(snapshot, now);
        let ids: Vec<(String, JobState, JobPriorityClass)> = self
            .jobs
            .iter()
            .filter(|(_, r)| matches!(r.state, JobState::Queued | JobState::Dispatched))
            .map(|(id, r)| (id.clone(), r.state, r.spec.priority))
            .collect();

        let mut receipts = Vec::with_capacity(ids.len());
        for (id, prev_state, priority) in ids {
            let (new_state, guidance, msg) = match prev_state {
                JobState::Dispatched => {
                    if let Some(rec) = self.jobs.get_mut(&id) {
                        let released = rec.reserved_bytes;
                        rec.reserved_bytes = 0;
                        rec.state = JobState::Indeterminate;
                        self.reserved_memory_bytes =
                            self.reserved_memory_bytes.saturating_sub(released);
                        self.active_count = self.active_count.saturating_sub(1);
                        self.indeterminate_count += 1;
                    }
                    (
                        JobState::Indeterminate,
                        RecoveryGuidance::ReconcileIndeterminate,
                        "in-flight dispatch interrupted by crash; explicit reconciliation required"
                            .to_owned(),
                    )
                }
                JobState::Queued => {
                    if let Some(rec) = self.jobs.get_mut(&id) {
                        let released = rec.reserved_bytes;
                        rec.reserved_bytes = 0;
                        rec.state = JobState::Deferred;
                        self.reserved_memory_bytes =
                            self.reserved_memory_bytes.saturating_sub(released);
                        self.queued_count = self.queued_count.saturating_sub(1);
                    }
                    (
                        JobState::Deferred,
                        RecoveryGuidance::RetryAfterBackoff,
                        "queued job deferred on host restart before execution; safe to resubmit"
                            .to_owned(),
                    )
                }
                _ => continue,
            };
            let receipt = self.seal_receipt(
                snapshot,
                &assessment,
                now,
                vec![id.clone()],
                Some(priority),
                new_state,
                None,
                0,
                0,
                0,
                assessment.degradations.clone(),
                guidance,
                msg,
                None,
            );
            if let Some(rec) = self.jobs.get_mut(&id) {
                rec.last_receipt = receipt.clone();
            }
            receipts.push(receipt);
        }
        receipts
    }

    /// Reconciles an [`JobState::Indeterminate`] job into its audited terminal outcome.
    pub fn reconcile_indeterminate(
        &mut self,
        job_id: &str,
        outcome: TerminalOutcome,
        snapshot: &HostPressureSnapshot,
        now: TimestampNs,
    ) -> Result<SchedulerDecisionReceipt, SchedulerError> {
        let current = self
            .jobs
            .get(job_id)
            .ok_or_else(|| SchedulerError::UnknownJob {
                job_id: job_id.to_owned(),
            })?
            .state;
        if current != JobState::Indeterminate {
            return Err(SchedulerError::InvalidTransition {
                job_id: job_id.to_owned(),
                current,
                attempted: "reconcile_indeterminate",
            });
        }
        self.finalize_job(job_id, outcome, snapshot, now, true)
    }

    fn finalize_job(
        &mut self,
        job_id: &str,
        outcome: TerminalOutcome,
        snapshot: &HostPressureSnapshot,
        now: TimestampNs,
        from_indeterminate: bool,
    ) -> Result<SchedulerDecisionReceipt, SchedulerError> {
        let (new_state, guidance, reason, output_digest) = match outcome {
            TerminalOutcome::Completed { output_digest } => {
                if output_digest.is_laboratory() {
                    return Err(SchedulerError::InvalidJobSpec(
                        "completed output_digest must not be a laboratory digest".to_owned(),
                    ));
                }
                (
                    JobState::Completed,
                    RecoveryGuidance::NoneTerminal,
                    "execution completed and output digest sealed".to_owned(),
                    Some(output_digest),
                )
            }
            TerminalOutcome::Abstained { reason } => {
                if reason.len() > MAX_SCHEDULER_REASON_BYTES {
                    return Err(SchedulerError::ReasonTooLong);
                }
                (
                    JobState::Abstained,
                    RecoveryGuidance::NoneTerminal,
                    if reason.is_empty() {
                        "model abstained; does not establish negative evidence".to_owned()
                    } else {
                        reason
                    },
                    None,
                )
            }
            TerminalOutcome::Failed { reason } => {
                if reason.len() > MAX_SCHEDULER_REASON_BYTES {
                    return Err(SchedulerError::ReasonTooLong);
                }
                (
                    JobState::Failed,
                    RecoveryGuidance::RetryAfterBackoff,
                    if reason.is_empty() {
                        "execution failed with typed runtime error".to_owned()
                    } else {
                        reason
                    },
                    None,
                )
            }
            TerminalOutcome::Quarantined { reason } => {
                if reason.len() > MAX_SCHEDULER_REASON_BYTES {
                    return Err(SchedulerError::ReasonTooLong);
                }
                (
                    JobState::Quarantined,
                    RecoveryGuidance::EscalateOperator,
                    if reason.is_empty() {
                        "output quarantined after invariant violation".to_owned()
                    } else {
                        reason
                    },
                    None,
                )
            }
        };

        let priority = {
            let rec = self
                .jobs
                .get_mut(job_id)
                .ok_or_else(|| SchedulerError::UnknownJob {
                    job_id: job_id.to_owned(),
                })?;
            let released = rec.reserved_bytes;
            rec.reserved_bytes = 0;
            rec.state = new_state;
            self.reserved_memory_bytes = self.reserved_memory_bytes.saturating_sub(released);
            if from_indeterminate {
                self.indeterminate_count = self.indeterminate_count.saturating_sub(1);
            } else {
                self.active_count = self.active_count.saturating_sub(1);
            }
            rec.spec.priority
        };

        let assessment = self.assess_telemetry(snapshot, now);
        let receipt = self.seal_receipt(
            snapshot,
            &assessment,
            now,
            vec![job_id.to_owned()],
            Some(priority),
            new_state,
            None,
            0,
            0,
            0,
            assessment.degradations.clone(),
            guidance,
            reason,
            output_digest,
        );
        if let Some(rec) = self.jobs.get_mut(job_id) {
            rec.last_receipt = receipt.clone();
        }
        Ok(receipt)
    }

    fn assess_telemetry(
        &self,
        snapshot: &HostPressureSnapshot,
        now: TimestampNs,
    ) -> TelemetryAssessment {
        let mut degradations = BTreeSet::new();

        let health = if now < snapshot.observed_at {
            degradations.insert(DegradationReason::ClockSkewedTelemetry);
            TelemetryHealth::ClockSkewed
        } else if !snapshot.thermal_sensor_available || snapshot.cpu_temp_mc.is_none() {
            degradations.insert(DegradationReason::MissingThermalSensor);
            TelemetryHealth::MissingSensor
        } else {
            let age_ns = now
                .checked_duration_since(snapshot.observed_at)
                .unwrap_or(u128::MAX);
            if age_ns > u128::from(self.policy.max_telemetry_age_ns) {
                degradations.insert(DegradationReason::StaleTelemetry);
                TelemetryHealth::Stale
            } else {
                TelemetryHealth::Fresh
            }
        };

        let thermal_band = match (health, snapshot.cpu_temp_mc) {
            (TelemetryHealth::Fresh, Some(mc)) => self.policy.thermal_thresholds.classify(mc),
            // Unknown/stale/skewed thermal telemetry NEVER downgrades to Nominal.
            (_, Some(mc)) => self
                .policy
                .thermal_thresholds
                .classify(mc)
                .max(ThermalBand::Hot),
            (_, None) => ThermalBand::Hot,
        };

        match thermal_band {
            ThermalBand::Nominal => {}
            ThermalBand::Warm => {
                degradations.insert(DegradationReason::ThermalWarm);
            }
            ThermalBand::Hot => {
                degradations.insert(DegradationReason::ThermalHot);
            }
            ThermalBand::Critical => {
                degradations.insert(DegradationReason::ThermalCritical);
            }
        }
        match snapshot.memory_pressure {
            ResourcePressure::Nominal => {}
            ResourcePressure::Elevated => {
                degradations.insert(DegradationReason::MemoryPressureElevated);
            }
            ResourcePressure::Constrained => {
                degradations.insert(DegradationReason::MemoryPressureConstrained);
            }
            ResourcePressure::Critical => {
                degradations.insert(DegradationReason::MemoryPressureCritical);
            }
        }
        match snapshot.cpu_pressure {
            ResourcePressure::Nominal => {}
            ResourcePressure::Elevated => {
                degradations.insert(DegradationReason::CpuPressureElevated);
            }
            ResourcePressure::Constrained => {
                degradations.insert(DegradationReason::CpuPressureConstrained);
            }
            ResourcePressure::Critical => {
                degradations.insert(DegradationReason::CpuPressureCritical);
            }
        }

        let thermal_cap = match thermal_band {
            ThermalBand::Nominal => self.policy.max_total_threads,
            ThermalBand::Warm => self.policy.warm_thread_cap,
            ThermalBand::Hot => self.policy.hot_thread_cap,
            ThermalBand::Critical => self.policy.critical_thread_cap,
        };
        let cpu_cap = match snapshot.cpu_pressure {
            ResourcePressure::Nominal => self.policy.max_total_threads,
            ResourcePressure::Elevated => self.policy.warm_thread_cap,
            ResourcePressure::Constrained => self.policy.hot_thread_cap,
            ResourcePressure::Critical => self.policy.critical_thread_cap,
        };

        let mut thread_cap = thermal_cap.min(cpu_cap);
        let max_batch = if health != TelemetryHealth::Fresh {
            thread_cap = self.policy.min_safety_threads;
            degradations.insert(DegradationReason::BatchClampedToSingle);
            1
        } else if thermal_band >= ThermalBand::Hot
            || snapshot.memory_pressure >= ResourcePressure::Constrained
            || snapshot.cpu_pressure >= ResourcePressure::Constrained
        {
            degradations.insert(DegradationReason::BatchClampedToSingle);
            1
        } else if thermal_band == ThermalBand::Warm
            || snapshot.memory_pressure == ResourcePressure::Elevated
            || snapshot.cpu_pressure == ResourcePressure::Elevated
        {
            self.policy
                .max_batch_size
                .min(2)
                .max(self.policy.min_batch_size)
        } else {
            self.policy.max_batch_size
        };

        TelemetryAssessment {
            health,
            thermal_band,
            thread_cap: thread_cap.max(self.policy.min_safety_threads),
            max_batch,
            degradations,
        }
    }

    fn check_pressure_admission(
        &self,
        spec: &ModelJobSpec,
        snapshot: &HostPressureSnapshot,
        assessment: &TelemetryAssessment,
    ) -> Option<(JobState, RecoveryGuidance, String)> {
        if spec.priority == JobPriorityClass::SafetyCritical {
            // Hard floor: thermal/CPU pressure never refuses SafetyCritical work.
            return None;
        }
        if assessment.health != TelemetryHealth::Fresh
            && spec.priority == JobPriorityClass::BackgroundEnrichment
        {
            return Some((
                JobState::Deferred,
                RecoveryGuidance::RetryAfterBackoff,
                format!(
                    "background enrichment deferred under {} telemetry",
                    assessment.health.stable_id()
                ),
            ));
        }
        if assessment.thermal_band == ThermalBand::Critical
            || snapshot.memory_pressure == ResourcePressure::Critical
            || snapshot.cpu_pressure == ResourcePressure::Critical
        {
            return Some((
                JobState::Deferred,
                RecoveryGuidance::RetryAfterBackoff,
                format!(
                    "{} deferred under critical thermal/pressure state; safety-critical floor preserved",
                    spec.priority.stable_id()
                ),
            ));
        }
        if (assessment.thermal_band == ThermalBand::Hot
            || snapshot.memory_pressure == ResourcePressure::Constrained
            || snapshot.cpu_pressure == ResourcePressure::Constrained)
            && spec.priority == JobPriorityClass::BackgroundEnrichment
        {
            return Some((
                JobState::Deferred,
                RecoveryGuidance::RetryAfterBackoff,
                "background enrichment shed under hot/constrained pressure".to_owned(),
            ));
        }
        None
    }

    fn evict_oldest_terminal_if_full(&mut self) {
        if self.jobs.len() < MAX_RETAINED_JOB_RECORDS {
            return;
        }
        let oldest_terminal = self
            .jobs
            .iter()
            .filter(|(_, rec)| rec.state.is_terminal())
            .min_by_key(|(id, rec)| (rec.last_receipt.sequence, (*id).clone()))
            .map(|(id, _)| id.clone());
        if let Some(id) = oldest_terminal {
            self.jobs.remove(&id);
        }
    }

    fn select_admission_reservation(
        &self,
        spec: &ModelJobSpec,
        memory_budget_for_priority: u64,
    ) -> Option<u64> {
        let opt_total = self
            .reserved_memory_bytes
            .checked_add(spec.optimized_memory_bytes);
        if let Some(total) = opt_total
            && total <= memory_budget_for_priority
        {
            return Some(spec.optimized_memory_bytes);
        }
        if self.policy.allow_scalar_fallback_under_pressure {
            let scalar_total = self
                .reserved_memory_bytes
                .checked_add(spec.scalar_memory_bytes);
            if let Some(total) = scalar_total
                && total <= memory_budget_for_priority
            {
                return Some(spec.scalar_memory_bytes);
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn record_terminal_submission(
        &mut self,
        spec: ModelJobSpec,
        spec_digest: ContentDigest,
        snapshot: &HostPressureSnapshot,
        assessment: &TelemetryAssessment,
        now: TimestampNs,
        state: JobState,
        guidance: RecoveryGuidance,
        reason: String,
    ) -> SchedulerDecisionReceipt {
        let receipt = self.seal_receipt(
            snapshot,
            assessment,
            now,
            vec![spec.job_id.clone()],
            Some(spec.priority),
            state,
            None,
            0,
            0,
            0,
            assessment.degradations.clone(),
            guidance,
            reason,
            None,
        );
        self.jobs.insert(
            spec.job_id.clone(),
            JobRecord {
                spec,
                spec_digest,
                state,
                reserved_bytes: 0,
                last_receipt: receipt.clone(),
            },
        );
        receipt
    }

    #[allow(clippy::too_many_arguments)]
    fn seal_receipt(
        &mut self,
        snapshot: &HostPressureSnapshot,
        assessment: &TelemetryAssessment,
        now: TimestampNs,
        job_ids: Vec<String>,
        priority: Option<JobPriorityClass>,
        resulting_state: JobState,
        backend_route: Option<BackendRoute>,
        assigned_threads: usize,
        batch_size: usize,
        reserved_memory_bytes: u64,
        degradations: BTreeSet<DegradationReason>,
        recovery_guidance: RecoveryGuidance,
        reason: String,
        output_digest: Option<ContentDigest>,
    ) -> SchedulerDecisionReceipt {
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);
        let mut receipt = SchedulerDecisionReceipt {
            sequence,
            policy_digest: self.policy_digest,
            decided_at: now,
            telemetry_health: assessment.health,
            effective_thermal_band: assessment.thermal_band,
            memory_pressure: snapshot.memory_pressure,
            cpu_pressure: snapshot.cpu_pressure,
            job_ids,
            priority,
            resulting_state,
            backend_route,
            assigned_threads,
            batch_size,
            reserved_memory_bytes,
            active_reserved_memory_bytes: self.reserved_memory_bytes,
            queued_count: self.queued_count,
            active_count: self.active_count,
            degradations,
            recovery_guidance,
            reason,
            output_digest,
            receipt_digest: ContentDigest::sha256(b""),
        };
        receipt.receipt_digest = compute_receipt_digest(&receipt);
        receipt
    }
}

#[cfg(test)]
mod regression_tests {
    use super::*;
    use fss_core::DigestAlgorithm;

    fn sample_policy() -> HardFloorPolicy {
        HardFloorPolicy {
            max_total_threads: 8,
            min_safety_threads: 2,
            warm_thread_cap: 6,
            hot_thread_cap: 4,
            critical_thread_cap: 2,
            max_queue_depth: 16,
            reserved_safety_queue_slots: 4,
            max_memory_bytes: 64 * 1024 * 1024,
            reserved_safety_memory_bytes: 16 * 1024 * 1024,
            min_batch_size: 1,
            max_batch_size: 4,
            max_telemetry_age_ns: 5_000_000_000,
            allow_scalar_fallback_under_pressure: true,
            thermal_thresholds: ThermalThresholds::default(),
        }
    }

    fn sample_snapshot(ts: i128) -> HostPressureSnapshot {
        HostPressureSnapshot {
            observed_at: TimestampNs(ts),
            cpu_temp_mc: Some(55_000),
            thermal_sensor_available: true,
            memory_pressure: ResourcePressure::Nominal,
            cpu_pressure: ResourcePressure::Nominal,
            available_memory_bytes: 64 * 1024 * 1024,
        }
    }

    fn sample_job(id: &str, model_root: ContentDigest, generation: u64) -> ModelJobSpec {
        ModelJobSpec {
            job_id: id.to_owned(),
            model_root,
            model_generation: Generation(generation),
            preprocess_generation: ContentDigest::sha256(b"preproc:v1"),
            calibration_generation: None,
            privacy_class: "privacy:public".to_owned(),
            priority: JobPriorityClass::StandardDetection,
            optimized_memory_bytes: 2 * 1024 * 1024,
            scalar_memory_bytes: 1024 * 1024,
            estimated_work_nodes: 100,
            submitted_at: TimestampNs(1_000),
            deadline_at: TimestampNs(10_000_000),
            preferred_threads: 2,
            batch_compatible_key: Some(ContentDigest::sha256(b"batch:k1")),
        }
    }

    #[test]
    fn queued_job_superseded_by_pinned_generation_is_rejected_on_dispatch_without_memory_leak()
    -> Result<(), SchedulerError> {
        let mut sched = ModelScheduler::new(sample_policy())?;
        let root = ContentDigest::sha256(b"model:detector");
        let snap = sample_snapshot(1_000);

        let admitted = sched.submit(sample_job("job-gen1", root, 1), &snap, TimestampNs(1_000))?;
        assert_eq!(admitted.resulting_state, JobState::Queued);
        assert_eq!(sched.queued_count(), 1);
        assert_eq!(sched.reserved_memory_bytes(), 2 * 1024 * 1024);

        // Pin generation floor above the already-queued job.
        sched.pin_active_generation(root, Generation(2));

        // dispatch_next must reject the superseded queued job and release 100% of its memory.
        assert!(sched.dispatch_next(&snap, TimestampNs(2_000))?.is_none());
        assert_eq!(sched.job_state("job-gen1"), Some(JobState::Rejected));
        assert_eq!(sched.queued_count(), 0);
        assert_eq!(sched.active_count(), 0);
        assert_eq!(sched.reserved_memory_bytes(), 0);
        Ok(())
    }

    #[test]
    fn laboratory_digests_and_blank_identifiers_are_refused() -> Result<(), SchedulerError> {
        let mut sched = ModelScheduler::new(sample_policy())?;
        let snap = sample_snapshot(1_000);
        let root = ContentDigest::sha256(b"model:detector");
        let lab = ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0xAA; 32]);

        let mut bad_root = sample_job("lab-root", lab, 1);
        assert!(matches!(
            sched.submit(bad_root.clone(), &snap, TimestampNs(1_000)),
            Err(SchedulerError::InvalidJobSpec(_))
        ));
        bad_root.model_root = root;
        bad_root.job_id = "   ".to_owned();
        assert!(matches!(
            sched.submit(bad_root, &snap, TimestampNs(1_000)),
            Err(SchedulerError::InvalidJobSpec(_))
        ));

        let _ = sched.submit(sample_job("ok-job", root, 1), &snap, TimestampNs(1_000))?;
        let batch = sched.dispatch_next(&snap, TimestampNs(1_500))?;
        assert!(batch.is_some());
        assert!(matches!(
            sched.complete(
                "ok-job",
                TerminalOutcome::Completed { output_digest: lab },
                &snap,
                TimestampNs(2_000),
            ),
            Err(SchedulerError::InvalidJobSpec(_))
        ));
        // Job remains dispatched until completed with a non-laboratory digest.
        assert_eq!(sched.job_state("ok-job"), Some(JobState::Dispatched));
        Ok(())
    }
}
