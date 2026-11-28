#![forbid(unsafe_code)]
//! Integrated mechanical-sympathy and operation-cost doctrine (`DOC-039` / `fss-x4a.5.39`).
//!
//! Enforces performance as a first-class semantic contract across the media and tensor planes:
//! - Registered operation-cost row bindings (`OperationCostRowBinding`) tied to
//!   `architecture/operation_cost_registry.toml` generation and digest, paired with full
//!   15-dimension [`OperationCostWitness`] budgets (`bytes_read`, `bytes_written`, `copies`,
//!   `allocations`, `peak_resident_bytes`, `max_queue_depth`, `lock_acquisitions`, `io_syscalls`,
//!   `cpu_micros`, `accelerator_micros`, `energy_millijoules`, `model_graph_work_units`, `tokens`,
//!   `privacy_exposure_bps`, `operator_burden_ms`);
//! - Pre-optimization admission gate (`OptimizationAdmissionGate`) that blocks missing cost rows,
//!   unverified scalar oracles, numeric tolerance drift, terminal-transition or coverage-loss
//!   coalescing, and silent threshold regressions;
//! - Generation-fenced bounded cache (`GenerationFencedCache`) separated from canonical truth with
//!   explicit byte/entry ceilings, pressure eviction, and stale-generation invalidation;
//! - Narrow bounded fair flat combiner (`BoundedFlatCombiner`) with bounded wait rounds, strict
//!   starvation-free fairness, cooperative cancellation, and zero global locks/singletons;
//! - Bounded non-coalescing priority channel (`BoundedWorkChannel`) reserving floor capacity so
//!   terminal transitions and coverage-loss notices are never coalesced under backpressure;
//! - Deterministic raw-sample benchmark distribution and `fss.operation_cost_measurement.v1`
//!   proof receipt generator (`BenchmarkDistribution`, `OperationCostMeasurementReceipt`)
//!   retaining raw samples plus exact integer-indexed `p50`/`p95`/`p99`/`max`, throughput,
//!   cold/warm regime, pressure tier, toolchain/environment provenance, and semantic digests.
//!
//! No ambient global singletons, no global locks, no `unsafe`, and no foreign runtime fallbacks.

use core::fmt;
use std::collections::{BTreeMap, VecDeque};
use std::error::Error;

use fss_core::{CanonicalEncoder, ContentDigest, DigestAlgorithm, Generation};

use crate::accounting::BufferPressureBand;

/// Canonical digest domain for operation-cost row bindings.
pub const OPERATION_COST_ROW_DOMAIN: &str = "fss.operation_cost_row_binding.v1";

/// Canonical schema identifier aligned with `scripts/slo_validate.py`.
pub const OPERATION_COST_MEASUREMENT_SCHEMA: &str = "fss.operation_cost_measurement.v1";

/// Canonical digest domain for flat-combiner batch execution receipts.
pub const FLAT_COMBINER_RECEIPT_DOMAIN: &str = "fss.flat_combiner_receipt.v1";

/// Hard ceiling on raw benchmark samples retained in one distribution proof.
pub const MAX_BENCHMARK_SAMPLES: usize = 4_096;

/// Hard ceiling on generation-fenced cache entries.
pub const MAX_CACHE_ENTRIES: usize = 16_384;

/// Hard ceiling on narrow flat-combiner batch size.
pub const MAX_FLAT_COMBINE_BATCH: usize = 256;

/// Hard ceiling on bounded work channel capacity.
pub const MAX_BOUNDED_CHANNEL_CAPACITY: usize = 4_096;

/// Benchmark warmup/cache regime recorded in every measurement proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BenchmarkRegime {
    /// Cold-start measurement prior to cache/pool warmup.
    Cold,
    /// Steady-state measurement after explicit warmup iterations.
    Warm,
    /// Adversarial input shape or worst-case boundary fixture.
    Adversarial,
}

impl BenchmarkRegime {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cold => "cold",
            Self::Warm => "warm",
            Self::Adversarial => "adversarial",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Cold => 1,
            Self::Warm => 2,
            Self::Adversarial => 3,
        }
    }
}

/// Registered numeric tolerance comparing an optimized candidate against its scalar oracle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NumericTolerance {
    /// Candidate output must match the scalar reference bit-for-bit (`0` ULP / `0` sample delta).
    BitExact,
    /// Integer sample values may differ by at most `max_abs_diff`.
    MaxAbsDiffI64(u64),
    /// Scaled fixed-point / float comparison scaled by `1_000_000` (micro-units) tolerance.
    MaxAbsMicroUnits(u64),
}

impl NumericTolerance {
    const fn tag(self) -> u8 {
        match self {
            Self::BitExact => 1,
            Self::MaxAbsDiffI64(_) => 2,
            Self::MaxAbsMicroUnits(_) => 3,
        }
    }

    const fn bound_value(self) -> u64 {
        match self {
            Self::BitExact => 0,
            Self::MaxAbsDiffI64(v) | Self::MaxAbsMicroUnits(v) => v,
        }
    }
}

/// Explicit lifecycle state for mechanical-sympathy gates and combiners.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SympathyState {
    /// Enforcing budgets, generations, and oracle gates.
    Active,
    /// Cooperatively cancelled.
    Cancelled,
    /// Indeterminate pending explicit reconciliation.
    Indeterminate,
    /// Permanently quarantined fail-closed after doctrine violation.
    Quarantined,
}

impl SympathyState {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Cancelled => "cancelled",
            Self::Indeterminate => "indeterminate",
            Self::Quarantined => "quarantined",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Active => 1,
            Self::Cancelled => 2,
            Self::Indeterminate => 3,
            Self::Quarantined => 4,
        }
    }
}

/// Safe caller recovery guidance paired with every [`MechanicalSympathyError`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SympathyRecoveryGuidance {
    /// Obtain or refresh explicit execution/benchmark authority.
    ObtainAuthority,
    /// Refresh generation anchor and re-create generation-fenced caches/gates.
    RebaseGeneration,
    /// Register the missing operation-cost row and scalar oracle before optimizing.
    RegisterCostRowAndOracle,
    /// Block lane promotion; fix regression or obtain reviewed cost-row update.
    BlockRegressionAndInvestigate,
    /// Shed derived work via registered media pressure ladder; never coalesce terminal signals.
    DegradeUnderPressure,
    /// Retry cleanly after cooperative cancellation.
    RetryCleanly,
    /// Reconcile ambiguous state before acting on measurements or caches.
    ReconcileIndeterminate,
    /// Inspect quarantine cause; create a fresh component only after remediation.
    InspectQuarantine,
    /// Permanent invariant or configuration violation; do not retry unchanged.
    PermanentRefusal,
}

/// Typed, non-disclosing refusal emitted by `DOC-039` enforcement components.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MechanicalSympathyError {
    /// Caller lacked explicit authority.
    Unauthorized,
    /// Observed generation drifted from the pinned generation.
    StaleGeneration {
        /// Pinned generation.
        leased: Generation,
        /// Current observed generation.
        current: Generation,
    },
    /// Laboratory-domain digest attempted to enter production cost or oracle proof.
    LaboratoryDigestRefused,
    /// Mandatory operation-cost row, registry generation, or scalar oracle identity is missing.
    MissingCostRowOrOracle,
    /// Observed operation cost regressed past the registered budget ceiling.
    CostRegressionBlocked {
        /// Name of the regressed cost dimension.
        dimension: &'static str,
        /// Registered hard budget ceiling.
        budget: u64,
        /// Observed measurement value.
        observed: u64,
    },
    /// Optimized candidate violated its scalar semantic oracle or registered numeric tolerance.
    OracleToleranceViolated {
        /// First differing sample index.
        index: usize,
        /// Scalar reference value (or bit/scaled representation).
        scalar_value: i64,
        /// Candidate value (or bit/scaled representation).
        candidate_value: i64,
    },
    /// Candidate coalesced a terminal transition or lost observable coverage under optimization.
    SemanticCoalescingForbidden {
        /// Number of coalesced terminal transitions.
        coalesced_terminal: u32,
        /// Number of coverage-loss samples.
        coverage_loss: u32,
    },
    /// Bounded work channel is full; derived item shed explicitly while terminal floor stays intact.
    ChannelFullShedDerived,
    /// Reserved floor for terminal transitions / coverage-loss signals reached hard bound.
    TerminalFloorFull,
    /// Cache entry exceeded configured single-entry/pool byte cap or critical pressure evicted admission.
    CacheAdmissionRefused,
    /// Flat-combiner queue or batch bound reached.
    CombinerCapacityExceeded,
    /// Invalid configuration, empty sample set, or over-ceiling limits.
    InvalidConfiguration,
    /// Cooperative cancellation observed.
    Cancelled,
    /// Indeterminate state pending explicit reconciliation.
    Indeterminate,
    /// Permanently quarantined fail-closed.
    Quarantined,
    /// Checked arithmetic overflow.
    ArithmeticOverflow,
}

impl MechanicalSympathyError {
    /// Safe recovery guidance paired with this error.
    #[must_use]
    pub const fn recovery_guidance(&self) -> SympathyRecoveryGuidance {
        match self {
            Self::Unauthorized => SympathyRecoveryGuidance::ObtainAuthority,
            Self::StaleGeneration { .. } => SympathyRecoveryGuidance::RebaseGeneration,
            Self::MissingCostRowOrOracle => SympathyRecoveryGuidance::RegisterCostRowAndOracle,
            Self::CostRegressionBlocked { .. }
            | Self::OracleToleranceViolated { .. }
            | Self::SemanticCoalescingForbidden { .. } => {
                SympathyRecoveryGuidance::BlockRegressionAndInvestigate
            }
            Self::ChannelFullShedDerived
            | Self::CacheAdmissionRefused
            | Self::CombinerCapacityExceeded => SympathyRecoveryGuidance::DegradeUnderPressure,
            Self::Cancelled => SympathyRecoveryGuidance::RetryCleanly,
            Self::Indeterminate => SympathyRecoveryGuidance::ReconcileIndeterminate,
            Self::Quarantined => SympathyRecoveryGuidance::InspectQuarantine,
            Self::LaboratoryDigestRefused
            | Self::TerminalFloorFull
            | Self::InvalidConfiguration
            | Self::ArithmeticOverflow => SympathyRecoveryGuidance::PermanentRefusal,
        }
    }

    /// Stable machine-readable error code.
    #[must_use]
    pub const fn stable_code(&self) -> &'static str {
        match self {
            Self::Unauthorized => "ERR-AUTH-DENIED-001",
            Self::StaleGeneration { .. } => "ERR-SYM-STALE-GEN-001",
            Self::LaboratoryDigestRefused => "ERR-SYM-LAB-DIGEST-001",
            Self::MissingCostRowOrOracle => "ERR-SYM-MISSING-COST-ROW-001",
            Self::CostRegressionBlocked { .. } => "ERR-SYM-COST-REGRESSION-001",
            Self::OracleToleranceViolated { .. } => "ERR-SYM-ORACLE-DRIFT-001",
            Self::SemanticCoalescingForbidden { .. } => "ERR-SYM-COALESCE-FORBIDDEN-001",
            Self::ChannelFullShedDerived => "ERR-SYM-CHANNEL-SHED-001",
            Self::TerminalFloorFull => "ERR-SYM-TERMINAL-FLOOR-001",
            Self::CacheAdmissionRefused => "ERR-SYM-CACHE-ADMIT-001",
            Self::CombinerCapacityExceeded => "ERR-SYM-COMBINER-CAP-001",
            Self::InvalidConfiguration => "ERR-SYM-CONFIG-001",
            Self::Cancelled => "ERR-SYM-CANCELLED-001",
            Self::Indeterminate => "ERR-SYM-INDETERMINATE-001",
            Self::Quarantined => "ERR-SYM-QUARANTINED-001",
            Self::ArithmeticOverflow => "ERR-SYM-OVERFLOW-001",
        }
    }
}

impl fmt::Display for MechanicalSympathyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized => write!(f, "mechanical sympathy authorization refused"),
            Self::StaleGeneration { leased, current } => write!(
                f,
                "generation stale: leased {}, observed {}",
                leased.get(),
                current.get()
            ),
            Self::LaboratoryDigestRefused => {
                write!(f, "laboratory digest refused in operation-cost proof")
            }
            Self::MissingCostRowOrOracle => {
                write!(f, "missing registered operation-cost row or scalar oracle")
            }
            Self::CostRegressionBlocked {
                dimension,
                budget,
                observed,
            } => write!(
                f,
                "cost regression blocked on {dimension}: observed {observed} > budget {budget}"
            ),
            Self::OracleToleranceViolated {
                index,
                scalar_value,
                candidate_value,
            } => write!(
                f,
                "scalar oracle tolerance violated at index {index}: scalar {scalar_value} vs candidate {candidate_value}"
            ),
            Self::SemanticCoalescingForbidden {
                coalesced_terminal,
                coverage_loss,
            } => write!(
                f,
                "optimization coalesced {coalesced_terminal} terminal transitions and lost {coverage_loss} coverage samples"
            ),
            Self::ChannelFullShedDerived => {
                write!(f, "bounded work channel full; derived item shed explicitly")
            }
            Self::TerminalFloorFull => {
                write!(f, "reserved terminal/coverage-loss channel floor exhausted")
            }
            Self::CacheAdmissionRefused => write!(f, "generation-fenced cache refused admission"),
            Self::CombinerCapacityExceeded => write!(f, "bounded flat combiner capacity reached"),
            Self::InvalidConfiguration => write!(f, "invalid mechanical sympathy configuration"),
            Self::Cancelled => write!(f, "mechanical sympathy operation cancelled"),
            Self::Indeterminate => write!(f, "mechanical sympathy state indeterminate"),
            Self::Quarantined => write!(f, "mechanical sympathy component quarantined"),
            Self::ArithmeticOverflow => write!(f, "checked arithmetic overflow"),
        }
    }
}

impl Error for MechanicalSympathyError {}

/// Full 15-dimension per-operation resource and semantic cost vector (`DOC-039`).
///
/// Used both as a registered hard ceiling (`budget`) and as an observed witness (`observed`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OperationCostVector {
    /// Bytes read from source, storage, or memory buffers.
    pub bytes_read: u64,
    /// Bytes written to output, storage, or memory buffers.
    pub bytes_written: u64,
    /// Explicit payload copy operations performed (0 for zero-copy views).
    pub copies: u64,
    /// Heap buffer allocations performed.
    pub allocations: u64,
    /// Peak resident buffer bytes accounted during the operation.
    pub peak_resident_bytes: u64,
    /// Peak bounded queue depth observed.
    pub max_queue_depth: u64,
    /// Explicit lock acquisitions (must stay 0 on single-owner hot paths).
    pub lock_acquisitions: u64,
    /// I/O or syscall operations executed.
    pub io_syscalls: u64,
    /// CPU execution duration in microseconds.
    pub cpu_micros: u64,
    /// Optional accelerator execution duration in microseconds (0 for pure-Rust CPU scalar).
    pub accelerator_micros: u64,
    /// Estimated energy budget/consumption in millijoules.
    pub energy_millijoules: u64,
    /// Deterministic model or graph work units consumed.
    pub model_graph_work_units: u64,
    /// Token count consumed (0 on media/tensor paths).
    pub tokens: u64,
    /// Privacy exposure score in basis points (`0..=10_000`; 0 when strictly redacted/local).
    pub privacy_exposure_bps: u64,
    /// Operator attention burden in milliseconds.
    pub operator_burden_ms: u64,
}

impl OperationCostVector {
    /// Verifies that every single dimension of `self` (observed) is `<= budget`.
    ///
    /// # Errors
    /// Returns [`MechanicalSympathyError::CostRegressionBlocked`] naming the first regressed axis.
    pub const fn check_within_budget(&self, budget: &Self) -> Result<(), MechanicalSympathyError> {
        let checks: [(&'static str, u64, u64); 15] = [
            ("bytes_read", self.bytes_read, budget.bytes_read),
            ("bytes_written", self.bytes_written, budget.bytes_written),
            ("copies", self.copies, budget.copies),
            ("allocations", self.allocations, budget.allocations),
            (
                "peak_resident_bytes",
                self.peak_resident_bytes,
                budget.peak_resident_bytes,
            ),
            (
                "max_queue_depth",
                self.max_queue_depth,
                budget.max_queue_depth,
            ),
            (
                "lock_acquisitions",
                self.lock_acquisitions,
                budget.lock_acquisitions,
            ),
            ("io_syscalls", self.io_syscalls, budget.io_syscalls),
            ("cpu_micros", self.cpu_micros, budget.cpu_micros),
            (
                "accelerator_micros",
                self.accelerator_micros,
                budget.accelerator_micros,
            ),
            (
                "energy_millijoules",
                self.energy_millijoules,
                budget.energy_millijoules,
            ),
            (
                "model_graph_work_units",
                self.model_graph_work_units,
                budget.model_graph_work_units,
            ),
            ("tokens", self.tokens, budget.tokens),
            (
                "privacy_exposure_bps",
                self.privacy_exposure_bps,
                budget.privacy_exposure_bps,
            ),
            (
                "operator_burden_ms",
                self.operator_burden_ms,
                budget.operator_burden_ms,
            ),
        ];
        let mut idx = 0;
        while idx < checks.len() {
            let (dim, observed, max_allowed) = checks[idx];
            if observed > max_allowed {
                return Err(MechanicalSympathyError::CostRegressionBlocked {
                    dimension: dim,
                    budget: max_allowed,
                    observed,
                });
            }
            idx += 1;
        }
        Ok(())
    }

    pub(crate) fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.u64(self.bytes_read);
        enc.u64(self.bytes_written);
        enc.u64(self.copies);
        enc.u64(self.allocations);
        enc.u64(self.peak_resident_bytes);
        enc.u64(self.max_queue_depth);
        enc.u64(self.lock_acquisitions);
        enc.u64(self.io_syscalls);
        enc.u64(self.cpu_micros);
        enc.u64(self.accelerator_micros);
        enc.u64(self.energy_millijoules);
        enc.u64(self.model_graph_work_units);
        enc.u64(self.tokens);
        enc.u64(self.privacy_exposure_bps);
        enc.u64(self.operator_burden_ms);
    }
}

/// Binding linking a hot operation to its registered row in `architecture/operation_cost_registry.toml`
/// and its deterministic scalar semantic oracle before any optimization is admitted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperationCostRowBinding {
    /// Registered cost ID (e.g. `"COST-DECODE-001"`).
    pub cost_id: String,
    /// Registered operation-cost registry generation (e.g. `"gen:fss1:operation-cost-v2"`).
    pub operation_cost_generation: String,
    /// Non-laboratory SHA-256 digest of `architecture/operation_cost_registry.toml`.
    pub registry_digest: ContentDigest,
    /// Semantic unit from the cost registry (e.g. `"megapixel_frame"`, `"candidate_batch"`).
    pub unit: String,
    /// Non-laboratory SHA-256 digest of the scalar reference oracle output on the pinned fixture.
    pub scalar_oracle_digest: ContentDigest,
    /// Registered numeric tolerance between scalar oracle and optimized candidate.
    pub numeric_tolerance: NumericTolerance,
    /// Hard 15-dimension per-operation budget ceiling.
    pub budget: OperationCostVector,
}

impl OperationCostRowBinding {
    /// Validates mandatory row fields, non-laboratory digests, and non-zero budget bindings.
    ///
    /// # Errors
    /// Returns [`MechanicalSympathyError::LaboratoryDigestRefused`] or
    /// [`MechanicalSympathyError::MissingCostRowOrOracle`].
    pub fn validate(&self) -> Result<(), MechanicalSympathyError> {
        if self.registry_digest.is_laboratory() || self.scalar_oracle_digest.is_laboratory() {
            return Err(MechanicalSympathyError::LaboratoryDigestRefused);
        }
        if !self.cost_id.starts_with("COST-")
            || self.operation_cost_generation.trim().is_empty()
            || self.unit.trim().is_empty()
            || self.registry_digest.algorithm() != DigestAlgorithm::Sha256
            || self.scalar_oracle_digest.algorithm() != DigestAlgorithm::Sha256
            || self.registry_digest.bytes() == [0u8; 32]
            || self.scalar_oracle_digest.bytes() == [0u8; 32]
        {
            return Err(MechanicalSympathyError::MissingCostRowOrOracle);
        }
        Ok(())
    }

    /// Canonical domain-separated SHA-256 digest of this row binding.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(OPERATION_COST_ROW_DOMAIN);
        enc.text(&self.cost_id);
        enc.text(&self.operation_cost_generation);
        enc.digest(self.registry_digest);
        enc.text(&self.unit);
        enc.digest(self.scalar_oracle_digest);
        enc.u8(self.numeric_tolerance.tag());
        enc.u64(self.numeric_tolerance.bound_value());
        self.budget.encode_canonical(&mut enc);
        ContentDigest::sha256(&enc.finish())
    }
}

/// Verifies an optimized candidate integer output slice against its deterministic scalar reference
/// under the registered [`NumericTolerance`]. Faster false results ALWAYS fail closed.
///
/// # Errors
/// Returns [`MechanicalSympathyError::InvalidConfiguration`] on empty or mismatched lengths, or
/// [`MechanicalSympathyError::OracleToleranceViolated`] at the exact first differing index.
pub fn verify_scalar_vs_candidate_i64(
    scalar: &[i64],
    candidate: &[i64],
    tolerance: NumericTolerance,
) -> Result<(), MechanicalSympathyError> {
    if scalar.is_empty() || scalar.len() != candidate.len() {
        return Err(MechanicalSympathyError::InvalidConfiguration);
    }
    let max_diff = match tolerance {
        NumericTolerance::BitExact => 0u64,
        NumericTolerance::MaxAbsDiffI64(v) | NumericTolerance::MaxAbsMicroUnits(v) => v,
    };
    for (idx, (&s, &c)) in scalar.iter().zip(candidate).enumerate() {
        let diff = s.abs_diff(c);
        if diff > max_diff {
            return Err(MechanicalSympathyError::OracleToleranceViolated {
                index: idx,
                scalar_value: s,
                candidate_value: c,
            });
        }
    }
    Ok(())
}

/// Raw-sample latency distribution retaining every sample plus exact integer-indexed percentiles.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BenchmarkDistribution {
    /// Retained raw latency samples in microseconds (execution order).
    pub raw_samples_us: Vec<u64>,
    /// Minimum sample in microseconds.
    pub min_us: u64,
    /// Exact nearest-rank 50th percentile in microseconds.
    pub p50_us: u64,
    /// Exact nearest-rank 95th percentile in microseconds.
    pub p95_us: u64,
    /// Exact nearest-rank 99th percentile in microseconds.
    pub p99_us: u64,
    /// Maximum sample in microseconds.
    pub max_us: u64,
    /// Total elapsed microseconds across all retained samples.
    pub total_us: u64,
    /// Integer throughput in operations per second (`samples * 1_000_000 / total_us.max(1)`).
    pub throughput_ops_per_sec: u64,
}

impl BenchmarkDistribution {
    /// Computes exact nearest-rank summary statistics while retaining all raw samples.
    ///
    /// # Errors
    /// Returns [`MechanicalSympathyError::InvalidConfiguration`] on empty or over-ceiling samples.
    pub fn from_raw_micros(raw_samples_us: Vec<u64>) -> Result<Self, MechanicalSympathyError> {
        if raw_samples_us.is_empty() || raw_samples_us.len() > MAX_BENCHMARK_SAMPLES {
            return Err(MechanicalSympathyError::InvalidConfiguration);
        }
        let mut sorted = raw_samples_us.clone();
        sorted.sort_unstable();
        let n = sorted.len();
        let p_at = |num: usize, den: usize| -> u64 {
            let rank = (n.saturating_mul(num)).div_ceil(den);
            let idx = rank.saturating_sub(1).min(n - 1);
            sorted[idx]
        };
        let total_us = raw_samples_us
            .iter()
            .fold(0u64, |acc, &x| acc.saturating_add(x));
        let denom = u128::from(total_us.max(1));
        let throughput = (u128::from(n as u64) * 1_000_000) / denom;
        let throughput_ops_per_sec = u64::try_from(throughput).unwrap_or(u64::MAX);
        Ok(Self {
            raw_samples_us,
            min_us: sorted[0],
            p50_us: p_at(50, 100),
            p95_us: p_at(95, 100),
            p99_us: p_at(99, 100),
            max_us: sorted[n - 1],
            total_us,
            throughput_ops_per_sec,
        })
    }

    pub(crate) fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.u64(self.raw_samples_us.len() as u64);
        for &sample in &self.raw_samples_us {
            enc.u64(sample);
        }
        enc.u64(self.min_us);
        enc.u64(self.p50_us);
        enc.u64(self.p95_us);
        enc.u64(self.p99_us);
        enc.u64(self.max_us);
        enc.u64(self.total_us);
        enc.u64(self.throughput_ops_per_sec);
    }
}

/// Environment and compiler provenance captured with every benchmark measurement (`DOC-039`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BenchmarkProvenance {
    /// Target operating system (e.g. `std::env::consts::OS`).
    pub os: &'static str,
    /// Target CPU architecture (e.g. `std::env::consts::ARCH`).
    pub arch: &'static str,
    /// Pinned toolchain/edition string (e.g. `"rust-2024:nightly-2026-08-31"`).
    pub toolchain_identity: &'static str,
    /// Build profile / flags provenance (e.g. `"test-debug-line-tables-only"`).
    pub build_profile: &'static str,
}

/// Candidate measurement submitted to [`OptimizationAdmissionGate`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CandidateMeasurement<'a> {
    /// Benchmark regime (`Cold`, `Warm`, `Adversarial`).
    pub regime: BenchmarkRegime,
    /// Pressure tier under which the measurement ran.
    pub pressure_band: BufferPressureBand,
    /// Non-laboratory SHA-256 semantic output digest produced by the candidate.
    pub candidate_semantic_digest: ContentDigest,
    /// Scalar reference output values for exact/tolerance verification.
    pub scalar_reference: &'a [i64],
    /// Optimized candidate output values.
    pub candidate_output: &'a [i64],
    /// Observed 15-dimension operation cost witness.
    pub observed_cost: OperationCostVector,
    /// Retained raw latency distribution.
    pub distribution: BenchmarkDistribution,
    /// Count of terminal transitions coalesced (MUST be `0`).
    pub coalesced_terminal_transitions: u32,
    /// Count of coverage-loss samples introduced by optimization (MUST be `0`).
    pub coverage_loss_samples: u32,
    /// Environment/toolchain provenance.
    pub provenance: BenchmarkProvenance,
}

/// Sealed `fss.operation_cost_measurement.v1` proof receipt emitted by [`OptimizationAdmissionGate`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperationCostMeasurementReceipt {
    /// Registered cost ID (e.g. `"COST-DECODE-001"`).
    pub cost_id: String,
    /// Registered operation-cost registry generation.
    pub operation_cost_generation: String,
    /// Registered binding digest.
    pub binding_digest: ContentDigest,
    /// Pinned runtime generation.
    pub leased_generation: Generation,
    /// Benchmark regime.
    pub regime: BenchmarkRegime,
    /// Pressure band during measurement.
    pub pressure_band: BufferPressureBand,
    /// Verified candidate semantic output digest.
    pub candidate_semantic_digest: ContentDigest,
    /// Observed 15-dimension cost vector proven within registered budget.
    pub observed_cost: OperationCostVector,
    /// Retained raw-sample distribution summary.
    pub distribution: BenchmarkDistribution,
    /// Environment and toolchain provenance.
    pub provenance: BenchmarkProvenance,
    /// Gate lifecycle state at emission.
    pub state: SympathyState,
}

impl OperationCostMeasurementReceipt {
    /// `INV-010`: operation-cost proof receipts NEVER claim source-evidence status.
    #[must_use]
    pub const fn may_claim_source_evidence(&self) -> bool {
        false
    }

    /// Canonical domain-separated SHA-256 digest of this proof receipt.
    #[must_use]
    pub fn receipt_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(OPERATION_COST_MEASUREMENT_SCHEMA);
        enc.text(&self.cost_id);
        enc.text(&self.operation_cost_generation);
        enc.digest(self.binding_digest);
        enc.u64(self.leased_generation.get());
        enc.u8(self.regime.tag());
        enc.text(self.pressure_band.as_str());
        enc.digest(self.candidate_semantic_digest);
        self.observed_cost.encode_canonical(&mut enc);
        enc.u64(self.distribution.raw_samples_us.len() as u64);
        for &s in &self.distribution.raw_samples_us {
            enc.u64(s);
        }
        enc.u64(self.distribution.p50_us);
        enc.u64(self.distribution.p95_us);
        enc.u64(self.distribution.p99_us);
        enc.u64(self.distribution.max_us);
        enc.u64(self.distribution.throughput_ops_per_sec);
        enc.text(self.provenance.os);
        enc.text(self.provenance.arch);
        enc.text(self.provenance.toolchain_identity);
        enc.text(self.provenance.build_profile);
        enc.u8(self.state.tag());
        enc.bool(self.may_claim_source_evidence());
        ContentDigest::sha256(&enc.finish())
    }

    /// Secret-free `fss.operation_cost_measurement.v1` JSONL record.
    #[must_use]
    pub fn to_jsonl_line(&self, scenario: &str, repro: &str) -> String {
        format!(
            "{{\"schema\":\"{}\",\"scenario\":{},\"costId\":{},\"operationCostGeneration\":{},\"leasedGeneration\":{},\"regime\":\"{}\",\"pressureBand\":\"{}\",\"samples\":{},\"p50Us\":{},\"p95Us\":{},\"p99Us\":{},\"maxUs\":{},\"throughputOpsPerSec\":{},\"copies\":{},\"allocations\":{},\"peakResidentBytes\":{},\"lockAcquisitions\":{},\"privacyExposureBps\":{},\"operatorBurdenMs\":{},\"semanticDigest\":\"{}\",\"os\":\"{}\",\"arch\":\"{}\",\"toolchain\":\"{}\",\"profile\":\"{}\",\"mayClaimSourceEvidence\":false,\"receiptDigest\":\"{}\",\"repro\":{}}}",
            OPERATION_COST_MEASUREMENT_SCHEMA,
            json_escape(scenario),
            json_escape(&self.cost_id),
            json_escape(&self.operation_cost_generation),
            self.leased_generation.get(),
            self.regime.as_str(),
            self.pressure_band.as_str(),
            self.distribution.raw_samples_us.len(),
            self.distribution.p50_us,
            self.distribution.p95_us,
            self.distribution.p99_us,
            self.distribution.max_us,
            self.distribution.throughput_ops_per_sec,
            self.observed_cost.copies,
            self.observed_cost.allocations,
            self.observed_cost.peak_resident_bytes,
            self.observed_cost.lock_acquisitions,
            self.observed_cost.privacy_exposure_bps,
            self.observed_cost.operator_burden_ms,
            self.candidate_semantic_digest.to_text(),
            self.provenance.os,
            self.provenance.arch,
            self.provenance.toolchain_identity,
            self.provenance.build_profile,
            self.receipt_digest().to_text(),
            json_escape(repro),
        )
    }
}

/// Pre-optimization admission gate blocking missing cost rows, oracle drift, semantic coalescing,
/// and silent cost regressions (`DOC-039`).
#[derive(Debug)]
pub struct OptimizationAdmissionGate {
    leased_generation: Generation,
    binding: OperationCostRowBinding,
    binding_digest: ContentDigest,
    state: SympathyState,
}

impl OptimizationAdmissionGate {
    /// Constructs a validated pre-optimization admission gate bound to one registered cost row.
    ///
    /// # Errors
    /// Refuses unauthorized callers, zero generations, or invalid/missing cost rows or oracles.
    pub fn new(
        authorized: bool,
        leased_generation: Generation,
        binding: OperationCostRowBinding,
    ) -> Result<Self, MechanicalSympathyError> {
        if !authorized {
            return Err(MechanicalSympathyError::Unauthorized);
        }
        if leased_generation.get() == 0 {
            return Err(MechanicalSympathyError::InvalidConfiguration);
        }
        binding.validate()?;
        let binding_digest = binding.digest();
        Ok(Self {
            leased_generation,
            binding,
            binding_digest,
            state: SympathyState::Active,
        })
    }

    /// Current gate lifecycle state.
    #[must_use]
    pub const fn state(&self) -> SympathyState {
        self.state
    }

    /// Marks the gate indeterminate pending reconciliation.
    pub fn mark_indeterminate(&mut self) {
        if self.state != SympathyState::Quarantined {
            self.state = SympathyState::Indeterminate;
        }
    }

    /// Permanently quarantines the gate fail-closed.
    pub fn quarantine(&mut self) {
        self.state = SympathyState::Quarantined;
    }

    /// Evaluates a candidate measurement against its registered cost row, scalar oracle, numeric
    /// tolerance, non-coalescing law, and 15-dimension budget ceiling.
    ///
    /// # Errors
    /// Fails closed on any authority, generation, lab digest, semantic coalescing, oracle drift,
    /// or budget regression violation — never silently widening thresholds.
    pub fn admit_measurement(
        &mut self,
        authorized: bool,
        measurement: CandidateMeasurement<'_>,
        mut current_generation: impl FnMut() -> Generation,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> Result<OperationCostMeasurementReceipt, MechanicalSympathyError> {
        self.ensure_active()?;
        if !authorized {
            return Err(MechanicalSympathyError::Unauthorized);
        }
        let observed_gen = current_generation();
        if observed_gen != self.leased_generation {
            return Err(MechanicalSympathyError::StaleGeneration {
                leased: self.leased_generation,
                current: observed_gen,
            });
        }
        if is_cancelled() {
            self.state = SympathyState::Cancelled;
            return Err(MechanicalSympathyError::Cancelled);
        }
        if measurement.candidate_semantic_digest.is_laboratory() {
            return Err(MechanicalSympathyError::LaboratoryDigestRefused);
        }
        if measurement.coalesced_terminal_transitions > 0 || measurement.coverage_loss_samples > 0 {
            return Err(MechanicalSympathyError::SemanticCoalescingForbidden {
                coalesced_terminal: measurement.coalesced_terminal_transitions,
                coverage_loss: measurement.coverage_loss_samples,
            });
        }
        verify_scalar_vs_candidate_i64(
            measurement.scalar_reference,
            measurement.candidate_output,
            self.binding.numeric_tolerance,
        )?;
        if self.binding.numeric_tolerance == NumericTolerance::BitExact
            && measurement.candidate_semantic_digest != self.binding.scalar_oracle_digest
        {
            return Err(MechanicalSympathyError::OracleToleranceViolated {
                index: 0,
                scalar_value: 1,
                candidate_value: 0,
            });
        }
        measurement
            .observed_cost
            .check_within_budget(&self.binding.budget)?;

        let post_gen = current_generation();
        if post_gen != self.leased_generation {
            return Err(MechanicalSympathyError::StaleGeneration {
                leased: self.leased_generation,
                current: post_gen,
            });
        }

        Ok(OperationCostMeasurementReceipt {
            cost_id: self.binding.cost_id.clone(),
            operation_cost_generation: self.binding.operation_cost_generation.clone(),
            binding_digest: self.binding_digest,
            leased_generation: self.leased_generation,
            regime: measurement.regime,
            pressure_band: measurement.pressure_band,
            candidate_semantic_digest: measurement.candidate_semantic_digest,
            observed_cost: measurement.observed_cost,
            distribution: measurement.distribution,
            provenance: measurement.provenance,
            state: self.state,
        })
    }

    fn ensure_active(&self) -> Result<(), MechanicalSympathyError> {
        match self.state {
            SympathyState::Active => Ok(()),
            SympathyState::Cancelled => Err(MechanicalSympathyError::Cancelled),
            SympathyState::Indeterminate => Err(MechanicalSympathyError::Indeterminate),
            SympathyState::Quarantined => Err(MechanicalSympathyError::Quarantined),
        }
    }
}

/// Lookup outcome for [`GenerationFencedCache`] keeping cache hits distinct from misses and stale
/// generation evictions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CacheLookup<'a, V> {
    /// Entry present under the exact current generation.
    Hit(&'a V),
    /// Entry not present in the cache.
    Miss,
    /// Cache belonged to an older generation and was invalidated/evicted fail-closed.
    StaleGenerationEvicted,
}

#[derive(Clone, Debug)]
struct CacheEntry<V> {
    value: V,
    bytes: u64,
}

/// Bounded cache strictly keyed by immutable [`Generation`] and separated from canonical truth
/// (`DOC-039`). Never uses global locks or singletons.
#[derive(Debug)]
pub struct GenerationFencedCache<K, V> {
    pinned_generation: Generation,
    max_entries: usize,
    max_bytes: u64,
    live_bytes: u64,
    entries: BTreeMap<K, CacheEntry<V>>,
    fifo_order: VecDeque<K>,
    evictions: u64,
    hits: u64,
    misses: u64,
}

impl<K: Ord + Clone, V> GenerationFencedCache<K, V> {
    /// Constructs a bounded generation-fenced cache.
    ///
    /// # Errors
    /// Returns [`MechanicalSympathyError::InvalidConfiguration`] on zero or over-ceiling limits.
    pub fn new(
        pinned_generation: Generation,
        max_entries: usize,
        max_bytes: u64,
    ) -> Result<Self, MechanicalSympathyError> {
        if pinned_generation.get() == 0
            || max_entries == 0
            || max_entries > MAX_CACHE_ENTRIES
            || max_bytes == 0
        {
            return Err(MechanicalSympathyError::InvalidConfiguration);
        }
        Ok(Self {
            pinned_generation,
            max_entries,
            max_bytes,
            live_bytes: 0,
            entries: BTreeMap::new(),
            fifo_order: VecDeque::new(),
            evictions: 0,
            hits: 0,
            misses: 0,
        })
    }

    /// Cache contents are derived acceleration hints only — NEVER canonical truth.
    #[must_use]
    pub const fn may_claim_canonical_truth(&self) -> bool {
        false
    }

    /// `INV-010`: cache entries NEVER claim source-evidence custody.
    #[must_use]
    pub const fn may_claim_source_evidence(&self) -> bool {
        false
    }

    /// Current pinned generation.
    #[must_use]
    pub const fn pinned_generation(&self) -> Generation {
        self.pinned_generation
    }

    /// Current live cached bytes.
    #[must_use]
    pub const fn live_bytes(&self) -> u64 {
        self.live_bytes
    }

    /// Current live entry count.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when zero entries are cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Cumulative eviction count.
    #[must_use]
    pub const fn evictions(&self) -> u64 {
        self.evictions
    }

    /// Inserts a derived entry under explicit generation and pressure checks.
    ///
    /// Under [`BufferPressureBand::Critical`], admission fails closed and clears stale pressure.
    ///
    /// # Errors
    /// Returns [`MechanicalSympathyError::StaleGeneration`] or
    /// [`MechanicalSympathyError::CacheAdmissionRefused`].
    pub fn insert(
        &mut self,
        key: K,
        value: V,
        bytes: u64,
        current_generation: Generation,
        pressure: BufferPressureBand,
    ) -> Result<(), MechanicalSympathyError> {
        if current_generation != self.pinned_generation {
            self.clear_all();
            return Err(MechanicalSympathyError::StaleGeneration {
                leased: self.pinned_generation,
                current: current_generation,
            });
        }
        if pressure == BufferPressureBand::Critical || bytes == 0 || bytes > self.max_bytes {
            return Err(MechanicalSympathyError::CacheAdmissionRefused);
        }
        if let Some(old) = self.entries.remove(&key) {
            self.live_bytes = self.live_bytes.saturating_sub(old.bytes);
            self.fifo_order.retain(|k| k != &key);
        }
        while self.entries.len() >= self.max_entries
            || self
                .live_bytes
                .checked_add(bytes)
                .is_none_or(|sum| sum > self.max_bytes)
        {
            let Some(oldest) = self.fifo_order.pop_front() else {
                break;
            };
            if let Some(removed) = self.entries.remove(&oldest) {
                self.live_bytes = self.live_bytes.saturating_sub(removed.bytes);
                self.evictions = self.evictions.saturating_add(1);
            }
        }
        self.entries
            .insert(key.clone(), CacheEntry { value, bytes });
        self.fifo_order.push_back(key);
        self.live_bytes = self.live_bytes.saturating_add(bytes);
        Ok(())
    }

    /// Looks up `key` after verifying `current_generation == pinned_generation`.
    /// On generation rotation, immediately evicts all prior-generation entries fail-closed!
    pub fn get(&mut self, key: &K, current_generation: Generation) -> CacheLookup<'_, V> {
        if current_generation != self.pinned_generation {
            self.clear_all();
            return CacheLookup::StaleGenerationEvicted;
        }
        if let Some(entry) = self.entries.get(key) {
            self.hits = self.hits.saturating_add(1);
            CacheLookup::Hit(&entry.value)
        } else {
            self.misses = self.misses.saturating_add(1);
            CacheLookup::Miss
        }
    }

    /// Rotates the cache to a strictly newer generation, purging all prior entries first.
    ///
    /// # Errors
    /// Returns [`MechanicalSympathyError::InvalidConfiguration`] if `new_generation` does not advance.
    pub fn rotate_generation(
        &mut self,
        new_generation: Generation,
    ) -> Result<(), MechanicalSympathyError> {
        if new_generation.get() <= self.pinned_generation.get() {
            return Err(MechanicalSympathyError::InvalidConfiguration);
        }
        self.clear_all();
        self.pinned_generation = new_generation;
        Ok(())
    }

    fn clear_all(&mut self) {
        self.evictions = self.evictions.saturating_add(self.entries.len() as u64);
        self.entries.clear();
        self.fifo_order.clear();
        self.live_bytes = 0;
    }
}

/// Priority classification for [`BoundedWorkChannel`] enforcing the non-coalescing rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChannelItemClass {
    /// Normal derived update; shed explicitly under backpressure.
    NormalDerived,
    /// Terminal lifecycle transition; NEVER coalesced or shed while terminal floor has room.
    TerminalTransition,
    /// Coverage-loss witness or gap notification; NEVER coalesced away under optimization.
    CoverageLoss,
}

/// Bounded channel separating a dedicated non-coalescing floor for terminal transitions and
/// coverage-loss notices from normal derived backpressure (`DOC-039`).
#[derive(Debug)]
pub struct BoundedWorkChannel<T> {
    derived_capacity: usize,
    terminal_floor_capacity: usize,
    derived_queue: VecDeque<T>,
    terminal_queue: VecDeque<(ChannelItemClass, T)>,
    derived_shed_count: u64,
    terminal_preserved_count: u64,
}

impl<T> BoundedWorkChannel<T> {
    /// Constructs a bounded channel with explicit normal and reserved terminal-floor capacities.
    ///
    /// # Errors
    /// Returns [`MechanicalSympathyError::InvalidConfiguration`] on zero or over-ceiling sizes.
    pub fn new(
        derived_capacity: usize,
        terminal_floor_capacity: usize,
    ) -> Result<Self, MechanicalSympathyError> {
        let total = derived_capacity
            .checked_add(terminal_floor_capacity)
            .ok_or(MechanicalSympathyError::ArithmeticOverflow)?;
        if derived_capacity == 0
            || terminal_floor_capacity == 0
            || total > MAX_BOUNDED_CHANNEL_CAPACITY
        {
            return Err(MechanicalSympathyError::InvalidConfiguration);
        }
        Ok(Self {
            derived_capacity,
            terminal_floor_capacity,
            derived_queue: VecDeque::with_capacity(derived_capacity),
            terminal_queue: VecDeque::with_capacity(terminal_floor_capacity),
            derived_shed_count: 0,
            terminal_preserved_count: 0,
        })
    }

    /// Enqueues an item under strict class separation (never silently coalescing terminal or
    /// coverage-loss signals).
    ///
    /// # Errors
    /// Returns [`MechanicalSympathyError::ChannelFullShedDerived`] or
    /// [`MechanicalSympathyError::TerminalFloorFull`].
    pub fn push(
        &mut self,
        class: ChannelItemClass,
        item: T,
    ) -> Result<(), MechanicalSympathyError> {
        match class {
            ChannelItemClass::NormalDerived => {
                if self.derived_queue.len() >= self.derived_capacity {
                    self.derived_shed_count = self.derived_shed_count.saturating_add(1);
                    return Err(MechanicalSympathyError::ChannelFullShedDerived);
                }
                self.derived_queue.push_back(item);
                Ok(())
            }
            ChannelItemClass::TerminalTransition | ChannelItemClass::CoverageLoss => {
                if self.terminal_queue.len() >= self.terminal_floor_capacity {
                    return Err(MechanicalSympathyError::TerminalFloorFull);
                }
                self.terminal_queue.push_back((class, item));
                self.terminal_preserved_count = self.terminal_preserved_count.saturating_add(1);
                Ok(())
            }
        }
    }

    /// Pops the next item, prioritizing preserved terminal/coverage-loss notices ahead of derived
    /// backlog so critical transitions are delivered promptly without starvation.
    pub fn pop(&mut self) -> Option<(ChannelItemClass, T)> {
        if let Some(critical) = self.terminal_queue.pop_front() {
            Some(critical)
        } else {
            self.derived_queue
                .pop_front()
                .map(|item| (ChannelItemClass::NormalDerived, item))
        }
    }

    /// Number of derived items explicitly shed under backpressure.
    #[must_use]
    pub const fn derived_shed_count(&self) -> u64 {
        self.derived_shed_count
    }

    /// Number of terminal/coverage-loss signals preserved on the dedicated floor.
    #[must_use]
    pub const fn terminal_preserved_count(&self) -> u64 {
        self.terminal_preserved_count
    }
}

/// Stable request handle inside [`BoundedFlatCombiner`].
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct CombinerTicketId(pub u64);

#[derive(Debug)]
struct PendingSlot<T> {
    ticket: CombinerTicketId,
    submitted_round: u64,
    cancelled: bool,
    payload: T,
}

/// Verifiable batch execution receipt emitted by [`BoundedFlatCombiner::drain_batch`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FlatCombinerBatchReceipt {
    /// Monotonic batch round number.
    pub round: u64,
    /// Number of non-cancelled requests executed in this batch.
    pub committed_count: u32,
    /// Number of cooperatively cancelled waiters cleanly excised before execution.
    pub cancelled_excised_count: u32,
    /// Maximum wait rounds experienced by any committed request in this batch (proven `<= max_wait_rounds`).
    pub max_observed_wait_rounds: u64,
    /// Remaining pending requests after this batch.
    pub remaining_pending: u32,
}

impl FlatCombinerBatchReceipt {
    /// Canonical domain-separated SHA-256 digest of this batch receipt.
    #[must_use]
    pub fn receipt_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(FLAT_COMBINER_RECEIPT_DOMAIN);
        enc.u64(self.round);
        enc.u32(self.committed_count);
        enc.u32(self.cancelled_excised_count);
        enc.u64(self.max_observed_wait_rounds);
        enc.u32(self.remaining_pending);
        ContentDigest::sha256(&enc.finish())
    }
}

/// Narrow, single-owner bounded fair flat combiner (`DOC-039`).
///
/// Guarantees:
/// - Bounded capacity (`max_pending`) and bounded batch size (`max_batch_size`);
/// - Strict FIFO starvation-free fairness bounded by `max_wait_rounds`;
/// - Cooperative pre-execution cancellation (`cancel_ticket`) that excises cancelled waiters
///   without stalling or corrupting peer requests;
/// - Zero global locks, zero singletons, and explicit generation fencing.
#[derive(Debug)]
pub struct BoundedFlatCombiner<T> {
    pinned_generation: Generation,
    max_batch_size: usize,
    max_pending: usize,
    max_wait_rounds: u64,
    current_round: u64,
    next_ticket: u64,
    pending: VecDeque<PendingSlot<T>>,
}

impl<T> BoundedFlatCombiner<T> {
    /// Constructs a validated bounded fair flat combiner.
    ///
    /// # Errors
    /// Returns [`MechanicalSympathyError::InvalidConfiguration`] on zero or over-ceiling bounds.
    pub fn new(
        pinned_generation: Generation,
        max_batch_size: usize,
        max_pending: usize,
        max_wait_rounds: u64,
    ) -> Result<Self, MechanicalSympathyError> {
        if pinned_generation.get() == 0
            || max_batch_size == 0
            || max_batch_size > MAX_FLAT_COMBINE_BATCH
            || max_pending < max_batch_size
            || max_pending > MAX_BOUNDED_CHANNEL_CAPACITY
            || max_wait_rounds == 0
        {
            return Err(MechanicalSympathyError::InvalidConfiguration);
        }
        Ok(Self {
            pinned_generation,
            max_batch_size,
            max_pending,
            max_wait_rounds,
            current_round: 0,
            next_ticket: 1,
            pending: VecDeque::with_capacity(max_pending),
        })
    }

    /// Submits a request to the bounded combiner queue after verifying generation and capacity.
    ///
    /// # Errors
    /// Returns [`MechanicalSympathyError::StaleGeneration`] or
    /// [`MechanicalSympathyError::CombinerCapacityExceeded`].
    pub fn submit(
        &mut self,
        payload: T,
        current_generation: Generation,
    ) -> Result<CombinerTicketId, MechanicalSympathyError> {
        if current_generation != self.pinned_generation {
            return Err(MechanicalSympathyError::StaleGeneration {
                leased: self.pinned_generation,
                current: current_generation,
            });
        }
        // Check active non-cancelled count plus wait bound to prevent admission beyond fairness ceiling.
        if self.pending.len() >= self.max_pending {
            return Err(MechanicalSympathyError::CombinerCapacityExceeded);
        }
        let max_fair_queue = usize::try_from(self.max_wait_rounds)
            .unwrap_or(usize::MAX)
            .saturating_mul(self.max_batch_size);
        let active_pending = self.pending.iter().filter(|s| !s.cancelled).count();
        if active_pending >= max_fair_queue {
            return Err(MechanicalSympathyError::CombinerCapacityExceeded);
        }
        let ticket = CombinerTicketId(self.next_ticket);
        self.next_ticket = self
            .next_ticket
            .checked_add(1)
            .ok_or(MechanicalSympathyError::ArithmeticOverflow)?;
        self.pending.push_back(PendingSlot {
            ticket,
            submitted_round: self.current_round,
            cancelled: false,
            payload,
        });
        Ok(ticket)
    }

    /// Cooperatively cancels a pending waiter before batch execution without affecting peers.
    pub fn cancel_ticket(&mut self, ticket: CombinerTicketId) -> bool {
        for slot in &mut self.pending {
            if slot.ticket == ticket && !slot.cancelled {
                slot.cancelled = true;
                return true;
            }
        }
        false
    }

    /// Executes one bounded FIFO combining round, excising cancelled tickets cleanly and proving
    /// `max_observed_wait_rounds <= max_wait_rounds`.
    ///
    /// # Errors
    /// Returns [`MechanicalSympathyError::StaleGeneration`] on generation drift.
    pub fn drain_batch<R>(
        &mut self,
        current_generation: Generation,
        mut combine_fn: impl FnMut(CombinerTicketId, T) -> R,
    ) -> Result<(Vec<(CombinerTicketId, R)>, FlatCombinerBatchReceipt), MechanicalSympathyError>
    {
        if current_generation != self.pinned_generation {
            return Err(MechanicalSympathyError::StaleGeneration {
                leased: self.pinned_generation,
                current: current_generation,
            });
        }
        self.current_round = self.current_round.saturating_add(1);
        let mut results = Vec::with_capacity(self.max_batch_size);
        let mut cancelled_excised = 0u32;
        let mut max_wait = 0u64;

        while results.len() < self.max_batch_size {
            let Some(slot) = self.pending.pop_front() else {
                break;
            };
            if slot.cancelled {
                cancelled_excised = cancelled_excised.saturating_add(1);
                continue;
            }
            let wait = self.current_round.saturating_sub(slot.submitted_round);
            max_wait = max_wait.max(wait);
            let out = combine_fn(slot.ticket, slot.payload);
            results.push((slot.ticket, out));
        }

        let receipt = FlatCombinerBatchReceipt {
            round: self.current_round,
            committed_count: u32::try_from(results.len()).unwrap_or(u32::MAX),
            cancelled_excised_count: cancelled_excised,
            max_observed_wait_rounds: max_wait,
            remaining_pending: u32::try_from(self.pending.len()).unwrap_or(u32::MAX),
        };
        Ok((results, receipt))
    }
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                let code = u32::from(c);
                out.push_str(&format!("\\u{code:04x}"));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn benchmark_distribution_percentiles_and_tolerance_checks_are_exact()
    -> Result<(), MechanicalSympathyError> {
        let samples: Vec<u64> = (1..=100).collect();
        let dist = BenchmarkDistribution::from_raw_micros(samples)?;
        assert_eq!(dist.min_us, 1);
        assert_eq!(dist.p50_us, 50);
        assert_eq!(dist.p95_us, 95);
        assert_eq!(dist.p99_us, 99);
        assert_eq!(dist.max_us, 100);
        assert_eq!(dist.raw_samples_us.len(), 100);

        verify_scalar_vs_candidate_i64(
            &[10, 20, 30],
            &[10, 21, 30],
            NumericTolerance::MaxAbsDiffI64(1),
        )?;
        assert_eq!(
            verify_scalar_vs_candidate_i64(
                &[10, 20, 30],
                &[10, 22, 30],
                NumericTolerance::MaxAbsDiffI64(1)
            ),
            Err(MechanicalSympathyError::OracleToleranceViolated {
                index: 1,
                scalar_value: 20,
                candidate_value: 22,
            })
        );
        Ok(())
    }

    #[test]
    fn generation_pinned_cache_evicts_on_u64_max_byte_ceiling_without_saturation()
    -> Result<(), MechanicalSympathyError> {
        let gen_id = Generation::from_u64(1);
        let mut cache = GenerationFencedCache::new(gen_id, 4, u64::MAX)?;
        let half_plus = (u64::MAX / 2) + 10;
        cache.insert(
            1u64,
            "first",
            half_plus,
            gen_id,
            BufferPressureBand::Nominal,
        )?;
        cache.insert(
            2u64,
            "second",
            half_plus,
            gen_id,
            BufferPressureBand::Nominal,
        )?;
        // Sum exceeds u64::MAX, so entry 1 must have been evicted instead of saturating to u64::MAX.
        assert_eq!(cache.entries.len(), 1);
        assert_eq!(cache.live_bytes(), half_plus);
        assert_eq!(cache.get(&1u64, gen_id), CacheLookup::Miss);
        assert_eq!(cache.get(&2u64, gen_id), CacheLookup::Hit(&"second"));
        Ok(())
    }
}
