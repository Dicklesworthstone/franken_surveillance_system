#![forbid(unsafe_code)]
//! Bounded-tensor-job accelerator isolation and CPU-fallback contract
//! (`MODEL-ACCEL-001` / `fss-x4a.14.23.5`, gate `INT-FT-005`).
//!
//! ## Architectural guarantees
//!
//! - **Zero authority on accelerators:** every [`BoundedTensorJobSpec`] binds an
//!   [`AcceleratorIsolationEnvelope`] proving zero credentials, zero canonical-ledger
//!   mutation, zero effect authority, zero network access, and CPU correctness independence.
//!   Any attempt to smuggle authority fails closed before dispatch.
//! - **Bounded resources & explicit cancellation:** input bytes, output bytes, scratch bytes,
//!   and deadline are validated before dispatch; cooperative cancellation drains cleanly
//!   without returning partial tensors.
//! - **Never a correctness dependency:** when an accelerator is unavailable, unsupported,
//!   thermally throttled, reset, timed out, OOM, returns a mismatched device generation,
//!   violates output bounds, emits non-finite values, or diverges beyond the declared
//!   [`NumericTolerance`], execution deterministically falls back to the pure-Rust CPU
//!   reference oracle and seals an immutable [`AcceleratorJobReceipt`] under
//!   [`MODEL_ACCEL_JOB_RECEIPT_DOMAIN`] (`SCHEMA-DOMAIN-MODEL-ACCEL-JOB-RECEIPT-001`).

use std::fmt;

use fss_core::{CanonicalEncoder, ContentDigest, Generation};
use fss_tensor::DType;

use crate::differential::{
    CaseOutcome, DifferentialCaseSpec, NumericTolerance, OracleClassification, OracleEngineKind,
    OracleTupleIdentity, classify_differential_case,
};

/// Registered digest domain for bounded accelerator job receipts
/// (`SCHEMA-DOMAIN-MODEL-ACCEL-JOB-RECEIPT-001`).
pub const MODEL_ACCEL_JOB_RECEIPT_DOMAIN: &str = "fss.model_accelerator_job_receipt.v1";

/// Maximum length of job/device identifier labels.
pub const MAX_ACCEL_LABEL_BYTES: usize = 128;

/// Hard upper bound on a single bounded tensor job's input/output buffer (256 MiB).
pub const MAX_BOUNDED_TENSOR_JOB_BYTES: u64 = 256 * 1024 * 1024;

/// Explicit non-negotiable isolation envelope for every accelerator invocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AcceleratorIsolationEnvelope {
    /// MUST be `false`: accelerators never hold device, cloud, or user credentials.
    pub has_credentials: bool,
    /// MUST be `false`: accelerators never mutate the canonical `EvidenceDeltaBatch` ledger.
    pub can_mutate_canonical_ledger: bool,
    /// MUST be `false`: accelerators never hold or mint effect authority.
    pub grants_effect_authority: bool,
    /// MUST be `false`: accelerators never open network sockets or fetch weights at runtime.
    pub has_network_access: bool,
    /// MUST be `true`: pure-Rust CPU reference correctness remains independently available.
    pub cpu_correctness_independent: bool,
}

impl Default for AcceleratorIsolationEnvelope {
    fn default() -> Self {
        Self::strict()
    }
}

impl AcceleratorIsolationEnvelope {
    /// The only valid production isolation envelope for `MODEL-ACCEL-001`.
    #[must_use]
    pub const fn strict() -> Self {
        Self {
            has_credentials: false,
            can_mutate_canonical_ledger: false,
            grants_effect_authority: false,
            has_network_access: false,
            cpu_correctness_independent: true,
        }
    }

    /// Fails closed if any authority boundary is violated.
    pub fn validate(self) -> Result<(), AccelError> {
        if self.has_credentials {
            return Err(AccelError::ForbiddenAuthorityBoundary(
                "accelerators cannot hold credentials (MODEL-ACCEL-001)",
            ));
        }
        if self.can_mutate_canonical_ledger {
            return Err(AccelError::ForbiddenAuthorityBoundary(
                "accelerators cannot mutate canonical ledger (MODEL-ACCEL-001)",
            ));
        }
        if self.grants_effect_authority {
            return Err(AccelError::ForbiddenAuthorityBoundary(
                "accelerators cannot grant or exercise effect authority (MODEL-ACCEL-001)",
            ));
        }
        if self.has_network_access {
            return Err(AccelError::ForbiddenAuthorityBoundary(
                "accelerators cannot open network connections or fetch weights (MODEL-INV-007)",
            ));
        }
        if !self.cpu_correctness_independent {
            return Err(AccelError::ForbiddenAuthorityBoundary(
                "accelerators cannot be a correctness dependency (MODEL-ACCEL-001)",
            ));
        }
        Ok(())
    }
}

/// Typed fail-closed error from accelerator validation or reference fallback failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AccelError {
    /// Isolation boundary violated (credentials, ledger mutation, effect authority, network, or non-independent CPU).
    ForbiddenAuthorityBoundary(&'static str),
    /// Invalid job identifier, shape, tolerance, or resource ceiling.
    InvalidJobSpec(String),
    /// Declared input size exceeded `max_input_bytes` or hard ceiling.
    InputBudgetExceeded {
        /// Actual input bytes.
        actual: u64,
        /// Declared budget ceiling.
        limit: u64,
    },
    /// CPU reference oracle itself failed (e.g., malformed graph or non-finite input).
    CpuReferenceFailed(String),
    /// Receipt digest verification failed (tamper detection).
    ReceiptTampered(String),
}

impl fmt::Display for AccelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ForbiddenAuthorityBoundary(msg) => write!(f, "forbidden authority: {msg}"),
            Self::InvalidJobSpec(msg) => write!(f, "invalid bounded tensor job spec: {msg}"),
            Self::InputBudgetExceeded { actual, limit } => {
                write!(
                    f,
                    "input bytes {actual} exceeds bounded job ceiling {limit}"
                )
            }
            Self::CpuReferenceFailed(msg) => write!(f, "CPU reference fallback failed: {msg}"),
            Self::ReceiptTampered(msg) => {
                write!(f, "accelerator receipt verification failed: {msg}")
            }
        }
    }
}

impl std::error::Error for AccelError {}

/// Immutable bounded tensor job specification handed to an optional accelerator.
#[derive(Clone, Debug, PartialEq)]
pub struct BoundedTensorJobSpec {
    /// Stable job identifier.
    pub job_id: String,
    /// Immutable model package root digest.
    pub model_root: ContentDigest,
    /// Immutable model generation.
    pub model_generation: Generation,
    /// Canonical `ModelIrGraph` digest.
    pub ir_digest: ContentDigest,
    /// Canonical input tensor digest.
    pub input_digest: ContentDigest,
    /// Expected input tensor shape.
    pub input_shape: Vec<usize>,
    /// Expected input dtype.
    pub input_dtype: DType,
    /// Actual serialized input bytes.
    pub input_bytes: u64,
    /// Hard ceiling on input bytes.
    pub max_input_bytes: u64,
    /// Hard ceiling on output bytes.
    pub max_output_bytes: u64,
    /// Hard ceiling on accelerator scratch memory bytes.
    pub max_scratch_bytes: u64,
    /// Hard execution deadline in nanoseconds.
    pub deadline_ns: u64,
    /// Declared pre-committed numeric tolerance envelope against CPU scalar reference.
    pub tolerance: NumericTolerance,
    /// Expected immutable accelerator/driver/kernel generation string.
    pub expected_device_generation: String,
    /// Mandatory isolation envelope (must pass `AcceleratorIsolationEnvelope::validate`).
    pub isolation: AcceleratorIsolationEnvelope,
}

impl BoundedTensorJobSpec {
    /// Validates every authority, shape, numeric-policy, and resource bound before dispatch.
    pub fn validate(&self) -> Result<(), AccelError> {
        self.isolation.validate()?;
        if self.job_id.trim().is_empty() || self.job_id.len() > MAX_ACCEL_LABEL_BYTES {
            return Err(AccelError::InvalidJobSpec(
                "job_id must be non-empty within bound".to_owned(),
            ));
        }
        if self.expected_device_generation.trim().is_empty()
            || self.expected_device_generation.len() > MAX_ACCEL_LABEL_BYTES
        {
            return Err(AccelError::InvalidJobSpec(
                "expected_device_generation must be non-empty within bound".to_owned(),
            ));
        }
        if self.input_shape.is_empty() || self.input_shape.contains(&0) {
            return Err(AccelError::InvalidJobSpec(
                "input_shape must be non-empty with strictly positive dimensions".to_owned(),
            ));
        }
        if self.max_input_bytes == 0 || self.max_input_bytes > MAX_BOUNDED_TENSOR_JOB_BYTES {
            return Err(AccelError::InvalidJobSpec(format!(
                "max_input_bytes must be in 1..={MAX_BOUNDED_TENSOR_JOB_BYTES}"
            )));
        }
        if self.input_bytes > self.max_input_bytes {
            return Err(AccelError::InputBudgetExceeded {
                actual: self.input_bytes,
                limit: self.max_input_bytes,
            });
        }
        if self.max_output_bytes == 0 || self.max_output_bytes > MAX_BOUNDED_TENSOR_JOB_BYTES {
            return Err(AccelError::InvalidJobSpec(format!(
                "max_output_bytes must be in 1..={MAX_BOUNDED_TENSOR_JOB_BYTES}"
            )));
        }
        if self.max_scratch_bytes > MAX_BOUNDED_TENSOR_JOB_BYTES {
            return Err(AccelError::InvalidJobSpec(format!(
                "max_scratch_bytes must be <= {MAX_BOUNDED_TENSOR_JOB_BYTES}"
            )));
        }
        if self.deadline_ns == 0 {
            return Err(AccelError::InvalidJobSpec(
                "deadline_ns must be >= 1".to_owned(),
            ));
        }
        self.tolerance
            .validate()
            .map_err(|e| AccelError::InvalidJobSpec(format!("invalid numeric tolerance: {e}")))?;
        Ok(())
    }
}

/// Typed, non-collapsed reason why an optional accelerator did not serve a job.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum AcceleratorFailureKind {
    /// No optional accelerator present or enabled on this host.
    Unavailable,
    /// Operator, dtype, or tensor shape unsupported by accelerator.
    UnsupportedOpOrShape,
    /// Accelerator device reset or faulted mid-job.
    DeviceReset,
    /// Accelerator throttled due to thermal pressure.
    ThermalThrottled,
    /// Accelerator exceeded bounded job deadline.
    Timeout,
    /// Accelerator exhausted its scratch/device memory bound.
    MemoryExhausted,
    /// Accelerator produced non-finite (NaN / +/-Inf) values outside contract.
    NonFiniteOutput,
    /// Accelerator output exceeded `max_output_bytes`.
    OutputOverBudget,
    /// Accelerator reported a stale or mismatched device/driver generation.
    GenerationMismatch,
    /// Accelerator output diverged from CPU reference beyond declared [`NumericTolerance`].
    NumericDivergence,
}

impl AcceleratorFailureKind {
    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::Unavailable => "accel.unavailable",
            Self::UnsupportedOpOrShape => "accel.unsupported_op_or_shape",
            Self::DeviceReset => "accel.device_reset",
            Self::ThermalThrottled => "accel.thermal_throttled",
            Self::Timeout => "accel.timeout",
            Self::MemoryExhausted => "accel.memory_exhausted",
            Self::NonFiniteOutput => "accel.non_finite_output",
            Self::OutputOverBudget => "accel.output_over_budget",
            Self::GenerationMismatch => "accel.generation_mismatch",
            Self::NumericDivergence => "accel.numeric_divergence",
        }
    }

    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Unavailable => 1,
            Self::UnsupportedOpOrShape => 2,
            Self::DeviceReset => 3,
            Self::ThermalThrottled => 4,
            Self::Timeout => 5,
            Self::MemoryExhausted => 6,
            Self::NonFiniteOutput => 7,
            Self::OutputOverBudget => 8,
            Self::GenerationMismatch => 9,
            Self::NumericDivergence => 10,
        }
    }
}

/// Raw outcome emitted by an optional accelerator backend before admission checks.
#[derive(Clone, Debug, PartialEq)]
pub enum AcceleratorAttemptOutcome {
    /// Accelerator returned candidate F32 values and shape.
    Completed {
        /// Output tensor shape.
        output_shape: Vec<usize>,
        /// Output F32 values.
        output_values: Vec<f32>,
        /// Device/driver generation reported by the accelerator.
        device_generation: String,
        /// Measured execution latency in nanoseconds.
        elapsed_ns: u64,
    },
    /// Accelerator explicitly declined or failed.
    Failed(AcceleratorFailureKind),
}

/// Optional accelerator execution trait (never carries credentials, ledger handles, or effects).
pub trait AcceleratorBackend {
    /// Executes one validated bounded tensor job; MUST NOT perform network I/O or mutate ledger state.
    fn execute_job(&mut self, spec: &BoundedTensorJobSpec) -> AcceleratorAttemptOutcome;
}

/// Default CPU-only backend when no accelerator hardware is configured (`Unavailable`).
#[derive(Clone, Copy, Debug, Default)]
pub struct UnavailableAcceleratorBackend;

impl AcceleratorBackend for UnavailableAcceleratorBackend {
    fn execute_job(&mut self, _spec: &BoundedTensorJobSpec) -> AcceleratorAttemptOutcome {
        AcceleratorAttemptOutcome::Failed(AcceleratorFailureKind::Unavailable)
    }
}

/// Explicit route taken to satisfy a bounded tensor job (never silent fallback!).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcceleratorRoute {
    /// Accelerator output passed all bounds, generation, and differential envelope checks.
    AcceleratorAdmitted,
    /// Accelerator declined/failed/diverged; pure-Rust CPU scalar reference served the job.
    CpuReferenceFallback {
        /// Exact typed reason the accelerator was bypassed or quarantined.
        reason: AcceleratorFailureKind,
    },
    /// Cooperative cancellation drained cleanly before producing outputs.
    Cancelled,
}

impl AcceleratorRoute {
    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::AcceleratorAdmitted => 1,
            Self::CpuReferenceFallback { .. } => 2,
            Self::Cancelled => 3,
        }
    }
}

/// Immutable receipt proving how a bounded tensor job executed (`SCHEMA-DOMAIN-MODEL-ACCEL-JOB-RECEIPT-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AcceleratorJobReceipt {
    /// Job identifier.
    pub job_id: String,
    /// Model package root.
    pub model_root: ContentDigest,
    /// Model generation.
    pub model_generation: Generation,
    /// Canonical IR digest.
    pub ir_digest: ContentDigest,
    /// Canonical input digest.
    pub input_digest: ContentDigest,
    /// Actual route taken (`AcceleratorAdmitted`, `CpuReferenceFallback`, or `Cancelled`).
    pub route: AcceleratorRoute,
    /// True iff the accelerator was quarantined due to divergence, tamper, non-finite, or generation mismatch.
    pub accelerator_quarantined: bool,
    /// Output shape (empty on `Cancelled`).
    pub output_shape: Vec<usize>,
    /// Canonical digest over output F32 bits (`None` on `Cancelled`).
    pub output_digest: Option<ContentDigest>,
    /// Explicitly `false`: receipts never grant effect authority or ledger mutation rights.
    pub grants_effect_authority: bool,
    /// Explicitly `false`: receipts never authorize canonical ledger mutation.
    pub can_mutate_canonical_ledger: bool,
    /// Canonical digest under `MODEL_ACCEL_JOB_RECEIPT_DOMAIN`.
    pub receipt_digest: ContentDigest,
}

impl AcceleratorJobReceipt {
    /// Computes canonical digest under `MODEL_ACCEL_JOB_RECEIPT_DOMAIN`.
    #[must_use]
    pub fn compute_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(MODEL_ACCEL_JOB_RECEIPT_DOMAIN);
        enc.text(&self.job_id);
        enc.digest(self.model_root);
        enc.u64(self.model_generation.get());
        enc.digest(self.ir_digest);
        enc.digest(self.input_digest);
        enc.u8(self.route.tag());
        if let AcceleratorRoute::CpuReferenceFallback { reason } = self.route {
            enc.u8(reason.tag());
        }
        enc.bool(self.accelerator_quarantined);
        enc.u64(self.output_shape.len() as u64);
        for &d in &self.output_shape {
            enc.u64(d as u64);
        }
        match self.output_digest {
            Some(d) => {
                enc.bool(true);
                enc.digest(d);
            }
            None => enc.bool(false),
        }
        enc.bool(self.grants_effect_authority);
        enc.bool(self.can_mutate_canonical_ledger);
        ContentDigest::sha256(&enc.finish())
    }

    /// Verifies receipt digest and non-authority invariants.
    pub fn verify(&self) -> Result<(), AccelError> {
        if self.grants_effect_authority || self.can_mutate_canonical_ledger {
            return Err(AccelError::ForbiddenAuthorityBoundary(
                "accelerator receipt cannot claim effect or ledger authority",
            ));
        }
        let expected = self.compute_digest();
        if expected != self.receipt_digest {
            return Err(AccelError::ReceiptTampered(format!(
                "receipt digest mismatch: expected {expected}, observed {}",
                self.receipt_digest
            )));
        }
        Ok(())
    }
}

/// Complete output plus sealed receipt returned by [`AcceleratorIsolator::execute_bounded_job`].
#[derive(Clone, Debug, PartialEq)]
pub struct BoundedTensorJobResult {
    /// Verified F32 output values (empty if `Cancelled`).
    pub values: Vec<f32>,
    /// Verified output shape (empty if `Cancelled`).
    pub shape: Vec<usize>,
    /// Sealed immutable job receipt.
    pub receipt: AcceleratorJobReceipt,
}

fn hash_f32_output(shape: &[usize], values: &[f32]) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.u64(shape.len() as u64);
    for &d in shape {
        enc.u64(d as u64);
    }
    enc.u64(values.len() as u64);
    for &v in values {
        enc.u32(v.to_bits());
    }
    ContentDigest::sha256(&enc.finish())
}

/// Executes bounded tensor jobs against an optional [`AcceleratorBackend`] while guaranteeing
/// zero authority leakage, numeric envelope conformance, and deterministic CPU fallback.
#[derive(Clone, Debug, Default)]
pub struct AcceleratorIsolator {
    quarantined: bool,
    quarantine_reason: Option<AcceleratorFailureKind>,
}

impl AcceleratorIsolator {
    /// Creates an active isolator ready to mediate optional accelerator dispatch.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            quarantined: false,
            quarantine_reason: None,
        }
    }

    /// True iff the accelerator was quarantined after divergence, non-finite, tamper, or
    /// generation mismatch; subsequent jobs route directly to CPU reference until explicit reset.
    #[must_use]
    pub const fn is_quarantined(&self) -> bool {
        self.quarantined
    }

    /// Last quarantine trigger, if quarantined.
    #[must_use]
    pub const fn quarantine_reason(&self) -> Option<AcceleratorFailureKind> {
        self.quarantine_reason
    }

    /// Executes `spec` with mandatory isolation checks, optional differential verification against
    /// `cpu_oracle`, and automatic deterministic CPU fallback on any accelerator failure or drift.
    pub fn execute_bounded_job<B, F>(
        &mut self,
        spec: &BoundedTensorJobSpec,
        backend: &mut B,
        cancelled: bool,
        verify_against_cpu_envelope: bool,
        cpu_oracle: F,
    ) -> Result<BoundedTensorJobResult, AccelError>
    where
        B: AcceleratorBackend,
        F: FnOnce(&BoundedTensorJobSpec) -> Result<(Vec<f32>, Vec<usize>), AccelError>,
    {
        spec.validate()?;

        if cancelled {
            let mut receipt = AcceleratorJobReceipt {
                job_id: spec.job_id.clone(),
                model_root: spec.model_root,
                model_generation: spec.model_generation,
                ir_digest: spec.ir_digest,
                input_digest: spec.input_digest,
                route: AcceleratorRoute::Cancelled,
                accelerator_quarantined: self.quarantined,
                output_shape: Vec::new(),
                output_digest: None,
                grants_effect_authority: false,
                can_mutate_canonical_ledger: false,
                receipt_digest: ContentDigest::sha256(b"pending"),
            };
            receipt.receipt_digest = receipt.compute_digest();
            return Ok(BoundedTensorJobResult {
                values: Vec::new(),
                shape: Vec::new(),
                receipt,
            });
        }

        // If previously quarantined, bypass accelerator and serve directly from CPU reference!
        if self.quarantined {
            let reason = self
                .quarantine_reason
                .unwrap_or(AcceleratorFailureKind::Unavailable);
            return self.serve_cpu_fallback(spec, reason, cpu_oracle);
        }

        match backend.execute_job(spec) {
            AcceleratorAttemptOutcome::Failed(kind) => {
                if matches!(
                    kind,
                    AcceleratorFailureKind::NonFiniteOutput
                        | AcceleratorFailureKind::GenerationMismatch
                        | AcceleratorFailureKind::NumericDivergence
                ) {
                    self.quarantined = true;
                    self.quarantine_reason = Some(kind);
                }
                self.serve_cpu_fallback(spec, kind, cpu_oracle)
            }
            AcceleratorAttemptOutcome::Completed {
                output_shape,
                output_values,
                device_generation,
                elapsed_ns,
            } => {
                if device_generation != spec.expected_device_generation {
                    self.quarantined = true;
                    self.quarantine_reason = Some(AcceleratorFailureKind::GenerationMismatch);
                    return self.serve_cpu_fallback(
                        spec,
                        AcceleratorFailureKind::GenerationMismatch,
                        cpu_oracle,
                    );
                }
                if elapsed_ns > spec.deadline_ns {
                    return self.serve_cpu_fallback(
                        spec,
                        AcceleratorFailureKind::Timeout,
                        cpu_oracle,
                    );
                }
                let out_bytes = (output_values.len() as u64).saturating_mul(4);
                if out_bytes > spec.max_output_bytes {
                    self.quarantined = true;
                    self.quarantine_reason = Some(AcceleratorFailureKind::OutputOverBudget);
                    return self.serve_cpu_fallback(
                        spec,
                        AcceleratorFailureKind::OutputOverBudget,
                        cpu_oracle,
                    );
                }
                let shape_elems = output_shape
                    .iter()
                    .try_fold(1usize, |acc, &d| acc.checked_mul(d));
                if output_shape.is_empty() || shape_elems != Some(output_values.len()) {
                    self.quarantined = true;
                    self.quarantine_reason = Some(AcceleratorFailureKind::NumericDivergence);
                    return self.serve_cpu_fallback(
                        spec,
                        AcceleratorFailureKind::NumericDivergence,
                        cpu_oracle,
                    );
                }
                if output_values.iter().any(|v| !v.is_finite()) {
                    self.quarantined = true;
                    self.quarantine_reason = Some(AcceleratorFailureKind::NonFiniteOutput);
                    return self.serve_cpu_fallback(
                        spec,
                        AcceleratorFailureKind::NonFiniteOutput,
                        cpu_oracle,
                    );
                }
                if verify_against_cpu_envelope {
                    let (cpu_vals, cpu_shape) = cpu_oracle(spec)?;
                    let diff_spec = DifferentialCaseSpec {
                        case_id: format!("accel_envelope:{}", spec.job_id),
                        op: None,
                        operator_label: "bounded_tensor_job".to_owned(),
                        tensor_name: "output".to_owned(),
                        model_id: spec.job_id.clone(),
                        graph_digest: spec.ir_digest,
                        input_digest: spec.input_digest,
                        oracle_tuple: OracleTupleIdentity {
                            engine: OracleEngineKind::ScalarRustReference,
                            engine_version: "cpu-scalar-ref.v1".to_owned(),
                            provider: "cpu".to_owned(),
                            threads: 1,
                            platform: "pure-rust".to_owned(),
                        },
                        candidate_backend: device_generation,
                        kernel_generation: spec.model_root,
                        tolerance: spec.tolerance,
                        claim_scope: "MODEL-ACCEL-001 bounded-tensor-job numeric parity".to_owned(),
                        excluded_dimensions: vec![],
                        repro_command: "model_accel_001_bounded_tensor_job".to_owned(),
                    };
                    let rec = classify_differential_case(
                        &diff_spec,
                        &CaseOutcome::Values {
                            shape: cpu_shape.clone(),
                            values_f32_bits: cpu_vals.iter().copied().map(f32::to_bits).collect(),
                        },
                        &CaseOutcome::Values {
                            shape: output_shape.clone(),
                            values_f32_bits: output_values
                                .iter()
                                .copied()
                                .map(f32::to_bits)
                                .collect(),
                        },
                    )
                    .map_err(|e| AccelError::CpuReferenceFailed(e.to_string()))?;
                    if rec.classification != OracleClassification::Agree {
                        self.quarantined = true;
                        self.quarantine_reason = Some(AcceleratorFailureKind::NumericDivergence);
                        return Ok(self.seal_fallback_result(
                            spec,
                            AcceleratorFailureKind::NumericDivergence,
                            cpu_vals,
                            cpu_shape,
                        ));
                    }
                }

                let out_digest = hash_f32_output(&output_shape, &output_values);
                let mut receipt = AcceleratorJobReceipt {
                    job_id: spec.job_id.clone(),
                    model_root: spec.model_root,
                    model_generation: spec.model_generation,
                    ir_digest: spec.ir_digest,
                    input_digest: spec.input_digest,
                    route: AcceleratorRoute::AcceleratorAdmitted,
                    accelerator_quarantined: false,
                    output_shape: output_shape.clone(),
                    output_digest: Some(out_digest),
                    grants_effect_authority: false,
                    can_mutate_canonical_ledger: false,
                    receipt_digest: ContentDigest::sha256(b"pending"),
                };
                receipt.receipt_digest = receipt.compute_digest();
                Ok(BoundedTensorJobResult {
                    values: output_values,
                    shape: output_shape,
                    receipt,
                })
            }
        }
    }

    fn serve_cpu_fallback<F>(
        &self,
        spec: &BoundedTensorJobSpec,
        reason: AcceleratorFailureKind,
        cpu_oracle: F,
    ) -> Result<BoundedTensorJobResult, AccelError>
    where
        F: FnOnce(&BoundedTensorJobSpec) -> Result<(Vec<f32>, Vec<usize>), AccelError>,
    {
        let (cpu_vals, cpu_shape) = cpu_oracle(spec)?;
        Ok(self.seal_fallback_result(spec, reason, cpu_vals, cpu_shape))
    }

    fn seal_fallback_result(
        &self,
        spec: &BoundedTensorJobSpec,
        reason: AcceleratorFailureKind,
        cpu_vals: Vec<f32>,
        cpu_shape: Vec<usize>,
    ) -> BoundedTensorJobResult {
        let out_digest = hash_f32_output(&cpu_shape, &cpu_vals);
        let mut receipt = AcceleratorJobReceipt {
            job_id: spec.job_id.clone(),
            model_root: spec.model_root,
            model_generation: spec.model_generation,
            ir_digest: spec.ir_digest,
            input_digest: spec.input_digest,
            route: AcceleratorRoute::CpuReferenceFallback { reason },
            accelerator_quarantined: self.quarantined,
            output_shape: cpu_shape.clone(),
            output_digest: Some(out_digest),
            grants_effect_authority: false,
            can_mutate_canonical_ledger: false,
            receipt_digest: ContentDigest::sha256(b"pending"),
        };
        receipt.receipt_digest = receipt.compute_digest();
        BoundedTensorJobResult {
            values: cpu_vals,
            shape: cpu_shape,
            receipt,
        }
    }
}
