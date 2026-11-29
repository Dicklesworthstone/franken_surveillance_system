#![forbid(unsafe_code)]
//! Pure-Rust lab differential conformance verifier and 4-class oracle classifier
//! (FSS-144 `fss-x4a.14.15` and FSS-145 `fss-x4a.14.16`).
//!
//! Strictly production-pure: `#![forbid(unsafe_code)]`, zero foreign runtime bindings, zero
//! subprocess calls, zero network/filesystem I/O. External PyTorch/ONNX/NumPy laboratory oracles
//! run strictly offline in isolated lab scripts (`scripts/model_differential_oracle.py`,
//! `scripts/yolox_nano_oracle.py`) and emit sealed exact-F32-bit fixtures parsed and audited here.
//!
//! Guarantees:
//! - **Exact 4-class oracle classification (FSS-145):** every differential case is classified into
//!   exactly one of [`OracleClassification::Agree`], [`OracleClassification::Diverge`],
//!   [`OracleClassification::ErrorOnly`], or [`OracleClassification::Unexercised`] with an
//!   orthogonal [`ClassificationSubReason`].
//! - **Anti-laundering rollup law:** `ErrorOnly` and `Unexercised` cases never contribute to
//!   `agree_count` and never upgrade a campaign to [`CampaignVerdict::QualifiedAgree`]. Any single
//!   `Diverge` forces [`CampaignVerdict::Diverged`].
//! - **Forensic pinpointing (`PURE_RUST_MODEL_RUNTIME.md` §12.3):** every `Diverge` emits a
//!   [`ForensicDivergence`] naming the first differing operator/tensor/index, exact oracle vs
//!   candidate F32 bits, absolute/relative/ULP distance, input-slice digest, and repro command.
//! - **Canonical tamper-evident receipts:** sealed under
//!   [`MODEL_DIFF_HARNESS_DOMAIN`] (`SCHEMA-DOMAIN-MODEL-DIFF-HARNESS-001`) and
//!   [`MODEL_ORACLE_CLASSIFICATION_DOMAIN`] (`SCHEMA-DOMAIN-MODEL-ORACLE-CLASSIFICATION-001`).

use std::collections::BTreeMap;
use std::fmt;

use fss_core::{CanonicalEncoder, ContentDigest};

use crate::op::OpCode;

/// Registered digest domain for FSS-144 differential harness campaign receipts
/// (`SCHEMA-DOMAIN-MODEL-DIFF-HARNESS-001`).
pub const MODEL_DIFF_HARNESS_DOMAIN: &str = "fss.model_differential_harness.v1";

/// Registered digest domain for FSS-145 canonical 4-class oracle classification ledgers
/// (`SCHEMA-DOMAIN-MODEL-ORACLE-CLASSIFICATION-001`).
pub const MODEL_ORACLE_CLASSIFICATION_DOMAIN: &str = "fss.model_oracle_classification.v1";

/// Sealed operator oracle fixture format header.
pub const OPERATOR_ORACLE_FIXTURE_HEADER: &str = "# fss.model_operator_oracle.v1";

/// Maximum length of bounded diagnostic/scope strings in differential receipts.
pub const MAX_DIFF_TEXT_BYTES: usize = 512;

/// Maximum number of elements permitted in one sealed operator fixture tensor.
pub const MAX_FIXTURE_ELEMENTS: usize = 1_048_576;

/// Laboratory oracle engine family (never a production runtime path).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum OracleEngineKind {
    /// Isolated offline ONNX Runtime CPU provider (1 thread).
    OnnxRuntimeCpu,
    /// Isolated offline PyTorch CPU eager reference (1 thread).
    PyTorchCpu,
    /// Isolated offline NumPy reference oracle (explicit F64/F32 math).
    NumPyReference,
    /// First-party pure-Rust scalar semantic oracle (`KernelBackend::ScalarReference`).
    ScalarRustReference,
}

impl OracleEngineKind {
    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::OnnxRuntimeCpu => "onnxruntime_cpu_lab",
            Self::PyTorchCpu => "pytorch_cpu_lab",
            Self::NumPyReference => "numpy_reference_lab",
            Self::ScalarRustReference => "scalar_rust_reference",
        }
    }

    /// Returns `true` for every foreign laboratory oracle runtime (`MODEL-ORACLE-001`).
    ///
    /// Foreign runtimes are strictly restricted to offline differential laboratories and may never
    /// enter production closure or effect paths.
    #[must_use]
    pub const fn is_foreign_laboratory_oracle(self) -> bool {
        match self {
            Self::OnnxRuntimeCpu | Self::PyTorchCpu | Self::NumPyReference => true,
            Self::ScalarRustReference => false,
        }
    }

    /// Returns `true` only for first-party pure-Rust executors eligible for production closure.
    #[must_use]
    pub const fn may_enter_production_closure(self) -> bool {
        !self.is_foreign_laboratory_oracle()
    }

    /// Returns `false` unconditionally: no model or oracle engine may directly trigger effects
    /// (`MODEL-INV-005`, `MODEL-ORACLE-001`).
    #[must_use]
    pub const fn may_trigger_effect_path(self) -> bool {
        false
    }
}

/// Canonical schema/taint marker for foreign model oracle outputs (`MODEL-ORACLE-001`).
pub const TAINTED_LABORATORY_OUTPUT_MARKER: &str = "tainted-laboratory-output";

/// Type-level quarantine wrapper marking any foreign model-runtime oracle output as tainted
/// laboratory evidence (`MODEL-ORACLE-001`).
///
/// Guarantees that pinned foreign oracle runs remain auditable for differential testing while
/// failing closed whenever any caller attempts to admit them into production evidence or effect
/// execution paths.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TaintedLaboratoryOutput {
    /// Pinned foreign laboratory oracle tuple.
    pub oracle_tuple: OracleTupleIdentity,
    /// Verified differential campaign receipt digest anchored to this foreign oracle.
    pub campaign_receipt_digest: ContentDigest,
    /// Campaign rollup verdict observed during laboratory differential testing.
    pub campaign_verdict: CampaignVerdict,
    /// Immutable taint marker (`"tainted-laboratory-output"`).
    pub taint_marker: &'static str,
}

impl TaintedLaboratoryOutput {
    /// Binds a verified foreign laboratory oracle campaign into a quarantined
    /// [`TaintedLaboratoryOutput`] handle.
    ///
    /// # Errors
    /// Refuses first-party Rust engines (not a foreign oracle), unpinned/floating (`"latest"` or
    /// empty) oracle identities, zero-thread tuples, or invalid/tampered campaign receipts.
    pub fn bind_foreign_oracle(
        oracle_tuple: OracleTupleIdentity,
        campaign: &DifferentialCampaignReceipt,
    ) -> Result<Self, DifferentialError> {
        if !oracle_tuple.engine.is_foreign_laboratory_oracle() {
            return Err(DifferentialError::UnpinnedOracleIdentity(
                "TaintedLaboratoryOutput applies exclusively to foreign laboratory oracles"
                    .to_owned(),
            ));
        }
        let ver_trimmed = oracle_tuple.engine_version.trim();
        let ver_has_latest = ver_trimmed
            .to_ascii_lowercase()
            .split(|c: char| matches!(c, ':' | '/' | '-' | '_' | '.' | '@') || c.is_whitespace())
            .any(|tok| tok == "latest");
        if ver_trimmed.is_empty()
            || ver_trimmed != oracle_tuple.engine_version
            || ver_has_latest
            || oracle_tuple.provider.trim().is_empty()
            || oracle_tuple.platform.trim().is_empty()
            || oracle_tuple.threads == 0
        {
            return Err(DifferentialError::UnpinnedOracleIdentity(
                "foreign laboratory oracle identity must pin non-empty version (never 'latest'), provider, platform, and threads > 0"
                    .to_owned(),
            ));
        }
        campaign.verify()?;
        Ok(Self {
            oracle_tuple,
            campaign_receipt_digest: campaign.harness_receipt_digest,
            campaign_verdict: campaign.verdict,
            taint_marker: TAINTED_LABORATORY_OUTPUT_MARKER,
        })
    }

    /// Always refuses admitting tainted laboratory oracle outputs into production evidence closure.
    ///
    /// # Errors
    /// Unconditionally returns [`DifferentialError::TaintedLaboratoryOutputRefused`].
    pub fn admit_to_production_evidence(&self) -> Result<(), DifferentialError> {
        Err(DifferentialError::TaintedLaboratoryOutputRefused(format!(
            "refused admitting {} from foreign oracle '{}' ({}) into production evidence closure",
            self.taint_marker,
            self.oracle_tuple.engine.stable_id(),
            self.oracle_tuple.engine_version
        )))
    }

    /// Always refuses admitting tainted laboratory oracle outputs into any effect path.
    ///
    /// # Errors
    /// Unconditionally returns [`DifferentialError::TaintedLaboratoryOutputRefused`].
    pub fn admit_to_effect_path(&self) -> Result<(), DifferentialError> {
        Err(DifferentialError::TaintedLaboratoryOutputRefused(format!(
            "refused admitting {} from foreign oracle '{}' into effect path",
            self.taint_marker,
            self.oracle_tuple.engine.stable_id()
        )))
    }
}

/// First-party CPU kernel implementation family governed by `MODEL-CPU-001` (`same-receipt-contract`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum CpuKernelClass {
    /// Deterministic scalar reference executor.
    ScalarReference,
    /// Cache-tiled pure-Rust matrix/convolution kernel.
    Tiled,
    /// SIMD-friendly packed-lane pure-Rust kernel.
    SimdPacked,
    /// Statically fused multi-operator kernel (e.g., Conv2d+bias+SiLU).
    Fused,
    /// Scoped parallel CPU execution with bounded deterministic thread count.
    Parallel {
        /// Bounded worker thread count (`>= 1`).
        threads: u32,
    },
    /// Quantized weight/activation pure-Rust kernel within a declared numeric envelope.
    Quantized,
}

impl CpuKernelClass {
    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::ScalarReference => "cpu_scalar_reference",
            Self::Tiled => "cpu_tiled",
            Self::SimdPacked => "cpu_simd_packed",
            Self::Fused => "cpu_fused",
            Self::Parallel { .. } => "cpu_parallel",
            Self::Quantized => "cpu_quantized",
        }
    }
}

/// Certifies `MODEL-CPU-001` interchangeability between a candidate CPU kernel implementation and
/// the deterministic pure-Rust scalar semantic oracle under the declared [`NumericTolerance`].
///
/// # Errors
/// Refuses non-scalar-reference anchors, zero-thread parallel claims, invalid specs, or any
/// candidate outcome that fails to classify as [`OracleClassification::Agree`].
pub fn verify_cpu_kernel_interchangeability(
    spec: &DifferentialCaseSpec,
    candidate_class: CpuKernelClass,
    scalar_reference: &CaseOutcome,
    candidate: &CaseOutcome,
) -> Result<DifferentialCaseResult, DifferentialError> {
    if spec.oracle_tuple.engine != OracleEngineKind::ScalarRustReference {
        return Err(DifferentialError::KernelInterchangeabilityRefused(
            "MODEL-CPU-001 interchangeability must anchor against OracleEngineKind::ScalarRustReference"
                .to_owned(),
        ));
    }
    if matches!(candidate_class, CpuKernelClass::Parallel { threads: 0 }) {
        return Err(DifferentialError::KernelInterchangeabilityRefused(
            "parallel CPU kernel class requires threads >= 1".to_owned(),
        ));
    }
    let result = classify_differential_case(spec, scalar_reference, candidate)?;
    if result.classification != OracleClassification::Agree {
        return Err(DifferentialError::KernelInterchangeabilityRefused(format!(
            "candidate kernel '{}' failed interchangeability envelope: classification={} sub_reason={} max_ulp={}",
            candidate_class.stable_id(),
            result.classification.stable_id(),
            result.sub_reason.stable_id(),
            result.max_ulp_distance
        )));
    }
    Ok(result)
}

/// Exact pinned laboratory oracle identity tuple.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OracleTupleIdentity {
    /// Oracle engine family.
    pub engine: OracleEngineKind,
    /// Pinned engine version string (e.g., `"1.30.0"`, `"2.5.3"`).
    pub engine_version: String,
    /// Execution provider / math mode (e.g., `"CPUExecutionProvider"`, `"f64_then_f32"`).
    pub provider: String,
    /// Thread count pinned during oracle execution (typically `1`).
    pub threads: u32,
    /// Host architecture / OS tuple (e.g., `"x86_64-linux"`).
    pub platform: String,
}

impl OracleTupleIdentity {
    /// Canonical SHA-256 digest of this oracle tuple identity.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        let mut e = CanonicalEncoder::new();
        e.text("fss.model_oracle_tuple.v1");
        e.text(self.engine.stable_id());
        e.text(&self.engine_version);
        e.text(&self.provider);
        e.u32(self.threads);
        e.text(&self.platform);
        ContentDigest::sha256(&e.finish())
    }
}

/// Explicit numeric comparison policy governing `Agree` vs `Diverge`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NumericTolerance {
    /// Maximum permitted absolute error `|candidate - oracle|`.
    pub max_abs_error: f64,
    /// Maximum permitted normalized error `|candidate - oracle| / max(1.0, |oracle|)`.
    pub max_rel_error: f64,
    /// Optional hard IEEE-754 ULP ceiling (`Some(0)` requires exact bit identity).
    pub max_ulp: Option<u32>,
    /// Whether `-0.0` and `+0.0` count as equivalent (`false` enforces exact sign-bit equality).
    pub allow_signed_zero_equivalence: bool,
    /// Whether NaN positions must match identically (`true` always refuses NaN vs finite).
    pub nan_must_match_positions: bool,
}

impl NumericTolerance {
    /// Exact 0-ULP bit-identical policy (sign bits preserved, NaN positions preserved).
    #[must_use]
    pub const fn bit_identical() -> Self {
        Self {
            max_abs_error: 0.0,
            max_rel_error: 0.0,
            max_ulp: Some(0),
            allow_signed_zero_equivalence: false,
            nan_must_match_positions: true,
        }
    }

    /// Standard tight cross-framework single-operator differential tolerance (`1e-5` abs/rel).
    ///
    /// Leaves `max_ulp` unset because dot-product reductions (`MatMul`, `Conv2d`, `LayerNorm`)
    /// can cancel near `0.0` where `1e-9` absolute residual spans millions of ULPs; use
    /// [`Self::bit_identical`] for 0-ULP scalar-vs-optimized equivalence.
    #[must_use]
    pub const fn operator_default() -> Self {
        Self {
            max_abs_error: 1e-5,
            max_rel_error: 1e-5,
            max_ulp: None,
            allow_signed_zero_equivalence: true,
            nan_must_match_positions: true,
        }
    }

    /// Standard whole-detector conformance tolerance (matching `MOD-YOLOXNANO-001` `1e-3`).
    #[must_use]
    pub const fn whole_model_default() -> Self {
        Self {
            max_abs_error: 1e-3,
            max_rel_error: 1e-3,
            max_ulp: None,
            allow_signed_zero_equivalence: true,
            nan_must_match_positions: true,
        }
    }

    /// Validates that tolerance bounds are finite and non-negative.
    pub fn validate(self) -> Result<(), DifferentialError> {
        if !self.max_abs_error.is_finite()
            || self.max_abs_error < 0.0
            || !self.max_rel_error.is_finite()
            || self.max_rel_error < 0.0
        {
            return Err(DifferentialError::InvalidTolerance);
        }
        Ok(())
    }

    /// Canonical SHA-256 digest of this numeric tolerance policy.
    #[must_use]
    pub fn digest(self) -> ContentDigest {
        let mut e = CanonicalEncoder::new();
        e.text("fss.model_numeric_tolerance.v1");
        e.u64(self.max_abs_error.to_bits());
        e.u64(self.max_rel_error.to_bits());
        match self.max_ulp {
            Some(u) => {
                e.u8(1);
                e.u32(u);
            }
            None => e.u8(0),
        }
        e.bool(self.allow_signed_zero_equivalence);
        e.bool(self.nan_must_match_positions);
        ContentDigest::sha256(&e.finish())
    }
}

/// Outcome observed from either the laboratory oracle or the candidate pure-Rust executor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CaseOutcome {
    /// Produced concrete tensor shape and exact IEEE-754 little-endian F32 bit patterns.
    Values {
        /// Output tensor dimensions.
        shape: Vec<usize>,
        /// Exact F32 bit patterns in row-major order.
        values_f32_bits: Vec<u32>,
    },
    /// Failed closed with a structured refusal category and secret-free message.
    Refused {
        /// Stable refusal category (e.g., `"shape_mismatch"`, `"non_finite"`, `"unsupported_op"`).
        error_category: String,
        /// Secret-free bounded refusal message.
        message: String,
    },
    /// Not executed (oracle package absent, skipped under budget, or cancelled).
    Unexercised {
        /// Explicit reason why execution did not occur.
        reason: String,
    },
}

/// Canonical 4-class oracle comparison classification mandated by FSS-145 (`fss-x4a.14.16`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum OracleClassification {
    /// Both oracle and Rust candidate produced values within the declared numeric tolerance.
    Agree,
    /// Numeric mismatch, shape mismatch, non-finite mismatch, or asymmetric refusal.
    Diverge,
    /// Both oracle and Rust candidate refused the invalid/adversarial input.
    /// Never counts as nominal `Agree`.
    ErrorOnly,
    /// Oracle or candidate did not run (unavailable engine, skipped, cancelled, not in corpus).
    /// Never counts as `Agree`.
    Unexercised,
}

impl OracleClassification {
    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::Agree => "agree",
            Self::Diverge => "diverge",
            Self::ErrorOnly => "error_only",
            Self::Unexercised => "unexercised",
        }
    }
}

/// Granular causal sub-reason paired with [`OracleClassification`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum ClassificationSubReason {
    /// 0-ULP bit-identical including sign bits and NaN positions.
    ExactBitIdentical,
    /// Within declared `max_abs_error`, `max_rel_error`, and optional `max_ulp`.
    WithinNumericTolerance,
    /// One or more finite values exceeded tolerance or ULP ceiling.
    NumericToleranceExceeded,
    /// Output shapes or element counts disagreed.
    ShapeMismatch,
    /// NaN or +/-Inf presence or sign disagreed between oracle and candidate.
    NonFiniteMismatch,
    /// Signed zero (`-0.0` vs `+0.0`) disagreed when `allow_signed_zero_equivalence == false`.
    SignedZeroMismatch,
    /// Oracle produced values, but Rust candidate refused.
    RustOnlyRefusal,
    /// Rust candidate produced values, but oracle refused.
    OracleOnlyRefusal,
    /// Both sides refused with the same normalized error category.
    BothRefusedCompatible,
    /// Both sides refused, but with distinct error categories (recorded honestly under `ErrorOnly`).
    BothRefusedDistinctCategory,
    /// Required laboratory oracle engine is unavailable in this environment.
    OracleUnavailable,
    /// Case was skipped due to budget exhaustion or cooperative cancellation.
    CancelledOrBudgetSkipped,
    /// Operator or scenario is outside the exercised corpus.
    NotInCorpus,
}

impl ClassificationSubReason {
    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::ExactBitIdentical => "exact_bit_identical",
            Self::WithinNumericTolerance => "within_numeric_tolerance",
            Self::NumericToleranceExceeded => "numeric_tolerance_exceeded",
            Self::ShapeMismatch => "shape_mismatch",
            Self::NonFiniteMismatch => "non_finite_mismatch",
            Self::SignedZeroMismatch => "signed_zero_mismatch",
            Self::RustOnlyRefusal => "rust_only_refusal",
            Self::OracleOnlyRefusal => "oracle_only_refusal",
            Self::BothRefusedCompatible => "both_refused_compatible",
            Self::BothRefusedDistinctCategory => "both_refused_distinct_category",
            Self::OracleUnavailable => "oracle_unavailable",
            Self::CancelledOrBudgetSkipped => "cancelled_or_budget_skipped",
            Self::NotInCorpus => "not_in_corpus",
        }
    }
}

/// Forensic divergence witness emitted for every `Diverge` case (`PURE_RUST_MODEL_RUNTIME.md` §12.3).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForensicDivergence {
    /// First differing operator or node identifier.
    pub first_differing_operator: String,
    /// First differing output tensor name.
    pub first_differing_tensor: String,
    /// First differing flat element index, when both sides produced values.
    pub first_differing_flat_index: Option<usize>,
    /// Exact IEEE-754 F32 bit pattern from the oracle at the first differing index.
    pub oracle_bits: Option<u32>,
    /// Exact IEEE-754 F32 bit pattern from the candidate at the first differing index.
    pub candidate_bits: Option<u32>,
    /// Absolute error encoded as canonical F64 bits (`None` for shape/refusal divergence).
    pub abs_error_f64_bits: Option<u64>,
    /// Relative error encoded as canonical F64 bits.
    pub rel_error_f64_bits: Option<u64>,
    /// ULP distance at the first differing index (`None` for non-finite/shape/refusal).
    pub ulp_distance: Option<u32>,
    /// Content digest of the minimal input slice reproducing this divergence.
    pub input_slice_digest: ContentDigest,
    /// Deterministic reproduction command for lab forensics.
    pub repro_command: String,
}

/// Input specification for evaluating one differential test case.
#[derive(Clone, Debug)]
pub struct DifferentialCaseSpec {
    /// Unique case identifier within the campaign.
    pub case_id: String,
    /// Optional frozen IR operator code under test (`None` for whole-model graph cases).
    pub op: Option<OpCode>,
    /// Operator or node name used in forensic pinpointing.
    pub operator_label: String,
    /// Output tensor name under comparison.
    pub tensor_name: String,
    /// Model or fixture suite identifier.
    pub model_id: String,
    /// Canonical digest of the IR graph or package under test.
    pub graph_digest: ContentDigest,
    /// Canonical digest of the exact input tensor bytes fed to both oracle and candidate.
    pub input_digest: ContentDigest,
    /// Pinned oracle tuple identity.
    pub oracle_tuple: OracleTupleIdentity,
    /// Candidate pure-Rust backend label (e.g., `"scalar-reference.v1"`, `"optimized-cpu.v1"`).
    pub candidate_backend: String,
    /// Candidate kernel implementation generation digest.
    pub kernel_generation: ContentDigest,
    /// Explicit numeric tolerance policy.
    pub tolerance: NumericTolerance,
    /// Honest claim scope string (what this case proves).
    pub claim_scope: String,
    /// Explicit excluded dimensions (what this case does NOT prove).
    pub excluded_dimensions: Vec<String>,
    /// Deterministic reproduction command.
    pub repro_command: String,
}

/// Complete classified result for one differential case.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DifferentialCaseResult {
    /// Unique case identifier.
    pub case_id: String,
    /// Optional frozen IR operator code.
    pub op: Option<OpCode>,
    /// Model or suite identifier.
    pub model_id: String,
    /// Canonical graph/package digest.
    pub graph_digest: ContentDigest,
    /// Canonical input digest.
    pub input_digest: ContentDigest,
    /// Oracle tuple digest.
    pub oracle_tuple_digest: ContentDigest,
    /// Candidate backend label.
    pub candidate_backend: String,
    /// Candidate kernel generation digest.
    pub kernel_generation: ContentDigest,
    /// Numeric tolerance digest.
    pub tolerance_digest: ContentDigest,
    /// Canonical 4-class verdict (`Agree`, `Diverge`, `ErrorOnly`, `Unexercised`).
    pub classification: OracleClassification,
    /// Granular causal sub-reason.
    pub sub_reason: ClassificationSubReason,
    /// Maximum observed absolute error across all elements (canonical F64 bits).
    pub max_abs_error_f64_bits: u64,
    /// Maximum observed relative error across all elements (canonical F64 bits).
    pub max_rel_error_f64_bits: u64,
    /// Maximum observed ULP distance across finite elements.
    pub max_ulp_distance: u32,
    /// Total elements compared (`0` for non-value cases).
    pub elements_compared: usize,
    /// Forensic divergence witness (`Some` iff `classification == OracleClassification::Diverge`).
    pub forensic: Option<ForensicDivergence>,
    /// Honest claim scope.
    pub claim_scope: String,
    /// Explicit excluded dimensions.
    pub excluded_dimensions: Vec<String>,
}

/// Honest campaign-level rollup verdict obeying strict anti-laundering rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum CampaignVerdict {
    /// Every exercised case agreed (`agree_count > 0`, `diverge_count == 0`, `unexercised_count == 0`).
    QualifiedAgree,
    /// At least one case diverged (numeric, shape, non-finite, or asymmetric refusal).
    Diverged,
    /// No divergence observed, but at least one case was `Unexercised` or zero positive `Agree`
    /// cases ran (e.g., error-only corpus or unavailable oracle). Never launders into `QualifiedAgree`.
    IncompleteUnexercised,
}

impl CampaignVerdict {
    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::QualifiedAgree => "qualified_agree",
            Self::Diverged => "diverged",
            Self::IncompleteUnexercised => "incomplete_unexercised",
        }
    }
}

/// Sealed differential campaign receipt covering an ordered corpus of cases.
///
/// Binds both FSS-144 campaign digest (`SCHEMA-DOMAIN-MODEL-DIFF-HARNESS-001`) and FSS-145
/// 4-class oracle classification ledger digest (`SCHEMA-DOMAIN-MODEL-ORACLE-CLASSIFICATION-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DifferentialCampaignReceipt {
    /// Campaign identifier.
    pub campaign_id: String,
    /// Ordered classified case results.
    pub cases: Vec<DifferentialCaseResult>,
    /// Count of `OracleClassification::Agree` cases.
    pub agree_count: usize,
    /// Count of `OracleClassification::Diverge` cases.
    pub diverge_count: usize,
    /// Count of `OracleClassification::ErrorOnly` cases.
    pub error_only_count: usize,
    /// Count of `OracleClassification::Unexercised` cases.
    pub unexercised_count: usize,
    /// Anti-laundering campaign verdict.
    pub verdict: CampaignVerdict,
    /// Canonical SHA-256 digest under [`MODEL_DIFF_HARNESS_DOMAIN`].
    pub harness_receipt_digest: ContentDigest,
    /// Canonical SHA-256 digest under [`MODEL_ORACLE_CLASSIFICATION_DOMAIN`].
    pub classification_ledger_digest: ContentDigest,
}

/// Typed fail-closed error emitted by differential verification or fixture parsing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DifferentialError {
    /// Numeric tolerance contained NaN, Inf, or negative values.
    InvalidTolerance,
    /// Case ID or text field exceeded bounds or was empty.
    InvalidSpec(String),
    /// Duplicate case ID within one campaign.
    DuplicateCaseId(String),
    /// Sealed oracle fixture syntax, checksum, or termination check failed.
    MalformedFixture(String),
    /// Campaign receipt count, verdict, or digest verification failed (tamper/laundering).
    ReceiptVerificationFailed(String),
    /// Foreign laboratory oracle identity was unpinned, floating (`"latest"`), or misclassified.
    UnpinnedOracleIdentity(String),
    /// Attempted to admit a tainted foreign laboratory oracle output into production or effect paths.
    TaintedLaboratoryOutputRefused(String),
    /// Candidate CPU kernel failed `MODEL-CPU-001` interchangeability within declared numeric envelope.
    KernelInterchangeabilityRefused(String),
}

impl fmt::Display for DifferentialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTolerance => {
                write!(f, "numeric tolerance bounds must be finite and >= 0.0")
            }
            Self::InvalidSpec(msg) => write!(f, "invalid differential case spec: {msg}"),
            Self::DuplicateCaseId(id) => write!(f, "duplicate differential case id '{id}'"),
            Self::MalformedFixture(msg) => write!(f, "malformed sealed oracle fixture: {msg}"),
            Self::ReceiptVerificationFailed(msg) => {
                write!(f, "differential receipt verification failed: {msg}")
            }
            Self::UnpinnedOracleIdentity(msg) => {
                write!(f, "unpinned laboratory oracle identity: {msg}")
            }
            Self::TaintedLaboratoryOutputRefused(msg) => {
                write!(f, "tainted laboratory output refused: {msg}")
            }
            Self::KernelInterchangeabilityRefused(msg) => {
                write!(f, "CPU kernel interchangeability refused: {msg}")
            }
        }
    }
}

impl std::error::Error for DifferentialError {}

/// Exact IEEE-754 single-precision ULP distance between two finite `f32` bit patterns.
///
/// Maps signed IEEE-754 bit patterns onto a monotone lexicographical `u32` scale where
/// `-0.0` (`0x8000_0000`) and `+0.0` (`0x0000_0000`) are adjacent (`distance = 0` after sign-zero
/// canonicalization when `allow_signed_zero_equivalence` is true, or `1` if treated raw).
/// Returns `None` if either operand is `NaN` or `+/-Inf`.
#[must_use]
pub fn f32_ulp_distance(a_bits: u32, b_bits: u32) -> Option<u32> {
    let a = f32::from_bits(a_bits);
    let b = f32::from_bits(b_bits);
    if !a.is_finite() || !b.is_finite() {
        return None;
    }
    if a == 0.0 && b == 0.0 {
        return Some(0);
    }
    let to_ordered = |bits: u32| -> u32 {
        if bits & 0x8000_0000 != 0 {
            !bits
        } else {
            bits | 0x8000_0000
        }
    };
    let oa = to_ordered(if a == 0.0 { 0 } else { a_bits });
    let ob = to_ordered(if b == 0.0 { 0 } else { b_bits });
    Some(oa.abs_diff(ob))
}

/// Evaluates and classifies one differential case into the canonical 4-class FSS-145 taxonomy.
pub fn classify_differential_case(
    spec: &DifferentialCaseSpec,
    oracle: &CaseOutcome,
    candidate: &CaseOutcome,
) -> Result<DifferentialCaseResult, DifferentialError> {
    spec.tolerance.validate()?;
    if spec.case_id.is_empty() || spec.case_id.len() > MAX_DIFF_TEXT_BYTES {
        return Err(DifferentialError::InvalidSpec(
            "case_id must be non-empty and within MAX_DIFF_TEXT_BYTES".to_owned(),
        ));
    }

    let oracle_tuple_digest = spec.oracle_tuple.digest();
    let tolerance_digest = spec.tolerance.digest();

    let make_result = |classification: OracleClassification,
                       sub_reason: ClassificationSubReason,
                       max_abs: f64,
                       max_rel: f64,
                       max_ulp: u32,
                       elements_compared: usize,
                       forensic: Option<ForensicDivergence>| {
        DifferentialCaseResult {
            case_id: spec.case_id.clone(),
            op: spec.op,
            model_id: spec.model_id.clone(),
            graph_digest: spec.graph_digest,
            input_digest: spec.input_digest,
            oracle_tuple_digest,
            candidate_backend: spec.candidate_backend.clone(),
            kernel_generation: spec.kernel_generation,
            tolerance_digest,
            classification,
            sub_reason,
            max_abs_error_f64_bits: max_abs.to_bits(),
            max_rel_error_f64_bits: max_rel.to_bits(),
            max_ulp_distance: max_ulp,
            elements_compared,
            forensic,
            claim_scope: spec.claim_scope.clone(),
            excluded_dimensions: spec.excluded_dimensions.clone(),
        }
    };

    match (oracle, candidate) {
        (CaseOutcome::Unexercised { reason }, _) => {
            let sub = if reason.contains("unavailable") {
                ClassificationSubReason::OracleUnavailable
            } else if reason.contains("cancel") || reason.contains("budget") {
                ClassificationSubReason::CancelledOrBudgetSkipped
            } else {
                ClassificationSubReason::NotInCorpus
            };
            Ok(make_result(
                OracleClassification::Unexercised,
                sub,
                0.0,
                0.0,
                0,
                0,
                None,
            ))
        }
        (_, CaseOutcome::Unexercised { reason }) => {
            let sub = if reason.contains("cancel") || reason.contains("budget") {
                ClassificationSubReason::CancelledOrBudgetSkipped
            } else {
                ClassificationSubReason::NotInCorpus
            };
            Ok(make_result(
                OracleClassification::Unexercised,
                sub,
                0.0,
                0.0,
                0,
                0,
                None,
            ))
        }
        (
            CaseOutcome::Refused {
                error_category: o_cat,
                ..
            },
            CaseOutcome::Refused {
                error_category: c_cat,
                ..
            },
        ) => {
            let sub = if o_cat == c_cat {
                ClassificationSubReason::BothRefusedCompatible
            } else {
                ClassificationSubReason::BothRefusedDistinctCategory
            };
            Ok(make_result(
                OracleClassification::ErrorOnly,
                sub,
                0.0,
                0.0,
                0,
                0,
                None,
            ))
        }
        (CaseOutcome::Values { .. }, CaseOutcome::Refused { .. }) => Ok(make_result(
            OracleClassification::Diverge,
            ClassificationSubReason::RustOnlyRefusal,
            0.0,
            0.0,
            0,
            0,
            Some(ForensicDivergence {
                first_differing_operator: spec.operator_label.clone(),
                first_differing_tensor: spec.tensor_name.clone(),
                first_differing_flat_index: None,
                oracle_bits: None,
                candidate_bits: None,
                abs_error_f64_bits: None,
                rel_error_f64_bits: None,
                ulp_distance: None,
                input_slice_digest: spec.input_digest,
                repro_command: spec.repro_command.clone(),
            }),
        )),
        (CaseOutcome::Refused { .. }, CaseOutcome::Values { .. }) => Ok(make_result(
            OracleClassification::Diverge,
            ClassificationSubReason::OracleOnlyRefusal,
            0.0,
            0.0,
            0,
            0,
            Some(ForensicDivergence {
                first_differing_operator: spec.operator_label.clone(),
                first_differing_tensor: spec.tensor_name.clone(),
                first_differing_flat_index: None,
                oracle_bits: None,
                candidate_bits: None,
                abs_error_f64_bits: None,
                rel_error_f64_bits: None,
                ulp_distance: None,
                input_slice_digest: spec.input_digest,
                repro_command: spec.repro_command.clone(),
            }),
        )),
        (
            CaseOutcome::Values {
                shape: o_shape,
                values_f32_bits: o_vals,
            },
            CaseOutcome::Values {
                shape: c_shape,
                values_f32_bits: c_vals,
            },
        ) => {
            if o_shape != c_shape || o_vals.len() != c_vals.len() {
                return Ok(make_result(
                    OracleClassification::Diverge,
                    ClassificationSubReason::ShapeMismatch,
                    0.0,
                    0.0,
                    0,
                    o_vals.len().min(c_vals.len()),
                    Some(ForensicDivergence {
                        first_differing_operator: spec.operator_label.clone(),
                        first_differing_tensor: spec.tensor_name.clone(),
                        first_differing_flat_index: None,
                        oracle_bits: None,
                        candidate_bits: None,
                        abs_error_f64_bits: None,
                        rel_error_f64_bits: None,
                        ulp_distance: None,
                        input_slice_digest: spec.input_digest,
                        repro_command: spec.repro_command.clone(),
                    }),
                ));
            }

            let mut max_abs = 0.0_f64;
            let mut max_rel = 0.0_f64;
            let mut max_ulp = 0_u32;
            let mut all_exact_bits = true;

            for (idx, (&ob, &cb)) in o_vals.iter().zip(c_vals.iter()).enumerate() {
                let of = f32::from_bits(ob);
                let cf = f32::from_bits(cb);

                if ob != cb {
                    all_exact_bits = false;
                }

                // NaN check
                if of.is_nan() || cf.is_nan() {
                    if of.is_nan() && cf.is_nan() && spec.tolerance.nan_must_match_positions {
                        continue;
                    }
                    return Ok(make_result(
                        OracleClassification::Diverge,
                        ClassificationSubReason::NonFiniteMismatch,
                        max_abs,
                        max_rel,
                        max_ulp,
                        o_vals.len(),
                        Some(ForensicDivergence {
                            first_differing_operator: spec.operator_label.clone(),
                            first_differing_tensor: spec.tensor_name.clone(),
                            first_differing_flat_index: Some(idx),
                            oracle_bits: Some(ob),
                            candidate_bits: Some(cb),
                            abs_error_f64_bits: None,
                            rel_error_f64_bits: None,
                            ulp_distance: None,
                            input_slice_digest: spec.input_digest,
                            repro_command: spec.repro_command.clone(),
                        }),
                    ));
                }

                // Infinity check
                if of.is_infinite() || cf.is_infinite() {
                    if of.is_infinite()
                        && cf.is_infinite()
                        && of.is_sign_positive() == cf.is_sign_positive()
                    {
                        continue;
                    }
                    return Ok(make_result(
                        OracleClassification::Diverge,
                        ClassificationSubReason::NonFiniteMismatch,
                        max_abs,
                        max_rel,
                        max_ulp,
                        o_vals.len(),
                        Some(ForensicDivergence {
                            first_differing_operator: spec.operator_label.clone(),
                            first_differing_tensor: spec.tensor_name.clone(),
                            first_differing_flat_index: Some(idx),
                            oracle_bits: Some(ob),
                            candidate_bits: Some(cb),
                            abs_error_f64_bits: None,
                            rel_error_f64_bits: None,
                            ulp_distance: None,
                            input_slice_digest: spec.input_digest,
                            repro_command: spec.repro_command.clone(),
                        }),
                    ));
                }

                // Signed zero check
                if of == 0.0
                    && cf == 0.0
                    && ob != cb
                    && !spec.tolerance.allow_signed_zero_equivalence
                {
                    return Ok(make_result(
                        OracleClassification::Diverge,
                        ClassificationSubReason::SignedZeroMismatch,
                        0.0,
                        0.0,
                        0,
                        o_vals.len(),
                        Some(ForensicDivergence {
                            first_differing_operator: spec.operator_label.clone(),
                            first_differing_tensor: spec.tensor_name.clone(),
                            first_differing_flat_index: Some(idx),
                            oracle_bits: Some(ob),
                            candidate_bits: Some(cb),
                            abs_error_f64_bits: Some(0.0_f64.to_bits()),
                            rel_error_f64_bits: Some(0.0_f64.to_bits()),
                            ulp_distance: Some(0),
                            input_slice_digest: spec.input_digest,
                            repro_command: spec.repro_command.clone(),
                        }),
                    ));
                }

                let abs_err = (f64::from(cf) - f64::from(of)).abs();
                let rel_err = abs_err / f64::from(of).abs().max(1.0);
                let ulp = f32_ulp_distance(ob, cb).unwrap_or(u32::MAX);

                if abs_err > max_abs {
                    max_abs = abs_err;
                }
                if rel_err > max_rel {
                    max_rel = rel_err;
                }
                if ulp > max_ulp {
                    max_ulp = ulp;
                }

                let ulp_exceeded = spec.tolerance.max_ulp.is_some_and(|limit| ulp > limit);
                let tol_exceeded = abs_err > spec.tolerance.max_abs_error
                    && rel_err > spec.tolerance.max_rel_error;
                if ulp_exceeded || tol_exceeded {
                    return Ok(make_result(
                        OracleClassification::Diverge,
                        ClassificationSubReason::NumericToleranceExceeded,
                        max_abs,
                        max_rel,
                        max_ulp,
                        o_vals.len(),
                        Some(ForensicDivergence {
                            first_differing_operator: spec.operator_label.clone(),
                            first_differing_tensor: spec.tensor_name.clone(),
                            first_differing_flat_index: Some(idx),
                            oracle_bits: Some(ob),
                            candidate_bits: Some(cb),
                            abs_error_f64_bits: Some(abs_err.to_bits()),
                            rel_error_f64_bits: Some(rel_err.to_bits()),
                            ulp_distance: Some(ulp),
                            input_slice_digest: spec.input_digest,
                            repro_command: spec.repro_command.clone(),
                        }),
                    ));
                }
            }

            let sub = if all_exact_bits {
                ClassificationSubReason::ExactBitIdentical
            } else {
                ClassificationSubReason::WithinNumericTolerance
            };
            Ok(make_result(
                OracleClassification::Agree,
                sub,
                max_abs,
                max_rel,
                max_ulp,
                o_vals.len(),
                None,
            ))
        }
    }
}

impl DifferentialCampaignReceipt {
    /// Seals an ordered campaign of classified differential results under both registered domains,
    /// enforcing duplicate-ID refusal and the anti-laundering rollup law.
    pub fn seal(
        campaign_id: impl Into<String>,
        cases: Vec<DifferentialCaseResult>,
    ) -> Result<Self, DifferentialError> {
        let campaign_id = campaign_id.into();
        if campaign_id.is_empty() || campaign_id.len() > MAX_DIFF_TEXT_BYTES {
            return Err(DifferentialError::InvalidSpec(
                "campaign_id must be non-empty and within MAX_DIFF_TEXT_BYTES".to_owned(),
            ));
        }

        let mut seen = BTreeMap::new();
        let mut agree_count = 0_usize;
        let mut diverge_count = 0_usize;
        let mut error_only_count = 0_usize;
        let mut unexercised_count = 0_usize;

        for c in &cases {
            if seen.insert(c.case_id.as_str(), ()).is_some() {
                return Err(DifferentialError::DuplicateCaseId(c.case_id.clone()));
            }
            match c.classification {
                OracleClassification::Agree => {
                    if c.forensic.is_some() {
                        return Err(DifferentialError::ReceiptVerificationFailed(
                            "Agree case cannot carry a forensic divergence".to_owned(),
                        ));
                    }
                    agree_count += 1;
                }
                OracleClassification::Diverge => {
                    if c.forensic.is_none() {
                        return Err(DifferentialError::ReceiptVerificationFailed(
                            "Diverge case must carry a ForensicDivergence witness".to_owned(),
                        ));
                    }
                    diverge_count += 1;
                }
                OracleClassification::ErrorOnly => error_only_count += 1,
                OracleClassification::Unexercised => unexercised_count += 1,
            }
        }

        let verdict = compute_rollup_verdict(agree_count, diverge_count, unexercised_count);
        let harness_receipt_digest = compute_campaign_digest(
            MODEL_DIFF_HARNESS_DOMAIN,
            &campaign_id,
            &cases,
            agree_count,
            diverge_count,
            error_only_count,
            unexercised_count,
            verdict,
        );
        let classification_ledger_digest = compute_campaign_digest(
            MODEL_ORACLE_CLASSIFICATION_DOMAIN,
            &campaign_id,
            &cases,
            agree_count,
            diverge_count,
            error_only_count,
            unexercised_count,
            verdict,
        );

        Ok(Self {
            campaign_id,
            cases,
            agree_count,
            diverge_count,
            error_only_count,
            unexercised_count,
            verdict,
            harness_receipt_digest,
            classification_ledger_digest,
        })
    }

    /// Independently verifies count conservation, anti-laundering verdict law, forensic
    /// invariants, and both domain-separated canonical digests.
    pub fn verify(&self) -> Result<(), DifferentialError> {
        let mut agree = 0_usize;
        let mut diverge = 0_usize;
        let mut error_only = 0_usize;
        let mut unexercised = 0_usize;
        for c in &self.cases {
            match c.classification {
                OracleClassification::Agree => {
                    if c.forensic.is_some() {
                        return Err(DifferentialError::ReceiptVerificationFailed(
                            "Agree case carried forensic divergence".to_owned(),
                        ));
                    }
                    agree += 1;
                }
                OracleClassification::Diverge => {
                    if c.forensic.is_none() {
                        return Err(DifferentialError::ReceiptVerificationFailed(
                            "Diverge case missing forensic divergence".to_owned(),
                        ));
                    }
                    diverge += 1;
                }
                OracleClassification::ErrorOnly => error_only += 1,
                OracleClassification::Unexercised => unexercised += 1,
            }
        }
        if agree != self.agree_count
            || diverge != self.diverge_count
            || error_only != self.error_only_count
            || unexercised != self.unexercised_count
            || agree + diverge + error_only + unexercised != self.cases.len()
        {
            return Err(DifferentialError::ReceiptVerificationFailed(
                "classification counts do not match cases".to_owned(),
            ));
        }
        let expected_verdict = compute_rollup_verdict(agree, diverge, unexercised);
        if self.verdict != expected_verdict {
            return Err(DifferentialError::ReceiptVerificationFailed(format!(
                "verdict '{}' violates anti-laundering rollup law (expected '{}')",
                self.verdict.stable_id(),
                expected_verdict.stable_id()
            )));
        }
        let expected_harness = compute_campaign_digest(
            MODEL_DIFF_HARNESS_DOMAIN,
            &self.campaign_id,
            &self.cases,
            self.agree_count,
            self.diverge_count,
            self.error_only_count,
            self.unexercised_count,
            self.verdict,
        );
        let expected_ledger = compute_campaign_digest(
            MODEL_ORACLE_CLASSIFICATION_DOMAIN,
            &self.campaign_id,
            &self.cases,
            self.agree_count,
            self.diverge_count,
            self.error_only_count,
            self.unexercised_count,
            self.verdict,
        );
        if self.harness_receipt_digest != expected_harness
            || self.classification_ledger_digest != expected_ledger
        {
            return Err(DifferentialError::ReceiptVerificationFailed(
                "campaign receipt digest mismatch".to_owned(),
            ));
        }
        Ok(())
    }
}

const fn compute_rollup_verdict(
    agree_count: usize,
    diverge_count: usize,
    unexercised_count: usize,
) -> CampaignVerdict {
    if diverge_count > 0 {
        CampaignVerdict::Diverged
    } else if agree_count > 0 && unexercised_count == 0 {
        CampaignVerdict::QualifiedAgree
    } else {
        CampaignVerdict::IncompleteUnexercised
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_campaign_digest(
    domain: &str,
    campaign_id: &str,
    cases: &[DifferentialCaseResult],
    agree_count: usize,
    diverge_count: usize,
    error_only_count: usize,
    unexercised_count: usize,
    verdict: CampaignVerdict,
) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(domain);
    e.text(campaign_id);
    e.u64(agree_count as u64);
    e.u64(diverge_count as u64);
    e.u64(error_only_count as u64);
    e.u64(unexercised_count as u64);
    e.text(verdict.stable_id());
    e.u64(cases.len() as u64);
    for c in cases {
        e.text(&c.case_id);
        match c.op {
            Some(op) => {
                e.u8(1);
                e.text(op.stable_id());
            }
            None => e.u8(0),
        }
        e.text(&c.model_id);
        e.digest(c.graph_digest);
        e.digest(c.input_digest);
        e.digest(c.oracle_tuple_digest);
        e.text(&c.candidate_backend);
        e.digest(c.kernel_generation);
        e.digest(c.tolerance_digest);
        e.text(c.classification.stable_id());
        e.text(c.sub_reason.stable_id());
        e.u64(c.max_abs_error_f64_bits);
        e.u64(c.max_rel_error_f64_bits);
        e.u32(c.max_ulp_distance);
        e.u64(c.elements_compared as u64);
        match &c.forensic {
            Some(f) => {
                e.u8(1);
                e.text(&f.first_differing_operator);
                e.text(&f.first_differing_tensor);
                match f.first_differing_flat_index {
                    Some(i) => {
                        e.u8(1);
                        e.u64(i as u64);
                    }
                    None => e.u8(0),
                }
                match f.oracle_bits {
                    Some(b) => {
                        e.u8(1);
                        e.u32(b);
                    }
                    None => e.u8(0),
                }
                match f.candidate_bits {
                    Some(b) => {
                        e.u8(1);
                        e.u32(b);
                    }
                    None => e.u8(0),
                }
                e.digest(f.input_slice_digest);
                e.text(&f.repro_command);
            }
            None => e.u8(0),
        }
        e.text(&c.claim_scope);
        e.u64(c.excluded_dimensions.len() as u64);
        for ex in &c.excluded_dimensions {
            e.text(ex);
        }
    }
    ContentDigest::sha256(&e.finish())
}

/// One parsed record from a sealed `# fss.model_operator_oracle.v1` laboratory fixture file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SealedOperatorFixtureCase {
    /// Stable case identifier.
    pub case_id: String,
    /// Operator name (e.g., `"Conv2d"`, `"MatMul"`, `"Softmax"`).
    pub op_name: String,
    /// Pinned SHA-256 digest of the canonical little-endian F32 inputs.
    pub input_sha256: ContentDigest,
    /// Declared output shape.
    pub output_shape: Vec<usize>,
    /// Exact little-endian IEEE-754 F32 bit patterns produced by the laboratory oracle.
    pub output_f32_bits: Vec<u32>,
}

/// Complete parsed `# fss.model_operator_oracle.v1` fixture corpus.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SealedOperatorOracleFixture {
    /// Pinned laboratory oracle tuple header line.
    pub oracle_header: String,
    /// Ordered map of case ID -> sealed oracle expectation.
    pub cases: BTreeMap<String, SealedOperatorFixtureCase>,
}

/// Parses and validates a sealed `# fss.model_operator_oracle.v1` text fixture.
///
/// Fails closed on missing header, missing `end` sentinel, duplicate case IDs, invalid hex bits,
/// shape/value count mismatch, or oversize tensors.
pub fn parse_operator_oracle_fixture(
    text: &str,
) -> Result<SealedOperatorOracleFixture, DifferentialError> {
    let mut lines = text.lines();
    let first = lines
        .next()
        .ok_or_else(|| DifferentialError::MalformedFixture("empty fixture".to_owned()))?;
    if !first.starts_with(OPERATOR_ORACLE_FIXTURE_HEADER) {
        return Err(DifferentialError::MalformedFixture(
            "missing fss.model_operator_oracle.v1 header".to_owned(),
        ));
    }

    let mut oracle_header = String::new();
    let mut cases: BTreeMap<String, SealedOperatorFixtureCase> = BTreeMap::new();
    let mut ended = false;

    for raw_line in lines {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        match tokens[0] {
            "oracle" => {
                oracle_header = line.to_owned();
            }
            "case" => {
                // Format: case <id> <op> <input_sha256> <shape_csv> <hex_bits...>
                if tokens.len() < 5 {
                    return Err(DifferentialError::MalformedFixture(format!(
                        "truncated case line: {line}"
                    )));
                }
                let case_id = tokens[1].to_owned();
                let op_name = tokens[2].to_owned();
                let input_sha256 = ContentDigest::parse(tokens[3]).map_err(|_| {
                    DifferentialError::MalformedFixture(format!(
                        "invalid input_sha256 in case {case_id}"
                    ))
                })?;
                let output_shape: Vec<usize> = if tokens[4] == "scalar" {
                    Vec::new()
                } else {
                    tokens[4]
                        .split('x')
                        .map(|d| {
                            d.parse::<usize>().map_err(|_| {
                                DifferentialError::MalformedFixture(format!(
                                    "invalid shape dim '{d}' in case {case_id}"
                                ))
                            })
                        })
                        .collect::<Result<Vec<_>, _>>()?
                };
                let expected_len = output_shape
                    .iter()
                    .try_fold(1_usize, |acc, &d| acc.checked_mul(d))
                    .ok_or_else(|| {
                        DifferentialError::MalformedFixture(format!(
                            "shape overflow in case {case_id}"
                        ))
                    })?;
                if expected_len > MAX_FIXTURE_ELEMENTS {
                    return Err(DifferentialError::MalformedFixture(format!(
                        "case {case_id} exceeds MAX_FIXTURE_ELEMENTS"
                    )));
                }
                let output_f32_bits: Vec<u32> = tokens[5..]
                    .iter()
                    .map(|hex| {
                        if hex.len() != 8 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                            return Err(DifferentialError::MalformedFixture(format!(
                                "invalid 8-hex f32 bit word '{hex}' in case {case_id}"
                            )));
                        }
                        u32::from_str_radix(hex, 16).map_err(|_| {
                            DifferentialError::MalformedFixture(format!(
                                "invalid hex '{hex}' in case {case_id}"
                            ))
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                if output_f32_bits.len() != expected_len {
                    return Err(DifferentialError::MalformedFixture(format!(
                        "case {case_id}: expected {expected_len} values for shape {:?}, got {}",
                        output_shape,
                        output_f32_bits.len()
                    )));
                }
                if cases.contains_key(&case_id) {
                    return Err(DifferentialError::DuplicateCaseId(case_id));
                }
                cases.insert(
                    case_id.clone(),
                    SealedOperatorFixtureCase {
                        case_id,
                        op_name,
                        input_sha256,
                        output_shape,
                        output_f32_bits,
                    },
                );
            }
            "end" => {
                ended = true;
                break;
            }
            other => {
                return Err(DifferentialError::MalformedFixture(format!(
                    "unexpected directive '{other}'"
                )));
            }
        }
    }

    if !ended || oracle_header.is_empty() || cases.is_empty() {
        return Err(DifferentialError::MalformedFixture(
            "fixture missing oracle header, cases, or terminating 'end' sentinel".to_owned(),
        ));
    }

    Ok(SealedOperatorOracleFixture {
        oracle_header,
        cases,
    })
}
