#![forbid(unsafe_code)]
//! Shared generation-leased frame pyramids, cache-shaped tiling, packed layouts,
//! and isolated optional accelerator host mediation behind scalar truth
//! (`DOC-054` / `fss-x4a.5.54`).
//!
//! Composes directly atop:
//! - `FSS-058` ([`BufferAccountingLedger`]) for deterministic byte/pressure accounting,
//! - `FSS-119` ([`FrameLease`]) for generation-leased immutable decoded frames,
//! - `FSS-120` ([`SourceToTensorPipeline`], [`SourceToTensorLineageReceipt`]) for cryptographic
//!   and replay-verifiable source-to-tensor span/transform lineage and privacy redaction tracking,
//! - `FSS-138` ([`tensor_canonical_digest`]) for canonical tensor byte digests, and
//! - `DOC-039` ([`GenerationFencedCache`], [`OperationCostVector`], [`BenchmarkDistribution`])
//!   for generation-fenced derived caching, full 15-dimension cost witnesses, and raw latency
//!   distribution proofs.
//!
//! ## Architectural guarantees
//!
//! 1. **Immutable shared pyramids with privacy noninterference:** multiscale pyramids are derived
//!    once per exact `(source_derivative_digest, transform_generation, numeric_policy_generation,
//!    privacy_policy_digest, privacy_view_scope, level_geometry_digest)` cache key. Buffers are
//!    strictly immutable after lease generation; multiple consumers share read-only views with
//!    checked strides, zero extra backing bytes, and complete span/redaction lineage. Consumers
//!    under different privacy policies or view scopes cannot share or observe each other's views.
//! 2. **Cache-shaped tiling and packed layouts behind scalar truth:** tile geometries `(mc, kc, nc)`
//!    and packed weight panels derive deterministically from registered [`HardwareProfileFact`]
//!    records with pre-execution scratch budget checks. Safe pure-Rust scalar operators remain the
//!    canonical oracle; tiled/SIMD/quantized candidates pass a same-binary differential gate before
//!    admission, and failed candidates are retained as inactive negative evidence.
//! 3. **Isolated optional Apple/NVIDIA accelerator hosts:** accelerator hosts receive only
//!    immutable ATP object references, an explicit [`AcceleratorHostDispatchCx`], bounded queues/
//!    memory/deadlines, and zero secrets, zero vendor accounts, zero canonical storage mutation,
//!    zero effect authority, and zero foreign production runtimes. Any unavailability, OOM, hang,
//!    crash, thermal throttle, cancellation, or numeric divergence drains cleanly, quarantines
//!    divergent candidates as inactive negative evidence, and falls back deterministically to CPU
//!    scalar truth while sealing a schema-aligned [`ModelExecutionReceipt`].

use core::fmt;
use std::collections::BTreeMap;
use std::error::Error;
use std::sync::Arc;

use fss_core::{CanonicalEncoder, ContentDigest, DigestAlgorithm, Generation};

use crate::accounting::{
    BufferAccountingLedger, BufferClass, BufferOwnerId, BufferPressureBand, BufferReservationSpec,
};
use crate::canonical::tensor_canonical_digest;
use crate::dtype::DType;
use crate::frame_pool::generation_pool::{
    FrameLease, FrameSlotId, MAX_FRAME_HEIGHT, MAX_FRAME_WIDTH,
};
use crate::lineage::{
    BackprojectedSourceRegion, LineageError, SourcePixelRect, SourceToTensorLineageReceipt,
    SourceToTensorPipeline, TransformOp,
};
use crate::mechanical_sympathy::{
    BenchmarkDistribution, CacheLookup, GenerationFencedCache, MechanicalSympathyError,
    OperationCostVector,
};
use crate::shape::Shape;
use crate::storage::StorageId;
use crate::stride::Strides;
use crate::tensor::Tensor;
use crate::view::TensorView;

/// Canonical digest domain for frame-pyramid cache keys.
pub const PYRAMID_CACHE_KEY_DOMAIN: &str = "fss.frame_pyramid_cache_key.v1";

/// Canonical digest domain for sealed immutable shared frame pyramids.
pub const FRAME_PYRAMID_RECEIPT_DOMAIN: &str = "fss.frame_pyramid_receipt.v1";

/// Canonical digest domain for cache-shaped tiling and packed-layout plans.
pub const CACHE_TILE_PLAN_DOMAIN: &str = "fss.cache_tile_plan.v1";

/// Canonical digest domain for inactive negative-evidence candidate records.
pub const INACTIVE_CANDIDATE_EVIDENCE_DOMAIN: &str = "fss.inactive_candidate_negative_evidence.v1";

/// Registered schema identifier aligned with `schemas/model_execution_receipt.v1.json`.
pub const MODEL_EXECUTION_RECEIPT_SCHEMA: &str = "fss.model_execution_receipt.v1";

/// Canonical digest domain for sealed [`ModelExecutionReceipt`] commitments.
pub const MODEL_EXECUTION_RECEIPT_DOMAIN: &str = "fss.model_execution_receipt.v1";

/// Hard ceiling on multiscale levels inside one shared frame pyramid.
pub const MAX_PYRAMID_LEVELS: usize = 8;

/// Hard ceiling on privacy redaction masks attached to a single pyramid derivation.
pub const MAX_PYRAMID_REDACTION_MASKS: usize = 64;

/// Hard ceiling on tile scratch bytes allowed in one cache-shaped tile plan (64 MiB).
pub const MAX_TILE_SCRATCH_BYTES: usize = 64 * 1024 * 1024;

/// Hard ceiling on bounded accelerator input/output payloads (256 MiB).
pub const MAX_ACCEL_HOST_PAYLOAD_BYTES: u64 = 256 * 1024 * 1024;

/// Safe caller recovery guidance paired with every [`PyramidAccelError`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PyramidAccelRecoveryGuidance {
    /// Obtain or refresh explicit capability/authority token before retrying.
    ObtainAuthority,
    /// Refresh generation anchor and rebuild pyramid/plan under the active generation.
    RebaseGeneration,
    /// Fall back deterministically to CPU scalar reference execution or shed derived load.
    FallbackToCpuScalar,
    /// Inspect quarantined candidate / negative evidence; never promote divergent candidates.
    InspectNegativeEvidence,
    /// Reconcile ambiguous state before admitting derived results.
    ReconcileIndeterminate,
    /// Retry cleanly after cooperative cancellation drained.
    RetryCleanly,
    /// Contract or authority boundary violation; do not retry unchanged.
    PermanentRefusal,
}

impl PyramidAccelRecoveryGuidance {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ObtainAuthority => "obtain_authority",
            Self::RebaseGeneration => "rebase_generation",
            Self::FallbackToCpuScalar => "fallback_to_cpu_scalar",
            Self::InspectNegativeEvidence => "inspect_negative_evidence",
            Self::ReconcileIndeterminate => "reconcile_indeterminate",
            Self::RetryCleanly => "retry_cleanly",
            Self::PermanentRefusal => "permanent_refusal",
        }
    }
}

/// Typed, non-disclosing error emitted across pyramid sharing, tiling, and accelerator mediation.
#[derive(Clone, Debug, PartialEq)]
pub enum PyramidAccelError {
    /// Caller lacked explicit capability authorization.
    Unauthorized,
    /// Generation drifted from the pinned lease/cache/plan generation.
    StaleGeneration {
        /// Pinned generation.
        leased: Generation,
        /// Observed current generation.
        current: Generation,
    },
    /// Attempted to mix incompatible transform, numeric, model, or lease generations.
    GenerationMismatch {
        /// Expected generation.
        expected: Generation,
        /// Actual observed generation.
        actual: Generation,
    },
    /// Attempted to cross a privacy policy or view-scope boundary.
    PrivacyBoundaryViolation,
    /// Laboratory digest refused in production receipt or ATP reference.
    LaboratoryDigestRefused,
    /// Foreign production runtime or forbidden host authority boundary detected.
    ForbiddenAuthorityBoundary(&'static str),
    /// Invalid geometry, stride, ROI, tolerance, hardware profile, or job specification.
    InvalidSpecification(&'static str),
    /// Scratch, input, output, or queue bound exceeded before execution (fail-closed OOM guard).
    BudgetExceeded {
        /// Budget axis name.
        axis: &'static str,
        /// Observed requirement.
        required: u64,
        /// Registered ceiling.
        limit: u64,
    },
    /// Candidate kernel or accelerator diverged beyond registered numeric tolerance or altered decisions.
    CandidateDiverged {
        /// Stable candidate identifier.
        candidate_id: String,
        /// First diverging element index, if applicable.
        first_index: usize,
        /// Observed maximum absolute difference.
        max_abs_diff: f64,
    },
    /// Cooperative cancellation drained cleanly with zero partial tensors.
    Cancelled,
    /// Checked arithmetic overflow.
    ArithmeticOverflow,
    /// Receipt digest verification failed (tamper detection).
    ReceiptTampered,
    /// Underlying source-to-tensor lineage error (`FSS-120`).
    Lineage(LineageError),
    /// Underlying mechanical-sympathy cache/gate error (`DOC-039`).
    Sympathy(MechanicalSympathyError),
    /// Underlying tensor shape/stride/view error (`FSS-136`).
    Tensor(crate::TensorError),
}

impl PyramidAccelError {
    /// Safe recovery guidance paired with this failure.
    #[must_use]
    pub const fn recovery_guidance(&self) -> PyramidAccelRecoveryGuidance {
        match self {
            Self::Unauthorized => PyramidAccelRecoveryGuidance::ObtainAuthority,
            Self::StaleGeneration { .. } | Self::GenerationMismatch { .. } => {
                PyramidAccelRecoveryGuidance::RebaseGeneration
            }
            Self::BudgetExceeded { .. } => PyramidAccelRecoveryGuidance::FallbackToCpuScalar,
            Self::CandidateDiverged { .. } | Self::ReceiptTampered => {
                PyramidAccelRecoveryGuidance::InspectNegativeEvidence
            }
            Self::Cancelled => PyramidAccelRecoveryGuidance::RetryCleanly,
            Self::PrivacyBoundaryViolation
            | Self::LaboratoryDigestRefused
            | Self::ForbiddenAuthorityBoundary(_)
            | Self::InvalidSpecification(_)
            | Self::ArithmeticOverflow => PyramidAccelRecoveryGuidance::PermanentRefusal,
            Self::Lineage(err) => match err {
                LineageError::Unauthorized => PyramidAccelRecoveryGuidance::ObtainAuthority,
                LineageError::StaleGeneration { .. } | LineageError::GenerationMismatch { .. } => {
                    PyramidAccelRecoveryGuidance::RebaseGeneration
                }
                LineageError::Cancelled => PyramidAccelRecoveryGuidance::RetryCleanly,
                LineageError::Indeterminate => PyramidAccelRecoveryGuidance::ReconcileIndeterminate,
                LineageError::WorkBudgetExceeded { .. } => {
                    PyramidAccelRecoveryGuidance::FallbackToCpuScalar
                }
                _ => PyramidAccelRecoveryGuidance::PermanentRefusal,
            },
            Self::Sympathy(err) => match err {
                MechanicalSympathyError::Unauthorized => {
                    PyramidAccelRecoveryGuidance::ObtainAuthority
                }
                MechanicalSympathyError::StaleGeneration { .. } => {
                    PyramidAccelRecoveryGuidance::RebaseGeneration
                }
                MechanicalSympathyError::Cancelled => PyramidAccelRecoveryGuidance::RetryCleanly,
                MechanicalSympathyError::Indeterminate => {
                    PyramidAccelRecoveryGuidance::ReconcileIndeterminate
                }
                MechanicalSympathyError::CacheAdmissionRefused => {
                    PyramidAccelRecoveryGuidance::FallbackToCpuScalar
                }
                _ => PyramidAccelRecoveryGuidance::PermanentRefusal,
            },
            Self::Tensor(_) => PyramidAccelRecoveryGuidance::PermanentRefusal,
        }
    }

    /// Stable machine-readable error code.
    #[must_use]
    pub const fn stable_code(&self) -> &'static str {
        match self {
            Self::Unauthorized => "ERR-AUTH-DENIED-001",
            Self::StaleGeneration { .. } => "ERR-PYR-STALE-GEN-001",
            Self::GenerationMismatch { .. } => "ERR-PYR-GEN-MIX-001",
            Self::PrivacyBoundaryViolation => "ERR-PYR-PRIVACY-NONINTERF-001",
            Self::LaboratoryDigestRefused => "ERR-PYR-LAB-DIGEST-001",
            Self::ForbiddenAuthorityBoundary(_) => "ERR-ACCEL-AUTHORITY-BOUNDARY-001",
            Self::InvalidSpecification(_) => "ERR-PYR-SPEC-001",
            Self::BudgetExceeded { .. } => "ERR-PYR-BUDGET-001",
            Self::CandidateDiverged { .. } => "ERR-ACCEL-ORACLE-DRIFT-001",
            Self::Cancelled => "ERR-PYR-CANCELLED-001",
            Self::ArithmeticOverflow => "ERR-PYR-OVERFLOW-001",
            Self::ReceiptTampered => "ERR-ACCEL-RECEIPT-TAMPER-001",
            Self::Lineage(err) => err.stable_code(),
            Self::Sympathy(err) => err.stable_code(),
            Self::Tensor(_) => "ERR-PYR-TENSOR-001",
        }
    }
}

impl fmt::Display for PyramidAccelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized => write!(f, "authorization refused"),
            Self::StaleGeneration { leased, current } => write!(
                f,
                "generation stale: leased {}, observed {}",
                leased.get(),
                current.get()
            ),
            Self::GenerationMismatch { expected, actual } => write!(
                f,
                "generation mismatch: expected {}, actual {}",
                expected.get(),
                actual.get()
            ),
            Self::PrivacyBoundaryViolation => {
                write!(f, "privacy policy or view-scope noninterference violation")
            }
            Self::LaboratoryDigestRefused => {
                write!(f, "laboratory digest refused in production artifact")
            }
            Self::ForbiddenAuthorityBoundary(msg) => {
                write!(f, "forbidden accelerator authority boundary: {msg}")
            }
            Self::InvalidSpecification(msg) => write!(f, "invalid specification: {msg}"),
            Self::BudgetExceeded {
                axis,
                required,
                limit,
            } => write!(
                f,
                "budget exceeded on {axis}: required {required} > limit {limit}"
            ),
            Self::CandidateDiverged {
                candidate_id,
                first_index,
                max_abs_diff,
            } => write!(
                f,
                "candidate {candidate_id} diverged at index {first_index} (max_abs_diff={max_abs_diff:.6e})"
            ),
            Self::Cancelled => write!(f, "operation cooperatively cancelled"),
            Self::ArithmeticOverflow => write!(f, "checked arithmetic overflow"),
            Self::ReceiptTampered => write!(f, "model execution receipt digest mismatch"),
            Self::Lineage(err) => write!(f, "lineage error: {err}"),
            Self::Sympathy(err) => write!(f, "mechanical sympathy error: {err}"),
            Self::Tensor(err) => write!(f, "tensor error: {err}"),
        }
    }
}

impl Error for PyramidAccelError {}

impl From<LineageError> for PyramidAccelError {
    fn from(value: LineageError) -> Self {
        Self::Lineage(value)
    }
}

impl From<MechanicalSympathyError> for PyramidAccelError {
    fn from(value: MechanicalSympathyError) -> Self {
        Self::Sympathy(value)
    }
}

impl From<crate::TensorError> for PyramidAccelError {
    fn from(value: crate::TensorError) -> Self {
        Self::Tensor(value)
    }
}

fn ensure_production_digest(d: ContentDigest) -> Result<(), PyramidAccelError> {
    if d.is_laboratory() || d.algorithm() != DigestAlgorithm::Sha256 || d.bytes() == [0u8; 32] {
        return Err(PyramidAccelError::LaboratoryDigestRefused);
    }
    Ok(())
}

// ============================================================================
// PART 1: SHARED IMMUTABLE GENERATION-LEASED FRAME/TENSOR PYRAMIDS
// ============================================================================

/// Explicit privacy projection scope bound into every pyramid cache key to guarantee
/// privacy noninterference across consumers (`DOC-054`).
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PrivacyViewScope {
    /// Non-laboratory SHA-256 digest of the active privacy policy generation.
    pub privacy_policy_digest: ContentDigest,
    /// Stable viewer/consumer privacy compartment class identifier.
    pub compartment_id: u64,
    /// Ordered redaction rectangles enforced on the source frame before any pyramid level derivation.
    pub redaction_masks: Vec<PyramidRedactionMask>,
}

/// Deterministic privacy redaction rectangle bound into a [`PrivacyViewScope`].
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PyramidRedactionMask {
    /// Left origin column in source pixels.
    pub x: u32,
    /// Top origin row in source pixels.
    pub y: u32,
    /// Mask width in source pixels.
    pub width: u32,
    /// Mask height in source pixels.
    pub height: u32,
    /// Constant fill byte applied across all channels inside the mask.
    pub fill_value: u8,
    /// Positive registered redaction policy identifier.
    pub policy_id: u64,
}

impl PrivacyViewScope {
    /// Validates non-laboratory policy digest and bounded redaction mask descriptors.
    ///
    /// # Errors
    /// Returns [`PyramidAccelError::LaboratoryDigestRefused`] or
    /// [`PyramidAccelError::InvalidSpecification`].
    pub fn validate(&self) -> Result<(), PyramidAccelError> {
        ensure_production_digest(self.privacy_policy_digest)?;
        if self.compartment_id == 0 || self.redaction_masks.len() > MAX_PYRAMID_REDACTION_MASKS {
            return Err(PyramidAccelError::InvalidSpecification(
                "invalid privacy compartment or mask count",
            ));
        }
        for mask in &self.redaction_masks {
            if mask.width == 0 || mask.height == 0 || mask.policy_id == 0 {
                return Err(PyramidAccelError::InvalidSpecification(
                    "invalid privacy redaction mask",
                ));
            }
        }
        Ok(())
    }

    /// Canonical domain-separated digest of this privacy scope (including every redaction mask).
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.privacy_view_scope.v1");
        enc.digest(self.privacy_policy_digest);
        enc.u64(self.compartment_id);
        enc.u64(self.redaction_masks.len() as u64);
        for mask in &self.redaction_masks {
            enc.u32(mask.x);
            enc.u32(mask.y);
            enc.u32(mask.width);
            enc.u32(mask.height);
            enc.u8(mask.fill_value);
            enc.u64(mask.policy_id);
        }
        ContentDigest::sha256(&enc.finish())
    }
}

/// Rational normalization parameters shared across all levels of a pyramid.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PyramidNormalizeSpec {
    /// Scale numerator (`px * scale_num / scale_den + offset_num / offset_den`).
    pub scale_num: i32,
    /// Positive scale denominator (`>= 1`).
    pub scale_den: u32,
    /// Offset numerator.
    pub offset_num: i32,
    /// Positive offset denominator (`>= 1`).
    pub offset_den: u32,
}

impl Default for PyramidNormalizeSpec {
    fn default() -> Self {
        Self {
            scale_num: 1,
            scale_den: 255,
            offset_num: 0,
            offset_den: 1,
        }
    }
}

/// Specification of one multiscale level inside a [`FramePyramidSpec`].
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PyramidLevelSpec {
    /// Zero-based level index (`0` = finest resolution, strictly monotonic).
    pub level_index: u32,
    /// Target width in pixels (`1..=MAX_FRAME_WIDTH`).
    pub width: u32,
    /// Target height in pixels (`1..=MAX_FRAME_HEIGHT`).
    pub height: u32,
    /// Whether this level outputs `CHW` `[3, H, W]` instead of `HWC` `[H, W, 3]`.
    pub chw_layout: bool,
}

/// Immutable specification of a multiscale shared frame/tensor pyramid (`DOC-054`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FramePyramidSpec {
    /// Pinned transform/preprocess generation.
    pub transform_generation: Generation,
    /// Pinned numeric policy generation.
    pub numeric_policy_generation: Generation,
    /// Non-laboratory digest of the exact numeric policy.
    pub numeric_policy_digest: ContentDigest,
    /// Explicit privacy policy and redaction view scope (enforces noninterference).
    pub privacy_scope: PrivacyViewScope,
    /// Shared rational normalization parameters applied to every level.
    pub normalize: PyramidNormalizeSpec,
    /// Ordered multiscale level specifications (strictly non-increasing spatial dimensions).
    pub levels: Vec<PyramidLevelSpec>,
}

impl FramePyramidSpec {
    /// Validates generations, digests, privacy scope, normalization, and level geometry monotonicity.
    ///
    /// # Errors
    /// Returns [`PyramidAccelError::LaboratoryDigestRefused`] or
    /// [`PyramidAccelError::InvalidSpecification`].
    pub fn validate(&self) -> Result<(), PyramidAccelError> {
        if self.transform_generation.get() == 0 || self.numeric_policy_generation.get() == 0 {
            return Err(PyramidAccelError::InvalidSpecification(
                "transform and numeric policy generations must be >= 1",
            ));
        }
        ensure_production_digest(self.numeric_policy_digest)?;
        self.privacy_scope.validate()?;
        if self.normalize.scale_den == 0 || self.normalize.offset_den == 0 {
            return Err(PyramidAccelError::InvalidSpecification(
                "normalization denominators must be >= 1",
            ));
        }
        if self.levels.is_empty() || self.levels.len() > MAX_PYRAMID_LEVELS {
            return Err(PyramidAccelError::InvalidSpecification(
                "pyramid level count must be in 1..=MAX_PYRAMID_LEVELS",
            ));
        }
        let mut prev_w = u32::MAX;
        let mut prev_h = u32::MAX;
        for (idx, level) in self.levels.iter().enumerate() {
            if usize::try_from(level.level_index).ok() != Some(idx) {
                return Err(PyramidAccelError::InvalidSpecification(
                    "pyramid level indices must be contiguous 0..N",
                ));
            }
            if level.width == 0
                || level.width > MAX_FRAME_WIDTH
                || level.height == 0
                || level.height > MAX_FRAME_HEIGHT
            {
                return Err(PyramidAccelError::InvalidSpecification(
                    "pyramid level dimensions out of bounds",
                ));
            }
            if level.width > prev_w || level.height > prev_h {
                return Err(PyramidAccelError::InvalidSpecification(
                    "pyramid levels must be monotonically non-increasing in resolution",
                ));
            }
            prev_w = level.width;
            prev_h = level.height;
        }
        Ok(())
    }

    /// Canonical digest over level geometry, layout flags, and normalization spec.
    #[must_use]
    pub fn geometry_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.pyramid_geometry.v1");
        enc.u32(self.normalize.scale_num.cast_unsigned());
        enc.u32(self.normalize.scale_den);
        enc.u32(self.normalize.offset_num.cast_unsigned());
        enc.u32(self.normalize.offset_den);
        enc.u64(self.levels.len() as u64);
        for lvl in &self.levels {
            enc.u32(lvl.level_index);
            enc.u32(lvl.width);
            enc.u32(lvl.height);
            enc.bool(lvl.chw_layout);
        }
        ContentDigest::sha256(&enc.finish())
    }
}

/// Exact cache key indexing an immutable shared frame pyramid (`DOC-054`).
///
/// Keyed by source derivative digest, source frame generation, transform generation,
/// numeric policy generation & digest, privacy policy & view scope digest, and exact
/// level geometry digest. Consumers with any differing generation or privacy scope
/// produce a distinct key and cannot collide or cross-read cached tensors.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PyramidCacheKey {
    /// Source decoded frame derivative receipt digest (`FSS-054` lineage receipt digest).
    pub source_derivative_digest: ContentDigest,
    /// Pinned source frame lease generation (`FSS-119`).
    pub source_generation: Generation,
    /// Pinned transform/preprocess generation.
    pub transform_generation: Generation,
    /// Pinned numeric policy generation.
    pub numeric_policy_generation: Generation,
    /// Canonical numeric policy digest.
    pub numeric_policy_digest: ContentDigest,
    /// Canonical privacy scope digest (binding policy digest + compartment + redaction masks).
    pub privacy_scope_digest: ContentDigest,
    /// Canonical pyramid level geometry and normalization digest.
    pub geometry_digest: ContentDigest,
}

impl PyramidCacheKey {
    /// Derives the exact deterministic cache key for a source [`FrameLease`] and [`FramePyramidSpec`].
    ///
    /// # Errors
    /// Fails closed if the spec is invalid or contains laboratory digests.
    pub fn derive(lease: &FrameLease, spec: &FramePyramidSpec) -> Result<Self, PyramidAccelError> {
        spec.validate()?;
        let source_derivative_digest = lease.lineage().receipt_digest();
        ensure_production_digest(source_derivative_digest)?;
        Ok(Self {
            source_derivative_digest,
            source_generation: lease.generation(),
            transform_generation: spec.transform_generation,
            numeric_policy_generation: spec.numeric_policy_generation,
            numeric_policy_digest: spec.numeric_policy_digest,
            privacy_scope_digest: spec.privacy_scope.digest(),
            geometry_digest: spec.geometry_digest(),
        })
    }

    /// Canonical domain-separated SHA-256 commitment of this cache key.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(PYRAMID_CACHE_KEY_DOMAIN);
        enc.digest(self.source_derivative_digest);
        enc.u64(self.source_generation.get());
        enc.u64(self.transform_generation.get());
        enc.u64(self.numeric_policy_generation.get());
        enc.digest(self.numeric_policy_digest);
        enc.digest(self.privacy_scope_digest);
        enc.digest(self.geometry_digest);
        ContentDigest::sha256(&enc.finish())
    }
}

/// One immutable multiscale level stored inside a [`SharedFramePyramid`].
#[derive(Clone, Debug)]
pub struct PyramidLevel {
    /// Level specification.
    pub spec: PyramidLevelSpec,
    /// Immutable generation-pinned tensor (`[H, W, 3]` or `[3, H, W]`, `F32`).
    tensor: Tensor,
    /// Canonical `FSS-138` digest of `tensor`.
    tensor_digest: ContentDigest,
    /// Full cryptographic and replay-verifiable `FSS-120` lineage receipt from source frame lease.
    lineage_receipt: SourceToTensorLineageReceipt,
}

impl PyramidLevel {
    /// Backing immutable storage identity (shared zero-copy across all consumers).
    #[must_use]
    pub fn storage_id(&self) -> StorageId {
        self.tensor.view().storage().id()
    }

    /// Canonical `FSS-138` digest of this level's immutable tensor.
    #[must_use]
    pub const fn tensor_digest(&self) -> ContentDigest {
        self.tensor_digest
    }

    /// Immutable reference to the level's `FSS-120` source-to-tensor lineage receipt.
    #[must_use]
    pub const fn lineage_receipt(&self) -> &SourceToTensorLineageReceipt {
        &self.lineage_receipt
    }

    /// Immutable reference to the underlying `Tensor`.
    #[must_use]
    pub const fn tensor(&self) -> &Tensor {
        &self.tensor
    }

    /// Byte size of the immutable backing storage for this level.
    #[must_use]
    pub fn storage_bytes(&self) -> u64 {
        self.tensor.view().storage().len() as u64
    }
}

/// Read-only, generation-fenced, privacy-checked consumer view over one pyramid level or ROI crop.
///
/// Zero backing bytes are copied or allocated when handing views to detector, tracker, segmenter,
/// or VLM consumers. Every read revalidates both the active generation AND privacy compartment!
#[derive(Clone, Debug)]
pub struct PyramidLevelView {
    pyramid_digest: ContentDigest,
    cache_key: PyramidCacheKey,
    level_index: u32,
    consumer: BufferOwnerId,
    consumer_privacy_scope_digest: ContentDigest,
    source_slot_id: FrameSlotId,
    roi_in_level: SourcePixelRect,
    chw_layout: bool,
    tensor: Tensor,
    view: TensorView,
    level_tensor_digest: ContentDigest,
    lineage_receipt: SourceToTensorLineageReceipt,
}

impl PyramidLevelView {
    /// `INV-010`: derived pyramid views NEVER claim source-evidence custody.
    #[must_use]
    pub const fn may_claim_source_evidence(&self) -> bool {
        false
    }

    /// Shared immutable storage identity backing this view.
    #[must_use]
    pub fn storage_id(&self) -> StorageId {
        self.tensor.view().storage().id()
    }

    /// Checked view shape (`[H, W, 3]` or `[3, H, W]`, or cropped ROI `[rh, rw, 3]` / `[3, rh, rw]`).
    #[must_use]
    pub fn shape(&self) -> &Shape {
        self.view.shape()
    }

    /// Checked element strides (preserving original row/channel strides on zero-copy ROI slices!).
    #[must_use]
    pub fn strides(&self) -> &Strides {
        self.view.strides()
    }

    /// Byte offset into immutable backing storage.
    #[must_use]
    pub const fn offset_bytes(&self) -> usize {
        self.view.offset_bytes()
    }

    /// Whether this view is C-contiguous in backing storage (`true` for full level, may be `false`
    /// for a horizontal ROI crop whose row stride exceeds `roi_width * 3`).
    #[must_use]
    pub fn is_contiguous(&self) -> bool {
        self.view.is_c_contiguous()
    }

    /// Level index within the parent pyramid.
    #[must_use]
    pub const fn level_index(&self) -> u32 {
        self.level_index
    }

    /// Parent pyramid digest.
    #[must_use]
    pub const fn pyramid_digest(&self) -> ContentDigest {
        self.pyramid_digest
    }

    /// Consumer identity attached to this read-only view.
    #[must_use]
    pub const fn consumer(&self) -> BufferOwnerId {
        self.consumer
    }

    /// Source frame slot identity (`FSS-119`).
    #[must_use]
    pub const fn source_slot_id(&self) -> FrameSlotId {
        self.source_slot_id
    }

    /// Complete `FSS-120` lineage receipt attached to this pyramid level.
    #[must_use]
    pub const fn lineage_receipt(&self) -> &SourceToTensorLineageReceipt {
        &self.lineage_receipt
    }

    /// Canonical `FSS-138` digest of the full level tensor.
    #[must_use]
    pub const fn level_tensor_digest(&self) -> ContentDigest {
        self.level_tensor_digest
    }

    /// Reads an `F32` sample at multi-dimensional view indices after verifying generation and
    /// privacy scope noninterference.
    ///
    /// # Errors
    /// Fails closed on stale generation, privacy scope mismatch, or out-of-bounds indices.
    pub fn read_f32_at(
        &self,
        indices: &[usize],
        current_generation: Generation,
        consumer_privacy_scope_digest: ContentDigest,
    ) -> Result<f32, PyramidAccelError> {
        self.revalidate(current_generation, consumer_privacy_scope_digest)?;
        Ok(self.view.read_element::<f32>(indices)?)
    }

    /// Projects a spatial pixel `(rx, ry)` inside this view (accounting for any ROI crop offset)
    /// back into original source frame coordinates while preserving redaction transparency.
    ///
    /// # Errors
    /// Fails closed on stale generation, privacy mismatch, or out-of-bounds coordinates.
    pub fn backproject_pixel(
        &self,
        rx: u32,
        ry: u32,
        current_generation: Generation,
        consumer_privacy_scope_digest: ContentDigest,
    ) -> Result<BackprojectedSourceRegion, PyramidAccelError> {
        self.revalidate(current_generation, consumer_privacy_scope_digest)?;
        if rx >= self.roi_in_level.width || ry >= self.roi_in_level.height {
            return Err(PyramidAccelError::InvalidSpecification(
                "roi pixel coordinate out of bounds",
            ));
        }
        let lx = self
            .roi_in_level
            .x
            .checked_add(rx)
            .ok_or(PyramidAccelError::ArithmeticOverflow)?;
        let ly = self
            .roi_in_level
            .y
            .checked_add(ry)
            .ok_or(PyramidAccelError::ArithmeticOverflow)?;
        Ok(self.lineage_receipt.backproject_tensor_point(lx, ly)?)
    }

    /// Extracts a zero-copy checked sub-ROI [`PyramidLevelView`] from this view with exact strided
    /// offset arithmetic and zero additional backing bytes!
    ///
    /// # Errors
    /// Fails closed on stale generation, privacy mismatch, zero/overflow/out-of-bounds ROI, or
    /// stride validation refusal.
    pub fn sub_roi_view(
        &self,
        roi_x: u32,
        roi_y: u32,
        roi_w: u32,
        roi_h: u32,
        current_generation: Generation,
        consumer_privacy_scope_digest: ContentDigest,
    ) -> Result<Self, PyramidAccelError> {
        self.revalidate(current_generation, consumer_privacy_scope_digest)?;
        let sub_local = SourcePixelRect::checked_within(
            roi_x,
            roi_y,
            roi_w,
            roi_h,
            self.roi_in_level.width,
            self.roi_in_level.height,
        )?;
        let abs_x = self
            .roi_in_level
            .x
            .checked_add(sub_local.x)
            .ok_or(PyramidAccelError::ArithmeticOverflow)?;
        let abs_y = self
            .roi_in_level
            .y
            .checked_add(sub_local.y)
            .ok_or(PyramidAccelError::ArithmeticOverflow)?;
        let new_roi = SourcePixelRect {
            x: abs_x,
            y: abs_y,
            width: sub_local.width,
            height: sub_local.height,
        };
        let x0 = usize::try_from(sub_local.x).map_err(|_| PyramidAccelError::ArithmeticOverflow)?;
        let y0 = usize::try_from(sub_local.y).map_err(|_| PyramidAccelError::ArithmeticOverflow)?;
        let x1 = x0
            .checked_add(
                usize::try_from(sub_local.width)
                    .map_err(|_| PyramidAccelError::ArithmeticOverflow)?,
            )
            .ok_or(PyramidAccelError::ArithmeticOverflow)?;
        let y1 = y0
            .checked_add(
                usize::try_from(sub_local.height)
                    .map_err(|_| PyramidAccelError::ArithmeticOverflow)?,
            )
            .ok_or(PyramidAccelError::ArithmeticOverflow)?;
        let new_view = if self.chw_layout {
            // Shape [3, H, W]
            self.view.slice(1, y0, y1, 1)?.slice(2, x0, x1, 1)?
        } else {
            // Shape [H, W, 3]
            self.view.slice(0, y0, y1, 1)?.slice(1, x0, x1, 1)?
        };
        Ok(Self {
            pyramid_digest: self.pyramid_digest,
            cache_key: self.cache_key,
            level_index: self.level_index,
            consumer: self.consumer,
            consumer_privacy_scope_digest: self.consumer_privacy_scope_digest,
            source_slot_id: self.source_slot_id,
            roi_in_level: new_roi,
            chw_layout: self.chw_layout,
            tensor: self.tensor.clone(),
            view: new_view,
            level_tensor_digest: self.level_tensor_digest,
            lineage_receipt: self.lineage_receipt.clone(),
        })
    }

    fn revalidate(
        &self,
        current_generation: Generation,
        consumer_privacy_scope_digest: ContentDigest,
    ) -> Result<(), PyramidAccelError> {
        if current_generation != self.cache_key.source_generation {
            return Err(PyramidAccelError::StaleGeneration {
                leased: self.cache_key.source_generation,
                current: current_generation,
            });
        }
        if consumer_privacy_scope_digest != self.consumer_privacy_scope_digest
            || consumer_privacy_scope_digest != self.cache_key.privacy_scope_digest
        {
            return Err(PyramidAccelError::PrivacyBoundaryViolation);
        }
        Ok(())
    }
}

/// Sealed, immutable multiscale frame/tensor pyramid shared zero-copy across model consumers.
#[derive(Clone, Debug)]
pub struct SharedFramePyramid {
    cache_key: PyramidCacheKey,
    source_slot_id: FrameSlotId,
    levels: Vec<PyramidLevel>,
    total_storage_bytes: u64,
    total_derivation_work_units: u64,
    pyramid_digest: ContentDigest,
}

impl SharedFramePyramid {
    /// `INV-010`: derived pyramids NEVER claim source-evidence status.
    #[must_use]
    pub const fn may_claim_source_evidence(&self) -> bool {
        false
    }

    /// Exact cache key that uniquely identifies this immutable pyramid.
    #[must_use]
    pub const fn cache_key(&self) -> &PyramidCacheKey {
        &self.cache_key
    }

    /// Canonical domain-separated SHA-256 digest of the entire pyramid.
    #[must_use]
    pub const fn pyramid_digest(&self) -> ContentDigest {
        self.pyramid_digest
    }

    /// Source immutable frame slot identity (`FSS-119`).
    #[must_use]
    pub const fn source_slot_id(&self) -> FrameSlotId {
        self.source_slot_id
    }

    /// Ordered multiscale levels.
    #[must_use]
    pub fn levels(&self) -> &[PyramidLevel] {
        &self.levels
    }

    /// Total backing bytes across all immutable levels.
    #[must_use]
    pub const fn total_storage_bytes(&self) -> u64 {
        self.total_storage_bytes
    }

    /// Total scalar transform work units consumed during initial pyramid derivation.
    #[must_use]
    pub const fn total_derivation_work_units(&self) -> u64 {
        self.total_derivation_work_units
    }

    /// Issues a zero-copy, generation-fenced, privacy-checked read-only [`PyramidLevelView`] for
    /// `consumer` on `level_index`.
    ///
    /// # Errors
    /// Fails closed on stale generation, privacy scope mismatch, or invalid level index.
    pub fn level_view(
        &self,
        level_index: usize,
        consumer: BufferOwnerId,
        consumer_privacy_scope: &PrivacyViewScope,
        current_generation: Generation,
    ) -> Result<PyramidLevelView, PyramidAccelError> {
        consumer_privacy_scope.validate()?;
        if current_generation != self.cache_key.source_generation {
            return Err(PyramidAccelError::StaleGeneration {
                leased: self.cache_key.source_generation,
                current: current_generation,
            });
        }
        let scope_digest = consumer_privacy_scope.digest();
        if scope_digest != self.cache_key.privacy_scope_digest {
            return Err(PyramidAccelError::PrivacyBoundaryViolation);
        }
        let level = self
            .levels
            .get(level_index)
            .ok_or(PyramidAccelError::InvalidSpecification(
                "pyramid level index out of range",
            ))?;
        let view = level.tensor.view().clone();
        Ok(PyramidLevelView {
            pyramid_digest: self.pyramid_digest,
            cache_key: self.cache_key,
            level_index: level.spec.level_index,
            consumer,
            consumer_privacy_scope_digest: scope_digest,
            source_slot_id: self.source_slot_id,
            roi_in_level: SourcePixelRect {
                x: 0,
                y: 0,
                width: level.spec.width,
                height: level.spec.height,
            },
            chw_layout: level.spec.chw_layout,
            tensor: level.tensor.clone(),
            view,
            level_tensor_digest: level.tensor_digest,
            lineage_receipt: level.lineage_receipt.clone(),
        })
    }

    /// Verifies EVERY level's `FSS-120` lineage receipt via full cryptographic hash-chain check
    /// AND full deterministic scalar replay against the original immutable [`FrameLease`].
    ///
    /// # Errors
    /// Fails closed on any lineage divergence, replay mismatch, or stale generation.
    pub fn verify_all_levels_against_lease(
        &self,
        authorized: bool,
        lease: &FrameLease,
        work_budget_per_level: u64,
        mut current_generation: impl FnMut() -> Generation,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> Result<u32, PyramidAccelError> {
        let mut verified = 0u32;
        for level in &self.levels {
            let _verdict = level.lineage_receipt.verify_against_lease_and_tensor(
                authorized,
                lease,
                &level.tensor,
                work_budget_per_level,
                &mut current_generation,
                &mut is_cancelled,
            )?;
            verified = verified.saturating_add(1);
        }
        Ok(verified)
    }
}

/// Outcome of acquiring a shared frame pyramid from [`SharedFramePyramidStore`].
#[derive(Clone, Debug)]
pub struct PyramidAcquisition {
    /// Immutable shared pyramid handle (`Arc` — zero bytes copied on cache hits).
    pub pyramid: Arc<SharedFramePyramid>,
    /// `true` iff served from the generation-fenced cache with zero redundant resize/normalize work.
    pub cache_hit: bool,
    /// Work units executed during this acquisition (`0` on cache hit).
    pub work_units_executed: u64,
    /// Net new backing bytes allocated during this acquisition (`0` on cache hit).
    pub bytes_allocated: u64,
}

/// Bounded, generation-fenced shared frame-pyramid store amortizing resize/normalize work across
/// detector, tracker, segmenter, and VLM consumers (`DOC-054`).
#[derive(Debug)]
pub struct SharedFramePyramidStore {
    cache: GenerationFencedCache<PyramidCacheKey, Arc<SharedFramePyramid>>,
    derivation_count: u64,
    cache_hit_count: u64,
    amortized_work_units_saved: u64,
    amortized_bytes_saved: u64,
    next_idempotency_key: u64,
}

impl SharedFramePyramidStore {
    /// Creates a bounded, generation-fenced pyramid store.
    ///
    /// # Errors
    /// Returns [`PyramidAccelError::Sympathy`] on invalid bounds or zero generation.
    pub fn new(
        pinned_generation: Generation,
        max_pyramids: usize,
        max_cached_bytes: u64,
    ) -> Result<Self, PyramidAccelError> {
        let cache = GenerationFencedCache::new(pinned_generation, max_pyramids, max_cached_bytes)?;
        Ok(Self {
            cache,
            derivation_count: 0,
            cache_hit_count: 0,
            amortized_work_units_saved: 0,
            amortized_bytes_saved: 0,
            next_idempotency_key: 1,
        })
    }

    /// `INV-010` + `DOC-039`: cached pyramids are derived acceleration artifacts, never canonical truth.
    #[must_use]
    pub const fn may_claim_canonical_truth(&self) -> bool {
        self.cache.may_claim_canonical_truth()
    }

    /// `INV-010`: never claims source-evidence custody.
    #[must_use]
    pub const fn may_claim_source_evidence(&self) -> bool {
        self.cache.may_claim_source_evidence()
    }

    /// Total fresh pyramid derivations executed.
    #[must_use]
    pub const fn derivation_count(&self) -> u64 {
        self.derivation_count
    }

    /// Total zero-copy cache hits served across consumers.
    #[must_use]
    pub const fn cache_hit_count(&self) -> u64 {
        self.cache_hit_count
    }

    /// Total transform work units amortized by sharing immutable pyramids.
    #[must_use]
    pub const fn amortized_work_units_saved(&self) -> u64 {
        self.amortized_work_units_saved
    }

    /// Total backing bytes avoided via zero-copy pyramid sharing.
    #[must_use]
    pub const fn amortized_bytes_saved(&self) -> u64 {
        self.amortized_bytes_saved
    }

    /// Current live cached bytes.
    #[must_use]
    pub const fn live_cached_bytes(&self) -> u64 {
        self.cache.live_bytes()
    }

    /// Current live cached pyramid count.
    #[must_use]
    pub fn live_pyramid_count(&self) -> usize {
        self.cache.len()
    }

    /// Rotates the store to a strictly newer generation, invalidating all prior-generation pyramids.
    ///
    /// # Errors
    /// Returns [`PyramidAccelError::Sympathy`] if `new_generation` does not strictly advance.
    pub fn rotate_generation(
        &mut self,
        new_generation: Generation,
    ) -> Result<(), PyramidAccelError> {
        self.cache.rotate_generation(new_generation)?;
        Ok(())
    }

    /// Acquires or derives once an immutable [`SharedFramePyramid`] for `lease` + `spec`.
    ///
    /// On a cache hit under the exact `PyramidCacheKey` (matching source derivative, generations,
    /// numeric policy, privacy policy/compartment/redactions, and level geometry), returns the
    /// shared `Arc<SharedFramePyramid>` with `0` transform work and `0` backing byte allocations.
    ///
    /// On a cache miss, executes deterministic `FSS-120` [`SourceToTensorPipeline`] transforms
    /// (with optional atomic `FSS-058` `BufferAccountingLedger` charging under
    /// [`BufferClass::PyramidLevel`]) and caches the immutable result under `pressure`.
    ///
    /// # Errors
    /// Fails closed on authorization denial, stale/mismatched generation, privacy validation
    /// error, critical pressure cache refusal, work-budget overrun, or cooperative cancellation.
    #[allow(clippy::too_many_arguments)]
    pub fn acquire_or_derive(
        &mut self,
        authorized: bool,
        owner: BufferOwnerId,
        lease: &FrameLease,
        spec: &FramePyramidSpec,
        work_budget: u64,
        pressure: BufferPressureBand,
        mut accounting: Option<&mut BufferAccountingLedger>,
        mut current_generation: impl FnMut() -> Generation,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> Result<PyramidAcquisition, PyramidAccelError> {
        if !authorized {
            return Err(PyramidAccelError::Unauthorized);
        }
        let observed_gen = current_generation();
        if observed_gen != self.cache.pinned_generation() {
            // Trigger fail-closed cache eviction on generation drift.
            let key = PyramidCacheKey::derive(lease, spec)?;
            let _ = self.cache.get(&key, observed_gen);
            return Err(PyramidAccelError::StaleGeneration {
                leased: self.cache.pinned_generation(),
                current: observed_gen,
            });
        }
        if lease.generation() != observed_gen {
            return Err(PyramidAccelError::GenerationMismatch {
                expected: observed_gen,
                actual: lease.generation(),
            });
        }
        if is_cancelled() {
            return Err(PyramidAccelError::Cancelled);
        }

        let key = PyramidCacheKey::derive(lease, spec)?;
        match self.cache.get(&key, observed_gen) {
            CacheLookup::Hit(existing) => {
                let pyramid = Arc::clone(existing);
                self.cache_hit_count = self.cache_hit_count.saturating_add(1);
                self.amortized_work_units_saved = self
                    .amortized_work_units_saved
                    .saturating_add(pyramid.total_derivation_work_units);
                self.amortized_bytes_saved = self
                    .amortized_bytes_saved
                    .saturating_add(pyramid.total_storage_bytes);
                return Ok(PyramidAcquisition {
                    pyramid,
                    cache_hit: true,
                    work_units_executed: 0,
                    bytes_allocated: 0,
                });
            }
            CacheLookup::StaleGenerationEvicted => {
                return Err(PyramidAccelError::StaleGeneration {
                    leased: self.cache.pinned_generation(),
                    current: observed_gen,
                });
            }
            CacheLookup::Miss => {}
        }

        // Pre-validate cache pressure before spending resize/normalize CPU work.
        if pressure == BufferPressureBand::Critical {
            return Err(PyramidAccelError::Sympathy(
                MechanicalSympathyError::CacheAdmissionRefused,
            ));
        }

        let mut pipeline = SourceToTensorPipeline::new(true, work_budget)?;
        let mut levels = Vec::with_capacity(spec.levels.len());
        let mut committed_allocs = Vec::with_capacity(spec.levels.len());
        let mut total_storage_bytes = 0u64;
        let mut total_work_units = 0u64;

        for level_spec in &spec.levels {
            if is_cancelled() {
                rollback_pyramid_allocs(&mut accounting, &committed_allocs, owner);
                return Err(PyramidAccelError::Cancelled);
            }
            let mut ops = Vec::with_capacity(4 + spec.privacy_scope.redaction_masks.len());
            ops.push(TransformOp::ExtractRgbPlane);
            for mask in &spec.privacy_scope.redaction_masks {
                ops.push(TransformOp::RedactMask {
                    x: mask.x,
                    y: mask.y,
                    width: mask.width,
                    height: mask.height,
                    fill_value: mask.fill_value,
                    policy_id: mask.policy_id,
                });
            }
            ops.push(TransformOp::ResizeNearest {
                dst_width: level_spec.width,
                dst_height: level_spec.height,
            });
            ops.push(TransformOp::NormalizeToF32 {
                scale_num: spec.normalize.scale_num,
                scale_den: spec.normalize.scale_den,
                offset_num: spec.normalize.offset_num,
                offset_den: spec.normalize.offset_den,
            });
            if level_spec.chw_layout {
                ops.push(TransformOp::HwcToChw);
            }

            let (tensor, receipt) = if let Some(ledger) = accounting.as_deref_mut() {
                let idempotency_key = self.next_idempotency_key;
                let Some(next_key) = self.next_idempotency_key.checked_add(1) else {
                    rollback_pyramid_allocs(&mut accounting, &committed_allocs, owner);
                    return Err(PyramidAccelError::ArithmeticOverflow);
                };
                self.next_idempotency_key = next_key;
                match pipeline.execute_accounted(
                    true,
                    owner,
                    BufferClass::PyramidLevel,
                    lease,
                    &ops,
                    ledger,
                    idempotency_key,
                    &mut current_generation,
                    &mut is_cancelled,
                ) {
                    Ok((t, r, alloc_receipt)) => {
                        committed_allocs.push(alloc_receipt.allocation_id);
                        (t, r)
                    }
                    Err(err) => {
                        rollback_pyramid_allocs(&mut accounting, &committed_allocs, owner);
                        return Err(err.into());
                    }
                }
            } else {
                match pipeline.execute(
                    true,
                    owner,
                    lease,
                    &ops,
                    &mut current_generation,
                    &mut is_cancelled,
                ) {
                    Ok(pair) => pair,
                    Err(err) => {
                        rollback_pyramid_allocs(&mut accounting, &committed_allocs, owner);
                        return Err(err.into());
                    }
                }
            };

            let Ok(tensor_digest) = tensor_canonical_digest(&tensor) else {
                rollback_pyramid_allocs(&mut accounting, &committed_allocs, owner);
                return Err(PyramidAccelError::InvalidSpecification(
                    "canonical tensor digest",
                ));
            };
            let lvl_bytes = tensor.view().storage().len() as u64;
            let Some(next_storage_bytes) = total_storage_bytes.checked_add(lvl_bytes) else {
                rollback_pyramid_allocs(&mut accounting, &committed_allocs, owner);
                return Err(PyramidAccelError::ArithmeticOverflow);
            };
            total_storage_bytes = next_storage_bytes;
            let Some(next_work_units) = total_work_units.checked_add(receipt.work_units_charged)
            else {
                rollback_pyramid_allocs(&mut accounting, &committed_allocs, owner);
                return Err(PyramidAccelError::ArithmeticOverflow);
            };
            total_work_units = next_work_units;

            levels.push(PyramidLevel {
                spec: *level_spec,
                tensor,
                tensor_digest,
                lineage_receipt: receipt,
            });
        }

        // Re-check generation before sealing and publishing into cache.
        let post_gen = current_generation();
        if post_gen != observed_gen {
            rollback_pyramid_allocs(&mut accounting, &committed_allocs, owner);
            return Err(PyramidAccelError::StaleGeneration {
                leased: observed_gen,
                current: post_gen,
            });
        }

        let mut enc = CanonicalEncoder::new();
        enc.text(FRAME_PYRAMID_RECEIPT_DOMAIN);
        enc.digest(key.digest());
        enc.u64(lease.slot_id().0);
        enc.u64(levels.len() as u64);
        for lvl in &levels {
            enc.u32(lvl.spec.level_index);
            enc.u32(lvl.spec.width);
            enc.u32(lvl.spec.height);
            enc.bool(lvl.spec.chw_layout);
            enc.digest(lvl.tensor_digest);
            enc.digest(lvl.lineage_receipt.receipt_digest());
        }
        enc.u64(total_storage_bytes);
        enc.u64(total_work_units);
        enc.bool(false); // INV-010: may_claim_source_evidence == false
        let pyramid_digest = ContentDigest::sha256(&enc.finish());

        let pyramid = Arc::new(SharedFramePyramid {
            cache_key: key,
            source_slot_id: lease.slot_id(),
            levels,
            total_storage_bytes,
            total_derivation_work_units: total_work_units,
            pyramid_digest,
        });

        if let Err(err) = self.cache.insert(
            key,
            Arc::clone(&pyramid),
            total_storage_bytes,
            post_gen,
            pressure,
        ) {
            rollback_pyramid_allocs(&mut accounting, &committed_allocs, owner);
            return Err(err.into());
        }
        self.derivation_count = self.derivation_count.saturating_add(1);

        Ok(PyramidAcquisition {
            pyramid,
            cache_hit: false,
            work_units_executed: total_work_units,
            bytes_allocated: total_storage_bytes,
        })
    }

    /// Helper to verify reservation accounting specs for explicit scratch admission checks.
    #[must_use]
    pub const fn pyramid_reservation_spec(
        owner: BufferOwnerId,
        generation: Generation,
        bytes: u64,
        source_lineage_digest: ContentDigest,
        idempotency_key: u64,
    ) -> BufferReservationSpec {
        BufferReservationSpec {
            owner,
            class: BufferClass::PyramidLevel,
            generation,
            bytes,
            source_lineage_digest,
            shared_storage: None,
            idempotency_key,
        }
    }
}

fn rollback_pyramid_allocs(
    accounting: &mut Option<&mut BufferAccountingLedger>,
    allocs: &[crate::accounting::AllocationId],
    owner: BufferOwnerId,
) {
    if let Some(ledger) = accounting.as_deref_mut() {
        let gen_id = ledger.snapshot().leased_generation;
        for &alloc_id in allocs {
            let _ = ledger.release(true, alloc_id, owner, || gen_id);
        }
    }
}

// ============================================================================
// PART 2: CACHE-SHAPED TILING, PACKED LAYOUTS, AND SAFE SCALAR VS OPTIMIZED KERNELS
// ============================================================================

/// Registered hardware/profile fact driving deterministic cache-shaped tile planning (`DOC-054`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HardwareProfileFact {
    /// Stable profile identifier (e.g. `"cpu.x86_64.avx2.l1d-32k"` or `"cpu.apple_m3.l1d-64k"`).
    pub profile_id: String,
    /// Immutable hardware profile registry generation.
    pub profile_generation: Generation,
    /// Target architecture label (e.g. `"x86_64"`, `"aarch64"`).
    pub arch: String,
    /// L1 data cache size in bytes (must be `>= 4096`).
    pub l1d_bytes: usize,
    /// L2 cache size in bytes (must be `>= l1d_bytes`).
    pub l2_bytes: usize,
    /// Hardware cache line size in bytes (must be power of two in `32..=256`).
    pub cache_line_bytes: usize,
    /// Safe portable vector lane count (`1`, `4`, `8`, or `16`).
    pub simd_lanes: usize,
    /// Hard scratch ceiling admitted for tile packing on this profile.
    pub max_scratch_bytes: usize,
}

impl HardwareProfileFact {
    /// Validates hardware cache facts before tile planning.
    ///
    /// # Errors
    /// Returns [`PyramidAccelError::InvalidSpecification`] on invalid cache or lane metadata.
    pub fn validate(&self) -> Result<(), PyramidAccelError> {
        if self.profile_id.trim().is_empty()
            || self.arch.trim().is_empty()
            || self.profile_generation.get() == 0
            || self.l1d_bytes < 4_096
            || self.l2_bytes < self.l1d_bytes
            || !(32..=256).contains(&self.cache_line_bytes)
            || !self.cache_line_bytes.is_power_of_two()
            || !matches!(self.simd_lanes, 1 | 4 | 8 | 16)
            || self.max_scratch_bytes == 0
            || self.max_scratch_bytes > MAX_TILE_SCRATCH_BYTES
        {
            return Err(PyramidAccelError::InvalidSpecification(
                "invalid hardware profile fact",
            ));
        }
        Ok(())
    }

    /// Canonical SHA-256 commitment of this hardware profile fact.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.hardware_profile_fact.v1");
        enc.text(&self.profile_id);
        enc.u64(self.profile_generation.get());
        enc.text(&self.arch);
        enc.u64(self.l1d_bytes as u64);
        enc.u64(self.l2_bytes as u64);
        enc.u64(self.cache_line_bytes as u64);
        enc.u64(self.simd_lanes as u64);
        enc.u64(self.max_scratch_bytes as u64);
        ContentDigest::sha256(&enc.finish())
    }
}

/// Deterministic cache-shaped tile and packed-layout plan derived from [`HardwareProfileFact`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CacheTilePlan {
    /// Hardware profile fact digest bound into this plan.
    pub profile_digest: ContentDigest,
    /// Hardware profile generation.
    pub profile_generation: Generation,
    /// Matrix/tensor problem dimensions `(m, k, n)`.
    pub m: usize,
    /// Inner reduction dimension `k`.
    pub k: usize,
    /// Output columns `n`.
    pub n: usize,
    /// Element dtype.
    pub dtype: DType,
    /// Register micro-tile rows (`MR`).
    pub mr: usize,
    /// Register micro-tile columns (`NR`, aligned to `simd_lanes`).
    pub nr: usize,
    /// L2/L1 cache block rows (`MC`).
    pub mc: usize,
    /// L1 cache block reduction length (`KC`).
    pub kc: usize,
    /// L2 cache block columns (`NC`).
    pub nc: usize,
    /// Packed `B` panel stride in columns (`ceil(n / nr) * nr`).
    pub packed_b_cols: usize,
    /// Worst-case scratch bytes reserved for packed panel staging (verified `<= scratch_budget`).
    pub required_scratch_bytes: usize,
    /// Canonical domain-separated SHA-256 fingerprint of this execution plan.
    pub plan_digest: ContentDigest,
}

impl CacheTilePlan {
    /// Derives a deterministic cache-shaped tile and packed-layout plan from registered hardware
    /// facts while checking worst-case scratch memory BEFORE any kernel execution.
    ///
    /// # Errors
    /// Fails closed on invalid profile, zero dimensions, overflow, or scratch budget overrun.
    pub fn derive(
        profile: &HardwareProfileFact,
        m: usize,
        k: usize,
        n: usize,
        dtype: DType,
        scratch_budget_bytes: usize,
    ) -> Result<Self, PyramidAccelError> {
        profile.validate()?;
        if m == 0 || k == 0 || n == 0 {
            return Err(PyramidAccelError::InvalidSpecification(
                "matrix tile dimensions must be positive",
            ));
        }
        let elem_bytes = dtype.size_bytes();
        let mr: usize = 4;
        let nr: usize = profile.simd_lanes.max(4);

        // Fit one (KC x NR) B panel + one (MR x KC) A panel comfortably in half of L1D.
        let l1_budget_elems = (profile.l1d_bytes / 2) / elem_bytes.max(1);
        let raw_kc = (l1_budget_elems / (mr + nr)).clamp(16, 256);
        let kc = raw_kc.min(k).max(1);

        // Fit (MC x KC) A block + (KC x NC) B block inside half of L2.
        let l2_budget_elems = (profile.l2_bytes / 2) / elem_bytes.max(1);
        let target_mc = ((l2_budget_elems / 2) / kc.max(1))
            .clamp(mr, 128)
            .min(m.max(mr));
        let mc = ((target_mc / mr).max(1) * mr).min(m).max(1);

        let target_nc = ((l2_budget_elems / 2) / kc.max(1))
            .clamp(nr, 256)
            .min(n.max(nr));
        let nc = ((target_nc / nr).max(1) * nr).min(n).max(1);

        let panels = n.div_ceil(nr);
        let packed_b_cols = panels
            .checked_mul(nr)
            .ok_or(PyramidAccelError::ArithmeticOverflow)?;
        let packed_b_elems = k
            .checked_mul(packed_b_cols)
            .ok_or(PyramidAccelError::ArithmeticOverflow)?;
        let packed_b_bytes = packed_b_elems
            .checked_mul(elem_bytes)
            .ok_or(PyramidAccelError::ArithmeticOverflow)?;
        let accum_scratch = mr
            .checked_mul(nr)
            .and_then(|v| v.checked_mul(4))
            .ok_or(PyramidAccelError::ArithmeticOverflow)?;
        let required_scratch_bytes = packed_b_bytes
            .checked_add(accum_scratch)
            .ok_or(PyramidAccelError::ArithmeticOverflow)?;

        let effective_limit = scratch_budget_bytes.min(profile.max_scratch_bytes);
        if required_scratch_bytes > effective_limit {
            return Err(PyramidAccelError::BudgetExceeded {
                axis: "tile_scratch_bytes",
                required: required_scratch_bytes as u64,
                limit: effective_limit as u64,
            });
        }

        let profile_digest = profile.digest();
        let mut enc = CanonicalEncoder::new();
        enc.text(CACHE_TILE_PLAN_DOMAIN);
        enc.digest(profile_digest);
        enc.u64(profile.profile_generation.get());
        enc.u64(m as u64);
        enc.u64(k as u64);
        enc.u64(n as u64);
        enc.u8(dtype.type_tag());
        enc.u64(mr as u64);
        enc.u64(nr as u64);
        enc.u64(mc as u64);
        enc.u64(kc as u64);
        enc.u64(nc as u64);
        enc.u64(packed_b_cols as u64);
        enc.u64(required_scratch_bytes as u64);
        let plan_digest = ContentDigest::sha256(&enc.finish());

        Ok(Self {
            profile_digest,
            profile_generation: profile.profile_generation,
            m,
            k,
            n,
            dtype,
            mr,
            nr,
            mc,
            kc,
            nc,
            packed_b_cols,
            required_scratch_bytes,
            plan_digest,
        })
    }
}

/// Cache-friendly column-panel packed `F32` weight matrix (`[panels, K, NR]`).
///
/// Packing places contiguous `NR`-wide slices of `B[kk, col..col+NR]` sequentially in memory so
/// inner micro-tile loops stream sequentially with zero stride misses while preserving exact
/// increasing-`k` per-cell F32 reduction order and never multiplying synthetic padding into real
/// tail cells (avoiding `0.0 * NaN` / `0.0 * Inf` artifacts).
#[derive(Clone, Debug)]
pub struct PackedWeightMatrixF32 {
    k: usize,
    n: usize,
    nr: usize,
    panels: usize,
    packed: Vec<f32>,
    source_digest: ContentDigest,
}

impl PackedWeightMatrixF32 {
    /// Packs row-major `b` (`[k, n]`) into `[ceil(n / nr), k, nr]` panels under `plan`.
    ///
    /// # Errors
    /// Returns [`PyramidAccelError::InvalidSpecification`] on shape mismatch or overflow.
    pub fn pack(b: &[f32], plan: &CacheTilePlan) -> Result<Self, PyramidAccelError> {
        let expected = plan
            .k
            .checked_mul(plan.n)
            .ok_or(PyramidAccelError::ArithmeticOverflow)?;
        if b.len() != expected || plan.dtype != DType::F32 {
            return Err(PyramidAccelError::InvalidSpecification(
                "packed f32 weight shape or dtype mismatch",
            ));
        }
        let panels = plan.n.div_ceil(plan.nr);
        let total_len = panels
            .checked_mul(plan.k)
            .and_then(|v| v.checked_mul(plan.nr))
            .ok_or(PyramidAccelError::ArithmeticOverflow)?;
        let mut packed = vec![0.0_f32; total_len];
        for panel in 0..panels {
            let col_start = panel * plan.nr;
            let valid_cols = (plan.n - col_start).min(plan.nr);
            let panel_base = panel * plan.k * plan.nr;
            for kk in 0..plan.k {
                let src_start = kk * plan.n + col_start;
                let dst_start = panel_base + kk * plan.nr;
                packed[dst_start..dst_start + valid_cols]
                    .copy_from_slice(&b[src_start..src_start + valid_cols]);
            }
        }
        let source_digest = hash_f32_slice(&[plan.k, plan.n], b);
        Ok(Self {
            k: plan.k,
            n: plan.n,
            nr: plan.nr,
            panels,
            packed,
            source_digest,
        })
    }

    /// Canonical SHA-256 digest of the source unpacked weight matrix.
    #[must_use]
    pub const fn source_digest(&self) -> ContentDigest {
        self.source_digest
    }

    /// Byte size of the packed panel buffer.
    #[must_use]
    pub fn packed_bytes(&self) -> usize {
        self.packed.len() * 4
    }
}

/// Cache-friendly column-panel packed `I8` quantized weight matrix (`[panels, K, NR]`).
#[derive(Clone, Debug)]
pub struct PackedWeightMatrixI8 {
    k: usize,
    n: usize,
    nr: usize,
    panels: usize,
    packed: Vec<i8>,
    source_digest: ContentDigest,
}

impl PackedWeightMatrixI8 {
    /// Packs row-major quantized `b_q` (`[k, n]`) into `[ceil(n / nr), k, nr]` panels under `plan`.
    ///
    /// # Errors
    /// Returns [`PyramidAccelError::InvalidSpecification`] on shape mismatch or overflow.
    pub fn pack(b_q: &[i8], plan: &CacheTilePlan) -> Result<Self, PyramidAccelError> {
        let expected = plan
            .k
            .checked_mul(plan.n)
            .ok_or(PyramidAccelError::ArithmeticOverflow)?;
        if b_q.len() != expected || plan.dtype != DType::I8 {
            return Err(PyramidAccelError::InvalidSpecification(
                "packed i8 weight shape or dtype mismatch",
            ));
        }
        let panels = plan.n.div_ceil(plan.nr);
        let total_len = panels
            .checked_mul(plan.k)
            .and_then(|v| v.checked_mul(plan.nr))
            .ok_or(PyramidAccelError::ArithmeticOverflow)?;
        let mut packed = vec![0_i8; total_len];
        for panel in 0..panels {
            let col_start = panel * plan.nr;
            let valid_cols = (plan.n - col_start).min(plan.nr);
            let panel_base = panel * plan.k * plan.nr;
            for kk in 0..plan.k {
                let src_start = kk * plan.n + col_start;
                let dst_start = panel_base + kk * plan.nr;
                packed[dst_start..dst_start + valid_cols]
                    .copy_from_slice(&b_q[src_start..src_start + valid_cols]);
            }
        }
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.packed_i8_weights.v1");
        enc.u64(plan.k as u64);
        enc.u64(plan.n as u64);
        for &v in b_q {
            enc.u8(v.cast_unsigned());
        }
        let source_digest = ContentDigest::sha256(&enc.finish());
        Ok(Self {
            k: plan.k,
            n: plan.n,
            nr: plan.nr,
            panels,
            packed,
            source_digest,
        })
    }

    /// Canonical SHA-256 digest of the source quantized weight matrix.
    #[must_use]
    pub const fn source_digest(&self) -> ContentDigest {
        self.source_digest
    }
}

/// Canonical pure-Rust scalar reference `F32` matrix multiplication (`[m, k] x [k, n] -> [m, n]`).
///
/// Exact increasing-`k` reduction order (`sum += a[i*k + kk] * b[kk*n + j]`), zero FMA
/// reassociation, cooperative cancellation at every row boundary.
///
/// # Errors
/// Fails closed on dimension mismatch, overflow, or cooperative cancellation.
pub fn scalar_matmul_f32(
    a: &[f32],
    b: &[f32],
    m: usize,
    k: usize,
    n: usize,
    mut is_cancelled: impl FnMut() -> bool,
) -> Result<Vec<f32>, PyramidAccelError> {
    let a_len = m
        .checked_mul(k)
        .ok_or(PyramidAccelError::ArithmeticOverflow)?;
    let b_len = k
        .checked_mul(n)
        .ok_or(PyramidAccelError::ArithmeticOverflow)?;
    let out_len = m
        .checked_mul(n)
        .ok_or(PyramidAccelError::ArithmeticOverflow)?;
    if a.len() != a_len || b.len() != b_len || m == 0 || k == 0 || n == 0 {
        return Err(PyramidAccelError::InvalidSpecification(
            "scalar_matmul_f32 shape mismatch",
        ));
    }
    let mut out = vec![0.0_f32; out_len];
    for i in 0..m {
        if is_cancelled() {
            return Err(PyramidAccelError::Cancelled);
        }
        let a_row = &a[i * k..(i + 1) * k];
        let out_row = &mut out[i * n..(i + 1) * n];
        for (j, cell) in out_row.iter_mut().enumerate() {
            let mut sum = 0.0_f32;
            for (kk, &av) in a_row.iter().enumerate() {
                sum += av * b[kk * n + j];
            }
            *cell = sum;
        }
    }
    Ok(out)
}

/// Safe pure-Rust cache-shaped tiled + packed `F32` matrix multiplication kernel (`DOC-054`).
///
/// Blocks `M` by `plan.mc`, `N` by `plan.nc`, and `K` by `plan.kc`, reading sequential `NR`-wide
/// slices from [`PackedWeightMatrixF32`] while preserving exact increasing-`k` per-cell reduction
/// order (bit-identical to [`scalar_matmul_f32`], even on uneven tail shapes and NaN/Inf inputs!).
///
/// # Errors
/// Fails closed on plan/matrix mismatch, overflow, or cooperative cancellation.
pub fn tiled_packed_matmul_f32(
    a: &[f32],
    packed_b: &PackedWeightMatrixF32,
    plan: &CacheTilePlan,
    mut is_cancelled: impl FnMut() -> bool,
) -> Result<Vec<f32>, PyramidAccelError> {
    let a_len = plan
        .m
        .checked_mul(plan.k)
        .ok_or(PyramidAccelError::ArithmeticOverflow)?;
    let out_len = plan
        .m
        .checked_mul(plan.n)
        .ok_or(PyramidAccelError::ArithmeticOverflow)?;
    if a.len() != a_len
        || packed_b.k != plan.k
        || packed_b.n != plan.n
        || packed_b.nr != plan.nr
        || plan.dtype != DType::F32
    {
        return Err(PyramidAccelError::InvalidSpecification(
            "tiled_packed_matmul_f32 plan/operand mismatch",
        ));
    }
    let mut out = vec![0.0_f32; out_len];
    let mr = plan.mr;
    let nr = plan.nr;

    for row_blk in (0..plan.m).step_by(plan.mc) {
        let row_blk_end = (row_blk + plan.mc).min(plan.m);
        for col_blk in (0..plan.n).step_by(plan.nc) {
            if is_cancelled() {
                return Err(PyramidAccelError::Cancelled);
            }
            let col_blk_end = (col_blk + plan.nc).min(plan.n);
            for k_blk in (0..plan.k).step_by(plan.kc) {
                let k_blk_end = (k_blk + plan.kc).min(plan.k);
                let first_k_blk = k_blk == 0;
                for row in (row_blk..row_blk_end).step_by(mr) {
                    let rows = (row_blk_end - row).min(mr);
                    for col in (col_blk..col_blk_end).step_by(nr) {
                        let cols = (col_blk_end - col).min(nr);
                        let panel = col / nr;
                        debug_assert!(panel < packed_b.panels);
                        let panel_base = panel * plan.k * nr;

                        // Keep stack accumulators strictly in registers; load partial tile on k_blk > 0.
                        let mut acc = vec![0.0_f32; rows * cols];
                        if !first_k_blk {
                            for ri in 0..rows {
                                let dst_off = (row + ri) * plan.n + col;
                                acc[ri * cols..(ri + 1) * cols]
                                    .copy_from_slice(&out[dst_off..dst_off + cols]);
                            }
                        }

                        if cols == nr && rows == mr {
                            // Full micro-tile: compiler auto-vectorizes the fixed-width NR inner loop.
                            for kk in k_blk..k_blk_end {
                                let rhs = &packed_b.packed[panel_base + kk * nr..][..nr];
                                for ri in 0..mr {
                                    let lhs = a[(row + ri) * plan.k + kk];
                                    let acc_row = &mut acc[ri * nr..(ri + 1) * nr];
                                    for ci in 0..nr {
                                        acc_row[ci] += lhs * rhs[ci];
                                    }
                                }
                            }
                        } else {
                            // Uneven tail: multiply ONLY real cells so padding never perturbs NaN/Inf.
                            for kk in k_blk..k_blk_end {
                                let rhs = &packed_b.packed[panel_base + kk * nr..][..cols];
                                for ri in 0..rows {
                                    let lhs = a[(row + ri) * plan.k + kk];
                                    let acc_row = &mut acc[ri * cols..(ri + 1) * cols];
                                    for ci in 0..cols {
                                        acc_row[ci] += lhs * rhs[ci];
                                    }
                                }
                            }
                        }

                        for ri in 0..rows {
                            let dst_off = (row + ri) * plan.n + col;
                            out[dst_off..dst_off + cols]
                                .copy_from_slice(&acc[ri * cols..(ri + 1) * cols]);
                        }
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Canonical pure-Rust scalar reference affine INT8 quantized matmul (`i64` accumulation, `f32` dequant).
///
/// # Errors
/// Fails closed on shape mismatch, non-finite/non-positive scale, overflow, or cancellation.
#[allow(clippy::too_many_arguments)]
pub fn scalar_quantized_matmul_i8(
    a_q: &[i8],
    a_scale: f32,
    a_zero_point: i32,
    b_q: &[i8],
    b_scale: f32,
    b_zero_point: i32,
    m: usize,
    k: usize,
    n: usize,
    mut is_cancelled: impl FnMut() -> bool,
) -> Result<Vec<f32>, PyramidAccelError> {
    if !a_scale.is_finite() || a_scale <= 0.0 || !b_scale.is_finite() || b_scale <= 0.0 {
        return Err(PyramidAccelError::InvalidSpecification(
            "quantization scales must be finite and positive",
        ));
    }
    let a_len = m
        .checked_mul(k)
        .ok_or(PyramidAccelError::ArithmeticOverflow)?;
    let b_len = k
        .checked_mul(n)
        .ok_or(PyramidAccelError::ArithmeticOverflow)?;
    let out_len = m
        .checked_mul(n)
        .ok_or(PyramidAccelError::ArithmeticOverflow)?;
    if a_q.len() != a_len || b_q.len() != b_len || m == 0 || k == 0 || n == 0 {
        return Err(PyramidAccelError::InvalidSpecification(
            "scalar_quantized_matmul_i8 shape mismatch",
        ));
    }
    let combined_scale = f64::from(a_scale) * f64::from(b_scale);
    let mut out = vec![0.0_f32; out_len];
    for i in 0..m {
        if is_cancelled() {
            return Err(PyramidAccelError::Cancelled);
        }
        for j in 0..n {
            let mut acc: i64 = 0;
            for kk in 0..k {
                let av = i64::from(a_q[i * k + kk]) - i64::from(a_zero_point);
                let bv = i64::from(b_q[kk * n + j]) - i64::from(b_zero_point);
                acc = acc
                    .checked_add(
                        av.checked_mul(bv)
                            .ok_or(PyramidAccelError::ArithmeticOverflow)?,
                    )
                    .ok_or(PyramidAccelError::ArithmeticOverflow)?;
            }
            #[allow(clippy::cast_precision_loss)]
            let val = (acc as f64 * combined_scale) as f32;
            out[i * n + j] = val;
        }
    }
    Ok(out)
}

/// Safe pure-Rust cache-shaped tiled + packed INT8 quantized matmul kernel.
///
/// Exact integer `i64` accumulation guarantees bit-identical results to
/// [`scalar_quantized_matmul_i8`] across all shapes, edge tails, and zero points.
///
/// # Errors
/// Fails closed on plan/matrix mismatch, non-finite scale, overflow, or cancellation.
#[allow(clippy::too_many_arguments)]
pub fn tiled_packed_quantized_matmul_i8(
    a_q: &[i8],
    a_scale: f32,
    a_zero_point: i32,
    packed_b: &PackedWeightMatrixI8,
    b_scale: f32,
    b_zero_point: i32,
    plan: &CacheTilePlan,
    mut is_cancelled: impl FnMut() -> bool,
) -> Result<Vec<f32>, PyramidAccelError> {
    if !a_scale.is_finite() || a_scale <= 0.0 || !b_scale.is_finite() || b_scale <= 0.0 {
        return Err(PyramidAccelError::InvalidSpecification(
            "quantization scales must be finite and positive",
        ));
    }
    let a_len = plan
        .m
        .checked_mul(plan.k)
        .ok_or(PyramidAccelError::ArithmeticOverflow)?;
    let out_len = plan
        .m
        .checked_mul(plan.n)
        .ok_or(PyramidAccelError::ArithmeticOverflow)?;
    if a_q.len() != a_len
        || packed_b.k != plan.k
        || packed_b.n != plan.n
        || packed_b.nr != plan.nr
        || plan.dtype != DType::I8
    {
        return Err(PyramidAccelError::InvalidSpecification(
            "tiled_packed_quantized_matmul_i8 plan mismatch",
        ));
    }
    let mut acc_i64 = vec![0_i64; out_len];
    let mr = plan.mr;
    let nr = plan.nr;

    for row_blk in (0..plan.m).step_by(plan.mc) {
        let row_blk_end = (row_blk + plan.mc).min(plan.m);
        for col_blk in (0..plan.n).step_by(plan.nc) {
            if is_cancelled() {
                return Err(PyramidAccelError::Cancelled);
            }
            let col_blk_end = (col_blk + plan.nc).min(plan.n);
            for k_blk in (0..plan.k).step_by(plan.kc) {
                let k_blk_end = (k_blk + plan.kc).min(plan.k);
                for row in (row_blk..row_blk_end).step_by(mr) {
                    let rows = (row_blk_end - row).min(mr);
                    for col in (col_blk..col_blk_end).step_by(nr) {
                        let cols = (col_blk_end - col).min(nr);
                        let panel = col / nr;
                        debug_assert!(panel < packed_b.panels);
                        let panel_base = panel * plan.k * nr;
                        for kk in k_blk..k_blk_end {
                            let rhs = &packed_b.packed[panel_base + kk * nr..][..cols];
                            for ri in 0..rows {
                                let av = i64::from(a_q[(row + ri) * plan.k + kk])
                                    - i64::from(a_zero_point);
                                let dst_row = (row + ri) * plan.n + col;
                                for ci in 0..cols {
                                    let bv = i64::from(rhs[ci]) - i64::from(b_zero_point);
                                    let prod = av
                                        .checked_mul(bv)
                                        .ok_or(PyramidAccelError::ArithmeticOverflow)?;
                                    acc_i64[dst_row + ci] = acc_i64[dst_row + ci]
                                        .checked_add(prod)
                                        .ok_or(PyramidAccelError::ArithmeticOverflow)?;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let combined_scale = f64::from(a_scale) * f64::from(b_scale);
    let mut out = Vec::with_capacity(out_len);
    for acc in acc_i64 {
        #[allow(clippy::cast_precision_loss)]
        out.push((acc as f64 * combined_scale) as f32);
    }
    Ok(out)
}

/// Scalar reference edge-clamped bilinear RGB resize + normalize (`[src_h, src_w, 3] U8 -> [dst_h, dst_w, 3] F32`).
///
/// Handles arbitrary shapes including `1x1`, odd dimensions, and border pixels cleanly.
///
/// # Errors
/// Fails closed on invalid dimensions or payload length mismatch.
#[allow(clippy::too_many_arguments)]
pub fn scalar_bilinear_resize_normalize_rgb(
    rgb: &[u8],
    src_w: usize,
    src_h: usize,
    dst_w: usize,
    dst_h: usize,
    norm: PyramidNormalizeSpec,
) -> Result<Vec<f32>, PyramidAccelError> {
    if src_w == 0
        || src_h == 0
        || dst_w == 0
        || dst_h == 0
        || norm.scale_den == 0
        || norm.offset_den == 0
    {
        return Err(PyramidAccelError::InvalidSpecification(
            "invalid bilinear resize geometry or normalization",
        ));
    }
    let expected = src_w
        .checked_mul(src_h)
        .and_then(|v| v.checked_mul(3))
        .ok_or(PyramidAccelError::ArithmeticOverflow)?;
    if rgb.len() != expected {
        return Err(PyramidAccelError::InvalidSpecification(
            "rgb buffer length mismatch",
        ));
    }
    let out_len = dst_w
        .checked_mul(dst_h)
        .and_then(|v| v.checked_mul(3))
        .ok_or(PyramidAccelError::ArithmeticOverflow)?;
    let scale = f64::from(norm.scale_num) / f64::from(norm.scale_den);
    let offset = f64::from(norm.offset_num) / f64::from(norm.offset_den);
    let mut out = vec![0.0_f32; out_len];

    for dy in 0..dst_h {
        let (y0, y1, wy) = bilinear_axis_weights(dy, src_h, dst_h);
        for dx in 0..dst_w {
            let (x0, x1, wx) = bilinear_axis_weights(dx, src_w, dst_w);
            let p00 = (y0 * src_w + x0) * 3;
            let p01 = (y0 * src_w + x1) * 3;
            let p10 = (y1 * src_w + x0) * 3;
            let p11 = (y1 * src_w + x1) * 3;
            let dst = (dy * dst_w + dx) * 3;
            for c in 0..3 {
                let top = f64::from(rgb[p00 + c]) * (1.0 - wx) + f64::from(rgb[p01 + c]) * wx;
                let bot = f64::from(rgb[p10 + c]) * (1.0 - wx) + f64::from(rgb[p11 + c]) * wx;
                let interp = top * (1.0 - wy) + bot * wy;
                out[dst + c] = (interp * scale + offset) as f32;
            }
        }
    }
    Ok(out)
}

/// Cache-tiled, precomputed-axis safe pure-Rust bilinear RGB resize + normalize kernel.
///
/// Precomputes horizontal/vertical bilinear taps once and tiles over `(tile_h, tile_w)` cache
/// blocks, matching [`scalar_bilinear_resize_normalize_rgb`] bit-for-bit across all edge pixels
/// and arbitrary odd shapes.
///
/// # Errors
/// Fails closed on invalid dimensions, zero tile size, or payload length mismatch.
#[allow(clippy::too_many_arguments)]
pub fn tiled_bilinear_resize_normalize_rgb(
    rgb: &[u8],
    src_w: usize,
    src_h: usize,
    dst_w: usize,
    dst_h: usize,
    norm: PyramidNormalizeSpec,
    tile_w: usize,
    tile_h: usize,
) -> Result<Vec<f32>, PyramidAccelError> {
    if tile_w == 0 || tile_h == 0 {
        return Err(PyramidAccelError::InvalidSpecification(
            "resize tile dimensions must be positive",
        ));
    }
    if src_w == 0
        || src_h == 0
        || dst_w == 0
        || dst_h == 0
        || norm.scale_den == 0
        || norm.offset_den == 0
    {
        return Err(PyramidAccelError::InvalidSpecification(
            "invalid tiled bilinear resize geometry or normalization",
        ));
    }
    let expected = src_w
        .checked_mul(src_h)
        .and_then(|v| v.checked_mul(3))
        .ok_or(PyramidAccelError::ArithmeticOverflow)?;
    if rgb.len() != expected {
        return Err(PyramidAccelError::InvalidSpecification(
            "rgb buffer length mismatch",
        ));
    }
    let out_len = dst_w
        .checked_mul(dst_h)
        .and_then(|v| v.checked_mul(3))
        .ok_or(PyramidAccelError::ArithmeticOverflow)?;
    let scale = f64::from(norm.scale_num) / f64::from(norm.scale_den);
    let offset = f64::from(norm.offset_num) / f64::from(norm.offset_den);

    let x_taps: Vec<(usize, usize, f64)> = (0..dst_w)
        .map(|dx| bilinear_axis_weights(dx, src_w, dst_w))
        .collect();
    let y_taps: Vec<(usize, usize, f64)> = (0..dst_h)
        .map(|dy| bilinear_axis_weights(dy, src_h, dst_h))
        .collect();

    let mut out = vec![0.0_f32; out_len];
    for ty in (0..dst_h).step_by(tile_h) {
        let ty_end = (ty + tile_h).min(dst_h);
        for tx in (0..dst_w).step_by(tile_w) {
            let tx_end = (tx + tile_w).min(dst_w);
            for (dy, &(y0, y1, wy)) in y_taps.iter().enumerate().take(ty_end).skip(ty) {
                let row0 = y0 * src_w;
                let row1 = y1 * src_w;
                for (dx, &(x0, x1, wx)) in x_taps.iter().enumerate().take(tx_end).skip(tx) {
                    let p00 = (row0 + x0) * 3;
                    let p01 = (row0 + x1) * 3;
                    let p10 = (row1 + x0) * 3;
                    let p11 = (row1 + x1) * 3;
                    let dst = (dy * dst_w + dx) * 3;
                    let inv_wx = 1.0 - wx;
                    let inv_wy = 1.0 - wy;
                    for c in 0..3 {
                        let top = f64::from(rgb[p00 + c]) * inv_wx + f64::from(rgb[p01 + c]) * wx;
                        let bot = f64::from(rgb[p10 + c]) * inv_wx + f64::from(rgb[p11 + c]) * wx;
                        let interp = top * inv_wy + bot * wy;
                        out[dst + c] = (interp * scale + offset) as f32;
                    }
                }
            }
        }
    }
    Ok(out)
}

#[allow(clippy::cast_precision_loss)]
fn bilinear_axis_weights(dst_idx: usize, src_len: usize, dst_len: usize) -> (usize, usize, f64) {
    if src_len == 1 || dst_len == 1 {
        return (0, 0, 0.0);
    }
    let pos = (dst_idx as f64) * ((src_len - 1) as f64) / ((dst_len - 1) as f64);
    let lo = (pos.floor() as usize).min(src_len - 1);
    let hi = (lo + 1).min(src_len - 1);
    let frac = (pos - (lo as f64)).clamp(0.0, 1.0);
    (lo, hi, frac)
}

// ============================================================================
// PART 3: DIFFERENTIAL ORACLE GATE & INACTIVE NEGATIVE EVIDENCE
// ============================================================================

/// Registered floating-point numeric tolerance policy comparing an optimized/accelerator
/// candidate against pure-Rust CPU scalar truth (`DOC-054`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FloatNumericTolerance {
    /// Maximum allowed absolute difference `|cand - ref|`.
    pub max_abs_diff: f64,
    /// Maximum allowed relative difference `|cand - ref| / max(|ref|, 1e-12)`.
    pub max_rel_diff: f64,
    /// Require identical semantic decision digest (e.g., argmax / threshold class vector).
    pub require_same_decision_digest: bool,
    /// Allow matching NaN positions (`true` only for explicit edge-case conformance fixtures).
    pub allow_matching_non_finite: bool,
}

impl FloatNumericTolerance {
    /// Bit-exact tolerance requiring `0.0` abs/rel delta and identical decision digest.
    #[must_use]
    pub const fn bit_exact() -> Self {
        Self {
            max_abs_diff: 0.0,
            max_rel_diff: 0.0,
            require_same_decision_digest: true,
            allow_matching_non_finite: true,
        }
    }

    /// Validates that bounds are finite and non-negative.
    ///
    /// # Errors
    /// Returns [`PyramidAccelError::InvalidSpecification`] on negative or non-finite bounds.
    pub fn validate(&self) -> Result<(), PyramidAccelError> {
        if !self.max_abs_diff.is_finite()
            || self.max_abs_diff < 0.0
            || !self.max_rel_diff.is_finite()
            || self.max_rel_diff < 0.0
        {
            return Err(PyramidAccelError::InvalidSpecification(
                "invalid float numeric tolerance",
            ));
        }
        Ok(())
    }

    /// Canonical SHA-256 commitment of this numeric tolerance policy.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.float_numeric_tolerance.v1");
        enc.u64(self.max_abs_diff.to_bits());
        enc.u64(self.max_rel_diff.to_bits());
        enc.bool(self.require_same_decision_digest);
        enc.bool(self.allow_matching_non_finite);
        ContentDigest::sha256(&enc.finish())
    }
}

/// Deterministic decision-digest projector (row-wise argmax class index over `[rows, cols]`).
#[must_use]
pub fn compute_decision_digest(shape: &[usize], values: &[f32]) -> ContentDigest {
    let cols = shape.last().copied().unwrap_or(1).max(1);
    let mut enc = CanonicalEncoder::new();
    enc.text("fss.model_decision_digest.v1");
    enc.u64(shape.len() as u64);
    for &d in shape {
        enc.u64(d as u64);
    }
    for row in values.chunks(cols) {
        let mut best_idx = 0usize;
        let mut best_val = f32::NEG_INFINITY;
        let mut any_nan = false;
        for (idx, &v) in row.iter().enumerate() {
            if v.is_nan() {
                any_nan = true;
                break;
            }
            if v > best_val {
                best_val = v;
                best_idx = idx;
            }
        }
        enc.bool(any_nan);
        enc.u64(if any_nan { u64::MAX } else { best_idx as u64 });
    }
    ContentDigest::sha256(&enc.finish())
}

/// Canonical SHA-256 digest over an `F32` tensor's shape and exact IEEE-754 bit representation.
#[must_use]
pub fn hash_f32_slice(shape: &[usize], values: &[f32]) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text("fss.f32_tensor_bits.v1");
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

/// Outcome of comparing an optimized or accelerator candidate against pure-Rust scalar truth.
#[derive(Clone, Debug, PartialEq)]
pub struct DifferentialComparisonOutcome {
    /// Whether candidate passed all shape, finiteness, tolerance, and decision-digest gates.
    pub admitted: bool,
    /// Stable classification label (`"agree"`, `"shape_mismatch"`, `"non_finite"`, `"numeric_drift"`, `"decision_drift"`).
    pub divergence_class: &'static str,
    /// Observed maximum absolute error.
    pub max_abs_diff: f64,
    /// Observed maximum relative error.
    pub max_rel_diff: f64,
    /// First failing index, if any.
    pub first_diverging_index: Option<usize>,
    /// Scalar oracle output digest.
    pub oracle_output_digest: ContentDigest,
    /// Candidate output digest.
    pub candidate_output_digest: ContentDigest,
    /// Scalar oracle decision digest.
    pub oracle_decision_digest: ContentDigest,
    /// Candidate decision digest.
    pub candidate_decision_digest: ContentDigest,
    /// Whether semantic decision digests match identically.
    pub same_decision_digest: bool,
}

/// Evaluates an optimized/accelerator candidate output against the pure-Rust scalar oracle under
/// `tolerance`.
///
/// # Errors
/// Returns [`PyramidAccelError::InvalidSpecification`] if `tolerance` itself is invalid.
pub fn evaluate_differential_candidate(
    oracle_shape: &[usize],
    oracle_values: &[f32],
    candidate_shape: &[usize],
    candidate_values: &[f32],
    tolerance: FloatNumericTolerance,
) -> Result<DifferentialComparisonOutcome, PyramidAccelError> {
    tolerance.validate()?;
    let oracle_output_digest = hash_f32_slice(oracle_shape, oracle_values);
    let candidate_output_digest = hash_f32_slice(candidate_shape, candidate_values);
    let oracle_decision_digest = compute_decision_digest(oracle_shape, oracle_values);
    let candidate_decision_digest = compute_decision_digest(candidate_shape, candidate_values);
    let same_decision_digest = oracle_decision_digest == candidate_decision_digest;

    if oracle_shape != candidate_shape || oracle_values.len() != candidate_values.len() {
        return Ok(DifferentialComparisonOutcome {
            admitted: false,
            divergence_class: "shape_mismatch",
            max_abs_diff: f64::INFINITY,
            max_rel_diff: f64::INFINITY,
            first_diverging_index: Some(0),
            oracle_output_digest,
            candidate_output_digest,
            oracle_decision_digest,
            candidate_decision_digest,
            same_decision_digest,
        });
    }

    let mut max_abs = 0.0_f64;
    let mut max_rel = 0.0_f64;
    let mut first_bad: Option<usize> = None;
    let mut saw_non_finite_mismatch = false;

    for (idx, (&ov, &cv)) in oracle_values
        .iter()
        .zip(candidate_values.iter())
        .enumerate()
    {
        let o_fin = ov.is_finite();
        let c_fin = cv.is_finite();
        if !o_fin || !c_fin {
            let matching_non_finite = tolerance.allow_matching_non_finite
                && ((ov.is_nan() && cv.is_nan())
                    || (ov.is_infinite() && cv.is_infinite() && ov.signum() == cv.signum()));
            if !matching_non_finite {
                saw_non_finite_mismatch = true;
                if first_bad.is_none() {
                    first_bad = Some(idx);
                }
                max_abs = f64::INFINITY;
                max_rel = f64::INFINITY;
            }
            continue;
        }
        let abs_diff = (f64::from(ov) - f64::from(cv)).abs();
        let denom = f64::from(ov).abs().max(1e-12);
        let rel_diff = abs_diff / denom;
        if abs_diff > max_abs {
            max_abs = abs_diff;
        }
        if rel_diff > max_rel {
            max_rel = rel_diff;
        }
        if (abs_diff > tolerance.max_abs_diff || rel_diff > tolerance.max_rel_diff)
            && first_bad.is_none()
        {
            first_bad = Some(idx);
        }
    }

    let (admitted, divergence_class) = if saw_non_finite_mismatch {
        (false, "non_finite")
    } else if first_bad.is_some() {
        (false, "numeric_drift")
    } else if tolerance.require_same_decision_digest && !same_decision_digest {
        (false, "decision_drift")
    } else {
        (true, "agree")
    };

    Ok(DifferentialComparisonOutcome {
        admitted,
        divergence_class,
        max_abs_diff: max_abs,
        max_rel_diff: max_rel,
        first_diverging_index: first_bad,
        oracle_output_digest,
        candidate_output_digest,
        oracle_decision_digest,
        candidate_decision_digest,
        same_decision_digest,
    })
}

/// Immutable negative-evidence record retaining a failed/divergent optimization or accelerator
/// candidate so it remains explicitly inactive and auditable (`DOC-054`).
#[derive(Clone, Debug, PartialEq)]
pub struct InactiveCandidateNegativeEvidence {
    /// Failed candidate identifier (kernel or accelerator host ID).
    pub candidate_id: String,
    /// Backend kind that failed.
    pub backend_kind: AcceleratorHostKind,
    /// Stable failure/divergence classification.
    pub reason: String,
    /// First diverging element index, if applicable.
    pub first_diverging_index: Option<usize>,
    /// Observed max absolute error (`0.0` when failure was fault/authority rather than numeric).
    pub max_abs_diff: f64,
    /// Pinned execution plan digest.
    pub execution_plan_digest: ContentDigest,
    /// Scalar oracle output digest (if evaluated).
    pub oracle_output_digest: Option<ContentDigest>,
    /// Candidate output digest (if produced).
    pub candidate_output_digest: Option<ContentDigest>,
    /// Guaranteed `false`: failed candidates NEVER become active.
    pub active: bool,
    /// Guaranteed `false`: failed candidates NEVER promote into production dispatch.
    pub promoted: bool,
    /// Canonical domain-separated SHA-256 digest of this negative-evidence artifact.
    pub evidence_digest: ContentDigest,
}

impl InactiveCandidateNegativeEvidence {
    /// Constructs a sealed inactive negative-evidence record.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn seal(
        candidate_id: String,
        backend_kind: AcceleratorHostKind,
        reason: String,
        first_diverging_index: Option<usize>,
        max_abs_diff: f64,
        execution_plan_digest: ContentDigest,
        oracle_output_digest: Option<ContentDigest>,
        candidate_output_digest: Option<ContentDigest>,
    ) -> Self {
        let mut enc = CanonicalEncoder::new();
        enc.text(INACTIVE_CANDIDATE_EVIDENCE_DOMAIN);
        enc.text(&candidate_id);
        enc.u8(backend_kind.tag());
        enc.text(&reason);
        match first_diverging_index {
            Some(idx) => {
                enc.bool(true);
                enc.u64(idx as u64);
            }
            None => enc.bool(false),
        }
        enc.u64(max_abs_diff.to_bits());
        enc.digest(execution_plan_digest);
        match oracle_output_digest {
            Some(d) => {
                enc.bool(true);
                enc.digest(d);
            }
            None => enc.bool(false),
        }
        match candidate_output_digest {
            Some(d) => {
                enc.bool(true);
                enc.digest(d);
            }
            None => enc.bool(false),
        }
        enc.bool(false);
        enc.bool(false);
        let evidence_digest = ContentDigest::sha256(&enc.finish());
        Self {
            candidate_id,
            backend_kind,
            reason,
            first_diverging_index,
            max_abs_diff,
            execution_plan_digest,
            oracle_output_digest,
            candidate_output_digest,
            active: false,
            promoted: false,
            evidence_digest,
        }
    }
}

// ============================================================================
// PART 4: ISOLATED OPTIONAL APPLE/NVIDIA ACCELERATOR HOST MEDIATION & RECEIPT
// ============================================================================

/// Execution backend kind distinguishing pure-Rust CPU truth from optional isolated accelerator hosts.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum AcceleratorHostKind {
    /// Pure-Rust CPU scalar reference oracle (canonical correctness authority).
    CpuScalarReference,
    /// Pure-Rust safe cache-tiled / packed / portable-SIMD CPU kernel.
    CpuTiledPackedSimd,
    /// Isolated optional Apple Metal accelerator host (ATP immutable objects only).
    AppleMetalIsolated,
    /// Isolated optional NVIDIA CUDA accelerator host (ATP immutable objects only).
    NvidiaCudaIsolated,
}

impl AcceleratorHostKind {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CpuScalarReference => "cpu-scalar-reference",
            Self::CpuTiledPackedSimd => "cpu-tiled-packed-simd",
            Self::AppleMetalIsolated => "apple-metal-isolated",
            Self::NvidiaCudaIsolated => "nvidia-cuda-isolated",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::CpuScalarReference => 1,
            Self::CpuTiledPackedSimd => 2,
            Self::AppleMetalIsolated => 3,
            Self::NvidiaCudaIsolated => 4,
        }
    }
}

/// Thermal pressure regime affecting optional accelerator admission (`FSS-150` / `DOC-054`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ThermalPressureState {
    /// Nominal operating temperature; optional accelerator permitted.
    Nominal,
    /// Elevated temperature; optional accelerator downgraded to CPU scalar to preserve hard floors.
    Elevated,
    /// Critical thermal ceiling; accelerator strictly bypassed and shed.
    Critical,
}

impl ThermalPressureState {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "nominal",
            Self::Elevated => "elevated",
            Self::Critical => "critical",
        }
    }
}

/// Non-negotiable isolation contract for every optional Apple/NVIDIA accelerator host (`DOC-054`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AcceleratorHostIsolationContract {
    /// MUST be `false`: host receives zero secrets or credentials.
    pub has_secrets: bool,
    /// MUST be `false`: host receives zero vendor cloud/device accounts.
    pub has_vendor_accounts: bool,
    /// MUST be `false`: host cannot mutate canonical storage or ledgers.
    pub can_mutate_canonical_storage: bool,
    /// MUST be `false`: host holds zero effect authority.
    pub grants_effect_authority: bool,
    /// MUST be `false`: runtime "latest" model downloads are prohibited.
    pub allows_runtime_weight_download: bool,
    /// MUST be `false`: foreign ML/model runtimes are absent from production closure.
    pub foreign_runtime_in_production_closure: bool,
    /// MUST be `true`: host exchanges immutable ATP object graphs only.
    pub atp_immutable_objects_only: bool,
    /// MUST be `true`: CPU scalar truth remains independently executable.
    pub cpu_scalar_truth_independent: bool,
}

impl AcceleratorHostIsolationContract {
    /// The sole valid production isolation envelope.
    #[must_use]
    pub const fn strict() -> Self {
        Self {
            has_secrets: false,
            has_vendor_accounts: false,
            can_mutate_canonical_storage: false,
            grants_effect_authority: false,
            allows_runtime_weight_download: false,
            foreign_runtime_in_production_closure: false,
            atp_immutable_objects_only: true,
            cpu_scalar_truth_independent: true,
        }
    }

    /// Fails closed on any authority, secret, download, ATP, or foreign-runtime violation.
    ///
    /// # Errors
    /// Returns [`PyramidAccelError::ForbiddenAuthorityBoundary`].
    pub const fn validate(self) -> Result<(), PyramidAccelError> {
        if self.has_secrets {
            return Err(PyramidAccelError::ForbiddenAuthorityBoundary(
                "accelerator host cannot access secrets",
            ));
        }
        if self.has_vendor_accounts {
            return Err(PyramidAccelError::ForbiddenAuthorityBoundary(
                "accelerator host cannot access vendor accounts",
            ));
        }
        if self.can_mutate_canonical_storage {
            return Err(PyramidAccelError::ForbiddenAuthorityBoundary(
                "accelerator host cannot mutate canonical storage",
            ));
        }
        if self.grants_effect_authority {
            return Err(PyramidAccelError::ForbiddenAuthorityBoundary(
                "accelerator host cannot exercise effect authority",
            ));
        }
        if self.allows_runtime_weight_download {
            return Err(PyramidAccelError::ForbiddenAuthorityBoundary(
                "runtime model weight downloads are forbidden",
            ));
        }
        if self.foreign_runtime_in_production_closure {
            return Err(PyramidAccelError::ForbiddenAuthorityBoundary(
                "foreign runtimes are absent from production closure",
            ));
        }
        if !self.atp_immutable_objects_only {
            return Err(PyramidAccelError::ForbiddenAuthorityBoundary(
                "accelerator host must consume immutable ATP objects only",
            ));
        }
        if !self.cpu_scalar_truth_independent {
            return Err(PyramidAccelError::ForbiddenAuthorityBoundary(
                "CPU scalar truth must remain independently executable",
            ));
        }
        Ok(())
    }
}

/// Immutable ATP object reference passed to an isolated accelerator host (`AGENTS.md` + `DOC-054`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AtpImmutableObjectRef {
    /// Stable object label (e.g. `"weights.packed.v1"`, `"pyramid.level0.rgb"`).
    pub label: String,
    /// Non-laboratory content-addressed SHA-256 object digest.
    pub object_digest: ContentDigest,
    /// Immutable payload byte length.
    pub size_bytes: u64,
    /// MUST be `true`: ATP transports immutable object graphs only.
    pub immutable: bool,
    /// MUST be `false`: ATP never carries effect authority.
    pub carries_effect_authority: bool,
}

impl AtpImmutableObjectRef {
    /// Validates immutability, zero effect authority, non-laboratory digest, and size bounds.
    ///
    /// # Errors
    /// Fails closed on mutable ref, effect authority smuggling, lab digest, or zero/oversize bytes.
    pub fn validate(&self) -> Result<(), PyramidAccelError> {
        if !self.immutable {
            return Err(PyramidAccelError::ForbiddenAuthorityBoundary(
                "ATP object ref must be immutable",
            ));
        }
        if self.carries_effect_authority {
            return Err(PyramidAccelError::ForbiddenAuthorityBoundary(
                "ATP object ref cannot carry effect authority",
            ));
        }
        ensure_production_digest(self.object_digest)?;
        if self.label.trim().is_empty()
            || self.size_bytes == 0
            || self.size_bytes > MAX_ACCEL_HOST_PAYLOAD_BYTES
        {
            return Err(PyramidAccelError::InvalidSpecification(
                "invalid ATP immutable object ref",
            ));
        }
        Ok(())
    }
}

/// Explicit capability, budget, queue, thermal, and cancellation context (`Cx`) reaching an
/// optional isolated accelerator host boundary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AcceleratorHostDispatchCx {
    /// Explicit capability authorization flag.
    pub authorized: bool,
    /// Non-laboratory SHA-256 digest of the capability token granting bounded tensor dispatch.
    pub capability_digest: ContentDigest,
    /// Active pinned generation.
    pub leased_generation: Generation,
    /// Hard queue depth ceiling.
    pub max_queue_depth: u32,
    /// Current observed queue depth.
    pub current_queue_depth: u32,
    /// Hard input byte budget.
    pub max_input_bytes: u64,
    /// Hard output byte budget.
    pub max_output_bytes: u64,
    /// Hard peak/scratch byte budget.
    pub max_peak_bytes: u64,
    /// Hard work-unit ceiling.
    pub max_work_units: u64,
    /// Hard wall-time deadline in nanoseconds.
    pub deadline_ns: u64,
    /// Current thermal pressure regime.
    pub thermal_pressure: ThermalPressureState,
    /// Strict isolation contract.
    pub isolation: AcceleratorHostIsolationContract,
}

impl AcceleratorHostDispatchCx {
    /// Validates authority, isolation contract, capability digest, and hard bounds.
    ///
    /// # Errors
    /// Fails closed on missing authority, broken isolation, lab digest, or zero/invalid ceilings.
    pub fn validate(&self) -> Result<(), PyramidAccelError> {
        if !self.authorized {
            return Err(PyramidAccelError::Unauthorized);
        }
        self.isolation.validate()?;
        ensure_production_digest(self.capability_digest)?;
        if self.leased_generation.get() == 0
            || self.max_queue_depth == 0
            || self.max_input_bytes == 0
            || self.max_input_bytes > MAX_ACCEL_HOST_PAYLOAD_BYTES
            || self.max_output_bytes == 0
            || self.max_output_bytes > MAX_ACCEL_HOST_PAYLOAD_BYTES
            || self.max_peak_bytes == 0
            || self.max_work_units == 0
            || self.deadline_ns == 0
        {
            return Err(PyramidAccelError::InvalidSpecification(
                "invalid accelerator host dispatch context bounds",
            ));
        }
        Ok(())
    }
}

/// Typed, non-collapsed fault emitted by an optional isolated accelerator host.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcceleratorHostFault {
    /// Optional accelerator hardware absent or disabled on this node.
    Unavailable,
    /// Incompatible driver, architecture, operator, or quantization profile.
    IncompatibleHardware,
    /// Bounded queue depth full; shed cleanly to CPU scalar truth.
    QueueFull,
    /// Thermal pressure ceiling reached; downgraded to CPU scalar floor.
    ThermalPressure,
    /// Accelerator exhausted memory/scratch ceiling (OOM).
    Oom,
    /// Accelerator exceeded wall-time deadline (hang/timeout).
    HangTimeout,
    /// Isolated accelerator host process crashed or reset cleanly.
    HostCrash,
    /// Accelerator reported a stale or mismatched hardware/driver generation.
    GenerationMismatch,
    /// Accelerator produced non-finite (NaN / +/-Inf) values.
    NonFiniteOutput,
    /// Accelerator output exceeded `max_output_bytes`.
    OutputOverBudget,
    /// Accelerator diverged beyond registered tolerance or changed decision digest.
    NumericOrDecisionDivergence,
    /// Prohibited foreign runtime detected inside candidate host closure.
    ForeignRuntimeDetected,
}

impl AcceleratorHostFault {
    /// Stable machine-readable fault code.
    #[must_use]
    pub const fn stable_code(self) -> &'static str {
        match self {
            Self::Unavailable => "ERR-ACCEL-UNAVAILABLE-001",
            Self::IncompatibleHardware => "ERR-ACCEL-INCOMPATIBLE-001",
            Self::QueueFull => "ERR-ACCEL-QUEUE-FULL-001",
            Self::ThermalPressure => "ERR-ACCEL-THERMAL-001",
            Self::Oom => "ERR-ACCEL-OOM-001",
            Self::HangTimeout => "ERR-ACCEL-TIMEOUT-001",
            Self::HostCrash => "ERR-ACCEL-CRASH-001",
            Self::GenerationMismatch => "ERR-ACCEL-GEN-MISMATCH-001",
            Self::NonFiniteOutput => "ERR-ACCEL-NON-FINITE-001",
            Self::OutputOverBudget => "ERR-ACCEL-OUT-BUDGET-001",
            Self::NumericOrDecisionDivergence => "ERR-ACCEL-DRIFT-001",
            Self::ForeignRuntimeDetected => "ERR-ACCEL-FOREIGN-RUNTIME-001",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Unavailable => 1,
            Self::IncompatibleHardware => 2,
            Self::QueueFull => 3,
            Self::ThermalPressure => 4,
            Self::Oom => 5,
            Self::HangTimeout => 6,
            Self::HostCrash => 7,
            Self::GenerationMismatch => 8,
            Self::NonFiniteOutput => 9,
            Self::OutputOverBudget => 10,
            Self::NumericOrDecisionDivergence => 11,
            Self::ForeignRuntimeDetected => 12,
        }
    }

    /// Whether this fault indicates untrustworthy/corrupt candidate behavior requiring quarantine
    /// and an inactive negative-evidence record.
    #[must_use]
    pub const fn requires_quarantine(self) -> bool {
        matches!(
            self,
            Self::GenerationMismatch
                | Self::NonFiniteOutput
                | Self::OutputOverBudget
                | Self::NumericOrDecisionDivergence
                | Self::ForeignRuntimeDetected
        )
    }
}

/// Complete specification of a mediated isolated accelerator job (`DOC-054`).
#[derive(Clone, Debug)]
pub struct IsolatedAcceleratorJobSpec {
    /// Stable job identifier.
    pub job_id: String,
    /// Immutable ATP input/weight object references (zero ambient filesystem paths).
    pub atp_inputs: Vec<AtpImmutableObjectRef>,
    /// Immutable model package root digest.
    pub model_package_root: ContentDigest,
    /// Immutable activation generation digest.
    pub activation_generation: ContentDigest,
    /// Immutable preprocess/pyramid program digest.
    pub preprocess_program: ContentDigest,
    /// Immutable postprocess program digest.
    pub postprocess_program: ContentDigest,
    /// Immutable operator registry generation digest.
    pub operator_registry_generation: ContentDigest,
    /// Immutable execution / cache-tile plan digest.
    pub execution_plan_digest: ContentDigest,
    /// Target optional accelerator host kind (`AppleMetalIsolated` or `NvidiaCudaIsolated`).
    pub target_host_kind: AcceleratorHostKind,
    /// Expected immutable host/driver/kernel generation string.
    pub expected_host_generation: String,
    /// Registered floating-point tolerance policy against CPU scalar truth.
    pub tolerance: FloatNumericTolerance,
    /// Hard 15-dimension operation-cost budget (`DOC-039`).
    pub cost_budget: OperationCostVector,
    /// Whether CPU fallback is permitted when hardware is unavailable/incompatible/faulted.
    /// When `false`, unavailable hardware degrades explicitly without silently fabricating output.
    pub allow_cpu_fallback: bool,
}

impl IsolatedAcceleratorJobSpec {
    /// Validates all non-laboratory digests, ATP object immutability, and tolerance bounds.
    ///
    /// # Errors
    /// Fails closed on empty IDs, missing/invalid ATP refs, laboratory digests, or invalid tolerance.
    pub fn validate(&self) -> Result<u64, PyramidAccelError> {
        if self.job_id.trim().is_empty()
            || self.job_id.len() > 256
            || self.expected_host_generation.trim().is_empty()
        {
            return Err(PyramidAccelError::InvalidSpecification(
                "invalid job_id or expected_host_generation",
            ));
        }
        if self.atp_inputs.is_empty() || self.atp_inputs.len() > 4096 {
            return Err(PyramidAccelError::InvalidSpecification(
                "atp_inputs must contain 1..=4096 immutable object refs",
            ));
        }
        ensure_production_digest(self.model_package_root)?;
        ensure_production_digest(self.activation_generation)?;
        ensure_production_digest(self.preprocess_program)?;
        ensure_production_digest(self.postprocess_program)?;
        ensure_production_digest(self.operator_registry_generation)?;
        ensure_production_digest(self.execution_plan_digest)?;
        self.tolerance.validate()?;

        let mut total_input_bytes = 0u64;
        for obj in &self.atp_inputs {
            obj.validate()?;
            total_input_bytes = total_input_bytes
                .checked_add(obj.size_bytes)
                .ok_or(PyramidAccelError::ArithmeticOverflow)?;
        }
        Ok(total_input_bytes)
    }
}

/// Raw outcome emitted by an isolated Apple/NVIDIA accelerator host before differential gating.
#[derive(Clone, Debug, PartialEq)]
pub enum AcceleratorHostAttempt {
    /// Isolated host completed with candidate output tensor and measured resource metrics.
    Completed {
        /// Candidate output shape.
        output_shape: Vec<usize>,
        /// Candidate output F32 elements.
        output_values: Vec<f32>,
        /// Reported host/driver/kernel generation string.
        host_generation: String,
        /// Hardware descriptor string (e.g. `"apple-m3-max-metal3"` or `"nvidia-rtx4090-cuda12.4"`).
        hardware_description: String,
        /// Explicit hardware feature set list.
        feature_set: Vec<String>,
        /// Observed wall time in nanoseconds.
        wall_ns: u64,
        /// Observed peak resident/scratch bytes.
        peak_bytes: u64,
        /// Observed work units.
        work_units: u64,
        /// Observed payload copies.
        copies: u64,
        /// Observed heap/buffer allocations.
        allocations: u64,
        /// Observed energy in millijoules (`0` if unobservable on host).
        energy_millijoules: u64,
        /// Reports whether any foreign runtime was linked/invoked (MUST be `false`).
        foreign_runtime_present: bool,
    },
    /// Isolated host declined or faulted cleanly.
    Fault(AcceleratorHostFault),
}

/// Optional isolated accelerator host backend trait (zero secrets, zero canonical storage, zero effects).
pub trait AcceleratorHostBackend {
    /// Stable backend identifier.
    fn backend_id(&self) -> &str;
    /// Host kind (`AppleMetalIsolated` or `NvidiaCudaIsolated`).
    fn host_kind(&self) -> AcceleratorHostKind;
    /// Executes one validated bounded tensor job from immutable ATP references.
    fn run_isolated_job(
        &mut self,
        spec: &IsolatedAcceleratorJobSpec,
        cx: &AcceleratorHostDispatchCx,
    ) -> AcceleratorHostAttempt;
}

/// Schema-aligned outcome enum matching `schemas/model_execution_receipt.v1.json#properties/outcome`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ModelExecutionOutcome {
    /// Execution succeeded within contract (either admitted accelerator or verified CPU scalar).
    Ok,
    /// Execution degraded or failed explicitly without emitting untrusted outputs.
    Error,
    /// Cooperative cancellation drained cleanly with zero partial tensors.
    Cancelled,
    /// Host panicked/crashed without fallback enabled.
    Panicked,
    /// Host OOM without fallback enabled.
    Oom,
    /// Input/output/scratch/deadline budget exhausted without fallback enabled.
    BudgetExhausted,
    /// Indeterminate execution pending reconciliation.
    Indeterminate,
}

impl ModelExecutionOutcome {
    /// Exact JSON schema string spelling from `schemas/model_execution_receipt.v1.json`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Error => "error",
            Self::Cancelled => "cancelled",
            Self::Panicked => "panicked",
            Self::Oom => "oom",
            Self::BudgetExhausted => "budget_exhausted",
            Self::Indeterminate => "indeterminate",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Ok => 1,
            Self::Error => 2,
            Self::Cancelled => 3,
            Self::Panicked => 4,
            Self::Oom => 5,
            Self::BudgetExhausted => 6,
            Self::Indeterminate => 7,
        }
    }
}

/// Explicit route taken to fulfill a mediated model execution job (never silent!).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecutionRoute {
    /// Isolated accelerator host passed isolation, bounds, generation, and scalar differential gates.
    AcceleratorAdmitted,
    /// Accelerator bypassed, unavailable, faulted, thermally throttled, or quarantined; CPU scalar
    /// truth deterministically served the job.
    CpuScalarFallback {
        /// Exact typed reason the accelerator did not serve the job.
        reason: AcceleratorHostFault,
    },
    /// Accelerator unavailable/incompatible and fallback disabled; degraded explicitly with zero output.
    DegradedExplicitly {
        /// Exact typed reason for explicit degradation.
        reason: AcceleratorHostFault,
    },
    /// Cooperative cancellation drained cleanly before emitting outputs.
    Cancelled,
}

impl ExecutionRoute {
    /// Stable label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AcceleratorAdmitted => "accelerator_admitted",
            Self::CpuScalarFallback { .. } => "cpu_scalar_fallback",
            Self::DegradedExplicitly { .. } => "degraded_explicitly",
            Self::Cancelled => "cancelled",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::AcceleratorAdmitted => 1,
            Self::CpuScalarFallback { .. } => 2,
            Self::DegradedExplicitly { .. } => 3,
            Self::Cancelled => 4,
        }
    }
}

/// Backend descriptor matching `schemas/model_execution_receipt.v1.json#properties/backend`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelBackendDescriptor {
    /// Stable backend identifier.
    pub id: String,
    /// Implementation descriptor (e.g. `"pure-rust-scalar-oracle.v1"` or `"apple-metal-isolated.v1"`).
    pub implementation: String,
    /// Exact hardware/driver identity tuple.
    pub hardware: String,
    /// Active feature flags.
    pub feature_set: Vec<String>,
}

/// Resource budget / usage tuple matching `schemas/model_execution_receipt.v1.json`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ModelResourceEnvelope {
    /// Input bytes.
    pub input_bytes: u64,
    /// Output bytes.
    pub output_bytes: u64,
    /// Peak resident/scratch bytes.
    pub peak_bytes: u64,
    /// Deterministic work units.
    pub work_units: u64,
    /// Wall-clock nanoseconds.
    pub wall_ns: u64,
}

/// Shadow differential comparison matching `schemas/model_execution_receipt.v1.json#properties/shadowComparison`.
#[derive(Clone, Debug, PartialEq)]
pub struct ShadowOracleComparison {
    /// Canonical scalar oracle identity.
    pub oracle_identity: String,
    /// Scalar oracle output digest.
    pub oracle_output_digest: ContentDigest,
    /// Exact divergence classification (`"agree"` on pass).
    pub divergence_class: String,
    /// Observed max absolute error.
    pub max_abs_diff: f64,
    /// Observed max relative error.
    pub max_rel_diff: f64,
    /// Whether decision digests matched identically.
    pub same_decision_digest: bool,
}

/// Sealed, schema-aligned `ModelExecutionReceipt` (`schemas/model_execution_receipt.v1.json` +
/// `DOC-039` + `DOC-054`).
#[derive(Clone, Debug, PartialEq)]
pub struct ModelExecutionReceipt {
    /// Stable job identifier.
    pub job_id: String,
    /// Content-addressed input roots (source derivatives, pyramid digests, ATP objects).
    pub input_roots: Vec<ContentDigest>,
    /// Immutable model package root.
    pub model_package_root: ContentDigest,
    /// Immutable activation generation digest.
    pub activation_generation: ContentDigest,
    /// Immutable preprocess/pyramid program digest.
    pub preprocess_program: ContentDigest,
    /// Immutable postprocess program digest.
    pub postprocess_program: ContentDigest,
    /// Immutable operator registry generation digest.
    pub operator_registry_generation: ContentDigest,
    /// Immutable execution / cache-tile plan digest.
    pub execution_plan_digest: ContentDigest,
    /// Executing backend descriptor.
    pub backend: ModelBackendDescriptor,
    /// Canonical numeric policy digest.
    pub numeric_policy_digest: ContentDigest,
    /// Hard pre-execution resource budget.
    pub budget: ModelResourceEnvelope,
    /// Observed resource usage.
    pub usage: ModelResourceEnvelope,
    /// Schema-aligned terminal execution outcome.
    pub outcome: ModelExecutionOutcome,
    /// Explicit execution route (admitted, scalar fallback with reason, degraded, or cancelled).
    pub route: ExecutionRoute,
    /// Optional cancellation reason (`Some` iff cancelled).
    pub cancel_reason: Option<String>,
    /// Optional stable error ID (`Some` on fallback/degrade/error).
    pub error_id: Option<String>,
    /// Content-addressed output root (`None` on cancellation or explicit degradation).
    pub output_root: Option<ContentDigest>,
    /// Optional operator trace digest.
    pub operator_trace_digest: Option<ContentDigest>,
    /// Deterministic decision-path digest (identical between scalar oracle and admitted candidate).
    pub decision_path_digest: ContentDigest,
    /// Optional shadow comparison against pure-Rust CPU scalar truth.
    pub shadow_comparison: Option<ShadowOracleComparison>,
    /// Full 15-dimension `DOC-039` operation-cost witness.
    pub operation_cost: OperationCostVector,
    /// Optional raw timing distribution proof (`DOC-039`).
    pub raw_distribution: Option<BenchmarkDistribution>,
    /// Explicit confirmation that foreign ML runtimes are absent from production closure.
    pub foreign_runtime_absent: bool,
    /// Explicit confirmation that this receipt grants zero effect authority.
    pub grants_effect_authority: bool,
    /// Canonical domain-separated SHA-256 digest of this receipt.
    pub receipt_digest: ContentDigest,
}

impl ModelExecutionReceipt {
    /// `INV-010`: model execution outputs are derived artifacts and NEVER claim source evidence.
    #[must_use]
    pub const fn may_claim_source_evidence(&self) -> bool {
        false
    }

    /// Recomputes the canonical domain-separated SHA-256 digest of this receipt.
    #[must_use]
    pub fn compute_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(MODEL_EXECUTION_RECEIPT_DOMAIN);
        enc.text(&self.job_id);
        enc.u64(self.input_roots.len() as u64);
        for &root in &self.input_roots {
            enc.digest(root);
        }
        enc.digest(self.model_package_root);
        enc.digest(self.activation_generation);
        enc.digest(self.preprocess_program);
        enc.digest(self.postprocess_program);
        enc.digest(self.operator_registry_generation);
        enc.digest(self.execution_plan_digest);
        enc.text(&self.backend.id);
        enc.text(&self.backend.implementation);
        enc.text(&self.backend.hardware);
        enc.u64(self.backend.feature_set.len() as u64);
        for feat in &self.backend.feature_set {
            enc.text(feat);
        }
        enc.digest(self.numeric_policy_digest);
        for env in [self.budget, self.usage] {
            enc.u64(env.input_bytes);
            enc.u64(env.output_bytes);
            enc.u64(env.peak_bytes);
            enc.u64(env.work_units);
            enc.u64(env.wall_ns);
        }
        enc.u8(self.outcome.tag());
        enc.u8(self.route.tag());
        match self.route {
            ExecutionRoute::CpuScalarFallback { reason }
            | ExecutionRoute::DegradedExplicitly { reason } => enc.u8(reason.tag()),
            ExecutionRoute::AcceleratorAdmitted | ExecutionRoute::Cancelled => {}
        }
        match &self.cancel_reason {
            Some(r) => {
                enc.bool(true);
                enc.text(r);
            }
            None => enc.bool(false),
        }
        match &self.error_id {
            Some(e) => {
                enc.bool(true);
                enc.text(e);
            }
            None => enc.bool(false),
        }
        match self.output_root {
            Some(d) => {
                enc.bool(true);
                enc.digest(d);
            }
            None => enc.bool(false),
        }
        match self.operator_trace_digest {
            Some(d) => {
                enc.bool(true);
                enc.digest(d);
            }
            None => enc.bool(false),
        }
        enc.digest(self.decision_path_digest);
        match &self.shadow_comparison {
            Some(sc) => {
                enc.bool(true);
                enc.text(&sc.oracle_identity);
                enc.digest(sc.oracle_output_digest);
                enc.text(&sc.divergence_class);
                enc.u64(sc.max_abs_diff.to_bits());
                enc.u64(sc.max_rel_diff.to_bits());
                enc.bool(sc.same_decision_digest);
            }
            None => enc.bool(false),
        }
        self.operation_cost.encode_canonical(&mut enc);
        match &self.raw_distribution {
            Some(dist) => {
                enc.bool(true);
                dist.encode_canonical(&mut enc);
            }
            None => enc.bool(false),
        }
        enc.bool(self.foreign_runtime_absent);
        enc.bool(self.grants_effect_authority);
        enc.bool(self.may_claim_source_evidence());
        ContentDigest::sha256(&enc.finish())
    }

    /// Verifies digest integrity, zero effect authority, and foreign-runtime absence.
    ///
    /// # Errors
    /// Fails closed on tampered digest, effect-authority claim, or foreign-runtime presence.
    pub fn verify(&self) -> Result<(), PyramidAccelError> {
        if self.grants_effect_authority || !self.foreign_runtime_absent {
            return Err(PyramidAccelError::ForbiddenAuthorityBoundary(
                "model execution receipt violates zero-authority or pure-Rust closure",
            ));
        }
        if self.compute_digest() != self.receipt_digest {
            return Err(PyramidAccelError::ReceiptTampered);
        }
        Ok(())
    }

    /// Renders strict JSON conforming to `schemas/model_execution_receipt.v1.json`
    /// (`additionalProperties: false`).
    #[must_use]
    pub fn to_schema_json(&self) -> String {
        let roots: Vec<String> = self
            .input_roots
            .iter()
            .map(|d| format!("\"{d}\""))
            .collect();
        let feats: Vec<String> = self
            .backend
            .feature_set
            .iter()
            .map(|f| format!("\"{}\"", escape_json(f)))
            .collect();
        let cancel_json = match &self.cancel_reason {
            Some(r) => format!("\"{}\"", escape_json(r)),
            None => "null".to_owned(),
        };
        let err_json = match &self.error_id {
            Some(e) => format!("\"{}\"", escape_json(e)),
            None => "null".to_owned(),
        };
        let out_json = match self.output_root {
            Some(d) => format!("\"{d}\""),
            None => "null".to_owned(),
        };
        let trace_json = match self.operator_trace_digest {
            Some(d) => format!("\"{d}\""),
            None => "null".to_owned(),
        };
        let shadow_json = match &self.shadow_comparison {
            Some(sc) => {
                let abs_val = if sc.max_abs_diff.is_finite() {
                    format!("{:.9}", sc.max_abs_diff)
                } else {
                    "999999999.0".to_owned()
                };
                let rel_val = if sc.max_rel_diff.is_finite() {
                    format!("{:.9}", sc.max_rel_diff)
                } else {
                    "999999999.0".to_owned()
                };
                format!(
                    "{{\"oracleIdentity\":\"{}\",\"oracleOutputDigest\":\"{}\",\"divergenceClass\":\"{}\",\"metrics\":{{\"maxAbsDiff\":{},\"maxRelDiff\":{},\"sameDecisionDigest\":{}}}}}",
                    escape_json(&sc.oracle_identity),
                    sc.oracle_output_digest,
                    escape_json(&sc.divergence_class),
                    abs_val,
                    rel_val,
                    if sc.same_decision_digest { 1 } else { 0 }
                )
            }
            None => "null".to_owned(),
        };
        format!(
            "{{\"schema\":\"{schema}\",\"jobId\":\"{job_id}\",\"inputRoots\":[{roots}],\"modelPackageRoot\":\"{model}\",\"activationGeneration\":\"{act}\",\"preprocessProgram\":\"{pre}\",\"postprocessProgram\":\"{post}\",\"operatorRegistryGeneration\":\"{opreg}\",\"executionPlanDigest\":\"{plan}\",\"backend\":{{\"id\":\"{bid}\",\"implementation\":\"{bimpl}\",\"hardware\":\"{bhw}\",\"featureSet\":[{feats}]}},\"numericPolicyDigest\":\"{numpol}\",\"budget\":{{\"inputBytes\":{bi},\"outputBytes\":{bo},\"peakBytes\":{bp},\"workUnits\":{bw},\"wallNs\":{bt}}},\"usage\":{{\"inputBytes\":{ui},\"outputBytes\":{uo},\"peakBytes\":{up},\"workUnits\":{uw},\"wallNs\":{ut}}},\"outcome\":\"{outcome}\",\"cancelReason\":{cancel},\"errorId\":{err},\"outputRoot\":{out},\"operatorTraceDigest\":{trace},\"decisionPathDigest\":\"{dec}\",\"shadowComparison\":{shadow}}}",
            schema = MODEL_EXECUTION_RECEIPT_SCHEMA,
            job_id = escape_json(&self.job_id),
            roots = roots.join(","),
            model = self.model_package_root,
            act = self.activation_generation,
            pre = self.preprocess_program,
            post = self.postprocess_program,
            opreg = self.operator_registry_generation,
            plan = self.execution_plan_digest,
            bid = escape_json(&self.backend.id),
            bimpl = escape_json(&self.backend.implementation),
            bhw = escape_json(&self.backend.hardware),
            feats = feats.join(","),
            numpol = self.numeric_policy_digest,
            bi = self.budget.input_bytes,
            bo = self.budget.output_bytes,
            bp = self.budget.peak_bytes,
            bw = self.budget.work_units,
            bt = self.budget.wall_ns,
            ui = self.usage.input_bytes,
            uo = self.usage.output_bytes,
            up = self.usage.peak_bytes,
            uw = self.usage.work_units,
            ut = self.usage.wall_ns,
            outcome = self.outcome.as_str(),
            cancel = cancel_json,
            err = err_json,
            out = out_json,
            trace = trace_json,
            dec = self.decision_path_digest,
            shadow = shadow_json,
        )
    }
}

/// Complete output + sealed receipt returned by [`IsolatedAcceleratorMediator::execute`].
#[derive(Clone, Debug, PartialEq)]
pub struct MediatedExecutionResult {
    /// Verified output tensor values (empty on `Cancelled` or `DegradedExplicitly`).
    pub values: Vec<f32>,
    /// Verified output tensor shape (empty on `Cancelled` or `DegradedExplicitly`).
    pub shape: Vec<usize>,
    /// Tamper-evident, schema-aligned execution receipt.
    pub receipt: ModelExecutionReceipt,
}

/// Mediates optional isolated Apple/NVIDIA accelerator hosts behind pure-Rust CPU scalar truth,
/// enforcing isolation, bounded queues/memory/time, thermal pressure downgrade, cooperative
/// cancellation drain, quarantine, and immutable negative-evidence retention (`DOC-054`).
#[derive(Clone, Debug, Default)]
pub struct IsolatedAcceleratorMediator {
    quarantined_hosts: BTreeMap<String, AcceleratorHostFault>,
    inactive_negative_evidence: Vec<InactiveCandidateNegativeEvidence>,
}

impl IsolatedAcceleratorMediator {
    /// Creates an active mediator with zero quarantined hosts and zero negative evidence.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            quarantined_hosts: BTreeMap::new(),
            inactive_negative_evidence: Vec::new(),
        }
    }

    /// Returns whether `backend_id` has been quarantined fail-closed.
    #[must_use]
    pub fn is_host_quarantined(&self, backend_id: &str) -> bool {
        self.quarantined_hosts.contains_key(backend_id)
    }

    /// Quarantine reason recorded for `backend_id`, if quarantined.
    #[must_use]
    pub fn quarantine_reason(&self, backend_id: &str) -> Option<AcceleratorHostFault> {
        self.quarantined_hosts.get(backend_id).copied()
    }

    /// Retained inactive negative-evidence records for all failed/divergent candidates.
    #[must_use]
    pub fn inactive_negative_evidence(&self) -> &[InactiveCandidateNegativeEvidence] {
        &self.inactive_negative_evidence
    }

    /// Records a failed CPU-side optimization candidate (e.g. broken SIMD/tiled/quantized kernel)
    /// as immutable inactive negative evidence.
    pub fn record_failed_kernel_candidate(
        &mut self,
        candidate_id: impl Into<String>,
        backend_kind: AcceleratorHostKind,
        execution_plan_digest: ContentDigest,
        comparison: &DifferentialComparisonOutcome,
    ) -> InactiveCandidateNegativeEvidence {
        let rec = InactiveCandidateNegativeEvidence::seal(
            candidate_id.into(),
            backend_kind,
            comparison.divergence_class.to_owned(),
            comparison.first_diverging_index,
            comparison.max_abs_diff,
            execution_plan_digest,
            Some(comparison.oracle_output_digest),
            Some(comparison.candidate_output_digest),
        );
        self.inactive_negative_evidence.push(rec.clone());
        rec
    }

    /// Mediates one bounded tensor job against `backend`, enforcing all `DOC-054` authority,
    /// ATP immutability, thermal, queue, cancellation, differential-oracle, quarantine, and
    /// deterministic CPU scalar fallback guarantees.
    ///
    /// # Errors
    /// Fails closed on caller authorization denial, broken isolation contract, laboratory digests,
    /// invalid job spec, or input-byte ceiling breach BEFORE touching any backend.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn execute<B, F>(
        &mut self,
        spec: &IsolatedAcceleratorJobSpec,
        cx: &AcceleratorHostDispatchCx,
        backend: &mut B,
        verify_with_scalar_oracle: bool,
        raw_distribution: Option<BenchmarkDistribution>,
        mut current_generation: impl FnMut() -> Generation,
        mut is_cancelled: impl FnMut() -> bool,
        cpu_scalar_oracle: F,
    ) -> Result<MediatedExecutionResult, PyramidAccelError>
    where
        B: AcceleratorHostBackend,
        F: FnOnce(
            &IsolatedAcceleratorJobSpec,
        ) -> Result<(Vec<f32>, Vec<usize>, u64), PyramidAccelError>,
    {
        cx.validate()?;
        let total_input_bytes = spec.validate()?;
        let observed_gen = current_generation();
        if observed_gen != cx.leased_generation {
            return Err(PyramidAccelError::StaleGeneration {
                leased: cx.leased_generation,
                current: observed_gen,
            });
        }
        if total_input_bytes > cx.max_input_bytes {
            return Err(PyramidAccelError::BudgetExceeded {
                axis: "max_input_bytes",
                required: total_input_bytes,
                limit: cx.max_input_bytes,
            });
        }

        let input_roots: Vec<ContentDigest> =
            spec.atp_inputs.iter().map(|r| r.object_digest).collect();
        let budget = ModelResourceEnvelope {
            input_bytes: total_input_bytes,
            output_bytes: cx.max_output_bytes,
            peak_bytes: cx.max_peak_bytes,
            work_units: cx.max_work_units,
            wall_ns: cx.deadline_ns,
        };

        // 1. Cooperative cancellation drains cleanly BEFORE dispatching and emits zero partial output.
        if is_cancelled() {
            let dec = cancel_decision_digest(&spec.job_id);
            let receipt = build_sealed_receipt(
                spec,
                input_roots,
                ModelBackendDescriptor {
                    id: backend.backend_id().to_owned(),
                    implementation: backend.host_kind().as_str().to_owned(),
                    hardware: "cancelled-before-dispatch".to_owned(),
                    feature_set: vec!["cooperative-cancel".to_owned()],
                },
                budget,
                ModelResourceEnvelope {
                    input_bytes: total_input_bytes,
                    ..ModelResourceEnvelope::default()
                },
                ModelExecutionOutcome::Cancelled,
                ExecutionRoute::Cancelled,
                Some("cooperative_cancellation_requested".to_owned()),
                Some("ERR-PYR-CANCELLED-001".to_owned()),
                None,
                dec,
                None,
                OperationCostVector {
                    bytes_read: total_input_bytes,
                    ..OperationCostVector::default()
                },
                raw_distribution,
            );
            return Ok(MediatedExecutionResult {
                values: Vec::new(),
                shape: Vec::new(),
                receipt,
            });
        }

        // 2. Check prior quarantine, thermal pressure ceiling, and bounded queue depth.
        let backend_id = backend.backend_id().to_owned();
        if let Some(q_reason) = self.quarantined_hosts.get(&backend_id).copied() {
            return self.serve_fallback_or_degrade(
                spec,
                input_roots,
                budget,
                q_reason,
                None,
                raw_distribution,
                cpu_scalar_oracle,
            );
        }
        if cx.thermal_pressure != ThermalPressureState::Nominal {
            return self.serve_fallback_or_degrade(
                spec,
                input_roots,
                budget,
                AcceleratorHostFault::ThermalPressure,
                None,
                raw_distribution,
                cpu_scalar_oracle,
            );
        }
        if cx.current_queue_depth >= cx.max_queue_depth {
            return self.serve_fallback_or_degrade(
                spec,
                input_roots,
                budget,
                AcceleratorHostFault::QueueFull,
                None,
                raw_distribution,
                cpu_scalar_oracle,
            );
        }

        // 3. Dispatch bounded ATP job to optional isolated accelerator host.
        match backend.run_isolated_job(spec, cx) {
            AcceleratorHostAttempt::Fault(fault) => {
                if fault.requires_quarantine() {
                    self.quarantined_hosts.insert(backend_id.clone(), fault);
                    self.inactive_negative_evidence
                        .push(InactiveCandidateNegativeEvidence::seal(
                            backend_id,
                            backend.host_kind(),
                            fault.stable_code().to_owned(),
                            None,
                            0.0,
                            spec.execution_plan_digest,
                            None,
                            None,
                        ));
                }
                self.serve_fallback_or_degrade(
                    spec,
                    input_roots,
                    budget,
                    fault,
                    None,
                    raw_distribution,
                    cpu_scalar_oracle,
                )
            }
            AcceleratorHostAttempt::Completed {
                output_shape,
                output_values,
                host_generation,
                hardware_description,
                feature_set,
                wall_ns,
                peak_bytes,
                work_units,
                copies,
                allocations,
                energy_millijoules,
                foreign_runtime_present,
            } => {
                // Re-check cooperative cancellation after host completion to never leak partial results.
                if is_cancelled() {
                    let dec = cancel_decision_digest(&spec.job_id);
                    let receipt = build_sealed_receipt(
                        spec,
                        input_roots,
                        ModelBackendDescriptor {
                            id: backend_id,
                            implementation: backend.host_kind().as_str().to_owned(),
                            hardware: hardware_description,
                            feature_set,
                        },
                        budget,
                        ModelResourceEnvelope {
                            input_bytes: total_input_bytes,
                            output_bytes: 0,
                            peak_bytes,
                            work_units,
                            wall_ns,
                        },
                        ModelExecutionOutcome::Cancelled,
                        ExecutionRoute::Cancelled,
                        Some("cancelled_during_host_drain".to_owned()),
                        Some("ERR-PYR-CANCELLED-001".to_owned()),
                        None,
                        dec,
                        None,
                        OperationCostVector {
                            bytes_read: total_input_bytes,
                            peak_resident_bytes: peak_bytes,
                            accelerator_micros: wall_ns / 1_000,
                            energy_millijoules,
                            model_graph_work_units: work_units,
                            ..OperationCostVector::default()
                        },
                        raw_distribution,
                    );
                    return Ok(MediatedExecutionResult {
                        values: Vec::new(),
                        shape: Vec::new(),
                        receipt,
                    });
                }

                // Re-check leased generation after host completion to never admit stale outputs.
                let post_gen = current_generation();
                if post_gen != cx.leased_generation {
                    return Err(PyramidAccelError::StaleGeneration {
                        leased: cx.leased_generation,
                        current: post_gen,
                    });
                }

                // Check foreign runtime absence!
                if foreign_runtime_present {
                    let fault = AcceleratorHostFault::ForeignRuntimeDetected;
                    self.quarantined_hosts.insert(backend_id.clone(), fault);
                    self.inactive_negative_evidence
                        .push(InactiveCandidateNegativeEvidence::seal(
                            backend_id,
                            backend.host_kind(),
                            fault.stable_code().to_owned(),
                            None,
                            0.0,
                            spec.execution_plan_digest,
                            None,
                            None,
                        ));
                    return self.serve_fallback_or_degrade(
                        spec,
                        input_roots,
                        budget,
                        fault,
                        None,
                        raw_distribution,
                        cpu_scalar_oracle,
                    );
                }

                // Check host generation pinning!
                if host_generation != spec.expected_host_generation {
                    let fault = AcceleratorHostFault::GenerationMismatch;
                    self.quarantined_hosts.insert(backend_id.clone(), fault);
                    self.inactive_negative_evidence
                        .push(InactiveCandidateNegativeEvidence::seal(
                            backend_id,
                            backend.host_kind(),
                            fault.stable_code().to_owned(),
                            None,
                            0.0,
                            spec.execution_plan_digest,
                            None,
                            None,
                        ));
                    return self.serve_fallback_or_degrade(
                        spec,
                        input_roots,
                        budget,
                        fault,
                        None,
                        raw_distribution,
                        cpu_scalar_oracle,
                    );
                }

                // Check deadline, peak memory, work units, output bytes, shape, and cost budget!
                if wall_ns > cx.deadline_ns {
                    return self.serve_fallback_or_degrade(
                        spec,
                        input_roots,
                        budget,
                        AcceleratorHostFault::HangTimeout,
                        None,
                        raw_distribution,
                        cpu_scalar_oracle,
                    );
                }
                if peak_bytes > cx.max_peak_bytes {
                    return self.serve_fallback_or_degrade(
                        spec,
                        input_roots,
                        budget,
                        AcceleratorHostFault::Oom,
                        None,
                        raw_distribution,
                        cpu_scalar_oracle,
                    );
                }
                let output_bytes = (output_values.len() as u64).saturating_mul(4);
                if output_bytes > cx.max_output_bytes || work_units > cx.max_work_units {
                    let fault = AcceleratorHostFault::OutputOverBudget;
                    self.quarantined_hosts.insert(backend_id.clone(), fault);
                    self.inactive_negative_evidence
                        .push(InactiveCandidateNegativeEvidence::seal(
                            backend_id,
                            backend.host_kind(),
                            fault.stable_code().to_owned(),
                            None,
                            0.0,
                            spec.execution_plan_digest,
                            None,
                            None,
                        ));
                    return self.serve_fallback_or_degrade(
                        spec,
                        input_roots,
                        budget,
                        fault,
                        None,
                        raw_distribution,
                        cpu_scalar_oracle,
                    );
                }
                let shape_elems = output_shape
                    .iter()
                    .try_fold(1usize, |acc, &d| acc.checked_mul(d));
                if output_shape.is_empty() || shape_elems != Some(output_values.len()) {
                    let fault = AcceleratorHostFault::NumericOrDecisionDivergence;
                    self.quarantined_hosts.insert(backend_id.clone(), fault);
                    self.inactive_negative_evidence
                        .push(InactiveCandidateNegativeEvidence::seal(
                            backend_id,
                            backend.host_kind(),
                            format!("{}:malformed_output_shape", fault.stable_code()),
                            Some(0),
                            f64::INFINITY,
                            spec.execution_plan_digest,
                            None,
                            Some(hash_f32_slice(&output_shape, &output_values)),
                        ));
                    return self.serve_fallback_or_degrade(
                        spec,
                        input_roots,
                        budget,
                        fault,
                        None,
                        raw_distribution,
                        cpu_scalar_oracle,
                    );
                }
                if !spec.tolerance.allow_matching_non_finite
                    && output_values.iter().any(|v| !v.is_finite())
                {
                    let fault = AcceleratorHostFault::NonFiniteOutput;
                    self.quarantined_hosts.insert(backend_id.clone(), fault);
                    self.inactive_negative_evidence
                        .push(InactiveCandidateNegativeEvidence::seal(
                            backend_id,
                            backend.host_kind(),
                            fault.stable_code().to_owned(),
                            output_values.iter().position(|v| !v.is_finite()),
                            f64::INFINITY,
                            spec.execution_plan_digest,
                            None,
                            Some(hash_f32_slice(&output_shape, &output_values)),
                        ));
                    return self.serve_fallback_or_degrade(
                        spec,
                        input_roots,
                        budget,
                        fault,
                        None,
                        raw_distribution,
                        cpu_scalar_oracle,
                    );
                }

                let cost = OperationCostVector {
                    bytes_read: total_input_bytes,
                    bytes_written: output_bytes,
                    copies,
                    allocations,
                    peak_resident_bytes: peak_bytes,
                    max_queue_depth: u64::from(cx.current_queue_depth),
                    lock_acquisitions: 0,
                    io_syscalls: 0,
                    cpu_micros: 0,
                    accelerator_micros: wall_ns / 1_000,
                    energy_millijoules,
                    model_graph_work_units: work_units,
                    tokens: 0,
                    privacy_exposure_bps: 0,
                    operator_burden_ms: 0,
                };
                if cost.check_within_budget(&spec.cost_budget).is_err() {
                    let fault = AcceleratorHostFault::OutputOverBudget;
                    self.quarantined_hosts.insert(backend_id.clone(), fault);
                    self.inactive_negative_evidence
                        .push(InactiveCandidateNegativeEvidence::seal(
                            backend_id,
                            backend.host_kind(),
                            format!("{}:cost_budget_exceeded", fault.stable_code()),
                            None,
                            0.0,
                            spec.execution_plan_digest,
                            None,
                            Some(hash_f32_slice(&output_shape, &output_values)),
                        ));
                    return self.serve_fallback_or_degrade(
                        spec,
                        input_roots,
                        budget,
                        fault,
                        None,
                        raw_distribution,
                        cpu_scalar_oracle,
                    );
                }

                // 4. Optional/gate differential verification against CPU scalar truth!
                let mut shadow_comparison = None;
                if verify_with_scalar_oracle {
                    let (cpu_vals, cpu_shape, cpu_wall_ns) = cpu_scalar_oracle(spec)?;
                    let diff = evaluate_differential_candidate(
                        &cpu_shape,
                        &cpu_vals,
                        &output_shape,
                        &output_values,
                        spec.tolerance,
                    )?;
                    let shadow = ShadowOracleComparison {
                        oracle_identity: "cpu-scalar-reference.v1".to_owned(),
                        oracle_output_digest: diff.oracle_output_digest,
                        divergence_class: diff.divergence_class.to_owned(),
                        max_abs_diff: diff.max_abs_diff,
                        max_rel_diff: diff.max_rel_diff,
                        same_decision_digest: diff.same_decision_digest,
                    };
                    if !diff.admitted {
                        let fault = AcceleratorHostFault::NumericOrDecisionDivergence;
                        self.quarantined_hosts.insert(backend_id.clone(), fault);
                        self.inactive_negative_evidence.push(
                            InactiveCandidateNegativeEvidence::seal(
                                backend_id,
                                backend.host_kind(),
                                format!("{}:{}", fault.stable_code(), diff.divergence_class),
                                diff.first_diverging_index,
                                diff.max_abs_diff,
                                spec.execution_plan_digest,
                                Some(diff.oracle_output_digest),
                                Some(diff.candidate_output_digest),
                            ),
                        );
                        if !spec.allow_cpu_fallback {
                            return self.serve_fallback_or_degrade(
                                spec,
                                input_roots,
                                budget,
                                fault,
                                Some(shadow),
                                raw_distribution,
                                |_| Ok((cpu_vals, cpu_shape, cpu_wall_ns)),
                            );
                        }
                        return Ok(seal_scalar_fallback_result(
                            spec,
                            input_roots,
                            budget,
                            fault,
                            cpu_vals,
                            cpu_shape,
                            cpu_wall_ns,
                            Some(shadow),
                            raw_distribution,
                        ));
                    }
                    shadow_comparison = Some(shadow);
                }

                let out_digest = hash_f32_slice(&output_shape, &output_values);
                let dec_digest = compute_decision_digest(&output_shape, &output_values);
                let usage = ModelResourceEnvelope {
                    input_bytes: total_input_bytes,
                    output_bytes,
                    peak_bytes,
                    work_units,
                    wall_ns,
                };
                let receipt = build_sealed_receipt(
                    spec,
                    input_roots,
                    ModelBackendDescriptor {
                        id: backend_id,
                        implementation: backend.host_kind().as_str().to_owned(),
                        hardware: hardware_description,
                        feature_set,
                    },
                    budget,
                    usage,
                    ModelExecutionOutcome::Ok,
                    ExecutionRoute::AcceleratorAdmitted,
                    None,
                    None,
                    Some(out_digest),
                    dec_digest,
                    shadow_comparison,
                    cost,
                    raw_distribution,
                );
                Ok(MediatedExecutionResult {
                    values: output_values,
                    shape: output_shape,
                    receipt,
                })
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn serve_fallback_or_degrade<F>(
        &self,
        spec: &IsolatedAcceleratorJobSpec,
        input_roots: Vec<ContentDigest>,
        budget: ModelResourceEnvelope,
        reason: AcceleratorHostFault,
        shadow_comparison: Option<ShadowOracleComparison>,
        raw_distribution: Option<BenchmarkDistribution>,
        cpu_scalar_oracle: F,
    ) -> Result<MediatedExecutionResult, PyramidAccelError>
    where
        F: FnOnce(
            &IsolatedAcceleratorJobSpec,
        ) -> Result<(Vec<f32>, Vec<usize>, u64), PyramidAccelError>,
    {
        if !spec.allow_cpu_fallback {
            let outcome = match reason {
                AcceleratorHostFault::Oom => ModelExecutionOutcome::Oom,
                AcceleratorHostFault::HostCrash => ModelExecutionOutcome::Panicked,
                AcceleratorHostFault::HangTimeout
                | AcceleratorHostFault::OutputOverBudget
                | AcceleratorHostFault::QueueFull => ModelExecutionOutcome::BudgetExhausted,
                _ => ModelExecutionOutcome::Error,
            };
            let dec = degraded_decision_digest(&spec.job_id, reason);
            let receipt = build_sealed_receipt(
                spec,
                input_roots,
                ModelBackendDescriptor {
                    id: "explicit-degradation".to_owned(),
                    implementation: spec.target_host_kind.as_str().to_owned(),
                    hardware: "unavailable-or-faulted".to_owned(),
                    feature_set: vec!["explicit-degrade".to_owned()],
                },
                budget,
                ModelResourceEnvelope {
                    input_bytes: budget.input_bytes,
                    ..ModelResourceEnvelope::default()
                },
                outcome,
                ExecutionRoute::DegradedExplicitly { reason },
                None,
                Some(reason.stable_code().to_owned()),
                None,
                dec,
                shadow_comparison,
                OperationCostVector {
                    bytes_read: budget.input_bytes,
                    ..OperationCostVector::default()
                },
                raw_distribution,
            );
            return Ok(MediatedExecutionResult {
                values: Vec::new(),
                shape: Vec::new(),
                receipt,
            });
        }

        let (cpu_vals, cpu_shape, cpu_wall_ns) = cpu_scalar_oracle(spec)?;
        Ok(seal_scalar_fallback_result(
            spec,
            input_roots,
            budget,
            reason,
            cpu_vals,
            cpu_shape,
            cpu_wall_ns,
            shadow_comparison,
            raw_distribution,
        ))
    }
}

#[allow(clippy::too_many_arguments)]
fn seal_scalar_fallback_result(
    spec: &IsolatedAcceleratorJobSpec,
    input_roots: Vec<ContentDigest>,
    budget: ModelResourceEnvelope,
    reason: AcceleratorHostFault,
    cpu_vals: Vec<f32>,
    cpu_shape: Vec<usize>,
    cpu_wall_ns: u64,
    shadow_comparison: Option<ShadowOracleComparison>,
    raw_distribution: Option<BenchmarkDistribution>,
) -> MediatedExecutionResult {
    let out_bytes = (cpu_vals.len() as u64).saturating_mul(4);
    let out_digest = hash_f32_slice(&cpu_shape, &cpu_vals);
    let dec_digest = compute_decision_digest(&cpu_shape, &cpu_vals);
    let usage = ModelResourceEnvelope {
        input_bytes: budget.input_bytes,
        output_bytes: out_bytes,
        peak_bytes: budget.input_bytes.saturating_add(out_bytes),
        work_units: cpu_vals.len() as u64,
        wall_ns: cpu_wall_ns,
    };
    let cost = OperationCostVector {
        bytes_read: budget.input_bytes,
        bytes_written: out_bytes,
        copies: 0,
        allocations: 1,
        peak_resident_bytes: usage.peak_bytes,
        max_queue_depth: 0,
        lock_acquisitions: 0,
        io_syscalls: 0,
        cpu_micros: cpu_wall_ns / 1_000,
        accelerator_micros: 0,
        energy_millijoules: 0,
        model_graph_work_units: usage.work_units,
        tokens: 0,
        privacy_exposure_bps: 0,
        operator_burden_ms: 0,
    };
    let receipt = build_sealed_receipt(
        spec,
        input_roots,
        ModelBackendDescriptor {
            id: "cpu-scalar-fallback".to_owned(),
            implementation: AcceleratorHostKind::CpuScalarReference.as_str().to_owned(),
            hardware: "pure-rust-cpu-scalar".to_owned(),
            feature_set: vec!["deterministic-scalar-truth".to_owned()],
        },
        budget,
        usage,
        ModelExecutionOutcome::Ok,
        ExecutionRoute::CpuScalarFallback { reason },
        None,
        Some(reason.stable_code().to_owned()),
        Some(out_digest),
        dec_digest,
        shadow_comparison,
        cost,
        raw_distribution,
    );
    MediatedExecutionResult {
        values: cpu_vals,
        shape: cpu_shape,
        receipt,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_sealed_receipt(
    spec: &IsolatedAcceleratorJobSpec,
    input_roots: Vec<ContentDigest>,
    backend: ModelBackendDescriptor,
    budget: ModelResourceEnvelope,
    usage: ModelResourceEnvelope,
    outcome: ModelExecutionOutcome,
    route: ExecutionRoute,
    cancel_reason: Option<String>,
    error_id: Option<String>,
    output_root: Option<ContentDigest>,
    decision_path_digest: ContentDigest,
    shadow_comparison: Option<ShadowOracleComparison>,
    operation_cost: OperationCostVector,
    raw_distribution: Option<BenchmarkDistribution>,
) -> ModelExecutionReceipt {
    let mut receipt = ModelExecutionReceipt {
        job_id: spec.job_id.clone(),
        input_roots,
        model_package_root: spec.model_package_root,
        activation_generation: spec.activation_generation,
        preprocess_program: spec.preprocess_program,
        postprocess_program: spec.postprocess_program,
        operator_registry_generation: spec.operator_registry_generation,
        execution_plan_digest: spec.execution_plan_digest,
        backend,
        numeric_policy_digest: spec.tolerance.digest(),
        budget,
        usage,
        outcome,
        route,
        cancel_reason,
        error_id,
        output_root,
        operator_trace_digest: Some(spec.execution_plan_digest),
        decision_path_digest,
        shadow_comparison,
        operation_cost,
        raw_distribution,
        foreign_runtime_absent: true,
        grants_effect_authority: false,
        receipt_digest: ContentDigest::sha256(b"pending"),
    };
    receipt.receipt_digest = receipt.compute_digest();
    receipt
}

fn cancel_decision_digest(job_id: &str) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text("fss.model_decision_cancelled.v1");
    enc.text(job_id);
    ContentDigest::sha256(&enc.finish())
}

fn degraded_decision_digest(job_id: &str, reason: AcceleratorHostFault) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text("fss.model_decision_degraded.v1");
    enc.text(job_id);
    enc.u8(reason.tag());
    ContentDigest::sha256(&enc.finish())
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                use core::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiled_packed_matmul_matches_scalar_across_uneven_tails_and_non_finite()
    -> Result<(), PyramidAccelError> {
        let profile = HardwareProfileFact {
            profile_id: "cpu.x86_64.avx2.l1d-32k".to_owned(),
            profile_generation: Generation::from_u64(1),
            arch: "x86_64".to_owned(),
            l1d_bytes: 32 * 1024,
            l2_bytes: 256 * 1024,
            cache_line_bytes: 64,
            simd_lanes: 8,
            max_scratch_bytes: 4 * 1024 * 1024,
        };
        for &(m, k, n) in &[(1, 1, 1), (5, 19, 11), (13, 33, 21)] {
            let plan = CacheTilePlan::derive(&profile, m, k, n, DType::F32, 4 * 1024 * 1024)?;
            let a: Vec<f32> = (0..m * k)
                .map(|i| ((i as i32 % 17) - 8) as f32 * 0.25)
                .collect();
            let mut b: Vec<f32> = (0..k * n)
                .map(|i| ((i as i32 % 13) - 6) as f32 * 0.5)
                .collect();
            if m == 5 && n == 11 {
                // Inject infinity in tail column to prove no synthetic zero-padding multiplication.
                b[n - 1] = f32::INFINITY;
            }
            let packed = PackedWeightMatrixF32::pack(&b, &plan)?;
            let scalar = scalar_matmul_f32(&a, &b, m, k, n, || false)?;
            let tiled = tiled_packed_matmul_f32(&a, &packed, &plan, || false)?;
            let cmp = evaluate_differential_candidate(
                &[m, n],
                &scalar,
                &[m, n],
                &tiled,
                FloatNumericTolerance::bit_exact(),
            )?;
            assert!(cmp.admitted);
            assert_eq!(cmp.oracle_output_digest, cmp.candidate_output_digest);
            assert!(cmp.same_decision_digest);
        }
        Ok(())
    }

    #[test]
    fn bilinear_tiled_resize_matches_scalar_on_1x1_and_odd_edge_shapes()
    -> Result<(), PyramidAccelError> {
        let norm = PyramidNormalizeSpec::default();
        for &(sw, sh, dw, dh) in &[(1, 1, 1, 1), (3, 5, 7, 4), (17, 13, 9, 11)] {
            let rgb: Vec<u8> = (0..sw * sh * 3)
                .map(|i| ((i * 37 + 11) % 256) as u8)
                .collect();
            let s = scalar_bilinear_resize_normalize_rgb(&rgb, sw, sh, dw, dh, norm)?;
            let t = tiled_bilinear_resize_normalize_rgb(&rgb, sw, sh, dw, dh, norm, 4, 3)?;
            let cmp = evaluate_differential_candidate(
                &[dh, dw, 3],
                &s,
                &[dh, dw, 3],
                &t,
                FloatNumericTolerance::bit_exact(),
            )?;
            assert!(cmp.admitted);
            assert_eq!(cmp.oracle_output_digest, cmp.candidate_output_digest);
        }
        Ok(())
    }

    struct StaticBackend {
        id: &'static str,
        attempt: AcceleratorHostAttempt,
    }

    impl AcceleratorHostBackend for StaticBackend {
        fn backend_id(&self) -> &str {
            self.id
        }

        fn host_kind(&self) -> AcceleratorHostKind {
            AcceleratorHostKind::NvidiaCudaIsolated
        }

        fn run_isolated_job(
            &mut self,
            _spec: &IsolatedAcceleratorJobSpec,
            _cx: &AcceleratorHostDispatchCx,
        ) -> AcceleratorHostAttempt {
            self.attempt.clone()
        }
    }

    fn sample_accel_spec(allow_cpu_fallback: bool) -> IsolatedAcceleratorJobSpec {
        IsolatedAcceleratorJobSpec {
            job_id: "unit-accel-job".to_owned(),
            atp_inputs: vec![AtpImmutableObjectRef {
                label: "atp-in-1".to_owned(),
                object_digest: ContentDigest::sha256(b"atp-in-1"),
                size_bytes: 64,
                immutable: true,
                carries_effect_authority: false,
            }],
            model_package_root: ContentDigest::sha256(b"pkg"),
            activation_generation: ContentDigest::sha256(b"act"),
            preprocess_program: ContentDigest::sha256(b"pre"),
            postprocess_program: ContentDigest::sha256(b"post"),
            operator_registry_generation: ContentDigest::sha256(b"opreg"),
            execution_plan_digest: ContentDigest::sha256(b"plan"),
            target_host_kind: AcceleratorHostKind::NvidiaCudaIsolated,
            expected_host_generation: "cuda-gen-1".to_owned(),
            tolerance: FloatNumericTolerance::bit_exact(),
            cost_budget: OperationCostVector {
                bytes_read: 1_000,
                bytes_written: 1_000,
                copies: 2,
                allocations: 2,
                peak_resident_bytes: 4_096,
                max_queue_depth: 4,
                lock_acquisitions: 0,
                io_syscalls: 0,
                cpu_micros: 1_000,
                accelerator_micros: 1_000,
                energy_millijoules: 100,
                model_graph_work_units: 100,
                tokens: 0,
                privacy_exposure_bps: 0,
                operator_burden_ms: 0,
            },
            allow_cpu_fallback,
        }
    }

    fn sample_accel_cx(gen_id: Generation) -> AcceleratorHostDispatchCx {
        AcceleratorHostDispatchCx {
            authorized: true,
            capability_digest: ContentDigest::sha256(b"unit-accel-cap"),
            leased_generation: gen_id,
            max_queue_depth: 4,
            current_queue_depth: 0,
            max_input_bytes: 4_096,
            max_output_bytes: 4_096,
            max_peak_bytes: 4_096,
            max_work_units: 100,
            deadline_ns: 1_000_000,
            thermal_pressure: ThermalPressureState::Nominal,
            isolation: AcceleratorHostIsolationContract::strict(),
        }
    }

    #[test]
    fn mediator_enforces_no_fallback_on_divergence_work_cost_shape_gen_and_receipt_seal()
    -> Result<(), PyramidAccelError> {
        use std::cell::Cell;

        let gen_id = Generation::from_u64(5);
        let cx = sample_accel_cx(gen_id);
        let dist = BenchmarkDistribution::from_raw_micros(vec![10, 20, 30])
            .map_err(PyramidAccelError::Sympathy)?;

        // 1. Divergent output with allow_cpu_fallback = false must degrade explicitly (not run fallback).
        let mut med_div = IsolatedAcceleratorMediator::new();
        let mut backend_div = StaticBackend {
            id: "cuda-div",
            attempt: AcceleratorHostAttempt::Completed {
                output_shape: vec![2],
                output_values: vec![1.0, 9.0],
                host_generation: "cuda-gen-1".to_owned(),
                hardware_description: "test-gpu".to_owned(),
                feature_set: vec!["fp32".to_owned()],
                wall_ns: 10_000,
                peak_bytes: 256,
                work_units: 4,
                copies: 0,
                allocations: 1,
                energy_millijoules: 5,
                foreign_runtime_present: false,
            },
        };
        let res_div = med_div.execute(
            &sample_accel_spec(false),
            &cx,
            &mut backend_div,
            true,
            Some(dist.clone()),
            || gen_id,
            || false,
            |_| Ok((vec![1.0, 2.0], vec![2], 5_000)),
        )?;
        assert!(res_div.values.is_empty());
        assert!(res_div.shape.is_empty());
        assert_eq!(
            res_div.receipt.route,
            ExecutionRoute::DegradedExplicitly {
                reason: AcceleratorHostFault::NumericOrDecisionDivergence
            }
        );
        assert!(res_div.receipt.shadow_comparison.is_some());
        res_div.receipt.verify()?;

        // 2. Tampering raw_distribution or extra operation_cost fields must fail receipt.verify().
        let mut tampered_dist = res_div.receipt.clone();
        if let Some(d) = &mut tampered_dist.raw_distribution {
            d.p99_us = d.p99_us.saturating_add(1);
        }
        assert_eq!(
            tampered_dist.verify(),
            Err(PyramidAccelError::ReceiptTampered)
        );
        let mut tampered_cost = res_div.receipt;
        tampered_cost.operation_cost.tokens = 1;
        assert_eq!(
            tampered_cost.verify(),
            Err(PyramidAccelError::ReceiptTampered)
        );

        // 3. Work units over cx.max_work_units and cost over spec.cost_budget must quarantine & degrade.
        let mut med_wu = IsolatedAcceleratorMediator::new();
        let mut backend_wu = StaticBackend {
            id: "cuda-wu",
            attempt: AcceleratorHostAttempt::Completed {
                output_shape: vec![2],
                output_values: vec![1.0, 2.0],
                host_generation: "cuda-gen-1".to_owned(),
                hardware_description: "test-gpu".to_owned(),
                feature_set: vec!["fp32".to_owned()],
                wall_ns: 10_000,
                peak_bytes: 256,
                work_units: 101,
                copies: 0,
                allocations: 1,
                energy_millijoules: 5,
                foreign_runtime_present: false,
            },
        };
        let res_wu = med_wu.execute(
            &sample_accel_spec(false),
            &cx,
            &mut backend_wu,
            false,
            None,
            || gen_id,
            || false,
            |_| Ok((vec![1.0, 2.0], vec![2], 5_000)),
        )?;
        assert_eq!(
            res_wu.receipt.route,
            ExecutionRoute::DegradedExplicitly {
                reason: AcceleratorHostFault::OutputOverBudget
            }
        );
        assert!(med_wu.is_host_quarantined("cuda-wu"));

        let mut med_cost = IsolatedAcceleratorMediator::new();
        let mut backend_cost = StaticBackend {
            id: "cuda-cost",
            attempt: AcceleratorHostAttempt::Completed {
                output_shape: vec![2],
                output_values: vec![1.0, 2.0],
                host_generation: "cuda-gen-1".to_owned(),
                hardware_description: "test-gpu".to_owned(),
                feature_set: vec!["fp32".to_owned()],
                wall_ns: 10_000,
                peak_bytes: 256,
                work_units: 4,
                copies: 99,
                allocations: 1,
                energy_millijoules: 5,
                foreign_runtime_present: false,
            },
        };
        let res_cost = med_cost.execute(
            &sample_accel_spec(false),
            &cx,
            &mut backend_cost,
            false,
            None,
            || gen_id,
            || false,
            |_| Ok((vec![1.0, 2.0], vec![2], 5_000)),
        )?;
        assert_eq!(
            res_cost.receipt.route,
            ExecutionRoute::DegradedExplicitly {
                reason: AcceleratorHostFault::OutputOverBudget
            }
        );
        assert!(med_cost.is_host_quarantined("cuda-cost"));

        // 4. Malformed output_shape product != output_values.len() must quarantine & degrade.
        let mut med_shape = IsolatedAcceleratorMediator::new();
        let mut backend_shape = StaticBackend {
            id: "cuda-shape",
            attempt: AcceleratorHostAttempt::Completed {
                output_shape: vec![3, 3],
                output_values: vec![1.0, 2.0],
                host_generation: "cuda-gen-1".to_owned(),
                hardware_description: "test-gpu".to_owned(),
                feature_set: vec!["fp32".to_owned()],
                wall_ns: 10_000,
                peak_bytes: 256,
                work_units: 4,
                copies: 0,
                allocations: 1,
                energy_millijoules: 5,
                foreign_runtime_present: false,
            },
        };
        let res_shape = med_shape.execute(
            &sample_accel_spec(false),
            &cx,
            &mut backend_shape,
            false,
            None,
            || gen_id,
            || false,
            |_| Ok((vec![1.0, 2.0], vec![2], 5_000)),
        )?;
        assert_eq!(
            res_shape.receipt.route,
            ExecutionRoute::DegradedExplicitly {
                reason: AcceleratorHostFault::NumericOrDecisionDivergence
            }
        );
        assert!(med_shape.is_host_quarantined("cuda-shape"));

        // 5. Post-completion generation drift must return Err(StaleGeneration).
        let mut med_gen = IsolatedAcceleratorMediator::new();
        let mut backend_gen = StaticBackend {
            id: "cuda-gen",
            attempt: AcceleratorHostAttempt::Completed {
                output_shape: vec![2],
                output_values: vec![1.0, 2.0],
                host_generation: "cuda-gen-1".to_owned(),
                hardware_description: "test-gpu".to_owned(),
                feature_set: vec!["fp32".to_owned()],
                wall_ns: 10_000,
                peak_bytes: 256,
                work_units: 4,
                copies: 0,
                allocations: 1,
                energy_millijoules: 5,
                foreign_runtime_present: false,
            },
        };
        let probe = Cell::new(0u32);
        let res_gen = med_gen.execute(
            &sample_accel_spec(true),
            &cx,
            &mut backend_gen,
            false,
            None,
            || {
                let n = probe.get();
                probe.set(n + 1);
                if n == 0 {
                    gen_id
                } else {
                    Generation::from_u64(99)
                }
            },
            || false,
            |_| Ok((vec![1.0, 2.0], vec![2], 5_000)),
        );
        assert_eq!(
            res_gen,
            Err(PyramidAccelError::StaleGeneration {
                leased: gen_id,
                current: Generation::from_u64(99),
            })
        );
        Ok(())
    }
}
