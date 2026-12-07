#![forbid(unsafe_code)]
//! Source-to-tensor span and transform lineage engine and verifier (`FSS-120` / `fss-x4a.12.19`).
//!
//! Composes directly atop `FSS-054` ([`DecodedFrameLineage`]), `FSS-058`
//! ([`BufferAccountingLedger`]), `FSS-119` ([`FrameLease`]), and `FSS-138`
//! ([`tensor_canonical_digest`]) to execute and cryptographically prove deterministic
//! frame-to-tensor pipelines:
//! - Deterministic scalar transforms (`ExtractLumaPlane`, `ExtractRgbPlane`, `Crop`,
//!   `RedactMask`, `ResizeNearest`, `NormalizeToF32`, `HwcToChw`) with checked bounds and
//!   bounded pixel-operation work budgets;
//! - Hash-chained [`TransformStepReceipt`] records linking retained source spans
//!   (`DecodeSourceSpan`) through immutable pooled frame storage (`FrameSlotId`, `StorageId`) to
//!   canonical output tensor digests (`FSS-138`);
//! - Exact integer spatial ROI tracking and inverse tensor-to-source coordinate back-projection
//!   (preserving redaction hit transparency so privacy masks are never silently erased);
//! - Full deterministic replay verification (`verify_against_lease_and_tensor`) that detects forged
//!   source spans, tampered tensor pixels, mutated/reordered/dropped steps, erased redactions,
//!   cross-slot substitution, stale generations, and laboratory digests;
//! - Optional atomic `FSS-058` output-tensor accounting with zero-leak rollback on refusal, plus
//!   `INV-010` (`may_claim_source_evidence() == false`) canonical receipts and secret-free JSONL.
//!
//! No ambient I/O, no wall clocks, and no global mutable state.

use core::fmt;
use std::error::Error;
use std::sync::Arc;

use fss_core::media_kernel::DecodedFrameLineage;
use fss_core::{CanonicalEncoder, ContentDigest, DigestAlgorithm, Generation};

use crate::accounting::{
    AccountingError, AccountingRecoveryGuidance, AllocationReceipt, BufferAccountingLedger,
    BufferClass, BufferOwnerId, BufferReservationSpec,
};
use crate::canonical::{CanonicalTensorError, tensor_canonical_digest};
use crate::dtype::DType;
use crate::error::TensorError;
use crate::frame_pool::generation_pool::{
    FrameLease, FramePoolError, FrameSlotId, MAX_FRAME_HEIGHT, MAX_FRAME_WIDTH, PixelLayout,
};
use crate::shape::Shape;
use crate::storage::{MAX_STORAGE_BYTES, StorageId, TensorStorage};
use crate::stride::Strides;
use crate::tensor::Tensor;
use crate::view::TensorView;

/// Canonical digest domain for per-step hash-chained transform receipts.
pub const TRANSFORM_STEP_RECEIPT_DOMAIN: &str = "fss.transform_step_receipt.v1";

/// Canonical digest domain for sealed source-to-tensor lineage receipts.
pub const SOURCE_TO_TENSOR_LINEAGE_DOMAIN: &str = "fss.source_to_tensor_lineage.v1";

/// Hard ceiling on transform steps per source-to-tensor lineage chain.
pub const MAX_TRANSFORM_STEPS: usize = 32;

/// Hard ceiling on pixel-operation work units permitted for a single transform execution.
pub const MAX_LINEAGE_WORK_UNITS: u64 = 512_000_000;

/// Stable monotonic lineage receipt identifier.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct LineageReceiptId(pub u64);

/// Checked non-empty pixel rectangle `[x, x + width) x [y, y + height)` in source frame space.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourcePixelRect {
    /// Left origin column in source frame pixels.
    pub x: u32,
    /// Top origin row in source frame pixels.
    pub y: u32,
    /// Positive width in source frame pixels.
    pub width: u32,
    /// Positive height in source frame pixels.
    pub height: u32,
}

impl SourcePixelRect {
    /// Validates non-zero dimensions and checked containment within `(frame_width, frame_height)`.
    ///
    /// # Errors
    /// Returns [`LineageError::InvalidTransform`] on zero size, overflow, or out-of-bounds ROI.
    pub fn checked_within(
        x: u32,
        y: u32,
        width: u32,
        height: u32,
        frame_width: u32,
        frame_height: u32,
    ) -> Result<Self, LineageError> {
        if width == 0 || height == 0 {
            return Err(LineageError::InvalidTransform);
        }
        let x_end = x
            .checked_add(width)
            .ok_or(LineageError::ArithmeticOverflow)?;
        let y_end = y
            .checked_add(height)
            .ok_or(LineageError::ArithmeticOverflow)?;
        if x_end > frame_width || y_end > frame_height {
            return Err(LineageError::InvalidTransform);
        }
        Ok(Self {
            x,
            y,
            width,
            height,
        })
    }

    /// Returns `true` if `self` overlaps `other` by at least one pixel.
    #[must_use]
    pub const fn intersects(&self, other: &Self) -> bool {
        let a_x1 = self.x.saturating_add(self.width);
        let a_y1 = self.y.saturating_add(self.height);
        let b_x1 = other.x.saturating_add(other.width);
        let b_y1 = other.y.saturating_add(other.height);
        self.x < b_x1 && other.x < a_x1 && self.y < b_y1 && other.y < a_y1
    }
}

/// Deterministic scalar transform step admitted into a source-to-tensor lineage chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransformOp {
    /// Extracts `[H, W]` `U8` luminance plane from an `I420`, `Nv12`, or `Gray8` [`FrameLease`].
    ExtractLumaPlane,
    /// Produces `[H, W, 3]` `U8` RGB tensor from `Rgb8`, `Gray8`, `I420`, or `Nv12` (integer BT.601).
    ExtractRgbPlane,
    /// Exact spatial crop on `[H, W]` or `[H, W, C]` `U8` tensor.
    Crop {
        /// Left origin column.
        x: u32,
        /// Top origin row.
        y: u32,
        /// Positive crop width.
        width: u32,
        /// Positive crop height.
        height: u32,
    },
    /// Deterministic privacy redaction fill over a checked ROI on `[H, W]` or `[H, W, C]` `U8`.
    RedactMask {
        /// Left origin column in current tensor space.
        x: u32,
        /// Top origin row in current tensor space.
        y: u32,
        /// Positive mask width.
        width: u32,
        /// Positive mask height.
        height: u32,
        /// Constant fill byte applied across all channels inside the mask.
        fill_value: u8,
        /// Non-zero registered redaction policy identifier (audit provenance).
        policy_id: u64,
    },
    /// Deterministic integer nearest-neighbor spatial resize on `[H, W]` or `[H, W, C]` `U8`.
    ResizeNearest {
        /// Target width (`1..=MAX_FRAME_WIDTH`).
        dst_width: u32,
        /// Target height (`1..=MAX_FRAME_HEIGHT`).
        dst_height: u32,
    },
    /// Deterministic rational `U8 -> F32` normalization `(px * scale_num / scale_den) + (offset_num / offset_den)`.
    NormalizeToF32 {
        /// Scale numerator.
        scale_num: i32,
        /// Positive scale denominator (`>= 1`).
        scale_den: u32,
        /// Offset numerator.
        offset_num: i32,
        /// Positive offset denominator (`>= 1`).
        offset_den: u32,
    },
    /// Deterministic `[H, W, C] -> [C, H, W]` layout permutation on `U8` or `F32`.
    HwcToChw,
}

impl TransformOp {
    /// Stable schema spelling.
    #[must_use]
    pub const fn kind_str(self) -> &'static str {
        match self {
            Self::ExtractLumaPlane => "extract_luma_plane",
            Self::ExtractRgbPlane => "extract_rgb_plane",
            Self::Crop { .. } => "crop",
            Self::RedactMask { .. } => "redact_mask",
            Self::ResizeNearest { .. } => "resize_nearest",
            Self::NormalizeToF32 { .. } => "normalize_to_f32",
            Self::HwcToChw => "hwc_to_chw",
        }
    }

    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        match *self {
            Self::ExtractLumaPlane => {
                enc.u8(1);
            }
            Self::ExtractRgbPlane => {
                enc.u8(2);
            }
            Self::Crop {
                x,
                y,
                width,
                height,
            } => {
                enc.u8(3);
                enc.u32(x);
                enc.u32(y);
                enc.u32(width);
                enc.u32(height);
            }
            Self::RedactMask {
                x,
                y,
                width,
                height,
                fill_value,
                policy_id,
            } => {
                enc.u8(4);
                enc.u32(x);
                enc.u32(y);
                enc.u32(width);
                enc.u32(height);
                enc.u8(fill_value);
                enc.u64(policy_id);
            }
            Self::ResizeNearest {
                dst_width,
                dst_height,
            } => {
                enc.u8(5);
                enc.u32(dst_width);
                enc.u32(dst_height);
            }
            Self::NormalizeToF32 {
                scale_num,
                scale_den,
                offset_num,
                offset_den,
            } => {
                enc.u8(6);
                enc.u32(scale_num.cast_unsigned());
                enc.u32(scale_den);
                enc.u32(offset_num.cast_unsigned());
                enc.u32(offset_den);
            }
            Self::HwcToChw => {
                enc.u8(7);
            }
        }
    }
}

/// Explicit lifecycle state of a lineage proof or executor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LineageState {
    /// Lineage chain executed and hash/replay verified.
    Verified,
    /// Execution cancelled cooperatively at a transform boundary.
    Cancelled,
    /// Ambiguous verification/downstream state pending explicit reconciliation.
    Indeterminate,
    /// Permanently quarantined fail-closed after tampering or invariant breach.
    Quarantined,
}

impl LineageState {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Cancelled => "cancelled",
            Self::Indeterminate => "indeterminate",
            Self::Quarantined => "quarantined",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Verified => 1,
            Self::Cancelled => 2,
            Self::Indeterminate => 3,
            Self::Quarantined => 4,
        }
    }
}

/// Safe caller recovery guidance paired with every [`LineageError`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LineageRecoveryGuidance {
    /// Obtain or refresh explicit lineage execution/verification authority.
    ObtainAuthority,
    /// Refresh frame lease and lineage pipeline against the current generation.
    RebaseGeneration,
    /// Shed load or shrink target resolution under pressure / work-budget limits.
    DegradeUnderPressure,
    /// Inspect quarantine/tampering evidence; do not trust the derived tensor.
    QuarantineDerivedArtifact,
    /// Reconcile ambiguous lineage state before downstream belief updates.
    ReconcileIndeterminate,
    /// Retry cleanly after transient cancellation.
    RetryCleanly,
    /// Transform plan or metadata is malformed; do not retry unchanged.
    PermanentRefusal,
}

impl LineageRecoveryGuidance {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ObtainAuthority => "obtain_authority",
            Self::RebaseGeneration => "rebase_generation",
            Self::DegradeUnderPressure => "degrade_under_pressure",
            Self::QuarantineDerivedArtifact => "quarantine_derived_artifact",
            Self::ReconcileIndeterminate => "reconcile_indeterminate",
            Self::RetryCleanly => "retry_cleanly",
            Self::PermanentRefusal => "permanent_refusal",
        }
    }
}

/// Typed, non-disclosing refusal emitted by source-to-tensor lineage execution and verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LineageError {
    /// Caller lacked explicit authority.
    Unauthorized,
    /// Observed generation drifted from the leased frame or receipt generation.
    StaleGeneration {
        /// Expected pinned generation.
        leased: Generation,
        /// Current observed generation.
        current: Generation,
    },
    /// Input lease, tensor, or receipt mixed incompatible generations.
    GenerationMismatch {
        /// Expected generation.
        expected: Generation,
        /// Observed generation.
        actual: Generation,
    },
    /// Cooperative cancellation observed at transform checkpoint.
    Cancelled,
    /// Lineage receipt or executor is indeterminate pending reconciliation.
    Indeterminate,
    /// Lineage receipt or executor is permanently quarantined fail-closed.
    Quarantined,
    /// Laboratory-domain digest attempted to cross into production lineage proof.
    LaboratoryDigestRefused,
    /// Empty, oversized, out-of-order, or out-of-bounds transform pipeline or coordinate.
    InvalidTransform,
    /// Pixel-operation work budget exhausted prior to completion.
    WorkBudgetExceeded {
        /// Cumulative units required.
        required: u64,
        /// Configured hard work budget ceiling.
        budget: u64,
    },
    /// Receipt's `DecodedFrameLineage`, `FrameSlotId`, or `StorageId` did not match the lease.
    SourceLineageMismatch,
    /// Stored hash chain linkage or `step_chain_digest` failed cryptographic verification.
    ChainDigestMismatch {
        /// Step index where cryptographic linkage broke.
        step_index: u32,
    },
    /// Deterministic replay from the immutable frame lease produced a different tensor digest.
    ReplayTensorMismatch,
    /// Checked arithmetic overflow.
    ArithmeticOverflow,
    /// Underlying immutable frame pool refusal.
    FramePool(FramePoolError),
    /// Underlying `FSS-058` buffer accounting refusal.
    Accounting(AccountingError),
    /// Underlying `FSS-138` canonical tensor encoding refusal.
    Canonical(CanonicalTensorError),
    /// Underlying tensor storage/view refusal.
    Tensor(TensorError),
}

impl LineageError {
    /// Safe caller recovery guidance paired with this error.
    #[must_use]
    pub const fn recovery_guidance(&self) -> LineageRecoveryGuidance {
        match self {
            Self::Unauthorized => LineageRecoveryGuidance::ObtainAuthority,
            Self::StaleGeneration { .. } | Self::GenerationMismatch { .. } => {
                LineageRecoveryGuidance::RebaseGeneration
            }
            Self::WorkBudgetExceeded { .. } => LineageRecoveryGuidance::DegradeUnderPressure,
            Self::Cancelled => LineageRecoveryGuidance::RetryCleanly,
            Self::Indeterminate => LineageRecoveryGuidance::ReconcileIndeterminate,
            Self::Quarantined
            | Self::SourceLineageMismatch
            | Self::ChainDigestMismatch { .. }
            | Self::ReplayTensorMismatch
            | Self::LaboratoryDigestRefused => LineageRecoveryGuidance::QuarantineDerivedArtifact,
            Self::Accounting(err) => match err.recovery_guidance() {
                AccountingRecoveryGuidance::DegradeUnderPressure => {
                    LineageRecoveryGuidance::DegradeUnderPressure
                }
                AccountingRecoveryGuidance::RebaseGeneration => {
                    LineageRecoveryGuidance::RebaseGeneration
                }
                AccountingRecoveryGuidance::ObtainAuthority => {
                    LineageRecoveryGuidance::ObtainAuthority
                }
                AccountingRecoveryGuidance::InspectQuarantine => {
                    LineageRecoveryGuidance::QuarantineDerivedArtifact
                }
                AccountingRecoveryGuidance::ReconcileIndeterminate => {
                    LineageRecoveryGuidance::ReconcileIndeterminate
                }
                AccountingRecoveryGuidance::ReleaseAndRetry
                | AccountingRecoveryGuidance::DrainRemainingBuffers => {
                    LineageRecoveryGuidance::RetryCleanly
                }
                AccountingRecoveryGuidance::PermanentRefusal => {
                    LineageRecoveryGuidance::PermanentRefusal
                }
            },
            Self::InvalidTransform
            | Self::ArithmeticOverflow
            | Self::FramePool(_)
            | Self::Canonical(_)
            | Self::Tensor(_) => LineageRecoveryGuidance::PermanentRefusal,
        }
    }

    /// Stable machine-readable error code.
    #[must_use]
    pub const fn stable_code(&self) -> &'static str {
        match self {
            Self::Unauthorized => "ERR-AUTH-DENIED-001",
            Self::StaleGeneration { .. } => "ERR-LIN-STALE-GEN-001",
            Self::GenerationMismatch { .. } => "ERR-LIN-GEN-MIX-001",
            Self::Cancelled => "ERR-LIN-CANCELLED-001",
            Self::Indeterminate => "ERR-LIN-INDETERMINATE-001",
            Self::Quarantined => "ERR-LIN-QUARANTINED-001",
            Self::LaboratoryDigestRefused => "ERR-LIN-LAB-DIGEST-001",
            Self::InvalidTransform => "ERR-LIN-TRANSFORM-001",
            Self::WorkBudgetExceeded { .. } => "ERR-LIN-BUDGET-001",
            Self::SourceLineageMismatch => "ERR-LIN-SOURCE-MISMATCH-001",
            Self::ChainDigestMismatch { .. } => "ERR-LIN-CHAIN-TAMPER-001",
            Self::ReplayTensorMismatch => "ERR-LIN-REPLAY-MISMATCH-001",
            Self::ArithmeticOverflow => "ERR-LIN-OVERFLOW-001",
            Self::FramePool(err) => err.stable_code(),
            Self::Accounting(err) => err.stable_code(),
            Self::Canonical(_) => "ERR-LIN-CANONICAL-001",
            Self::Tensor(_) => "ERR-LIN-TENSOR-001",
        }
    }
}

impl fmt::Display for LineageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized => write!(f, "lineage authorization refused"),
            Self::StaleGeneration { leased, current } => write!(
                f,
                "lineage generation stale: leased {}, observed {}",
                leased.get(),
                current.get()
            ),
            Self::GenerationMismatch { expected, actual } => write!(
                f,
                "lineage generation mismatch: expected {}, actual {}",
                expected.get(),
                actual.get()
            ),
            Self::Cancelled => write!(f, "lineage pipeline cancelled"),
            Self::Indeterminate => write!(f, "lineage state indeterminate pending reconciliation"),
            Self::Quarantined => write!(f, "lineage state permanently quarantined"),
            Self::LaboratoryDigestRefused => {
                write!(f, "laboratory digest refused in source-to-tensor lineage")
            }
            Self::InvalidTransform => {
                write!(f, "invalid source-to-tensor transform step or bounds")
            }
            Self::WorkBudgetExceeded { required, budget } => write!(
                f,
                "lineage work budget exceeded: required {required}, budget {budget}"
            ),
            Self::SourceLineageMismatch => {
                write!(
                    f,
                    "receipt source/slot/storage lineage did not match frame lease"
                )
            }
            Self::ChainDigestMismatch { step_index } => {
                write!(
                    f,
                    "cryptographic lineage chain mismatch at step {step_index}"
                )
            }
            Self::ReplayTensorMismatch => {
                write!(
                    f,
                    "deterministic replay tensor digest disagreed with candidate tensor"
                )
            }
            Self::ArithmeticOverflow => write!(f, "checked arithmetic overflow in lineage engine"),
            Self::FramePool(err) => write!(f, "frame pool refusal: {err}"),
            Self::Accounting(err) => write!(f, "accounting refusal: {err}"),
            Self::Canonical(err) => write!(f, "canonical tensor refusal: {err}"),
            Self::Tensor(err) => write!(f, "tensor refusal: {err}"),
        }
    }
}

impl Error for LineageError {}

impl From<FramePoolError> for LineageError {
    fn from(value: FramePoolError) -> Self {
        Self::FramePool(value)
    }
}

impl From<AccountingError> for LineageError {
    fn from(value: AccountingError) -> Self {
        Self::Accounting(value)
    }
}

impl From<CanonicalTensorError> for LineageError {
    fn from(value: CanonicalTensorError) -> Self {
        Self::Canonical(value)
    }
}

impl From<TensorError> for LineageError {
    fn from(value: TensorError) -> Self {
        Self::Tensor(value)
    }
}

/// Cryptographically chained record of one deterministic transform step.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransformStepReceipt {
    /// Zero-based step index in the ordered transform chain.
    pub step_index: u32,
    /// Exact deterministic transform applied.
    pub op: TransformOp,
    /// Canonical SHA-256 digest of step input (`pixel_sha256` at step 0, else prior canonical tensor).
    pub input_canonical_digest: ContentDigest,
    /// Canonical SHA-256 digest (`FSS-138`) of step output tensor.
    pub output_canonical_digest: ContentDigest,
    /// Input tensor shape (or `[H, W]` frame geometry at step 0).
    pub input_shape: Vec<usize>,
    /// Output tensor shape.
    pub output_shape: Vec<usize>,
    /// Input element dtype.
    pub input_dtype: DType,
    /// Output element dtype.
    pub output_dtype: DType,
    /// Pinned immutable generation.
    pub generation: Generation,
    /// Surviving bounding rectangle in original decoded frame pixels.
    pub active_source_roi: SourcePixelRect,
    /// Exact pixel-operation work units consumed by this step.
    pub work_units: u64,
    /// Previous chain digest (`DecodedFrameLineage::receipt_digest()` at step 0).
    pub previous_chain_digest: ContentDigest,
    /// Domain-separated SHA-256 chaining this step to `previous_chain_digest`.
    pub step_chain_digest: ContentDigest,
}

impl TransformStepReceipt {
    /// Recomputes the canonical domain-separated SHA-256 chain digest for this step.
    #[must_use]
    pub fn recompute_chain_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(TRANSFORM_STEP_RECEIPT_DOMAIN);
        enc.u32(self.step_index);
        self.op.encode_canonical(&mut enc);
        enc.digest(self.input_canonical_digest);
        enc.digest(self.output_canonical_digest);
        enc.u64(self.input_shape.len() as u64);
        for &d in &self.input_shape {
            enc.u64(d as u64);
        }
        enc.u64(self.output_shape.len() as u64);
        for &d in &self.output_shape {
            enc.u64(d as u64);
        }
        enc.u8(self.input_dtype.type_tag());
        enc.u8(self.output_dtype.type_tag());
        enc.u64(self.generation.get());
        enc.u32(self.active_source_roi.x);
        enc.u32(self.active_source_roi.y);
        enc.u32(self.active_source_roi.width);
        enc.u32(self.active_source_roi.height);
        enc.u64(self.work_units);
        enc.digest(self.previous_chain_digest);
        ContentDigest::sha256(&enc.finish())
    }
}

/// Result of projecting a final tensor spatial coordinate `(tx, ty)` back to source frame space.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BackprojectedSourceRegion {
    /// Pixel rectangle in the original decoded frame that contributed to `(tx, ty)`.
    pub source_rect: SourcePixelRect,
    /// Whether `(tx, ty)` falls inside one or more applied privacy redaction masks.
    pub intersects_redaction: bool,
    /// Number of privacy redaction masks covering `(tx, ty)`.
    pub covering_redaction_count: u32,
}

/// Sealed, self-verifying source-to-tensor span and transform lineage receipt (`FSS-120`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceToTensorLineageReceipt {
    /// Stable monotonic receipt identity.
    pub receipt_id: LineageReceiptId,
    /// Owning region/stream coordinate.
    pub owner: BufferOwnerId,
    /// Pinned immutable generation.
    pub leased_generation: Generation,
    /// Source immutable frame slot identity (`FSS-119`).
    pub frame_slot_id: FrameSlotId,
    /// Source immutable frame backing storage identity.
    pub frame_storage_id: StorageId,
    /// Source pixel layout from the immutable frame lease.
    pub source_layout: PixelLayout,
    /// Complete scalar decode lineage (`FSS-054`), including exact retained `DecodeSourceSpan`.
    pub decode_lineage: DecodedFrameLineage,
    /// Ordered hash-chained transform step receipts (`1..=MAX_TRANSFORM_STEPS`).
    pub steps: Vec<TransformStepReceipt>,
    /// Canonical `FSS-138` SHA-256 digest of the final output [`Tensor`].
    pub final_tensor_digest: ContentDigest,
    /// Final output tensor shape.
    pub final_shape: Vec<usize>,
    /// Final output tensor element dtype.
    pub final_dtype: DType,
    /// Surviving bounding rectangle in original decoded frame pixels.
    pub final_source_roi: SourcePixelRect,
    /// Explicit count of privacy redaction masks applied in the chain (never hidden).
    pub redactions_applied: u32,
    /// Redaction policy IDs applied in execution order.
    pub redaction_policy_ids: Vec<u64>,
    /// Chain tip digest (`steps.last().step_chain_digest`).
    pub chain_tip_digest: ContentDigest,
    /// Total pixel-operation work units consumed across all steps.
    pub work_units_charged: u64,
    /// Lifecycle state of this lineage receipt.
    pub state: LineageState,
}

impl SourceToTensorLineageReceipt {
    /// `INV-010`: derived tensor lineage receipts NEVER claim source-evidence status.
    #[must_use]
    pub const fn may_claim_source_evidence(&self) -> bool {
        false
    }

    /// Canonical domain-separated SHA-256 digest of this sealed lineage receipt.
    #[must_use]
    pub fn receipt_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(SOURCE_TO_TENSOR_LINEAGE_DOMAIN);
        enc.u64(self.receipt_id.0);
        enc.u64(self.owner.region_slot);
        enc.u64(self.owner.stream_id);
        enc.u64(self.leased_generation.get());
        enc.u64(self.frame_slot_id.0);
        enc.u64(self.frame_storage_id.0);
        enc.text(self.source_layout.as_str());
        enc.digest(self.decode_lineage.receipt_digest());
        enc.u64(self.steps.len() as u64);
        for step in &self.steps {
            enc.digest(step.step_chain_digest);
        }
        enc.digest(self.final_tensor_digest);
        enc.u64(self.final_shape.len() as u64);
        for &d in &self.final_shape {
            enc.u64(d as u64);
        }
        enc.u8(self.final_dtype.type_tag());
        enc.u32(self.final_source_roi.x);
        enc.u32(self.final_source_roi.y);
        enc.u32(self.final_source_roi.width);
        enc.u32(self.final_source_roi.height);
        enc.u32(self.redactions_applied);
        enc.u64(self.redaction_policy_ids.len() as u64);
        for &pid in &self.redaction_policy_ids {
            enc.u64(pid);
        }
        enc.digest(self.chain_tip_digest);
        enc.u64(self.work_units_charged);
        enc.u8(self.state.tag());
        enc.bool(self.may_claim_source_evidence());
        ContentDigest::sha256(&enc.finish())
    }

    /// Projects a spatial coordinate `(tx, ty)` in the final tensor back through every inverse
    /// crop and nearest-neighbor resize step to the exact original decoded-frame pixel rectangle,
    /// while reporting whether any privacy redaction mask covered that coordinate.
    ///
    /// # Errors
    /// Returns [`LineageError::InvalidTransform`] if `(tx, ty)` is outside final spatial bounds.
    pub fn backproject_tensor_point(
        &self,
        tx: u32,
        ty: u32,
    ) -> Result<BackprojectedSourceRegion, LineageError> {
        let (final_h, final_w) = spatial_hw(&self.final_shape, self.final_is_chw())?;
        if tx >= final_w || ty >= final_h {
            return Err(LineageError::InvalidTransform);
        }
        let mut rect = SourcePixelRect {
            x: tx,
            y: ty,
            width: 1,
            height: 1,
        };
        let mut covering_redactions = 0u32;

        for step in self.steps.iter().rev() {
            match step.op {
                TransformOp::ExtractLumaPlane
                | TransformOp::ExtractRgbPlane
                | TransformOp::NormalizeToF32 { .. }
                | TransformOp::HwcToChw => {}
                TransformOp::RedactMask {
                    x,
                    y,
                    width,
                    height,
                    ..
                } => {
                    let mask = SourcePixelRect {
                        x,
                        y,
                        width,
                        height,
                    };
                    if rect.intersects(&mask) {
                        covering_redactions = covering_redactions.saturating_add(1);
                    }
                }
                TransformOp::Crop { x, y, .. } => {
                    rect.x = rect
                        .x
                        .checked_add(x)
                        .ok_or(LineageError::ArithmeticOverflow)?;
                    rect.y = rect
                        .y
                        .checked_add(y)
                        .ok_or(LineageError::ArithmeticOverflow)?;
                }
                TransformOp::ResizeNearest {
                    dst_width,
                    dst_height,
                } => {
                    let (src_h, src_w) = spatial_hw(&step.input_shape, false)?;
                    let x0 = map_nearest_coord(rect.x, src_w, dst_width)?;
                    let y0 = map_nearest_coord(rect.y, src_h, dst_height)?;
                    let x_last = map_nearest_coord(
                        rect.x
                            .checked_add(rect.width.saturating_sub(1))
                            .ok_or(LineageError::ArithmeticOverflow)?,
                        src_w,
                        dst_width,
                    )?;
                    let y_last = map_nearest_coord(
                        rect.y
                            .checked_add(rect.height.saturating_sub(1))
                            .ok_or(LineageError::ArithmeticOverflow)?,
                        src_h,
                        dst_height,
                    )?;
                    rect = SourcePixelRect {
                        x: x0,
                        y: y0,
                        width: x_last.saturating_sub(x0).saturating_add(1),
                        height: y_last.saturating_sub(y0).saturating_add(1),
                    };
                }
            }
        }

        let bounded = SourcePixelRect::checked_within(
            rect.x,
            rect.y,
            rect.width,
            rect.height,
            self.decode_lineage.width,
            self.decode_lineage.height,
        )?;
        Ok(BackprojectedSourceRegion {
            source_rect: bounded,
            intersects_redaction: covering_redactions > 0,
            covering_redaction_count: covering_redactions,
        })
    }

    /// Cryptographically and deterministically verifies this lineage receipt against an immutable
    /// [`FrameLease`] and candidate [`Tensor`] via full hash-chain checks AND full scalar replay.
    ///
    /// # Errors
    /// Fails closed on authority denial, stale/mismatched generation, lab digests, quarantined or
    /// indeterminate state, source/slot/storage mismatch, broken step hash chain, work-budget
    /// overrun, cancellation, or any bit divergence between the replayed and candidate tensors.
    pub fn verify_against_lease_and_tensor(
        &self,
        authorized: bool,
        lease: &FrameLease,
        candidate_tensor: &Tensor,
        work_budget: u64,
        mut current_generation: impl FnMut() -> Generation,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> Result<LineageVerificationVerdict, LineageError> {
        if !authorized {
            return Err(LineageError::Unauthorized);
        }
        match self.state {
            LineageState::Verified => {}
            LineageState::Cancelled => return Err(LineageError::Cancelled),
            LineageState::Indeterminate => return Err(LineageError::Indeterminate),
            LineageState::Quarantined => return Err(LineageError::Quarantined),
        }
        let observed_gen = current_generation();
        if observed_gen != self.leased_generation {
            return Err(LineageError::StaleGeneration {
                leased: self.leased_generation,
                current: observed_gen,
            });
        }
        if lease.generation() != self.leased_generation {
            return Err(LineageError::GenerationMismatch {
                expected: self.leased_generation,
                actual: lease.generation(),
            });
        }
        if candidate_tensor.generation() != self.leased_generation {
            return Err(LineageError::GenerationMismatch {
                expected: self.leased_generation,
                actual: candidate_tensor.generation(),
            });
        }
        if self
            .decode_lineage
            .source_span
            .source_digest
            .is_laboratory()
            || self.decode_lineage.pixel_sha256.is_laboratory()
            || self.final_tensor_digest.is_laboratory()
            || self.chain_tip_digest.is_laboratory()
        {
            return Err(LineageError::LaboratoryDigestRefused);
        }
        if self.steps.is_empty() || self.steps.len() > MAX_TRANSFORM_STEPS {
            return Err(LineageError::InvalidTransform);
        }
        if self.frame_slot_id != lease.slot_id()
            || self.frame_storage_id != lease.storage_id()
            || self.source_layout != lease.layout()
            || self.decode_lineage != *lease.lineage()
        {
            return Err(LineageError::SourceLineageMismatch);
        }

        // 1. Verify cryptographic step hash chain linkage before replaying.
        let mut expected_prev = self.decode_lineage.receipt_digest();
        let mut expected_in_digest = self.decode_lineage.pixel_sha256;
        for (idx, step) in self.steps.iter().enumerate() {
            let expected_idx = u32::try_from(idx).map_err(|_| LineageError::ArithmeticOverflow)?;
            if step.step_index != expected_idx
                || step.generation != self.leased_generation
                || step.previous_chain_digest != expected_prev
                || step.input_canonical_digest != expected_in_digest
                || step.recompute_chain_digest() != step.step_chain_digest
            {
                return Err(LineageError::ChainDigestMismatch {
                    step_index: expected_idx,
                });
            }
            expected_prev = step.step_chain_digest;
            expected_in_digest = step.output_canonical_digest;
        }
        if expected_prev != self.chain_tip_digest {
            return Err(LineageError::ChainDigestMismatch {
                step_index: u32::try_from(self.steps.len().saturating_sub(1)).unwrap_or(0),
            });
        }

        // 2. Verify candidate tensor canonical digest matches receipt commitment.
        let contiguous_candidate = candidate_tensor.to_contiguous()?;
        let candidate_digest = tensor_canonical_digest(&contiguous_candidate)?;
        if candidate_digest != self.final_tensor_digest
            || contiguous_candidate.shape().dims() != self.final_shape.as_slice()
            || contiguous_candidate.dtype() != self.final_dtype
        {
            return Err(LineageError::ReplayTensorMismatch);
        }

        // 3. Full deterministic scalar replay directly from the immutable FrameLease!
        let ops: Vec<TransformOp> = self.steps.iter().map(|s| s.op).collect();
        let mut replay_engine = SourceToTensorPipeline::new(true, work_budget)?;
        let (replayed_tensor, replayed_receipt) = replay_engine.execute(
            true,
            self.owner,
            lease,
            &ops,
            &mut current_generation,
            &mut is_cancelled,
        )?;
        let replayed_digest = tensor_canonical_digest(&replayed_tensor)?;
        if replayed_digest != candidate_digest
            || replayed_receipt.chain_tip_digest != self.chain_tip_digest
            || replayed_receipt.final_source_roi != self.final_source_roi
            || replayed_receipt.redactions_applied != self.redactions_applied
            || replayed_receipt.redaction_policy_ids != self.redaction_policy_ids
        {
            return Err(LineageError::ReplayTensorMismatch);
        }

        Ok(LineageVerificationVerdict {
            receipt_digest: self.receipt_digest(),
            replayed_tensor_digest: replayed_digest,
            steps_verified: u32::try_from(self.steps.len()).unwrap_or(u32::MAX),
            redactions_verified: self.redactions_applied,
            work_units_verified: replayed_receipt.work_units_charged,
        })
    }

    /// Secret-free single-line JSONL record for structured E2E and audit transcripts.
    #[must_use]
    pub fn to_jsonl_line(&self, scenario: &str, repro: &str) -> String {
        format!(
            "{{\"schema\":\"{}\",\"scenario\":{},\"receiptId\":{},\"leasedGeneration\":{},\"frameSlotId\":{},\"sourceDigest\":\"{}\",\"sourceByteStart\":{},\"sourceByteEnd\":{},\"stepCount\":{},\"finalTensorDigest\":\"{}\",\"finalRoi\":[{},{},{},{}],\"redactionsApplied\":{},\"workUnitsCharged\":{},\"state\":\"{}\",\"mayClaimSourceEvidence\":false,\"receiptDigest\":\"{}\",\"repro\":{}}}",
            SOURCE_TO_TENSOR_LINEAGE_DOMAIN,
            json_escape(scenario),
            self.receipt_id.0,
            self.leased_generation.get(),
            self.frame_slot_id.0,
            self.decode_lineage.source_span.source_digest.to_text(),
            self.decode_lineage.source_span.byte_start,
            self.decode_lineage.source_span.byte_end,
            self.steps.len(),
            self.final_tensor_digest.to_text(),
            self.final_source_roi.x,
            self.final_source_roi.y,
            self.final_source_roi.width,
            self.final_source_roi.height,
            self.redactions_applied,
            self.work_units_charged,
            self.state.as_str(),
            self.receipt_digest().to_text(),
            json_escape(repro),
        )
    }

    fn final_is_chw(&self) -> bool {
        self.steps
            .iter()
            .any(|s| matches!(s.op, TransformOp::HwcToChw))
    }
}

/// Deterministic proof verdict returned when full chain + scalar replay verification succeeds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LineageVerificationVerdict {
    /// Verified receipt digest.
    pub receipt_digest: ContentDigest,
    /// Replayed canonical tensor digest matching the candidate tensor bit-for-bit.
    pub replayed_tensor_digest: ContentDigest,
    /// Number of hash-chained transform steps replayed and verified.
    pub steps_verified: u32,
    /// Number of privacy redaction masks verified in the chain.
    pub redactions_verified: u32,
    /// Exact work units consumed during replay verification.
    pub work_units_verified: u64,
}

/// Deterministic scalar source-to-tensor transform executor and lineage prover (`FSS-120`).
#[derive(Debug)]
pub struct SourceToTensorPipeline {
    work_budget: u64,
    next_receipt_id: u64,
    state: LineageState,
}

impl SourceToTensorPipeline {
    /// Constructs a bounded source-to-tensor lineage executor.
    ///
    /// # Errors
    /// Returns [`LineageError::Unauthorized`] or [`LineageError::InvalidTransform`].
    pub fn new(authorized: bool, work_budget: u64) -> Result<Self, LineageError> {
        if !authorized {
            return Err(LineageError::Unauthorized);
        }
        if work_budget == 0 || work_budget > MAX_LINEAGE_WORK_UNITS {
            return Err(LineageError::InvalidTransform);
        }
        Ok(Self {
            work_budget,
            next_receipt_id: 1,
            state: LineageState::Verified,
        })
    }

    /// Current executor lifecycle state.
    #[must_use]
    pub const fn state(&self) -> LineageState {
        self.state
    }

    /// Marks the executor indeterminate pending reconciliation.
    pub fn mark_indeterminate(&mut self) {
        if self.state != LineageState::Quarantined {
            self.state = LineageState::Indeterminate;
        }
    }

    /// Permanently quarantines the executor fail-closed.
    pub fn quarantine(&mut self) {
        self.state = LineageState::Quarantined;
    }

    /// Executes an ordered sequence of deterministic scalar transforms starting from an immutable
    /// generation-leased [`FrameLease`], emitting a contiguous [`Tensor`] and sealed
    /// [`SourceToTensorLineageReceipt`].
    ///
    /// # Errors
    /// Refuses unauthorized callers, stale generations, lab digests, malformed transform plans,
    /// work-budget exhaustion, cancellation, or quarantined/indeterminate state.
    pub fn execute(
        &mut self,
        authorized: bool,
        owner: BufferOwnerId,
        lease: &FrameLease,
        ops: &[TransformOp],
        mut current_generation: impl FnMut() -> Generation,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> Result<(Tensor, SourceToTensorLineageReceipt), LineageError> {
        if !authorized {
            return Err(LineageError::Unauthorized);
        }
        match self.state {
            LineageState::Verified => {}
            LineageState::Cancelled => return Err(LineageError::Cancelled),
            LineageState::Indeterminate => return Err(LineageError::Indeterminate),
            LineageState::Quarantined => return Err(LineageError::Quarantined),
        }
        if owner.region_slot == 0 || owner.stream_id == 0 {
            return Err(LineageError::InvalidTransform);
        }
        if ops.is_empty() || ops.len() > MAX_TRANSFORM_STEPS {
            return Err(LineageError::InvalidTransform);
        }
        let generation = lease.generation();
        let observed_gen = current_generation();
        if observed_gen != generation {
            return Err(LineageError::StaleGeneration {
                leased: generation,
                current: observed_gen,
            });
        }
        if lease.lineage().source_span.source_digest.is_laboratory()
            || lease.lineage().pixel_sha256.is_laboratory()
            || lease.lineage().contract_digest.is_laboratory()
        {
            return Err(LineageError::LaboratoryDigestRefused);
        }
        if lease.lineage().pixel_sha256.algorithm() != DigestAlgorithm::Sha256 {
            return Err(LineageError::InvalidTransform);
        }

        let mut current_tensor: Option<Tensor> = None;
        let mut is_chw = false;
        let mut current_roi = SourcePixelRect {
            x: 0,
            y: 0,
            width: lease.width(),
            height: lease.height(),
        };
        let mut prev_chain = lease.lineage().receipt_digest();
        let mut prev_digest = lease.lineage().pixel_sha256;
        let mut work_spent = 0u64;
        let mut redactions_applied = 0u32;
        let mut redaction_policy_ids = Vec::new();
        let mut step_receipts = Vec::with_capacity(ops.len());

        for (idx, &op) in ops.iter().enumerate() {
            let observed = current_generation();
            if observed != generation {
                return Err(LineageError::StaleGeneration {
                    leased: generation,
                    current: observed,
                });
            }
            if is_cancelled() {
                self.state = LineageState::Cancelled;
                return Err(LineageError::Cancelled);
            }

            let step_index = u32::try_from(idx).map_err(|_| LineageError::ArithmeticOverflow)?;
            let (in_shape, in_dtype, next_tensor, step_work, next_roi, next_is_chw) = match op {
                TransformOp::ExtractLumaPlane => {
                    if current_tensor.is_some() {
                        return Err(LineageError::InvalidTransform);
                    }
                    let y_bytes = lease.plane_bytes(0, observed)?;
                    if !matches!(
                        lease.layout(),
                        PixelLayout::I420 | PixelLayout::Nv12 | PixelLayout::Gray8
                    ) {
                        return Err(LineageError::InvalidTransform);
                    }
                    let work = u64::from(lease.width())
                        .checked_mul(u64::from(lease.height()))
                        .ok_or(LineageError::ArithmeticOverflow)?;
                    check_work_budget(work_spent, work, self.work_budget)?;
                    let h = usize::try_from(lease.height())
                        .map_err(|_| LineageError::InvalidTransform)?;
                    let w = usize::try_from(lease.width())
                        .map_err(|_| LineageError::InvalidTransform)?;
                    let tensor = make_u8_tensor(vec![h, w], y_bytes.to_vec(), generation)?;
                    (vec![h, w], DType::U8, tensor, work, current_roi, false)
                }
                TransformOp::ExtractRgbPlane => {
                    if current_tensor.is_some() {
                        return Err(LineageError::InvalidTransform);
                    }
                    let work = u64::from(lease.width())
                        .checked_mul(u64::from(lease.height()))
                        .and_then(|v| v.checked_mul(3))
                        .ok_or(LineageError::ArithmeticOverflow)?;
                    check_work_budget(work_spent, work, self.work_budget)?;
                    let rgb = extract_rgb_bytes(lease, observed)?;
                    let h = usize::try_from(lease.height())
                        .map_err(|_| LineageError::InvalidTransform)?;
                    let w = usize::try_from(lease.width())
                        .map_err(|_| LineageError::InvalidTransform)?;
                    let tensor = make_u8_tensor(vec![h, w, 3], rgb, generation)?;
                    (vec![h, w], DType::U8, tensor, work, current_roi, false)
                }
                TransformOp::Crop {
                    x,
                    y,
                    width,
                    height,
                } => {
                    let Some(ref src) = current_tensor else {
                        return Err(LineageError::InvalidTransform);
                    };
                    if is_chw || src.dtype() != DType::U8 {
                        return Err(LineageError::InvalidTransform);
                    }
                    let (src_h, src_w, channels) = hwc_dims(src.shape().dims())?;
                    let _ = SourcePixelRect::checked_within(x, y, width, height, src_w, src_h)?;
                    let work = u64::from(width)
                        .checked_mul(u64::from(height))
                        .and_then(|v| v.checked_mul(u64::from(channels)))
                        .ok_or(LineageError::ArithmeticOverflow)?;
                    check_work_budget(work_spent, work, self.work_budget)?;
                    let cropped = crop_u8(src, x, y, width, height, channels)?;
                    // Project crop ROI into original frame coordinates conservatively.
                    let mapped_x = current_roi
                        .x
                        .checked_add(
                            u32::try_from(
                                u64::from(x).saturating_mul(u64::from(current_roi.width))
                                    / u64::from(src_w),
                            )
                            .unwrap_or(0),
                        )
                        .ok_or(LineageError::ArithmeticOverflow)?;
                    let mapped_y = current_roi
                        .y
                        .checked_add(
                            u32::try_from(
                                u64::from(y).saturating_mul(u64::from(current_roi.height))
                                    / u64::from(src_h),
                            )
                            .unwrap_or(0),
                        )
                        .ok_or(LineageError::ArithmeticOverflow)?;
                    let mapped_w = u32::try_from(
                        u64::from(width)
                            .saturating_mul(u64::from(current_roi.width))
                            .div_ceil(u64::from(src_w)),
                    )
                    .unwrap_or(1)
                    .max(1)
                    .min(lease.width().saturating_sub(mapped_x));
                    let mapped_h = u32::try_from(
                        u64::from(height)
                            .saturating_mul(u64::from(current_roi.height))
                            .div_ceil(u64::from(src_h)),
                    )
                    .unwrap_or(1)
                    .max(1)
                    .min(lease.height().saturating_sub(mapped_y));
                    let next_roi = SourcePixelRect::checked_within(
                        mapped_x,
                        mapped_y,
                        mapped_w,
                        mapped_h,
                        lease.width(),
                        lease.height(),
                    )?;
                    (
                        src.shape().dims().to_vec(),
                        src.dtype(),
                        cropped,
                        work,
                        next_roi,
                        false,
                    )
                }
                TransformOp::RedactMask {
                    x,
                    y,
                    width,
                    height,
                    fill_value,
                    policy_id,
                } => {
                    let Some(ref src) = current_tensor else {
                        return Err(LineageError::InvalidTransform);
                    };
                    if is_chw || src.dtype() != DType::U8 || policy_id == 0 {
                        return Err(LineageError::InvalidTransform);
                    }
                    let (src_h, src_w, channels) = hwc_dims(src.shape().dims())?;
                    let _ = SourcePixelRect::checked_within(x, y, width, height, src_w, src_h)?;
                    let work = u64::from(src_w)
                        .checked_mul(u64::from(src_h))
                        .and_then(|v| v.checked_mul(u64::from(channels)))
                        .ok_or(LineageError::ArithmeticOverflow)?;
                    check_work_budget(work_spent, work, self.work_budget)?;
                    let redacted = redact_u8(src, x, y, width, height, channels, fill_value)?;
                    redactions_applied = redactions_applied
                        .checked_add(1)
                        .ok_or(LineageError::ArithmeticOverflow)?;
                    redaction_policy_ids.push(policy_id);
                    (
                        src.shape().dims().to_vec(),
                        src.dtype(),
                        redacted,
                        work,
                        current_roi,
                        false,
                    )
                }
                TransformOp::ResizeNearest {
                    dst_width,
                    dst_height,
                } => {
                    let Some(ref src) = current_tensor else {
                        return Err(LineageError::InvalidTransform);
                    };
                    if is_chw
                        || src.dtype() != DType::U8
                        || dst_width == 0
                        || dst_height == 0
                        || dst_width > MAX_FRAME_WIDTH
                        || dst_height > MAX_FRAME_HEIGHT
                    {
                        return Err(LineageError::InvalidTransform);
                    }
                    let (_, _, channels) = hwc_dims(src.shape().dims())?;
                    let work = u64::from(dst_width)
                        .checked_mul(u64::from(dst_height))
                        .and_then(|v| v.checked_mul(u64::from(channels)))
                        .ok_or(LineageError::ArithmeticOverflow)?;
                    check_work_budget(work_spent, work, self.work_budget)?;
                    let resized = resize_nearest_u8(src, dst_width, dst_height, channels)?;
                    (
                        src.shape().dims().to_vec(),
                        src.dtype(),
                        resized,
                        work,
                        current_roi,
                        false,
                    )
                }
                TransformOp::NormalizeToF32 {
                    scale_num,
                    scale_den,
                    offset_num,
                    offset_den,
                } => {
                    let Some(ref src) = current_tensor else {
                        return Err(LineageError::InvalidTransform);
                    };
                    if src.dtype() != DType::U8 || scale_den == 0 || offset_den == 0 {
                        return Err(LineageError::InvalidTransform);
                    }
                    let elems = src.num_elements()? as u64;
                    check_work_budget(work_spent, elems, self.work_budget)?;
                    let norm =
                        normalize_u8_to_f32(src, scale_num, scale_den, offset_num, offset_den)?;
                    (
                        src.shape().dims().to_vec(),
                        src.dtype(),
                        norm,
                        elems,
                        current_roi,
                        is_chw,
                    )
                }
                TransformOp::HwcToChw => {
                    let Some(ref src) = current_tensor else {
                        return Err(LineageError::InvalidTransform);
                    };
                    if is_chw || src.rank() != 3 {
                        return Err(LineageError::InvalidTransform);
                    }
                    let elems = src.num_elements()? as u64;
                    check_work_budget(work_spent, elems, self.work_budget)?;
                    let chw = hwc_to_chw(src)?;
                    (
                        src.shape().dims().to_vec(),
                        src.dtype(),
                        chw,
                        elems,
                        current_roi,
                        true,
                    )
                }
            };

            work_spent = work_spent
                .checked_add(step_work)
                .ok_or(LineageError::ArithmeticOverflow)?;
            let out_digest = tensor_canonical_digest(&next_tensor)?;
            let out_shape = next_tensor.shape().dims().to_vec();
            let out_dtype = next_tensor.dtype();

            let mut step_receipt = TransformStepReceipt {
                step_index,
                op,
                input_canonical_digest: prev_digest,
                output_canonical_digest: out_digest,
                input_shape: in_shape,
                output_shape: out_shape,
                input_dtype: in_dtype,
                output_dtype: out_dtype,
                generation,
                active_source_roi: next_roi,
                work_units: step_work,
                previous_chain_digest: prev_chain,
                step_chain_digest: ContentDigest::sha256(&[]),
            };
            step_receipt.step_chain_digest = step_receipt.recompute_chain_digest();
            prev_chain = step_receipt.step_chain_digest;
            prev_digest = out_digest;
            current_roi = next_roi;
            is_chw = next_is_chw;
            current_tensor = Some(next_tensor);
            step_receipts.push(step_receipt);
        }

        let final_tensor = current_tensor.ok_or(LineageError::InvalidTransform)?;
        let final_gen = current_generation();
        if final_gen != generation {
            return Err(LineageError::StaleGeneration {
                leased: generation,
                current: final_gen,
            });
        }
        let receipt_id = LineageReceiptId(self.next_receipt_id);
        self.next_receipt_id = self
            .next_receipt_id
            .checked_add(1)
            .ok_or(LineageError::ArithmeticOverflow)?;

        let receipt = SourceToTensorLineageReceipt {
            receipt_id,
            owner,
            leased_generation: generation,
            frame_slot_id: lease.slot_id(),
            frame_storage_id: lease.storage_id(),
            source_layout: lease.layout(),
            decode_lineage: *lease.lineage(),
            steps: step_receipts,
            final_tensor_digest: prev_digest,
            final_shape: final_tensor.shape().dims().to_vec(),
            final_dtype: final_tensor.dtype(),
            final_source_roi: current_roi,
            redactions_applied,
            redaction_policy_ids,
            chain_tip_digest: prev_chain,
            work_units_charged: work_spent,
            state: LineageState::Verified,
        };
        Ok((final_tensor, receipt))
    }

    /// Executes the source-to-tensor transform pipeline AND atomically accounts the derived
    /// output tensor in an `FSS-058` [`BufferAccountingLedger`] bound to the lineage receipt
    /// digest. Any refusal rolls back accounting with zero byte leak.
    ///
    /// # Errors
    /// Returns [`LineageError`] on pipeline, generation, cancellation, or accounting refusal.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_accounted(
        &mut self,
        authorized: bool,
        owner: BufferOwnerId,
        output_class: BufferClass,
        lease: &FrameLease,
        ops: &[TransformOp],
        ledger: &mut BufferAccountingLedger,
        idempotency_key: u64,
        mut current_generation: impl FnMut() -> Generation,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> Result<(Tensor, SourceToTensorLineageReceipt, AllocationReceipt), LineageError> {
        let (tensor, receipt) = self.execute(
            authorized,
            owner,
            lease,
            ops,
            &mut current_generation,
            &mut is_cancelled,
        )?;
        let bytes = tensor.view().storage().len() as u64;
        let reserved = ledger.reserve(
            authorized,
            BufferReservationSpec {
                owner,
                class: output_class,
                generation: tensor.generation(),
                bytes,
                source_lineage_digest: receipt.receipt_digest(),
                shared_storage: None,
                idempotency_key,
            },
            &mut current_generation,
            &mut is_cancelled,
        )?;
        match ledger.commit_tensor(
            authorized,
            reserved.allocation_id,
            &tensor,
            &mut current_generation,
            &mut is_cancelled,
        ) {
            Ok(alloc_receipt) => Ok((tensor, receipt, alloc_receipt)),
            Err(err) => {
                let _ = ledger.release(true, reserved.allocation_id, owner, || tensor.generation());
                Err(LineageError::Accounting(err))
            }
        }
    }
}

fn check_work_budget(spent: u64, next: u64, budget: u64) -> Result<(), LineageError> {
    let required = spent
        .checked_add(next)
        .ok_or(LineageError::ArithmeticOverflow)?;
    if required > budget {
        return Err(LineageError::WorkBudgetExceeded { required, budget });
    }
    Ok(())
}

fn hwc_dims(dims: &[usize]) -> Result<(u32, u32, u32), LineageError> {
    match dims {
        [h, w] => Ok((
            u32::try_from(*h).map_err(|_| LineageError::InvalidTransform)?,
            u32::try_from(*w).map_err(|_| LineageError::InvalidTransform)?,
            1,
        )),
        [h, w, c] => Ok((
            u32::try_from(*h).map_err(|_| LineageError::InvalidTransform)?,
            u32::try_from(*w).map_err(|_| LineageError::InvalidTransform)?,
            u32::try_from(*c).map_err(|_| LineageError::InvalidTransform)?,
        )),
        _ => Err(LineageError::InvalidTransform),
    }
}

fn spatial_hw(dims: &[usize], is_chw: bool) -> Result<(u32, u32), LineageError> {
    match (dims, is_chw) {
        ([h, w], false) | ([h, w, _], false) => Ok((
            u32::try_from(*h).map_err(|_| LineageError::InvalidTransform)?,
            u32::try_from(*w).map_err(|_| LineageError::InvalidTransform)?,
        )),
        ([_, h, w], true) => Ok((
            u32::try_from(*h).map_err(|_| LineageError::InvalidTransform)?,
            u32::try_from(*w).map_err(|_| LineageError::InvalidTransform)?,
        )),
        _ => Err(LineageError::InvalidTransform),
    }
}

fn map_nearest_coord(dst: u32, src_len: u32, dst_len: u32) -> Result<u32, LineageError> {
    if dst_len == 0 || src_len == 0 {
        return Err(LineageError::InvalidTransform);
    }
    let val = u64::from(dst)
        .checked_mul(u64::from(src_len))
        .ok_or(LineageError::ArithmeticOverflow)?
        / u64::from(dst_len);
    let clamped = val.min(u64::from(src_len - 1));
    u32::try_from(clamped).map_err(|_| LineageError::ArithmeticOverflow)
}

fn make_u8_tensor(
    dims: Vec<usize>,
    bytes: Vec<u8>,
    generation: Generation,
) -> Result<Tensor, LineageError> {
    if bytes.len() > MAX_STORAGE_BYTES {
        return Err(LineageError::InvalidTransform);
    }
    let shape = Shape::new(dims)?;
    let storage = Arc::new(TensorStorage::from_vec(bytes, generation)?);
    let strides = Strides::from_shape_row_major(&shape)?;
    let view = TensorView::new(storage, 0, DType::U8, shape, strides, generation)?;
    Ok(Tensor::from_view(view))
}

fn extract_rgb_bytes(lease: &FrameLease, generation: Generation) -> Result<Vec<u8>, LineageError> {
    let w = usize::try_from(lease.width()).map_err(|_| LineageError::InvalidTransform)?;
    let h = usize::try_from(lease.height()).map_err(|_| LineageError::InvalidTransform)?;
    let out_len = w
        .checked_mul(h)
        .and_then(|v| v.checked_mul(3))
        .ok_or(LineageError::ArithmeticOverflow)?;
    if out_len > MAX_STORAGE_BYTES {
        return Err(LineageError::InvalidTransform);
    }

    match lease.layout() {
        PixelLayout::Rgb8 => Ok(lease.as_bytes(generation)?.to_vec()),
        PixelLayout::Rgba8 => {
            let rgba = lease.as_bytes(generation)?;
            let mut out = Vec::with_capacity(out_len);
            for px in rgba.as_chunks::<4>().0 {
                out.extend_from_slice(&px[..3]);
            }
            Ok(out)
        }
        PixelLayout::Gray8 => {
            let y = lease.plane_bytes(0, generation)?;
            let mut out = Vec::with_capacity(out_len);
            for &luma in y {
                out.push(luma);
                out.push(luma);
                out.push(luma);
            }
            Ok(out)
        }
        PixelLayout::I420 => {
            let y_plane = lease.plane_bytes(0, generation)?;
            let u_plane = lease.plane_bytes(1, generation)?;
            let v_plane = lease.plane_bytes(2, generation)?;
            let cw = w / 2;
            let mut out = Vec::with_capacity(out_len);
            for row in 0..h {
                for col in 0..w {
                    let y = y_plane[row * w + col];
                    let ci = (row / 2) * cw + (col / 2);
                    let (r, g, b) = yuv_bt601_to_rgb8(y, u_plane[ci], v_plane[ci]);
                    out.push(r);
                    out.push(g);
                    out.push(b);
                }
            }
            Ok(out)
        }
        PixelLayout::Nv12 => {
            let y_plane = lease.plane_bytes(0, generation)?;
            let uv_plane = lease.plane_bytes(1, generation)?;
            let mut out = Vec::with_capacity(out_len);
            for row in 0..h {
                for col in 0..w {
                    let y = y_plane[row * w + col];
                    let ci = (row / 2) * w + (col / 2) * 2;
                    let (r, g, b) = yuv_bt601_to_rgb8(y, uv_plane[ci], uv_plane[ci + 1]);
                    out.push(r);
                    out.push(g);
                    out.push(b);
                }
            }
            Ok(out)
        }
    }
}

/// Deterministic integer BT.601 limited-range YUV -> RGB8 conversion (no floats).
const fn yuv_bt601_to_rgb8(y: u8, u: u8, v: u8) -> (u8, u8, u8) {
    let c = (y as i32) - 16;
    let d = (u as i32) - 128;
    let e = (v as i32) - 128;
    let r = (298 * c + 409 * e + 128) >> 8;
    let g = (298 * c - 100 * d - 208 * e + 128) >> 8;
    let b = (298 * c + 516 * d + 128) >> 8;
    (clamp_u8(r), clamp_u8(g), clamp_u8(b))
}

const fn clamp_u8(v: i32) -> u8 {
    if v < 0 {
        0
    } else if v > 255 {
        255
    } else {
        v as u8
    }
}

fn crop_u8(
    src: &Tensor,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
    channels: u32,
) -> Result<Tensor, LineageError> {
    let (_, src_w, _) = hwc_dims(src.shape().dims())?;
    let src_bytes = src.view().storage().as_slice();
    let sw = src_w as usize;
    let ch = channels as usize;
    let ox = x as usize;
    let oy = y as usize;
    let cw = width as usize;
    let ch_h = height as usize;
    let out_len = cw
        .checked_mul(ch_h)
        .and_then(|v| v.checked_mul(ch))
        .ok_or(LineageError::ArithmeticOverflow)?;
    let mut out = Vec::with_capacity(out_len);
    for row in 0..ch_h {
        let start = ((oy + row) * sw + ox) * ch;
        let end = start + cw * ch;
        out.extend_from_slice(&src_bytes[start..end]);
    }
    let dims = if src.rank() == 2 {
        vec![ch_h, cw]
    } else {
        vec![ch_h, cw, ch]
    };
    make_u8_tensor(dims, out, src.generation())
}

fn redact_u8(
    src: &Tensor,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
    channels: u32,
    fill_value: u8,
) -> Result<Tensor, LineageError> {
    let (_, src_w, _) = hwc_dims(src.shape().dims())?;
    let mut out = src.view().storage().as_slice().to_vec();
    let sw = src_w as usize;
    let ch = channels as usize;
    let ox = x as usize;
    let oy = y as usize;
    let mw = width as usize;
    let mh = height as usize;
    for row in 0..mh {
        let start = ((oy + row) * sw + ox) * ch;
        let end = start + mw * ch;
        out[start..end].fill(fill_value);
    }
    make_u8_tensor(src.shape().dims().to_vec(), out, src.generation())
}

fn resize_nearest_u8(
    src: &Tensor,
    dst_width: u32,
    dst_height: u32,
    channels: u32,
) -> Result<Tensor, LineageError> {
    let (src_h, src_w, _) = hwc_dims(src.shape().dims())?;
    let src_bytes = src.view().storage().as_slice();
    let sw = src_w as usize;
    let dw = dst_width as usize;
    let dh = dst_height as usize;
    let ch = channels as usize;
    let out_len = dw
        .checked_mul(dh)
        .and_then(|v| v.checked_mul(ch))
        .ok_or(LineageError::ArithmeticOverflow)?;
    if out_len > MAX_STORAGE_BYTES {
        return Err(LineageError::InvalidTransform);
    }
    let mut out = Vec::with_capacity(out_len);
    for dy in 0..dst_height {
        let sy = map_nearest_coord(dy, src_h, dst_height)? as usize;
        for dx in 0..dst_width {
            let sx = map_nearest_coord(dx, src_w, dst_width)? as usize;
            let start = (sy * sw + sx) * ch;
            out.extend_from_slice(&src_bytes[start..start + ch]);
        }
    }
    let dims = if src.rank() == 2 {
        vec![dh, dw]
    } else {
        vec![dh, dw, ch]
    };
    make_u8_tensor(dims, out, src.generation())
}

fn normalize_u8_to_f32(
    src: &Tensor,
    scale_num: i32,
    scale_den: u32,
    offset_num: i32,
    offset_den: u32,
) -> Result<Tensor, LineageError> {
    let src_bytes = src.view().storage().as_slice();
    let out_bytes = src_bytes
        .len()
        .checked_mul(4)
        .ok_or(LineageError::ArithmeticOverflow)?;
    if out_bytes > MAX_STORAGE_BYTES {
        return Err(TensorError::AllocationLimitExceeded {
            requested_bytes: out_bytes,
            max_bytes: MAX_STORAGE_BYTES,
        }
        .into());
    }
    let scale = f64::from(scale_num) / f64::from(scale_den);
    let offset = f64::from(offset_num) / f64::from(offset_den);
    let mut vals = Vec::with_capacity(src_bytes.len());
    for &b in src_bytes {
        let v = (f64::from(b) * scale + offset) as f32;
        let canonical = if v == 0.0 { 0.0f32 } else { v };
        vals.push(canonical);
    }
    Ok(Tensor::from_values(
        src.shape().clone(),
        &vals,
        src.generation(),
    )?)
}

fn hwc_to_chw(src: &Tensor) -> Result<Tensor, LineageError> {
    let dims = src.shape().dims();
    if dims.len() != 3 {
        return Err(LineageError::InvalidTransform);
    }
    let (h, w, c) = (dims[0], dims[1], dims[2]);
    let elem_bytes = src.dtype().size_bytes();
    let src_bytes = src.view().storage().as_slice();
    let total = h
        .checked_mul(w)
        .and_then(|v| v.checked_mul(c))
        .and_then(|v| v.checked_mul(elem_bytes))
        .ok_or(LineageError::ArithmeticOverflow)?;
    if total > MAX_STORAGE_BYTES {
        return Err(LineageError::InvalidTransform);
    }
    let mut out = Vec::with_capacity(total);
    for ch in 0..c {
        for row in 0..h {
            for col in 0..w {
                let idx = ((row * w + col) * c + ch) * elem_bytes;
                out.extend_from_slice(&src_bytes[idx..idx + elem_bytes]);
            }
        }
    }
    let new_shape = Shape::new([c, h, w])?;
    let storage = Arc::new(TensorStorage::from_vec(out, src.generation())?);
    let strides = Strides::from_shape_row_major(&new_shape)?;
    let view = TensorView::new(
        storage,
        0,
        src.dtype(),
        new_shape,
        strides,
        src.generation(),
    )?;
    Ok(Tensor::from_view(view))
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
    fn source_pixel_rect_bounds_and_nearest_coord_mapping_are_exact() -> Result<(), LineageError> {
        let r = SourcePixelRect::checked_within(4, 6, 10, 12, 32, 24)?;
        assert!(r.intersects(&SourcePixelRect {
            x: 13,
            y: 17,
            width: 2,
            height: 2,
        }));
        assert!(!r.intersects(&SourcePixelRect {
            x: 14,
            y: 6,
            width: 2,
            height: 2,
        }));
        assert_eq!(
            SourcePixelRect::checked_within(28, 0, 8, 8, 32, 24),
            Err(LineageError::InvalidTransform)
        );
        assert_eq!(map_nearest_coord(0, 16, 8)?, 0);
        assert_eq!(map_nearest_coord(7, 16, 8)?, 14);
        assert_eq!(yuv_bt601_to_rgb8(16, 128, 128), (0, 0, 0));
        assert_eq!(yuv_bt601_to_rgb8(235, 128, 128), (255, 255, 255));
        Ok(())
    }
}
