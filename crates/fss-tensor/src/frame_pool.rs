#![forbid(unsafe_code)]
//! Generation-leased immutable frame pools (`FSS-119` / `fss-x4a.12.18`).
//!
//! Provides a pure-Rust, generation-fenced, zero-copy immutable frame pool built directly atop
//! [`BufferAccountingLedger`](crate::accounting::BufferAccountingLedger) (`FSS-058`),
//! [`DecodedFrameLineage`](fss_core::media_kernel::DecodedFrameLineage) (`FSS-054`), and
//! [`TensorStorage`](crate::storage::TensorStorage):
//! - Checked pixel layout geometry (`I420`, `Nv12`, `Rgb8`, `Rgba8`, `Gray8`) with hostile-dimension
//!   bounds and exact SHA-256 payload verification against `DecodedFrameLineage::pixel_sha256`;
//! - Prepare -> revalidate -> commit publication reserving accounting budget before allocating
//!   immutable `Arc<TensorStorage>` backing bytes;
//! - Multi-consumer zero-copy [`FrameLease`] handles sharing the exact `StorageId` with
//!   deduplicated `0` net pool bytes charged and checked generation fencing on every byte/plane/
//!   tensor view read;
//! - Non-renumbered, permanently tombstoned [`FrameSlotId`] handles preventing stale reuse or
//!   use-after-reclaim aliasing; slots with active leases transition to `Retiring` (refusing new
//!   leases) and reclaim automatically once the final lease is released;
//! - Explicit authorization, idempotent replay vs `IdempotencyConflict`, cooperative cancellation,
//!   drain, indeterminate fencing, permanent fail-closed quarantine, quiescence closure proofs, and
//!   `INV-010` (`may_claim_source_evidence() == false`) canonical receipts.
//!
//! No ambient I/O, no wall clocks, no global mutable state, and no floats.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::Arc;

use fss_core::media_kernel::DecodedFrameLineage;
use fss_core::{CanonicalEncoder, ContentDigest, DigestAlgorithm, Generation};

use crate::accounting::{
    AccountingError, AccountingRecoveryGuidance, AccountingState, AllocationId,
    BufferAccountingLedger, BufferAccountingPolicy, BufferAccountingReceipt, BufferClass,
    BufferOwnerId, BufferPressureBand, BufferReservationSpec,
};
use crate::dtype::DType;
use crate::error::TensorError;
use crate::shape::Shape;
use crate::storage::{MAX_STORAGE_BYTES, StorageId, TensorStorage};
use crate::stride::Strides;
use crate::tensor::Tensor;
use crate::view::TensorView;

/// Canonical digest domain for frame pool policies.
pub const FRAME_POOL_POLICY_DOMAIN: &str = "fss.frame_pool_policy.v1";

/// Canonical digest domain for immutable frame slot publication receipts.
pub const FRAME_SLOT_RECEIPT_DOMAIN: &str = "fss.frame_slot_receipt.v1";

/// Canonical digest domain for generation-leased consumer handles.
pub const FRAME_LEASE_RECEIPT_DOMAIN: &str = "fss.frame_lease_receipt.v1";

/// Canonical digest domain for aggregate frame pool snapshots and quiescence proofs.
pub const FRAME_POOL_RECEIPT_DOMAIN: &str = "fss.frame_pool_receipt.v1";

/// Hard ceiling on single-frame width (8K UHD).
pub const MAX_FRAME_WIDTH: u32 = 8_192;

/// Hard ceiling on single-frame height (8K UHD).
pub const MAX_FRAME_HEIGHT: u32 = 8_192;

/// Hard ceiling on concurrent live frame slots in a single pool.
pub const MAX_POOL_SLOTS: u32 = 4_096;

/// Hard ceiling on concurrent consumer leases attached to a single slot.
pub const MAX_LEASES_PER_SLOT: u32 = 256;

/// Supported immutable pixel buffer layouts with exact checked plane geometry.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum PixelLayout {
    /// Planar 8-bit YUV 4:2:0 (`Y`, `U`, `V`); requires even `width` and `height`.
    I420,
    /// Semi-planar 8-bit YUV 4:2:0 (`Y`, interleaved `UV`); requires even `width` and `height`.
    Nv12,
    /// Packed 8-bit 3-channel RGB (`[H, W, 3]`).
    Rgb8,
    /// Packed 8-bit 4-channel RGBA (`[H, W, 4]`).
    Rgba8,
    /// Single-channel 8-bit luminance (`[H, W]`).
    Gray8,
}

impl PixelLayout {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::I420 => "i420-8bit",
            Self::Nv12 => "nv12-8bit",
            Self::Rgb8 => "rgb8",
            Self::Rgba8 => "rgba8",
            Self::Gray8 => "gray8",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::I420 => 1,
            Self::Nv12 => 2,
            Self::Rgb8 => 3,
            Self::Rgba8 => 4,
            Self::Gray8 => 5,
        }
    }

    /// Validates dimensions and computes exact expected payload byte count with checked arithmetic.
    ///
    /// # Errors
    /// Returns [`FramePoolError::InvalidGeometry`] on zero, odd-chroma, over-ceiling, or
    /// oversized dimensions.
    pub fn expected_payload_bytes(self, width: u32, height: u32) -> Result<usize, FramePoolError> {
        let planes = self.planes(width, height)?;
        let mut total = 0usize;
        for plane in planes {
            total = total
                .checked_add(plane.len_bytes)
                .ok_or(FramePoolError::InvalidGeometry)?;
        }
        if total == 0 || total > MAX_STORAGE_BYTES {
            return Err(FramePoolError::InvalidGeometry);
        }
        Ok(total)
    }

    /// Computes exact checked plane descriptors for `(width, height)`.
    ///
    /// # Errors
    /// Returns [`FramePoolError::InvalidGeometry`] on zero, odd-subsampled, or over-ceiling sizes.
    pub fn planes(
        self,
        width: u32,
        height: u32,
    ) -> Result<Vec<FramePlaneDescriptor>, FramePoolError> {
        if width == 0 || height == 0 || width > MAX_FRAME_WIDTH || height > MAX_FRAME_HEIGHT {
            return Err(FramePoolError::InvalidGeometry);
        }
        let w = usize::try_from(width).map_err(|_| FramePoolError::InvalidGeometry)?;
        let h = usize::try_from(height).map_err(|_| FramePoolError::InvalidGeometry)?;
        let luma_len = w.checked_mul(h).ok_or(FramePoolError::InvalidGeometry)?;

        let planes = match self {
            Self::I420 => {
                if !width.is_multiple_of(2) || !height.is_multiple_of(2) {
                    return Err(FramePoolError::InvalidGeometry);
                }
                let cw = w / 2;
                let ch = h / 2;
                let chroma_len = cw.checked_mul(ch).ok_or(FramePoolError::InvalidGeometry)?;
                let v_offset = luma_len
                    .checked_add(chroma_len)
                    .ok_or(FramePoolError::InvalidGeometry)?;
                let total = v_offset
                    .checked_add(chroma_len)
                    .ok_or(FramePoolError::InvalidGeometry)?;
                if total > MAX_STORAGE_BYTES {
                    return Err(FramePoolError::InvalidGeometry);
                }
                vec![
                    FramePlaneDescriptor {
                        name: "y",
                        offset_bytes: 0,
                        stride_bytes: w,
                        rows: h,
                        len_bytes: luma_len,
                    },
                    FramePlaneDescriptor {
                        name: "u",
                        offset_bytes: luma_len,
                        stride_bytes: cw,
                        rows: ch,
                        len_bytes: chroma_len,
                    },
                    FramePlaneDescriptor {
                        name: "v",
                        offset_bytes: v_offset,
                        stride_bytes: cw,
                        rows: ch,
                        len_bytes: chroma_len,
                    },
                ]
            }
            Self::Nv12 => {
                if !width.is_multiple_of(2) || !height.is_multiple_of(2) {
                    return Err(FramePoolError::InvalidGeometry);
                }
                let ch = h / 2;
                let uv_len = w.checked_mul(ch).ok_or(FramePoolError::InvalidGeometry)?;
                let total = luma_len
                    .checked_add(uv_len)
                    .ok_or(FramePoolError::InvalidGeometry)?;
                if total > MAX_STORAGE_BYTES {
                    return Err(FramePoolError::InvalidGeometry);
                }
                vec![
                    FramePlaneDescriptor {
                        name: "y",
                        offset_bytes: 0,
                        stride_bytes: w,
                        rows: h,
                        len_bytes: luma_len,
                    },
                    FramePlaneDescriptor {
                        name: "uv",
                        offset_bytes: luma_len,
                        stride_bytes: w,
                        rows: ch,
                        len_bytes: uv_len,
                    },
                ]
            }
            Self::Rgb8 => {
                let stride = w.checked_mul(3).ok_or(FramePoolError::InvalidGeometry)?;
                let len = stride
                    .checked_mul(h)
                    .ok_or(FramePoolError::InvalidGeometry)?;
                if len > MAX_STORAGE_BYTES {
                    return Err(FramePoolError::InvalidGeometry);
                }
                vec![FramePlaneDescriptor {
                    name: "rgb",
                    offset_bytes: 0,
                    stride_bytes: stride,
                    rows: h,
                    len_bytes: len,
                }]
            }
            Self::Rgba8 => {
                let stride = w.checked_mul(4).ok_or(FramePoolError::InvalidGeometry)?;
                let len = stride
                    .checked_mul(h)
                    .ok_or(FramePoolError::InvalidGeometry)?;
                if len > MAX_STORAGE_BYTES {
                    return Err(FramePoolError::InvalidGeometry);
                }
                vec![FramePlaneDescriptor {
                    name: "rgba",
                    offset_bytes: 0,
                    stride_bytes: stride,
                    rows: h,
                    len_bytes: len,
                }]
            }
            Self::Gray8 => {
                if luma_len > MAX_STORAGE_BYTES {
                    return Err(FramePoolError::InvalidGeometry);
                }
                vec![FramePlaneDescriptor {
                    name: "y",
                    offset_bytes: 0,
                    stride_bytes: w,
                    rows: h,
                    len_bytes: luma_len,
                }]
            }
        };
        Ok(planes)
    }
}

/// Checked immutable plane byte-range descriptor within a pooled frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FramePlaneDescriptor {
    /// Plane role name (`"y"`, `"u"`, `"v"`, `"uv"`, `"rgb"`, `"rgba"`).
    pub name: &'static str,
    /// Byte offset from the start of the backing [`TensorStorage`].
    pub offset_bytes: usize,
    /// Row stride in bytes.
    pub stride_bytes: usize,
    /// Plane row count.
    pub rows: usize,
    /// Exact byte length of this plane (`stride_bytes * rows`).
    pub len_bytes: usize,
}

/// Stable, monotonic, non-renumbered frame slot identity.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct FrameSlotId(pub u64);

/// Stable, monotonic consumer lease identity.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct FrameLeaseId(pub u64);

/// Explicit lifecycle state of an immutable frame slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameSlotState {
    /// Published and immutable; accepting new consumer leases within the pinned generation.
    Published,
    /// Producer retired the slot; refuses new leases and reclaims automatically on final release.
    Retiring,
    /// Reclaimed and permanently tombstoned; never renumbered or reused.
    Reclaimed,
}

impl FrameSlotState {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Published => "published",
            Self::Retiring => "retiring",
            Self::Reclaimed => "reclaimed",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Published => 1,
            Self::Retiring => 2,
            Self::Reclaimed => 3,
        }
    }
}

/// Explicit lifecycle state of a [`GenerationFramePool`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FramePoolState {
    /// Accepting frame publications, consumer leases, retirements, and releases.
    Active,
    /// Rejecting new publications and new leases while allowing retirements and lease releases.
    Draining,
    /// Cooperatively cancelled; rejecting new publications/leases while permitting cleanup releases.
    Cancelled,
    /// Quiescently closed with zero live slots, zero live leases, and closed accounting ledger.
    Closed,
    /// Ambiguous ownership/downstream state pending explicit reconciliation.
    Indeterminate,
    /// Permanently fenced fail-closed after invariant breach or explicit quarantine.
    Quarantined,
}

impl FramePoolState {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Draining => "draining",
            Self::Cancelled => "cancelled",
            Self::Closed => "closed",
            Self::Indeterminate => "indeterminate",
            Self::Quarantined => "quarantined",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Active => 1,
            Self::Draining => 2,
            Self::Cancelled => 3,
            Self::Closed => 4,
            Self::Indeterminate => 5,
            Self::Quarantined => 6,
        }
    }
}

/// Safe caller recovery guidance paired with every [`FramePoolError`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FramePoolRecoveryGuidance {
    /// Drop unneeded leases or retire completed frames, then retry.
    ReleaseLeasesAndRetry,
    /// Refresh generation anchor and construct a new generation-bound frame pool.
    RebaseGeneration,
    /// Shed load via the registered media pressure degradation ladder (`FSS-121`).
    DegradeUnderPressure,
    /// Release all active leases and retire live slots before retrying `close()`.
    DrainAndRetireSlots,
    /// Inspect quarantine cause; create a fresh pool only after resolving the breach.
    InspectQuarantine,
    /// Reconcile ambiguous ownership/downstream state before resuming pool activity.
    ReconcileIndeterminate,
    /// Obtain or refresh explicit frame-pool authority before retrying.
    ObtainAuthority,
    /// Request violated a permanent invariant (geometry, digest, tombstone, or conflict).
    PermanentRefusal,
}

impl FramePoolRecoveryGuidance {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReleaseLeasesAndRetry => "release_leases_and_retry",
            Self::RebaseGeneration => "rebase_generation",
            Self::DegradeUnderPressure => "degrade_under_pressure",
            Self::DrainAndRetireSlots => "drain_and_retire_slots",
            Self::InspectQuarantine => "inspect_quarantine",
            Self::ReconcileIndeterminate => "reconcile_indeterminate",
            Self::ObtainAuthority => "obtain_authority",
            Self::PermanentRefusal => "permanent_refusal",
        }
    }
}

/// Typed, non-disclosing refusal emitted by [`GenerationFramePool`] and [`FrameLease`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FramePoolError {
    /// Frame pool policy bounds or embedded accounting policy are invalid.
    InvalidPolicy,
    /// Caller lacked explicit frame-pool authorization.
    Unauthorized,
    /// Observed generation drifted from the pool or lease pinned generation.
    StaleGeneration {
        /// Generation pinned to the pool or lease.
        leased: Generation,
        /// Current observed generation.
        current: Generation,
    },
    /// Operation attempted to mix incompatible generations.
    GenerationMismatch {
        /// Expected generation.
        expected: Generation,
        /// Observed generation.
        actual: Generation,
    },
    /// Cooperative cancellation was observed.
    Cancelled,
    /// Pool is draining and refuses new publications or consumer leases.
    Draining,
    /// Pool is terminally closed.
    Closed,
    /// Pool is permanently quarantined fail-closed.
    Quarantined,
    /// Pool state is indeterminate pending explicit reconciliation.
    Indeterminate,
    /// Laboratory-domain digest attempted to cross into production frame pool lineage.
    LaboratoryDigestRefused,
    /// Dimensions, layout, or plane index violated checked bounds.
    InvalidGeometry,
    /// Supplied pixel payload byte length did not match exact layout geometry.
    PayloadSizeMismatch {
        /// Exact bytes required by `(width, height, layout)`.
        expected: usize,
        /// Actual payload bytes supplied.
        actual: usize,
    },
    /// Supplied pixel payload SHA-256 did not match `DecodedFrameLineage::pixel_sha256`.
    PayloadDigestMismatch,
    /// Request metadata (width/height vs lineage, layout string, or zero IDs) was inconsistent.
    InvalidMetadata,
    /// Live frame slot ceiling reached.
    SlotCapacityExceeded {
        /// Configured hard maximum live slots.
        max_slots: u32,
    },
    /// Concurrent consumer lease cap reached on `slot_id`.
    LeaseCapacityExceeded {
        /// Slot whose lease cap was reached.
        slot_id: FrameSlotId,
        /// Configured hard maximum leases per slot.
        max_leases_per_slot: u32,
    },
    /// Idempotency key was reused with conflicting slot metadata or pixel digest.
    IdempotencyConflict,
    /// Requested slot ID does not exist in this pool.
    UnknownSlot {
        /// Unrecognized slot identifier.
        slot_id: FrameSlotId,
    },
    /// Requested slot ID was previously reclaimed and permanently tombstoned.
    SlotTombstoned {
        /// Tombstoned slot identifier.
        slot_id: FrameSlotId,
    },
    /// Requested slot is retiring and refuses new consumer leases.
    SlotRetiring {
        /// Retiring slot identifier.
        slot_id: FrameSlotId,
    },
    /// Requested lease ID is unknown or already released.
    UnknownLease {
        /// Unknown or already-released lease identifier.
        lease_id: FrameLeaseId,
    },
    /// Caller owner/consumer identity did not match the slot producer or lease holder.
    OwnerMismatch,
    /// Pool `close()` refused because live slots or consumer leases remain un-reclaimed.
    ActiveResourcesOnClose {
        /// Remaining live slots.
        live_slots: u32,
        /// Remaining live consumer leases.
        live_leases: u32,
        /// Remaining live accounted bytes.
        live_bytes: u64,
    },
    /// Checked arithmetic overflow.
    ArithmeticOverflow,
    /// Embedded `FSS-058` buffer accounting refusal.
    Accounting(AccountingError),
    /// Underlying deterministic tensor storage/view refusal.
    Tensor(TensorError),
}

impl FramePoolError {
    /// Safe caller recovery guidance paired with this error.
    #[must_use]
    pub const fn recovery_guidance(&self) -> FramePoolRecoveryGuidance {
        match self {
            Self::Unauthorized => FramePoolRecoveryGuidance::ObtainAuthority,
            Self::StaleGeneration { .. } | Self::GenerationMismatch { .. } => {
                FramePoolRecoveryGuidance::RebaseGeneration
            }
            Self::SlotCapacityExceeded { .. } | Self::LeaseCapacityExceeded { .. } => {
                FramePoolRecoveryGuidance::DegradeUnderPressure
            }
            Self::Cancelled | Self::SlotRetiring { .. } => {
                FramePoolRecoveryGuidance::ReleaseLeasesAndRetry
            }
            Self::Draining | Self::ActiveResourcesOnClose { .. } => {
                FramePoolRecoveryGuidance::DrainAndRetireSlots
            }
            Self::Quarantined => FramePoolRecoveryGuidance::InspectQuarantine,
            Self::Indeterminate => FramePoolRecoveryGuidance::ReconcileIndeterminate,
            Self::Accounting(err) => match err.recovery_guidance() {
                AccountingRecoveryGuidance::ReleaseAndRetry => {
                    FramePoolRecoveryGuidance::ReleaseLeasesAndRetry
                }
                AccountingRecoveryGuidance::RebaseGeneration => {
                    FramePoolRecoveryGuidance::RebaseGeneration
                }
                AccountingRecoveryGuidance::DegradeUnderPressure => {
                    FramePoolRecoveryGuidance::DegradeUnderPressure
                }
                AccountingRecoveryGuidance::DrainRemainingBuffers => {
                    FramePoolRecoveryGuidance::DrainAndRetireSlots
                }
                AccountingRecoveryGuidance::InspectQuarantine => {
                    FramePoolRecoveryGuidance::InspectQuarantine
                }
                AccountingRecoveryGuidance::ReconcileIndeterminate => {
                    FramePoolRecoveryGuidance::ReconcileIndeterminate
                }
                AccountingRecoveryGuidance::ObtainAuthority => {
                    FramePoolRecoveryGuidance::ObtainAuthority
                }
                AccountingRecoveryGuidance::PermanentRefusal => {
                    FramePoolRecoveryGuidance::PermanentRefusal
                }
            },
            Self::InvalidPolicy
            | Self::Closed
            | Self::LaboratoryDigestRefused
            | Self::InvalidGeometry
            | Self::PayloadSizeMismatch { .. }
            | Self::PayloadDigestMismatch
            | Self::InvalidMetadata
            | Self::IdempotencyConflict
            | Self::UnknownSlot { .. }
            | Self::SlotTombstoned { .. }
            | Self::UnknownLease { .. }
            | Self::OwnerMismatch
            | Self::ArithmeticOverflow
            | Self::Tensor(_) => FramePoolRecoveryGuidance::PermanentRefusal,
        }
    }

    /// Stable machine-readable error code.
    #[must_use]
    pub const fn stable_code(&self) -> &'static str {
        match self {
            Self::InvalidPolicy => "ERR-FPOOL-POLICY-001",
            Self::Unauthorized => "ERR-AUTH-DENIED-001",
            Self::StaleGeneration { .. } => "ERR-FPOOL-STALE-GEN-001",
            Self::GenerationMismatch { .. } => "ERR-FPOOL-GEN-MIX-001",
            Self::Cancelled => "ERR-FPOOL-CANCELLED-001",
            Self::Draining => "ERR-FPOOL-DRAINING-001",
            Self::Closed => "ERR-FPOOL-CLOSED-001",
            Self::Quarantined => "ERR-FPOOL-QUARANTINED-001",
            Self::Indeterminate => "ERR-FPOOL-INDETERMINATE-001",
            Self::LaboratoryDigestRefused => "ERR-FPOOL-LAB-DIGEST-001",
            Self::InvalidGeometry => "ERR-FPOOL-GEOM-001",
            Self::PayloadSizeMismatch { .. } => "ERR-FPOOL-SIZE-001",
            Self::PayloadDigestMismatch => "ERR-FPOOL-DIGEST-001",
            Self::InvalidMetadata => "ERR-FPOOL-META-001",
            Self::SlotCapacityExceeded { .. } => "ERR-FPOOL-SLOTS-001",
            Self::LeaseCapacityExceeded { .. } => "ERR-FPOOL-LEASES-001",
            Self::IdempotencyConflict => "ERR-FPOOL-IDEMPOTENCY-001",
            Self::UnknownSlot { .. } => "ERR-FPOOL-UNKNOWN-SLOT-001",
            Self::SlotTombstoned { .. } => "ERR-FPOOL-TOMBSTONED-001",
            Self::SlotRetiring { .. } => "ERR-FPOOL-RETIRING-001",
            Self::UnknownLease { .. } => "ERR-FPOOL-UNKNOWN-LEASE-001",
            Self::OwnerMismatch => "ERR-FPOOL-OWNER-001",
            Self::ActiveResourcesOnClose { .. } => "ERR-FPOOL-LEAK-001",
            Self::ArithmeticOverflow => "ERR-FPOOL-OVERFLOW-001",
            Self::Accounting(err) => err.stable_code(),
            Self::Tensor(_) => "ERR-FPOOL-TENSOR-001",
        }
    }
}

impl fmt::Display for FramePoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy => write!(f, "invalid frame pool policy"),
            Self::Unauthorized => write!(f, "frame pool authorization refused"),
            Self::StaleGeneration { leased, current } => write!(
                f,
                "frame pool generation stale: leased {}, observed {}",
                leased.get(),
                current.get()
            ),
            Self::GenerationMismatch { expected, actual } => write!(
                f,
                "frame pool generation mismatch: expected {}, actual {}",
                expected.get(),
                actual.get()
            ),
            Self::Cancelled => write!(f, "frame pool operation cancelled"),
            Self::Draining => write!(f, "frame pool is draining"),
            Self::Closed => write!(f, "frame pool is closed"),
            Self::Quarantined => write!(f, "frame pool is quarantined"),
            Self::Indeterminate => write!(f, "frame pool state indeterminate"),
            Self::LaboratoryDigestRefused => {
                write!(f, "laboratory digest refused in frame pool lineage")
            }
            Self::InvalidGeometry => write!(f, "invalid frame pixel geometry"),
            Self::PayloadSizeMismatch { expected, actual } => write!(
                f,
                "frame payload size mismatch: expected {expected} bytes, got {actual}"
            ),
            Self::PayloadDigestMismatch => {
                write!(f, "frame payload SHA-256 did not match DecodedFrameLineage")
            }
            Self::InvalidMetadata => write!(f, "invalid frame publication metadata"),
            Self::SlotCapacityExceeded { max_slots } => {
                write!(f, "frame pool slot capacity {max_slots} reached")
            }
            Self::LeaseCapacityExceeded {
                slot_id,
                max_leases_per_slot,
            } => write!(
                f,
                "frame slot {} reached lease cap {max_leases_per_slot}",
                slot_id.0
            ),
            Self::IdempotencyConflict => {
                write!(
                    f,
                    "frame publication idempotency key reused with conflicting parameters"
                )
            }
            Self::UnknownSlot { slot_id } => write!(f, "unknown frame slot {}", slot_id.0),
            Self::SlotTombstoned { slot_id } => {
                write!(
                    f,
                    "frame slot {} was reclaimed and permanently tombstoned",
                    slot_id.0
                )
            }
            Self::SlotRetiring { slot_id } => {
                write!(
                    f,
                    "frame slot {} is retiring and refuses new leases",
                    slot_id.0
                )
            }
            Self::UnknownLease { lease_id } => {
                write!(f, "unknown or released frame lease {}", lease_id.0)
            }
            Self::OwnerMismatch => write!(f, "frame pool owner or consumer mismatch"),
            Self::ActiveResourcesOnClose {
                live_slots,
                live_leases,
                live_bytes,
            } => write!(
                f,
                "cannot close frame pool with {live_slots} live slots, {live_leases} leases ({live_bytes} bytes)"
            ),
            Self::ArithmeticOverflow => write!(f, "checked arithmetic overflow in frame pool"),
            Self::Accounting(err) => write!(f, "buffer accounting refusal: {err}"),
            Self::Tensor(err) => write!(f, "tensor refusal: {err}"),
        }
    }
}

impl Error for FramePoolError {}

impl From<AccountingError> for FramePoolError {
    fn from(value: AccountingError) -> Self {
        Self::Accounting(value)
    }
}

impl From<TensorError> for FramePoolError {
    fn from(value: TensorError) -> Self {
        Self::Tensor(value)
    }
}

/// Hard-bounded policy governing one [`GenerationFramePool`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FramePoolPolicy {
    /// Maximum concurrent live frame slots (`1..=MAX_POOL_SLOTS`).
    pub max_live_slots: u32,
    /// Maximum concurrent consumer leases attached to any single slot (`1..=MAX_LEASES_PER_SLOT`).
    pub max_leases_per_slot: u32,
    /// Maximum frame width accepted (`1..=MAX_FRAME_WIDTH`).
    pub max_width: u32,
    /// Maximum frame height accepted (`1..=MAX_FRAME_HEIGHT`).
    pub max_height: u32,
    /// Embedded `FSS-058` decoded-frame/tensor buffer accounting policy.
    pub accounting: BufferAccountingPolicy,
}

impl Default for FramePoolPolicy {
    fn default() -> Self {
        Self {
            max_live_slots: 64,
            max_leases_per_slot: 16,
            max_width: 3_840,
            max_height: 2_160,
            accounting: BufferAccountingPolicy::default(),
        }
    }
}

impl FramePoolPolicy {
    /// Validates all pool and embedded accounting ceilings.
    ///
    /// # Errors
    /// Returns [`FramePoolError::InvalidPolicy`] on any zero or over-ceiling bound.
    pub fn validate(&self) -> Result<(), FramePoolError> {
        if self.max_live_slots == 0
            || self.max_live_slots > MAX_POOL_SLOTS
            || self.max_leases_per_slot == 0
            || self.max_leases_per_slot > MAX_LEASES_PER_SLOT
            || self.max_width == 0
            || self.max_width > MAX_FRAME_WIDTH
            || self.max_height == 0
            || self.max_height > MAX_FRAME_HEIGHT
        {
            return Err(FramePoolError::InvalidPolicy);
        }
        self.accounting
            .validate()
            .map_err(|_| FramePoolError::InvalidPolicy)?;
        Ok(())
    }

    /// Canonical domain-separated SHA-256 digest of this policy.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(FRAME_POOL_POLICY_DOMAIN);
        enc.u32(self.max_live_slots);
        enc.u32(self.max_leases_per_slot);
        enc.u32(self.max_width);
        enc.u32(self.max_height);
        enc.digest(self.accounting.digest());
        ContentDigest::sha256(&enc.finish())
    }
}

/// Request to publish an immutable decoded frame into a [`GenerationFramePool`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FramePublishSpec {
    /// Producer region and stream identity.
    pub owner: BufferOwnerId,
    /// Semantic accounting class (typically [`BufferClass::DecodedFrame`] or [`BufferClass::PyramidLevel`]).
    pub class: BufferClass,
    /// Pinned generation matching the pool and `lineage.leased_generation`.
    pub generation: Generation,
    /// Frame width in pixels.
    pub width: u32,
    /// Frame height in pixels.
    pub height: u32,
    /// Checked pixel layout.
    pub layout: PixelLayout,
    /// Scalar decode lineage receipt from `FSS-054` (exact pixel SHA-256 verified on admission).
    pub lineage: DecodedFrameLineage,
    /// Producer-chosen positive idempotency key unique per `(owner, generation)`.
    pub idempotency_key: u64,
}

/// Canonical receipt emitted on slot publication or retirement transitions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameSlotReceipt {
    /// Stable monotonic slot identity (never renumbered).
    pub slot_id: FrameSlotId,
    /// Producer owner coordinate.
    pub owner: BufferOwnerId,
    /// Semantic accounting class.
    pub class: BufferClass,
    /// Pinned generation.
    pub generation: Generation,
    /// Immutable backing storage identity.
    pub storage_id: StorageId,
    /// Frame width in pixels.
    pub width: u32,
    /// Frame height in pixels.
    pub height: u32,
    /// Checked pixel layout.
    pub layout: PixelLayout,
    /// Exact payload byte length.
    pub payload_bytes: u64,
    /// Verified pixel SHA-256 digest.
    pub pixel_sha256: ContentDigest,
    /// Bound `FSS-054` lineage receipt digest.
    pub lineage_digest: ContentDigest,
    /// Current lifecycle state of this slot.
    pub state: FrameSlotState,
    /// Active consumer leases currently attached to this slot.
    pub active_leases: u32,
    /// Whether publication satisfied an idempotent retry without allocating a second slot.
    pub idempotent_replay: bool,
    /// Resulting pool pressure band.
    pub pressure_band: BufferPressureBand,
    /// Resulting pool utilization in basis points (`0..=10_000`).
    pub utilization_bps: u32,
}

impl FrameSlotReceipt {
    /// `INV-010`: a pooled decoded frame NEVER inherits source-evidence status.
    #[must_use]
    pub const fn may_claim_source_evidence(&self) -> bool {
        false
    }

    /// Canonical domain-separated SHA-256 digest of this slot receipt.
    #[must_use]
    pub fn receipt_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(FRAME_SLOT_RECEIPT_DOMAIN);
        enc.u64(self.slot_id.0);
        enc.u64(self.owner.region_slot);
        enc.u64(self.owner.stream_id);
        enc.text(self.class.as_str());
        enc.u64(self.generation.get());
        enc.u64(self.storage_id.0);
        enc.u32(self.width);
        enc.u32(self.height);
        enc.u8(self.layout.tag());
        enc.u64(self.payload_bytes);
        enc.digest(self.pixel_sha256);
        enc.digest(self.lineage_digest);
        enc.u8(self.state.tag());
        enc.u32(self.active_leases);
        enc.bool(self.idempotent_replay);
        enc.u32(self.utilization_bps);
        enc.bool(self.may_claim_source_evidence());
        ContentDigest::sha256(&enc.finish())
    }
}

/// Generation-leased, zero-copy immutable consumer handle to a pooled frame (`FSS-119`).
///
/// Every byte, plane, or tensor view read revalidates `current_generation == leased_generation` so
/// stale consumers fail closed rather than silently reading across generation boundaries.
#[derive(Clone, Debug)]
pub struct FrameLease {
    lease_id: FrameLeaseId,
    slot_id: FrameSlotId,
    consumer: BufferOwnerId,
    class: BufferClass,
    generation: Generation,
    storage: Arc<TensorStorage>,
    width: u32,
    height: u32,
    layout: PixelLayout,
    planes: Vec<FramePlaneDescriptor>,
    lineage: DecodedFrameLineage,
    net_pool_bytes_charged: u64,
}

impl FrameLease {
    /// Stable monotonic lease identifier.
    #[must_use]
    pub const fn lease_id(&self) -> FrameLeaseId {
        self.lease_id
    }

    /// Pooled slot identity.
    #[must_use]
    pub const fn slot_id(&self) -> FrameSlotId {
        self.slot_id
    }

    /// Consumer region/stream identity that holds this lease.
    #[must_use]
    pub const fn consumer(&self) -> BufferOwnerId {
        self.consumer
    }

    /// Semantic buffer class requested by the consumer.
    #[must_use]
    pub const fn class(&self) -> BufferClass {
        self.class
    }

    /// Pinned immutable generation.
    #[must_use]
    pub const fn generation(&self) -> Generation {
        self.generation
    }

    /// Shared immutable [`StorageId`] backing this zero-copy frame lease.
    #[must_use]
    pub fn storage_id(&self) -> StorageId {
        self.storage.id()
    }

    /// Net unique pool bytes charged for this consumer lease (always `0` for shared leases).
    #[must_use]
    pub const fn net_pool_bytes_charged(&self) -> u64 {
        self.net_pool_bytes_charged
    }

    /// Frame width in pixels.
    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// Frame height in pixels.
    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// Checked pixel layout.
    #[must_use]
    pub const fn layout(&self) -> PixelLayout {
        self.layout
    }

    /// Checked plane geometry descriptors.
    #[must_use]
    pub fn planes(&self) -> &[FramePlaneDescriptor] {
        &self.planes
    }

    /// Bound `FSS-054` scalar decode lineage.
    #[must_use]
    pub const fn lineage(&self) -> &DecodedFrameLineage {
        &self.lineage
    }

    /// `INV-010`: a derived frame lease NEVER claims source-evidence custody.
    #[must_use]
    pub const fn may_claim_source_evidence(&self) -> bool {
        false
    }

    /// Revalidates generation and returns zero-copy access to the full immutable pixel payload.
    ///
    /// # Errors
    /// Returns [`FramePoolError::StaleGeneration`] if `current_generation` drifted.
    pub fn as_bytes(&self, current_generation: Generation) -> Result<&[u8], FramePoolError> {
        self.check_generation(current_generation)?;
        Ok(self.storage.as_slice())
    }

    /// Revalidates generation and returns zero-copy access to plane `plane_index`.
    ///
    /// # Errors
    /// Returns [`FramePoolError::StaleGeneration`] or [`FramePoolError::InvalidGeometry`].
    pub fn plane_bytes(
        &self,
        plane_index: usize,
        current_generation: Generation,
    ) -> Result<&[u8], FramePoolError> {
        self.check_generation(current_generation)?;
        let plane = self
            .planes
            .get(plane_index)
            .ok_or(FramePoolError::InvalidGeometry)?;
        Ok(self
            .storage
            .slice_range(plane.offset_bytes, plane.len_bytes)?)
    }

    /// Derives a zero-copy, generation-fenced [`TensorView`] over the immutable backing storage.
    ///
    /// - `Gray8`: `[H, W]` `U8`
    /// - `Rgb8`: `[H, W, 3]` `U8`
    /// - `Rgba8`: `[H, W, 4]` `U8`
    /// - `I420` / `Nv12`: flat `[payload_bytes]` `U8` (use [`Self::as_luma_tensor`] for `[H, W]` Y)
    ///
    /// # Errors
    /// Returns [`FramePoolError::StaleGeneration`] or [`FramePoolError::Tensor`].
    pub fn as_u8_tensor_view(
        &self,
        current_generation: Generation,
    ) -> Result<TensorView, FramePoolError> {
        self.check_generation(current_generation)?;
        let h = usize::try_from(self.height).map_err(|_| FramePoolError::InvalidGeometry)?;
        let w = usize::try_from(self.width).map_err(|_| FramePoolError::InvalidGeometry)?;
        let shape = match self.layout {
            PixelLayout::Gray8 => Shape::new([h, w])?,
            PixelLayout::Rgb8 => Shape::new([h, w, 3])?,
            PixelLayout::Rgba8 => Shape::new([h, w, 4])?,
            PixelLayout::I420 | PixelLayout::Nv12 => Shape::new([self.storage.len()])?,
        };
        let strides = Strides::from_shape_row_major(&shape)?;
        Ok(TensorView::new(
            Arc::clone(&self.storage),
            0,
            DType::U8,
            shape,
            strides,
            self.generation,
        )?)
    }

    /// Derives a zero-copy `[H, W]` `U8` luminance [`Tensor`] sharing the exact pooled
    /// [`StorageId`] (valid for `I420`, `Nv12`, and `Gray8`).
    ///
    /// # Errors
    /// Returns [`FramePoolError::StaleGeneration`], [`FramePoolError::InvalidGeometry`] (for
    /// non-luma packed RGB/RGBA layouts), or [`FramePoolError::Tensor`].
    pub fn as_luma_tensor(&self, current_generation: Generation) -> Result<Tensor, FramePoolError> {
        self.check_generation(current_generation)?;
        if !matches!(
            self.layout,
            PixelLayout::I420 | PixelLayout::Nv12 | PixelLayout::Gray8
        ) {
            return Err(FramePoolError::InvalidGeometry);
        }
        let h = usize::try_from(self.height).map_err(|_| FramePoolError::InvalidGeometry)?;
        let w = usize::try_from(self.width).map_err(|_| FramePoolError::InvalidGeometry)?;
        let shape = Shape::new([h, w])?;
        let strides = Strides::from_shape_row_major(&shape)?;
        let view = TensorView::new(
            Arc::clone(&self.storage),
            0,
            DType::U8,
            shape,
            strides,
            self.generation,
        )?;
        Ok(Tensor::from_view(view))
    }

    /// Canonical domain-separated SHA-256 digest of this lease handle's metadata and lineage.
    #[must_use]
    pub fn receipt_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(FRAME_LEASE_RECEIPT_DOMAIN);
        enc.u64(self.lease_id.0);
        enc.u64(self.slot_id.0);
        enc.u64(self.consumer.region_slot);
        enc.u64(self.consumer.stream_id);
        enc.text(self.class.as_str());
        enc.u64(self.generation.get());
        enc.u64(self.storage.id().0);
        enc.u32(self.width);
        enc.u32(self.height);
        enc.u8(self.layout.tag());
        enc.digest(self.lineage.receipt_digest());
        enc.u64(self.net_pool_bytes_charged);
        enc.bool(self.may_claim_source_evidence());
        ContentDigest::sha256(&enc.finish())
    }

    fn check_generation(&self, current_generation: Generation) -> Result<(), FramePoolError> {
        if current_generation != self.generation {
            return Err(FramePoolError::StaleGeneration {
                leased: self.generation,
                current: current_generation,
            });
        }
        Ok(())
    }
}

/// Canonical aggregate snapshot and quiescence closure proof for a [`GenerationFramePool`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FramePoolReceipt {
    /// Active pool policy digest.
    pub policy_digest: ContentDigest,
    /// Pinned generation.
    pub leased_generation: Generation,
    /// Current pool lifecycle state.
    pub state: FramePoolState,
    /// Currently live immutable frame slots (`Published` + `Retiring`).
    pub live_slots: u32,
    /// High-water mark of live slots over the pool's lifetime.
    pub peak_live_slots: u32,
    /// Currently live consumer leases across all slots.
    pub live_leases: u32,
    /// High-water mark of live consumer leases.
    pub peak_live_leases: u32,
    /// Cumulative frames published (excluding idempotent replays).
    pub total_published: u64,
    /// Cumulative slots reclaimed and permanently tombstoned.
    pub total_reclaimed: u64,
    /// Cumulative consumer leases acquired.
    pub total_leases_acquired: u64,
    /// Cumulative consumer leases released.
    pub total_leases_released: u64,
    /// Embedded `FSS-058` accounting snapshot receipt.
    pub accounting: BufferAccountingReceipt,
}

impl FramePoolReceipt {
    /// `INV-010`: frame pool receipts describe derived frame custody, never source evidence.
    #[must_use]
    pub const fn may_claim_source_evidence(&self) -> bool {
        false
    }

    /// Canonical domain-separated SHA-256 digest of this pool receipt.
    #[must_use]
    pub fn receipt_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(FRAME_POOL_RECEIPT_DOMAIN);
        enc.digest(self.policy_digest);
        enc.u64(self.leased_generation.get());
        enc.u8(self.state.tag());
        enc.u32(self.live_slots);
        enc.u32(self.peak_live_slots);
        enc.u32(self.live_leases);
        enc.u32(self.peak_live_leases);
        enc.u64(self.total_published);
        enc.u64(self.total_reclaimed);
        enc.u64(self.total_leases_acquired);
        enc.u64(self.total_leases_released);
        enc.digest(self.accounting.receipt_digest());
        enc.bool(self.may_claim_source_evidence());
        ContentDigest::sha256(&enc.finish())
    }

    /// Secret-free single-line JSONL record for structured E2E and audit transcripts.
    #[must_use]
    pub fn to_jsonl_line(&self, scenario: &str, repro: &str) -> String {
        format!(
            "{{\"schema\":\"{}\",\"scenario\":{},\"policyDigest\":\"{}\",\"leasedGeneration\":{},\"state\":\"{}\",\"liveSlots\":{},\"peakLiveSlots\":{},\"liveLeases\":{},\"peakLiveLeases\":{},\"totalPublished\":{},\"totalReclaimed\":{},\"totalLeasesAcquired\":{},\"totalLeasesReleased\":{},\"liveBytes\":{},\"peakLiveBytes\":{},\"deduplicatedSharedViews\":{},\"pressureBand\":\"{}\",\"utilizationBps\":{},\"accountingState\":\"{}\",\"mayClaimSourceEvidence\":false,\"receiptDigest\":\"{}\",\"repro\":{}}}",
            FRAME_POOL_RECEIPT_DOMAIN,
            json_escape(scenario),
            self.policy_digest.to_text(),
            self.leased_generation.get(),
            self.state.as_str(),
            self.live_slots,
            self.peak_live_slots,
            self.live_leases,
            self.peak_live_leases,
            self.total_published,
            self.total_reclaimed,
            self.total_leases_acquired,
            self.total_leases_released,
            self.accounting.live_bytes,
            self.accounting.peak_live_bytes,
            self.accounting.deduplicated_shared_views,
            self.accounting.pressure_band.as_str(),
            self.accounting.utilization_bps,
            self.accounting.state.as_str(),
            self.receipt_digest().to_text(),
            json_escape(repro),
        )
    }
}

#[derive(Debug)]
struct LiveSlot {
    owner: BufferOwnerId,
    class: BufferClass,
    generation: Generation,
    width: u32,
    height: u32,
    layout: PixelLayout,
    planes: Vec<FramePlaneDescriptor>,
    lineage: DecodedFrameLineage,
    lineage_digest: ContentDigest,
    storage: Arc<TensorStorage>,
    allocation_id: AllocationId,
    idempotency_key: u64,
    state: FrameSlotState,
    active_leases: BTreeSet<FrameLeaseId>,
}

#[derive(Clone, Copy, Debug)]
struct LiveLeaseRecord {
    slot_id: FrameSlotId,
    consumer: BufferOwnerId,
    allocation_id: AllocationId,
}

/// Generation-leased immutable frame pool backed by `FSS-058` accounting (`FSS-119`).
#[derive(Debug)]
pub struct GenerationFramePool {
    policy: FramePoolPolicy,
    policy_digest: ContentDigest,
    leased_generation: Generation,
    state: FramePoolState,
    ledger: BufferAccountingLedger,
    next_slot_id: u64,
    next_lease_id: u64,
    next_accounting_key: u64,
    slots: BTreeMap<FrameSlotId, LiveSlot>,
    tombstoned_slots: BTreeSet<FrameSlotId>,
    idempotency_index: BTreeMap<(BufferOwnerId, Generation, u64), FrameSlotId>,
    leases: BTreeMap<FrameLeaseId, LiveLeaseRecord>,
    peak_live_slots: u32,
    peak_live_leases: u32,
    total_published: u64,
    total_reclaimed: u64,
    total_leases_acquired: u64,
    total_leases_released: u64,
}

impl GenerationFramePool {
    /// Constructs a validated generation-leased immutable frame pool.
    ///
    /// # Errors
    /// Returns [`FramePoolError::Unauthorized`], [`FramePoolError::InvalidMetadata`], or
    /// [`FramePoolError::InvalidPolicy`].
    pub fn new(
        authorized: bool,
        leased_generation: Generation,
        policy: FramePoolPolicy,
    ) -> Result<Self, FramePoolError> {
        if !authorized {
            return Err(FramePoolError::Unauthorized);
        }
        if leased_generation.get() == 0 {
            return Err(FramePoolError::InvalidMetadata);
        }
        policy.validate()?;
        let policy_digest = policy.digest();
        let ledger =
            BufferAccountingLedger::new(true, leased_generation, policy.accounting.clone())?;
        Ok(Self {
            policy,
            policy_digest,
            leased_generation,
            state: FramePoolState::Active,
            ledger,
            next_slot_id: 1,
            next_lease_id: 1,
            next_accounting_key: 1,
            slots: BTreeMap::new(),
            tombstoned_slots: BTreeSet::new(),
            idempotency_index: BTreeMap::new(),
            leases: BTreeMap::new(),
            peak_live_slots: 0,
            peak_live_leases: 0,
            total_published: 0,
            total_reclaimed: 0,
            total_leases_acquired: 0,
            total_leases_released: 0,
        })
    }

    /// Current lifecycle state of the pool.
    #[must_use]
    pub const fn state(&self) -> FramePoolState {
        self.state
    }

    /// Active pool policy.
    #[must_use]
    pub const fn policy(&self) -> &FramePoolPolicy {
        &self.policy
    }

    /// Pinned immutable generation.
    #[must_use]
    pub const fn leased_generation(&self) -> Generation {
        self.leased_generation
    }

    /// Current deterministic buffer pressure band from the embedded `FSS-058` ledger.
    #[must_use]
    pub fn pressure_band(&self) -> BufferPressureBand {
        self.ledger.pressure_band()
    }

    /// Transitions an active pool into [`FramePoolState::Draining`].
    pub fn begin_drain(&mut self) {
        if self.state == FramePoolState::Active {
            self.state = FramePoolState::Draining;
            self.ledger.begin_drain();
        }
    }

    /// Cooperatively cancels the pool; forbids new publications and leases while allowing releases.
    pub fn cancel(&mut self) {
        if matches!(
            self.state,
            FramePoolState::Active | FramePoolState::Draining
        ) {
            self.state = FramePoolState::Cancelled;
            self.ledger.cancel();
        }
    }

    /// Marks the pool [`FramePoolState::Indeterminate`], fencing mutations until reconciled.
    pub fn mark_indeterminate(&mut self) {
        if matches!(
            self.state,
            FramePoolState::Active | FramePoolState::Draining
        ) {
            self.state = FramePoolState::Indeterminate;
            self.ledger.mark_indeterminate();
        }
    }

    /// Permanently quarantines both the pool and its embedded accounting ledger fail-closed.
    pub fn quarantine(&mut self) {
        self.state = FramePoolState::Quarantined;
        self.ledger.quarantine();
    }

    /// Publishes an immutable decoded frame into the pool (`prepare -> revalidate -> commit`).
    ///
    /// Verifies exact pixel layout geometry, `DecodedFrameLineage` generation/dimensions/SHA-256,
    /// non-laboratory source digest, pre-allocation `FSS-058` accounting admission, and post-check
    /// generation/cancellation fences before exposing an immutable slot.
    ///
    /// # Errors
    /// Refuses malformed/mismatched payloads, stale generations, unauthorized callers, pressure
    /// exhaustion, idempotency conflicts, or non-active pool states without leaking bytes.
    pub fn publish_frame(
        &mut self,
        authorized: bool,
        spec: FramePublishSpec,
        payload: Vec<u8>,
        mut current_generation: impl FnMut() -> Generation,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> Result<FrameSlotReceipt, FramePoolError> {
        self.ensure_active()?;
        if !authorized {
            return Err(FramePoolError::Unauthorized);
        }
        self.revalidate_generation(current_generation())?;
        if is_cancelled() {
            self.cancel();
            return Err(FramePoolError::Cancelled);
        }

        // Validate metadata, geometry, and cryptographic binding against FSS-054 lineage.
        if spec.owner.region_slot == 0
            || spec.owner.stream_id == 0
            || spec.generation.get() == 0
            || spec.idempotency_key == 0
        {
            return Err(FramePoolError::InvalidMetadata);
        }
        if spec.generation != self.leased_generation {
            return Err(FramePoolError::GenerationMismatch {
                expected: self.leased_generation,
                actual: spec.generation,
            });
        }
        if spec.lineage.leased_generation != spec.generation {
            return Err(FramePoolError::GenerationMismatch {
                expected: spec.generation,
                actual: spec.lineage.leased_generation,
            });
        }
        if spec.lineage.source_span.source_digest.is_laboratory()
            || spec.lineage.pixel_sha256.is_laboratory()
            || spec.lineage.contract_digest.is_laboratory()
        {
            return Err(FramePoolError::LaboratoryDigestRefused);
        }
        if spec.lineage.pixel_sha256.algorithm() != DigestAlgorithm::Sha256
            || spec.lineage.source_span.source_digest.algorithm() != DigestAlgorithm::Sha256
        {
            return Err(FramePoolError::InvalidMetadata);
        }
        if spec.width > self.policy.max_width || spec.height > self.policy.max_height {
            return Err(FramePoolError::InvalidGeometry);
        }
        if spec.lineage.width != spec.width || spec.lineage.height != spec.height {
            return Err(FramePoolError::InvalidMetadata);
        }
        let planes = spec.layout.planes(spec.width, spec.height)?;
        let expected_bytes = spec
            .layout
            .expected_payload_bytes(spec.width, spec.height)?;
        if payload.len() != expected_bytes {
            return Err(FramePoolError::PayloadSizeMismatch {
                expected: expected_bytes,
                actual: payload.len(),
            });
        }
        let observed_pixel_digest = ContentDigest::sha256(&payload);
        if observed_pixel_digest != spec.lineage.pixel_sha256 {
            return Err(FramePoolError::PayloadDigestMismatch);
        }

        let lineage_digest = spec.lineage.receipt_digest();
        let idem_key = (spec.owner, spec.generation, spec.idempotency_key);
        if let Some(&existing_slot_id) = self.idempotency_index.get(&idem_key)
            && let Some(existing) = self.slots.get(&existing_slot_id)
        {
            if existing.class != spec.class
                || existing.width != spec.width
                || existing.height != spec.height
                || existing.layout != spec.layout
                || existing.lineage_digest != lineage_digest
                || existing.lineage.pixel_sha256 != spec.lineage.pixel_sha256
            {
                return Err(FramePoolError::IdempotencyConflict);
            }
            return Ok(self.slot_receipt(existing_slot_id, existing, true));
        }

        // Enforce live slot cap before touching accounting ledger.
        let current_slots =
            u32::try_from(self.slots.len()).map_err(|_| FramePoolError::ArithmeticOverflow)?;
        let next_slots = current_slots
            .checked_add(1)
            .ok_or(FramePoolError::ArithmeticOverflow)?;
        if next_slots > self.policy.max_live_slots {
            return Err(FramePoolError::SlotCapacityExceeded {
                max_slots: self.policy.max_live_slots,
            });
        }

        // Prepare: reserve FSS-058 byte/buffer accounting budget prior to wrapping storage.
        let acct_key = self.alloc_accounting_key()?;
        let reserved = match self.ledger.reserve(
            true,
            BufferReservationSpec {
                owner: spec.owner,
                class: spec.class,
                generation: spec.generation,
                bytes: expected_bytes as u64,
                source_lineage_digest: lineage_digest,
                shared_storage: None,
                idempotency_key: acct_key,
            },
            &mut current_generation,
            &mut is_cancelled,
        ) {
            Ok(receipt) => receipt,
            Err(AccountingError::Cancelled) => {
                self.cancel();
                return Err(FramePoolError::Cancelled);
            }
            Err(err) => return Err(FramePoolError::Accounting(err)),
        };

        // Revalidate generation & cancellation prior to immutable publication commit.
        if let Err(err) = self.revalidate_generation(current_generation()) {
            let _ = self
                .ledger
                .release(true, reserved.allocation_id, spec.owner, || {
                    self.leased_generation
                });
            return Err(err);
        }
        if is_cancelled() {
            let _ = self
                .ledger
                .release(true, reserved.allocation_id, spec.owner, || {
                    self.leased_generation
                });
            self.cancel();
            return Err(FramePoolError::Cancelled);
        }

        // Commit: create immutable TensorStorage and bind its unique StorageId in FSS-058 ledger.
        let storage = match TensorStorage::from_vec(payload, spec.generation) {
            Ok(s) => Arc::new(s),
            Err(err) => {
                let _ = self
                    .ledger
                    .release(true, reserved.allocation_id, spec.owner, || {
                        self.leased_generation
                    });
                return Err(FramePoolError::Tensor(err));
            }
        };
        let flat_shape = match Shape::new([expected_bytes]) {
            Ok(s) => s,
            Err(err) => {
                let _ = self
                    .ledger
                    .release(true, reserved.allocation_id, spec.owner, || {
                        self.leased_generation
                    });
                return Err(FramePoolError::Tensor(err));
            }
        };
        let flat_strides = match Strides::from_shape_row_major(&flat_shape) {
            Ok(s) => s,
            Err(err) => {
                let _ = self
                    .ledger
                    .release(true, reserved.allocation_id, spec.owner, || {
                        self.leased_generation
                    });
                return Err(FramePoolError::Tensor(err));
            }
        };
        let commit_tensor = match TensorView::new(
            Arc::clone(&storage),
            0,
            DType::U8,
            flat_shape,
            flat_strides,
            spec.generation,
        ) {
            Ok(view) => Tensor::from_view(view),
            Err(err) => {
                let _ = self
                    .ledger
                    .release(true, reserved.allocation_id, spec.owner, || {
                        self.leased_generation
                    });
                return Err(FramePoolError::Tensor(err));
            }
        };
        if let Err(err) = self.ledger.commit_tensor(
            true,
            reserved.allocation_id,
            &commit_tensor,
            &mut current_generation,
            &mut is_cancelled,
        ) {
            let _ = self
                .ledger
                .release(true, reserved.allocation_id, spec.owner, || {
                    self.leased_generation
                });
            if matches!(err, AccountingError::Cancelled) {
                self.cancel();
                return Err(FramePoolError::Cancelled);
            }
            return Err(FramePoolError::Accounting(err));
        }

        let slot_id = FrameSlotId(self.next_slot_id);
        let Some(next_slot_id) = self.next_slot_id.checked_add(1) else {
            let _ = self
                .ledger
                .release(true, reserved.allocation_id, spec.owner, || {
                    self.leased_generation
                });
            return Err(FramePoolError::ArithmeticOverflow);
        };
        self.next_slot_id = next_slot_id;

        let slot = LiveSlot {
            owner: spec.owner,
            class: spec.class,
            generation: spec.generation,
            width: spec.width,
            height: spec.height,
            layout: spec.layout,
            planes,
            lineage: spec.lineage,
            lineage_digest,
            storage,
            allocation_id: reserved.allocation_id,
            idempotency_key: spec.idempotency_key,
            state: FrameSlotState::Published,
            active_leases: BTreeSet::new(),
        };
        let receipt = self.slot_receipt(slot_id, &slot, false);
        self.slots.insert(slot_id, slot);
        self.idempotency_index.insert(idem_key, slot_id);
        self.peak_live_slots = self.peak_live_slots.max(next_slots);
        self.total_published = self.total_published.saturating_add(1);
        Ok(receipt)
    }

    /// Acquires a zero-copy, generation-fenced [`FrameLease`] on a published immutable frame slot.
    ///
    /// Deduplicates backing bytes via the slot's [`StorageId`] in the embedded `FSS-058` ledger
    /// (`net_pool_bytes_charged == 0`), while still enforcing consumer slot ceilings and per-slot
    /// lease limits.
    ///
    /// # Errors
    /// Refuses tombstoned, retiring, or unknown slots, stale generations, lease cap exhaustion,
    /// cancellation, or unauthorized callers.
    pub fn acquire_lease(
        &mut self,
        authorized: bool,
        slot_id: FrameSlotId,
        consumer: BufferOwnerId,
        consumer_class: BufferClass,
        mut current_generation: impl FnMut() -> Generation,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> Result<FrameLease, FramePoolError> {
        self.ensure_active()?;
        if !authorized {
            return Err(FramePoolError::Unauthorized);
        }
        if consumer.region_slot == 0 || consumer.stream_id == 0 {
            return Err(FramePoolError::InvalidMetadata);
        }
        self.revalidate_generation(current_generation())?;
        if is_cancelled() {
            self.cancel();
            return Err(FramePoolError::Cancelled);
        }
        if self.tombstoned_slots.contains(&slot_id) {
            return Err(FramePoolError::SlotTombstoned { slot_id });
        }

        let (slot_gen, slot_sid, slot_bytes, slot_lineage_digest, current_lease_count, slot_state) = {
            let slot = self
                .slots
                .get(&slot_id)
                .ok_or(FramePoolError::UnknownSlot { slot_id })?;
            let count = u32::try_from(slot.active_leases.len())
                .map_err(|_| FramePoolError::ArithmeticOverflow)?;
            (
                slot.generation,
                slot.storage.id(),
                slot.storage.len() as u64,
                slot.lineage_digest,
                count,
                slot.state,
            )
        };
        if slot_state != FrameSlotState::Published {
            return Err(FramePoolError::SlotRetiring { slot_id });
        }
        if current_lease_count >= self.policy.max_leases_per_slot {
            return Err(FramePoolError::LeaseCapacityExceeded {
                slot_id,
                max_leases_per_slot: self.policy.max_leases_per_slot,
            });
        }

        let acct_key = self.alloc_accounting_key()?;
        let shared_receipt = match self.ledger.reserve(
            true,
            BufferReservationSpec {
                owner: consumer,
                class: consumer_class,
                generation: slot_gen,
                bytes: slot_bytes,
                source_lineage_digest: slot_lineage_digest,
                shared_storage: Some(slot_sid),
                idempotency_key: acct_key,
            },
            &mut current_generation,
            &mut is_cancelled,
        ) {
            Ok(receipt) => receipt,
            Err(AccountingError::Cancelled) => {
                self.cancel();
                return Err(FramePoolError::Cancelled);
            }
            Err(err) => return Err(FramePoolError::Accounting(err)),
        };

        if let Err(err) = self.revalidate_generation(current_generation()) {
            let _ = self
                .ledger
                .release(true, shared_receipt.allocation_id, consumer, || {
                    self.leased_generation
                });
            return Err(err);
        }
        if is_cancelled() {
            let _ = self
                .ledger
                .release(true, shared_receipt.allocation_id, consumer, || {
                    self.leased_generation
                });
            self.cancel();
            return Err(FramePoolError::Cancelled);
        }

        let lease_id = FrameLeaseId(self.next_lease_id);
        let Some(next_lease_id) = self.next_lease_id.checked_add(1) else {
            let _ = self
                .ledger
                .release(true, shared_receipt.allocation_id, consumer, || {
                    self.leased_generation
                });
            return Err(FramePoolError::ArithmeticOverflow);
        };
        self.next_lease_id = next_lease_id;

        let slot = self
            .slots
            .get_mut(&slot_id)
            .ok_or(FramePoolError::UnknownSlot { slot_id })?;
        slot.active_leases.insert(lease_id);
        let lease = FrameLease {
            lease_id,
            slot_id,
            consumer,
            class: consumer_class,
            generation: slot.generation,
            storage: Arc::clone(&slot.storage),
            width: slot.width,
            height: slot.height,
            layout: slot.layout,
            planes: slot.planes.clone(),
            lineage: slot.lineage,
            net_pool_bytes_charged: shared_receipt.net_pool_bytes_charged,
        };
        self.leases.insert(
            lease_id,
            LiveLeaseRecord {
                slot_id,
                consumer,
                allocation_id: shared_receipt.allocation_id,
            },
        );
        let live_leases =
            u32::try_from(self.leases.len()).map_err(|_| FramePoolError::ArithmeticOverflow)?;
        self.peak_live_leases = self.peak_live_leases.max(live_leases);
        self.total_leases_acquired = self.total_leases_acquired.saturating_add(1);
        Ok(lease)
    }

    /// Releases a live consumer lease. If the underlying slot was `Retiring` and this was its
    /// final active lease, the slot automatically reclaims, tombstones, and frees its backing bytes.
    ///
    /// # Errors
    /// Refuses unauthorized callers, stale generations, unknown leases, consumer mismatches, or
    /// closed/quarantined/indeterminate pools.
    pub fn release_lease(
        &mut self,
        authorized: bool,
        lease_id: FrameLeaseId,
        consumer: BufferOwnerId,
        mut current_generation: impl FnMut() -> Generation,
    ) -> Result<FrameSlotState, FramePoolError> {
        self.ensure_mutable_for_cleanup()?;
        if !authorized {
            return Err(FramePoolError::Unauthorized);
        }
        self.revalidate_generation(current_generation())?;
        let record = *self
            .leases
            .get(&lease_id)
            .ok_or(FramePoolError::UnknownLease { lease_id })?;
        if record.consumer != consumer {
            return Err(FramePoolError::OwnerMismatch);
        }

        self.ledger.release(
            true,
            record.allocation_id,
            consumer,
            &mut current_generation,
        )?;
        self.leases.remove(&lease_id);
        self.total_leases_released = self.total_leases_released.saturating_add(1);

        let should_reclaim = if let Some(slot) = self.slots.get_mut(&record.slot_id) {
            slot.active_leases.remove(&lease_id);
            slot.state == FrameSlotState::Retiring && slot.active_leases.is_empty()
        } else {
            false
        };

        if should_reclaim {
            self.reclaim_slot_now(record.slot_id, &mut current_generation)?;
            Ok(FrameSlotState::Reclaimed)
        } else if let Some(slot) = self.slots.get(&record.slot_id) {
            Ok(slot.state)
        } else {
            Ok(FrameSlotState::Reclaimed)
        }
    }

    /// Retires a producer-owned frame slot.
    ///
    /// - If zero consumer leases are active, immediately reclaims and tombstones the slot and
    ///   frees its backing bytes in the `FSS-058` ledger (`FrameSlotState::Reclaimed`).
    /// - If consumer leases remain active, transitions the slot to [`FrameSlotState::Retiring`],
    ///   refusing any new leases while keeping backing bytes accounted until the final lease drops.
    ///
    /// # Errors
    /// Refuses unauthorized callers, stale generations, tombstoned/unknown slots, or owner mismatch.
    pub fn retire_slot(
        &mut self,
        authorized: bool,
        slot_id: FrameSlotId,
        owner: BufferOwnerId,
        mut current_generation: impl FnMut() -> Generation,
    ) -> Result<FrameSlotReceipt, FramePoolError> {
        self.ensure_mutable_for_cleanup()?;
        if !authorized {
            return Err(FramePoolError::Unauthorized);
        }
        self.revalidate_generation(current_generation())?;
        if self.tombstoned_slots.contains(&slot_id) {
            return Err(FramePoolError::SlotTombstoned { slot_id });
        }

        let (slot_owner, has_leases) = {
            let slot = self
                .slots
                .get(&slot_id)
                .ok_or(FramePoolError::UnknownSlot { slot_id })?;
            (slot.owner, !slot.active_leases.is_empty())
        };
        if slot_owner != owner {
            return Err(FramePoolError::OwnerMismatch);
        }

        if has_leases {
            let slot = self
                .slots
                .get_mut(&slot_id)
                .ok_or(FramePoolError::UnknownSlot { slot_id })?;
            slot.state = FrameSlotState::Retiring;
            let slot_ref = self
                .slots
                .get(&slot_id)
                .ok_or(FramePoolError::UnknownSlot { slot_id })?;
            Ok(self.slot_receipt(slot_id, slot_ref, false))
        } else {
            self.reclaim_slot_now(slot_id, &mut current_generation)
        }
    }

    /// Closes the pool terminally ONLY when zero live slots and zero live leases remain, and
    /// closes the embedded `FSS-058` accounting ledger to prove zero leaked bytes.
    ///
    /// # Errors
    /// Refuses with [`FramePoolError::ActiveResourcesOnClose`] if any slot or lease remains live,
    /// or with state/authority/generation errors.
    pub fn close(
        &mut self,
        authorized: bool,
        mut current_generation: impl FnMut() -> Generation,
    ) -> Result<FramePoolReceipt, FramePoolError> {
        self.ensure_mutable_for_cleanup()?;
        if !authorized {
            return Err(FramePoolError::Unauthorized);
        }
        self.revalidate_generation(current_generation())?;
        if !self.slots.is_empty() || !self.leases.is_empty() {
            let snap = self.ledger.snapshot();
            return Err(FramePoolError::ActiveResourcesOnClose {
                live_slots: u32::try_from(self.slots.len()).unwrap_or(u32::MAX),
                live_leases: u32::try_from(self.leases.len()).unwrap_or(u32::MAX),
                live_bytes: snap.live_bytes,
            });
        }
        if self.ledger.state() != AccountingState::Closed {
            let _ = self.ledger.close(true, &mut current_generation)?;
        }
        self.state = FramePoolState::Closed;
        Ok(self.snapshot())
    }

    /// Captures a canonical, deterministic aggregate snapshot receipt (`INV-010`).
    #[must_use]
    pub fn snapshot(&self) -> FramePoolReceipt {
        FramePoolReceipt {
            policy_digest: self.policy_digest,
            leased_generation: self.leased_generation,
            state: self.state,
            live_slots: u32::try_from(self.slots.len()).unwrap_or(u32::MAX),
            peak_live_slots: self.peak_live_slots,
            live_leases: u32::try_from(self.leases.len()).unwrap_or(u32::MAX),
            peak_live_leases: self.peak_live_leases,
            total_published: self.total_published,
            total_reclaimed: self.total_reclaimed,
            total_leases_acquired: self.total_leases_acquired,
            total_leases_released: self.total_leases_released,
            accounting: self.ledger.snapshot(),
        }
    }

    fn reclaim_slot_now(
        &mut self,
        slot_id: FrameSlotId,
        current_generation: &mut impl FnMut() -> Generation,
    ) -> Result<FrameSlotReceipt, FramePoolError> {
        let (allocation_id, owner) = {
            let Some(slot) = self.slots.get(&slot_id) else {
                return Err(FramePoolError::UnknownSlot { slot_id });
            };
            (slot.allocation_id, slot.owner)
        };
        self.ledger
            .release(true, allocation_id, owner, current_generation)?;
        let Some(mut slot) = self.slots.remove(&slot_id) else {
            return Err(FramePoolError::UnknownSlot { slot_id });
        };
        let idem_key = (slot.owner, slot.generation, slot.idempotency_key);
        if self.idempotency_index.get(&idem_key) == Some(&slot_id) {
            self.idempotency_index.remove(&idem_key);
        }
        slot.state = FrameSlotState::Reclaimed;
        self.tombstoned_slots.insert(slot_id);
        self.total_reclaimed = self.total_reclaimed.saturating_add(1);
        Ok(self.slot_receipt(slot_id, &slot, false))
    }

    fn alloc_accounting_key(&mut self) -> Result<u64, FramePoolError> {
        let key = self.next_accounting_key;
        self.next_accounting_key = self
            .next_accounting_key
            .checked_add(1)
            .ok_or(FramePoolError::ArithmeticOverflow)?;
        Ok(key)
    }

    fn ensure_active(&self) -> Result<(), FramePoolError> {
        match self.state {
            FramePoolState::Active => Ok(()),
            FramePoolState::Draining => Err(FramePoolError::Draining),
            FramePoolState::Cancelled => Err(FramePoolError::Cancelled),
            FramePoolState::Closed => Err(FramePoolError::Closed),
            FramePoolState::Indeterminate => Err(FramePoolError::Indeterminate),
            FramePoolState::Quarantined => Err(FramePoolError::Quarantined),
        }
    }

    fn ensure_mutable_for_cleanup(&self) -> Result<(), FramePoolError> {
        match self.state {
            FramePoolState::Active | FramePoolState::Draining | FramePoolState::Cancelled => Ok(()),
            FramePoolState::Closed => Err(FramePoolError::Closed),
            FramePoolState::Indeterminate => Err(FramePoolError::Indeterminate),
            FramePoolState::Quarantined => Err(FramePoolError::Quarantined),
        }
    }

    fn revalidate_generation(&self, current: Generation) -> Result<(), FramePoolError> {
        if current != self.leased_generation {
            return Err(FramePoolError::StaleGeneration {
                leased: self.leased_generation,
                current,
            });
        }
        Ok(())
    }

    fn slot_receipt(
        &self,
        slot_id: FrameSlotId,
        slot: &LiveSlot,
        idempotent_replay: bool,
    ) -> FrameSlotReceipt {
        let snap = self.ledger.snapshot();
        FrameSlotReceipt {
            slot_id,
            owner: slot.owner,
            class: slot.class,
            generation: slot.generation,
            storage_id: slot.storage.id(),
            width: slot.width,
            height: slot.height,
            layout: slot.layout,
            payload_bytes: slot.storage.len() as u64,
            pixel_sha256: slot.lineage.pixel_sha256,
            lineage_digest: slot.lineage_digest,
            state: slot.state,
            active_leases: u32::try_from(slot.active_leases.len()).unwrap_or(u32::MAX),
            idempotent_replay,
            pressure_band: snap.pressure_band,
            utilization_bps: snap.utilization_bps,
        }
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
    fn pixel_layout_geometry_enforces_even_chroma_and_bounds() -> Result<(), FramePoolError> {
        assert_eq!(
            PixelLayout::I420.expected_payload_bytes(16, 12)?,
            16 * 12 + 8 * 6 * 2
        );
        assert_eq!(
            PixelLayout::I420.expected_payload_bytes(15, 12),
            Err(FramePoolError::InvalidGeometry)
        );
        assert_eq!(
            PixelLayout::Nv12.expected_payload_bytes(16, 13),
            Err(FramePoolError::InvalidGeometry)
        );
        assert_eq!(
            PixelLayout::Rgb8.expected_payload_bytes(0, 10),
            Err(FramePoolError::InvalidGeometry)
        );
        assert_eq!(
            PixelLayout::Rgba8.expected_payload_bytes(MAX_FRAME_WIDTH + 1, 16),
            Err(FramePoolError::InvalidGeometry)
        );
        assert_eq!(PixelLayout::Gray8.planes(8, 6)?.len(), 1);
        assert_eq!(PixelLayout::I420.planes(8, 6)?.len(), 3);
        assert_eq!(PixelLayout::Nv12.planes(8, 6)?.len(), 2);
        Ok(())
    }

    #[test]
    fn reclaim_slot_preserves_slot_on_ledger_failure_and_syncs_ledger_cancel()
    -> Result<(), FramePoolError> {
        use fss_core::media_kernel::{
            DecodeSourceSpan, DecodedFrameLineage, H264_CONTRACT, MediaKernelId,
        };
        use std::cell::Cell;

        let gen_id = Generation::from_u64(3);
        let owner = BufferOwnerId::new(1, 7)?;
        let mut pool = GenerationFramePool::new(true, gen_id, FramePoolPolicy::default())?;
        let pixels = vec![5u8; 16];
        let lineage = DecodedFrameLineage {
            kernel: MediaKernelId::H264,
            decoder_generation: "fss-codec-h264:scalar-ref:v1",
            contract_digest: H264_CONTRACT.digest(),
            stream_id: 7,
            leased_generation: gen_id,
            output_index: 0,
            decode_index: 0,
            width: 4,
            height: 4,
            pixel_format: PixelLayout::Gray8.as_str(),
            pixel_sha256: ContentDigest::sha256(&pixels),
            source_span: DecodeSourceSpan {
                source_digest: ContentDigest::sha256(b"frame-pool-custody"),
                byte_start: 0,
                byte_end: 16,
                unit_ordinal: 1,
            },
            work_units_charged: 16,
        };
        let spec = FramePublishSpec {
            owner,
            class: BufferClass::DecodedFrame,
            generation: gen_id,
            width: 4,
            height: 4,
            layout: PixelLayout::Gray8,
            lineage,
            idempotency_key: 11,
        };
        let published = pool.publish_frame(true, spec, pixels.clone(), || gen_id, || false)?;

        // Fail ledger.release on the second generation probe; slot must remain intact in pool.
        let gen_calls = Cell::new(0u32);
        let err = pool.retire_slot(true, published.slot_id, owner, || {
            let n = gen_calls.get();
            gen_calls.set(n + 1);
            if n == 0 {
                gen_id
            } else {
                Generation::from_u64(99)
            }
        });
        assert!(matches!(
            err,
            Err(FramePoolError::Accounting(
                AccountingError::StaleGeneration { .. }
            ))
        ));
        assert_eq!(pool.snapshot().live_slots, 1);

        // Retry with valid generation succeeds cleanly and closes to zero live bytes.
        let reclaimed = pool.retire_slot(true, published.slot_id, owner, || gen_id)?;
        assert_eq!(reclaimed.state, FrameSlotState::Reclaimed);
        assert_eq!(pool.snapshot().live_slots, 0);

        // Cancel firing inside ledger.reserve must sync pool.state() to Cancelled.
        let cancel_calls = Cell::new(0u32);
        let mut lineage2 = lineage;
        lineage2.output_index = 1;
        lineage2.decode_index = 1;
        let spec2 = FramePublishSpec {
            owner,
            class: BufferClass::DecodedFrame,
            generation: gen_id,
            width: 4,
            height: 4,
            layout: PixelLayout::Gray8,
            lineage: lineage2,
            idempotency_key: 12,
        };
        let cancel_res = pool.publish_frame(
            true,
            spec2,
            pixels,
            || gen_id,
            || {
                let n = cancel_calls.get();
                cancel_calls.set(n + 1);
                n >= 1
            },
        );
        assert_eq!(cancel_res, Err(FramePoolError::Cancelled));
        assert_eq!(pool.state(), FramePoolState::Cancelled);
        Ok(())
    }
}
