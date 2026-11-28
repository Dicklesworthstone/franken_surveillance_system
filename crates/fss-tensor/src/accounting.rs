#![forbid(unsafe_code)]
//! Deterministic decoded-frame and tensor buffer accounting (`FSS-058` / `fss-x4a.12.7`).
//!
//! Provides a pure-Rust, generation-fenced, pre-allocation accounting ledger spanning decoded
//! media frames (`fss_core::media_kernel::DecodedFrameLineage`) and derived tensors
//! (`Tensor`, `TensorStorage`, `StorageId`):
//! - Pre-allocation byte and buffer-count admission across global, per-class, and per-owner caps;
//! - Exact integer basis-point pressure propagation (`Nominal` / `Elevated` / `High` / `Critical`);
//! - Deduplicated shared-storage refcounting over `StorageId` (refusing cross-generation or
//!   mismatched-byte aliasing);
//! - Idempotent reservations keyed by `(owner, generation, idempotency_key)`;
//! - Cooperative cancellation, pre-/post-operation generation fencing, explicit authority checks,
//!   laboratory-digest refusal, quiescence leak enforcement on close, indeterminate state, and
//!   permanent fail-closed quarantine;
//! - INV-010 canonical receipts (`may_claim_source_evidence() == false`) and secret-free JSONL.
//!
//! No ambient I/O, no wall clocks, no global mutable accounting state, and no floats.

use core::fmt;
use std::collections::BTreeMap;
use std::error::Error;

use fss_core::media_kernel::DecodedFrameLineage;
use fss_core::{CanonicalEncoder, ContentDigest, DigestAlgorithm, Generation};

use crate::dtype::DType;
use crate::error::TensorError;
use crate::shape::Shape;
use crate::storage::{MAX_STORAGE_BYTES, StorageId};
use crate::tensor::Tensor;

/// Canonical digest domain for buffer accounting policy digests.
pub const BUFFER_ACCOUNTING_POLICY_DOMAIN: &str = "fss.buffer_accounting_policy.v1";

/// Canonical digest domain for per-allocation buffer receipts.
pub const BUFFER_ALLOCATION_RECEIPT_DOMAIN: &str = "fss.buffer_allocation_receipt.v1";

/// Canonical digest domain for aggregate buffer accounting snapshots and closure proofs.
pub const BUFFER_ACCOUNTING_SNAPSHOT_DOMAIN: &str = "fss.buffer_accounting_snapshot.v1";

/// Hard ceiling on total accounted memory managed by a single ledger (16 GiB).
pub const MAX_ACCOUNTED_POOL_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// Hard ceiling on concurrent live buffer reservations tracked by a single ledger.
pub const MAX_ACCOUNTED_BUFFERS: u32 = 65_536;

/// Basis-point denominator (100.00% == 10,000 bps).
pub const BPS_DENOMINATOR: u32 = 10_000;

/// Semantic buffer class for per-class quotas and pressure attribution.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum BufferClass {
    /// Reconstructed display-order decoded frame planes (e.g. I420 / Y8).
    DecodedFrame,
    /// Ephemeral crop, resize, color-convert, or normalization scratch buffer.
    PreprocessScratch,
    /// Immutable model input tensor backing storage.
    ModelInputTensor,
    /// Derived model output tensor backing storage.
    ModelOutputTensor,
    /// Bounded live-preview fan-out ring slot.
    LivePreviewBuffer,
    /// Shared multi-scale frame pyramid level.
    PyramidLevel,
}

impl BufferClass {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DecodedFrame => "decoded_frame",
            Self::PreprocessScratch => "preprocess_scratch",
            Self::ModelInputTensor => "model_input_tensor",
            Self::ModelOutputTensor => "model_output_tensor",
            Self::LivePreviewBuffer => "live_preview_buffer",
            Self::PyramidLevel => "pyramid_level",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::DecodedFrame => 1,
            Self::PreprocessScratch => 2,
            Self::ModelInputTensor => 3,
            Self::ModelOutputTensor => 4,
            Self::LivePreviewBuffer => 5,
            Self::PyramidLevel => 6,
        }
    }
}

/// Deterministic integer pressure band derived from exact pool utilization basis points.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum BufferPressureBand {
    /// Utilization below the elevated threshold.
    Nominal,
    /// Utilization at or above the elevated threshold; non-essential work should shed proactively.
    Elevated,
    /// Utilization at or above the high threshold; pressure degradation ladder must engage.
    High,
    /// Utilization at or above the critical threshold; reserve headroom exhausted.
    Critical,
}

impl BufferPressureBand {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "nominal",
            Self::Elevated => "elevated",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Nominal => 1,
            Self::Elevated => 2,
            Self::High => 3,
            Self::Critical => 4,
        }
    }
}

/// Explicit lifecycle state of a [`BufferAccountingLedger`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccountingState {
    /// Accepting reservations, commits, and releases.
    Active,
    /// Rejecting new reservations; permitting commits/releases of live buffers until quiescent.
    Draining,
    /// Cooperatively cancelled; rejecting new reservations while permitting cleanup releases.
    Cancelled,
    /// Quiescent and closed with zero leaked buffers.
    Closed,
    /// Permanently fenced fail-closed after invariant failure or explicit quarantine.
    Quarantined,
    /// Downstream or ownership boundary is ambiguous pending explicit reconciliation.
    Indeterminate,
}

impl AccountingState {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Draining => "draining",
            Self::Cancelled => "cancelled",
            Self::Closed => "closed",
            Self::Quarantined => "quarantined",
            Self::Indeterminate => "indeterminate",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Active => 1,
            Self::Draining => 2,
            Self::Cancelled => 3,
            Self::Closed => 4,
            Self::Quarantined => 5,
            Self::Indeterminate => 6,
        }
    }
}

/// Distinct lifecycle stage of a single accounted buffer allocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AllocationState {
    /// Budget reserved prior to concrete backing allocation; not yet committed.
    Reserved,
    /// Concrete tensor or decoded frame backing storage verified against the reservation.
    Committed,
    /// Buffer explicitly released back to the ledger.
    Released,
}

impl AllocationState {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reserved => "reserved",
            Self::Committed => "committed",
            Self::Released => "released",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Reserved => 1,
            Self::Committed => 2,
            Self::Released => 3,
        }
    }
}

/// Quota scope that refused an allocation request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BudgetScope {
    /// Aggregate ledger ceiling.
    Global,
    /// Per-[`BufferClass`] ceiling.
    Class(BufferClass),
    /// Per-[`BufferOwnerId`] ceiling.
    Owner(BufferOwnerId),
    /// Single-allocation ceiling (`MAX_STORAGE_BYTES`).
    SingleBuffer,
}

/// Safe caller recovery guidance paired with every [`AccountingError`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccountingRecoveryGuidance {
    /// Release unneeded buffers or wait for consumers to drop views, then retry.
    ReleaseAndRetry,
    /// Refresh source/region anchor and re-create or re-lease for the current generation.
    RebaseGeneration,
    /// Shed load via the registered media pressure degradation ladder (`FSS-121`).
    DegradeUnderPressure,
    /// Release all remaining live buffers before retrying `close()`.
    DrainRemainingBuffers,
    /// Inspect quarantine cause; create a fresh ledger only after resolving the invariant breach.
    InspectQuarantine,
    /// Reconcile ambiguous ownership/downstream state before resuming accounting.
    ReconcileIndeterminate,
    /// Obtain or refresh explicit buffer-accounting authority before retrying.
    ObtainAuthority,
    /// Request violated a permanent invariant or ceiling; do not retry unchanged.
    PermanentRefusal,
}

impl AccountingRecoveryGuidance {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReleaseAndRetry => "release_and_retry",
            Self::RebaseGeneration => "rebase_generation",
            Self::DegradeUnderPressure => "degrade_under_pressure",
            Self::DrainRemainingBuffers => "drain_remaining_buffers",
            Self::InspectQuarantine => "inspect_quarantine",
            Self::ReconcileIndeterminate => "reconcile_indeterminate",
            Self::ObtainAuthority => "obtain_authority",
            Self::PermanentRefusal => "permanent_refusal",
        }
    }
}

/// Typed, non-disclosing refusal emitted by [`BufferAccountingLedger`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AccountingError {
    /// Accounting policy bounds or pressure thresholds are invalid.
    InvalidPolicy,
    /// Caller lacked explicit accounting authorization.
    Unauthorized,
    /// Caller generation drifted from the ledger's leased generation.
    StaleGeneration {
        /// Generation pinned when the ledger was created.
        leased: Generation,
        /// Current generation observed at pre- or post-operation check.
        current: Generation,
    },
    /// Cooperative cancellation was observed.
    Cancelled,
    /// Ledger is draining and refuses new reservations.
    Draining,
    /// Ledger is already closed terminally.
    Closed,
    /// Ledger is permanently quarantined fail-closed.
    Quarantined,
    /// Ledger state is indeterminate pending explicit reconciliation.
    Indeterminate,
    /// Laboratory-domain digest attempted to cross into production accounting lineage.
    LaboratoryDigestRefused,
    /// Request metadata (owner IDs, byte count, or lineage digest) was malformed.
    InvalidMetadata,
    /// Requested bytes exceeded the applicable byte ceiling.
    ByteBudgetExceeded {
        /// Quota scope that refused the reservation.
        scope: BudgetScope,
        /// Bytes requested.
        requested: u64,
        /// Remaining bytes available in `scope`.
        available: u64,
    },
    /// Live buffer count reached the applicable slot ceiling.
    BufferCountExceeded {
        /// Quota scope that refused the reservation.
        scope: BudgetScope,
        /// Hard maximum buffer count for `scope`.
        max_buffers: u32,
    },
    /// Same idempotency key was reused with conflicting parameters.
    IdempotencyConflict,
    /// Allocation handle does not refer to a live reservation or committed buffer.
    UnknownAllocation {
        /// Unknown or already-released allocation ID.
        allocation_id: AllocationId,
    },
    /// Caller owner identity did not match the allocation's owner.
    OwnerMismatch,
    /// Operation or shared storage attempted to mix incompatible generations.
    GenerationMismatch {
        /// Expected generation.
        expected: Generation,
        /// Observed generation.
        actual: Generation,
    },
    /// Concrete tensor or decoded frame byte size did not match its reservation or shared storage.
    StorageSizeMismatch {
        /// Reserved or existing shared-storage byte size.
        expected: u64,
        /// Actual byte size presented.
        actual: u64,
    },
    /// Ledger `close()` refused because live buffers have not been released (quiescence proof).
    LeakedAllocationsOnClose {
        /// Number of unreleased buffers still live.
        live_buffers: u32,
        /// Number of unreleased bytes still live.
        live_bytes: u64,
    },
    /// Checked arithmetic overflowed while computing totals.
    ArithmeticOverflow,
    /// Underlying deterministic tensor allocation or layout failure.
    Tensor(TensorError),
}

impl AccountingError {
    /// Safe recovery guidance paired with this error.
    #[must_use]
    pub const fn recovery_guidance(&self) -> AccountingRecoveryGuidance {
        match self {
            Self::Unauthorized => AccountingRecoveryGuidance::ObtainAuthority,
            Self::StaleGeneration { .. } | Self::GenerationMismatch { .. } => {
                AccountingRecoveryGuidance::RebaseGeneration
            }
            Self::ByteBudgetExceeded { .. } | Self::BufferCountExceeded { .. } => {
                AccountingRecoveryGuidance::DegradeUnderPressure
            }
            Self::LeakedAllocationsOnClose { .. } | Self::Draining => {
                AccountingRecoveryGuidance::DrainRemainingBuffers
            }
            Self::Quarantined => AccountingRecoveryGuidance::InspectQuarantine,
            Self::Indeterminate => AccountingRecoveryGuidance::ReconcileIndeterminate,
            Self::Cancelled => AccountingRecoveryGuidance::ReleaseAndRetry,
            Self::InvalidPolicy
            | Self::Closed
            | Self::LaboratoryDigestRefused
            | Self::InvalidMetadata
            | Self::IdempotencyConflict
            | Self::UnknownAllocation { .. }
            | Self::OwnerMismatch
            | Self::StorageSizeMismatch { .. }
            | Self::ArithmeticOverflow
            | Self::Tensor(_) => AccountingRecoveryGuidance::PermanentRefusal,
        }
    }

    /// Stable machine-readable error code.
    #[must_use]
    pub const fn stable_code(&self) -> &'static str {
        match self {
            Self::InvalidPolicy => "ERR-BUF-POLICY-001",
            Self::Unauthorized => "ERR-AUTH-DENIED-001",
            Self::StaleGeneration { .. } => "ERR-BUF-STALE-GEN-001",
            Self::Cancelled => "ERR-BUF-CANCELLED-001",
            Self::Draining => "ERR-BUF-DRAINING-001",
            Self::Closed => "ERR-BUF-CLOSED-001",
            Self::Quarantined => "ERR-BUF-QUARANTINED-001",
            Self::Indeterminate => "ERR-BUF-INDETERMINATE-001",
            Self::LaboratoryDigestRefused => "ERR-BUF-LAB-DIGEST-001",
            Self::InvalidMetadata => "ERR-BUF-META-001",
            Self::ByteBudgetExceeded { .. } => "ERR-BUF-BYTES-001",
            Self::BufferCountExceeded { .. } => "ERR-BUF-SLOTS-001",
            Self::IdempotencyConflict => "ERR-BUF-IDEMPOTENCY-001",
            Self::UnknownAllocation { .. } => "ERR-BUF-UNKNOWN-001",
            Self::OwnerMismatch => "ERR-BUF-OWNER-001",
            Self::GenerationMismatch { .. } => "ERR-BUF-GEN-MIX-001",
            Self::StorageSizeMismatch { .. } => "ERR-BUF-SIZE-001",
            Self::LeakedAllocationsOnClose { .. } => "ERR-BUF-LEAK-001",
            Self::ArithmeticOverflow => "ERR-BUF-OVERFLOW-001",
            Self::Tensor(_) => "ERR-BUF-TENSOR-001",
        }
    }
}

impl fmt::Display for AccountingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy => write!(f, "invalid buffer accounting policy"),
            Self::Unauthorized => write!(f, "buffer accounting authorization refused"),
            Self::StaleGeneration { leased, current } => write!(
                f,
                "buffer accounting generation stale: leased {}, observed {}",
                leased.get(),
                current.get()
            ),
            Self::Cancelled => write!(f, "buffer accounting operation cancelled"),
            Self::Draining => write!(f, "buffer accounting ledger is draining"),
            Self::Closed => write!(f, "buffer accounting ledger is closed"),
            Self::Quarantined => write!(f, "buffer accounting ledger is quarantined"),
            Self::Indeterminate => {
                write!(
                    f,
                    "buffer accounting ledger indeterminate pending reconciliation"
                )
            }
            Self::LaboratoryDigestRefused => {
                write!(f, "laboratory digest refused in buffer accounting lineage")
            }
            Self::InvalidMetadata => write!(f, "invalid buffer reservation metadata"),
            Self::ByteBudgetExceeded {
                scope,
                requested,
                available,
            } => write!(
                f,
                "buffer byte budget exceeded in {scope:?}: requested {requested}, available {available}"
            ),
            Self::BufferCountExceeded { scope, max_buffers } => {
                write!(f, "buffer slot cap {max_buffers} reached in {scope:?}")
            }
            Self::IdempotencyConflict => {
                write!(
                    f,
                    "idempotency key reused with conflicting reservation parameters"
                )
            }
            Self::UnknownAllocation { allocation_id } => {
                write!(f, "unknown or released allocation {}", allocation_id.0)
            }
            Self::OwnerMismatch => write!(f, "allocation owner mismatch"),
            Self::GenerationMismatch { expected, actual } => write!(
                f,
                "generation mismatch: expected {}, actual {}",
                expected.get(),
                actual.get()
            ),
            Self::StorageSizeMismatch { expected, actual } => write!(
                f,
                "storage byte size mismatch: expected {expected}, actual {actual}"
            ),
            Self::LeakedAllocationsOnClose {
                live_buffers,
                live_bytes,
            } => write!(
                f,
                "cannot close ledger with {live_buffers} leaked buffers ({live_bytes} bytes)"
            ),
            Self::ArithmeticOverflow => {
                write!(f, "checked arithmetic overflow in buffer accounting")
            }
            Self::Tensor(err) => write!(f, "tensor error: {err}"),
        }
    }
}

impl Error for AccountingError {}

impl From<TensorError> for AccountingError {
    fn from(value: TensorError) -> Self {
        Self::Tensor(value)
    }
}

/// Positive owner coordinate pairing a runtime region slot and stream identifier.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct BufferOwnerId {
    /// Positive region slot identifier (must be `>= 1`).
    pub region_slot: u64,
    /// Positive stream or pipeline identifier (must be `>= 1`).
    pub stream_id: u64,
}

impl BufferOwnerId {
    /// Constructs a validated owner coordinate.
    ///
    /// # Errors
    /// Returns [`AccountingError::InvalidMetadata`] when either component is zero.
    pub const fn new(region_slot: u64, stream_id: u64) -> Result<Self, AccountingError> {
        if region_slot == 0 || stream_id == 0 {
            return Err(AccountingError::InvalidMetadata);
        }
        Ok(Self {
            region_slot,
            stream_id,
        })
    }
}

/// Deterministic, ledger-scoped monotonic allocation identifier.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct AllocationId(pub u64);

/// Explicit quota and pressure-threshold policy governing one [`BufferAccountingLedger`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BufferAccountingPolicy {
    /// Global byte ceiling across all live unique backing storages (`1..=MAX_ACCOUNTED_POOL_BYTES`).
    pub max_total_bytes: u64,
    /// Global live buffer handle ceiling (`1..=MAX_ACCOUNTED_BUFFERS`).
    pub max_total_buffers: u32,
    /// Maximum live bytes attributed to any single [`BufferOwnerId`].
    pub max_bytes_per_owner: u64,
    /// Maximum live buffer handles attributed to any single [`BufferOwnerId`].
    pub max_buffers_per_owner: u32,
    /// Optional per-class byte caps; omitted classes default to `max_total_bytes`.
    pub class_byte_caps: BTreeMap<BufferClass, u64>,
    /// Elevated pressure threshold in basis points (`1..high_bps`).
    pub elevated_bps: u32,
    /// High pressure threshold in basis points (`elevated_bps+1..critical_bps`).
    pub high_bps: u32,
    /// Critical pressure threshold in basis points (`high_bps+1..=10_000`).
    pub critical_bps: u32,
}

impl Default for BufferAccountingPolicy {
    fn default() -> Self {
        Self {
            max_total_bytes: 512 * 1024 * 1024,
            max_total_buffers: 1_024,
            max_bytes_per_owner: 256 * 1024 * 1024,
            max_buffers_per_owner: 256,
            class_byte_caps: BTreeMap::new(),
            elevated_bps: 6_000,
            high_bps: 8_000,
            critical_bps: 9_500,
        }
    }
}

impl BufferAccountingPolicy {
    /// Validates all ceilings and strict threshold ordering before ledger admission.
    ///
    /// # Errors
    /// Returns [`AccountingError::InvalidPolicy`] on any zero, inverted, or over-ceiling bound.
    pub fn validate(&self) -> Result<(), AccountingError> {
        if self.max_total_bytes == 0
            || self.max_total_bytes > MAX_ACCOUNTED_POOL_BYTES
            || self.max_total_buffers == 0
            || self.max_total_buffers > MAX_ACCOUNTED_BUFFERS
            || self.max_bytes_per_owner == 0
            || self.max_bytes_per_owner > self.max_total_bytes
            || self.max_buffers_per_owner == 0
            || self.max_buffers_per_owner > self.max_total_buffers
            || self.elevated_bps == 0
            || self.elevated_bps >= self.high_bps
            || self.high_bps >= self.critical_bps
            || self.critical_bps > BPS_DENOMINATOR
        {
            return Err(AccountingError::InvalidPolicy);
        }
        for &cap in self.class_byte_caps.values() {
            if cap == 0 || cap > self.max_total_bytes {
                return Err(AccountingError::InvalidPolicy);
            }
        }
        Ok(())
    }

    /// Effective byte cap for `class`.
    #[must_use]
    pub fn class_cap(&self, class: BufferClass) -> u64 {
        self.class_byte_caps
            .get(&class)
            .copied()
            .unwrap_or(self.max_total_bytes)
    }

    /// Exact integer utilization in basis points (`0..=10_000`, rounded up for non-zero usage).
    #[must_use]
    pub fn utilization_bps(&self, live_bytes: u64) -> u32 {
        if live_bytes == 0 || self.max_total_bytes == 0 {
            return 0;
        }
        if live_bytes >= self.max_total_bytes {
            return BPS_DENOMINATOR;
        }
        let numerator = u128::from(live_bytes).saturating_mul(u128::from(BPS_DENOMINATOR));
        let denom = u128::from(self.max_total_bytes);
        let bps = numerator.div_ceil(denom);
        u32::try_from(bps)
            .unwrap_or(BPS_DENOMINATOR)
            .min(BPS_DENOMINATOR)
    }

    /// Pressure band for `live_bytes`.
    #[must_use]
    pub fn pressure_band(&self, live_bytes: u64) -> BufferPressureBand {
        let bps = self.utilization_bps(live_bytes);
        if bps >= self.critical_bps {
            BufferPressureBand::Critical
        } else if bps >= self.high_bps {
            BufferPressureBand::High
        } else if bps >= self.elevated_bps {
            BufferPressureBand::Elevated
        } else {
            BufferPressureBand::Nominal
        }
    }

    /// Canonical domain-separated SHA-256 digest of this policy.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(BUFFER_ACCOUNTING_POLICY_DOMAIN);
        enc.u64(self.max_total_bytes);
        enc.u32(self.max_total_buffers);
        enc.u64(self.max_bytes_per_owner);
        enc.u32(self.max_buffers_per_owner);
        enc.u32(self.elevated_bps);
        enc.u32(self.high_bps);
        enc.u32(self.critical_bps);
        enc.u64(self.class_byte_caps.len() as u64);
        for (&class, &cap) in &self.class_byte_caps {
            enc.u8(class.tag());
            enc.u64(cap);
        }
        ContentDigest::sha256(&enc.finish())
    }
}

/// Caller request to reserve accounting budget prior to concrete backing buffer allocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BufferReservationSpec {
    /// Owning region and stream coordinate.
    pub owner: BufferOwnerId,
    /// Semantic buffer class.
    pub class: BufferClass,
    /// Immutable generation to which the buffer is bound.
    pub generation: Generation,
    /// Exact payload byte size to account (`1..=MAX_STORAGE_BYTES`).
    pub bytes: u64,
    /// Non-laboratory SHA-256 lineage digest (e.g. `DecodedFrameLineage::receipt_digest()`).
    pub source_lineage_digest: ContentDigest,
    /// Optional existing backing `StorageId` when creating a shared view over immutable storage.
    pub shared_storage: Option<StorageId>,
    /// Caller-chosen positive idempotency key unique per `(owner, generation)`.
    pub idempotency_key: u64,
}

impl BufferReservationSpec {
    /// Validates bounds, non-zero IDs, and non-laboratory SHA-256 lineage digest.
    ///
    /// # Errors
    /// Returns [`AccountingError::LaboratoryDigestRefused`],
    /// [`AccountingError::ByteBudgetExceeded`], or [`AccountingError::InvalidMetadata`].
    pub fn validate(&self) -> Result<(), AccountingError> {
        if self.source_lineage_digest.is_laboratory() {
            return Err(AccountingError::LaboratoryDigestRefused);
        }
        if self.owner.region_slot == 0
            || self.owner.stream_id == 0
            || self.generation.get() == 0
            || self.bytes == 0
            || self.idempotency_key == 0
            || self.source_lineage_digest.algorithm() != DigestAlgorithm::Sha256
            || self.source_lineage_digest.bytes() == [0u8; 32]
        {
            return Err(AccountingError::InvalidMetadata);
        }
        if self.bytes > MAX_STORAGE_BYTES as u64 {
            return Err(AccountingError::ByteBudgetExceeded {
                scope: BudgetScope::SingleBuffer,
                requested: self.bytes,
                available: MAX_STORAGE_BYTES as u64,
            });
        }
        Ok(())
    }
}

/// Canonical receipt emitted on every reservation, commit, or release transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AllocationReceipt {
    /// Ledger-assigned monotonic allocation handle.
    pub allocation_id: AllocationId,
    /// Owning region and stream coordinate.
    pub owner: BufferOwnerId,
    /// Semantic buffer class.
    pub class: BufferClass,
    /// Pinned generation.
    pub generation: Generation,
    /// Logical payload byte size of this allocation.
    pub bytes: u64,
    /// Net unique backing bytes charged to the global pool (`0` for deduplicated shared views).
    pub net_pool_bytes_charged: u64,
    /// Current lifecycle stage of the allocation.
    pub state: AllocationState,
    /// Bound `StorageId` once shared or committed.
    pub storage_id: Option<StorageId>,
    /// Bound non-laboratory lineage digest.
    pub source_lineage_digest: ContentDigest,
    /// Whether this receipt satisfied an idempotent retry without allocating a second slot.
    pub idempotent_replay: bool,
    /// Resulting ledger pressure band after this transition.
    pub pressure_band: BufferPressureBand,
    /// Resulting pool utilization in basis points (`0..=10_000`).
    pub utilization_bps: u32,
}

impl AllocationReceipt {
    /// INV-010: an accounted derived buffer or tensor NEVER inherits source-evidence status.
    #[must_use]
    pub const fn may_claim_source_evidence(&self) -> bool {
        false
    }

    /// Canonical domain-separated SHA-256 digest of this allocation receipt.
    #[must_use]
    pub fn receipt_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(BUFFER_ALLOCATION_RECEIPT_DOMAIN);
        enc.u64(self.allocation_id.0);
        enc.u64(self.owner.region_slot);
        enc.u64(self.owner.stream_id);
        enc.u8(self.class.tag());
        enc.u64(self.generation.get());
        enc.u64(self.bytes);
        enc.u64(self.net_pool_bytes_charged);
        enc.u8(self.state.tag());
        enc.bool(self.storage_id.is_some());
        if let Some(sid) = self.storage_id {
            enc.u64(sid.0);
        }
        enc.digest(self.source_lineage_digest);
        enc.bool(self.idempotent_replay);
        enc.u8(self.pressure_band.tag());
        enc.u32(self.utilization_bps);
        enc.bool(self.may_claim_source_evidence());
        ContentDigest::sha256(&enc.finish())
    }
}

/// Canonical aggregate accounting snapshot and closure proof (`FSS-058`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BufferAccountingReceipt {
    /// Policy digest enforced by the ledger.
    pub policy_digest: ContentDigest,
    /// Leased generation pinned to this ledger.
    pub leased_generation: Generation,
    /// Current ledger lifecycle state.
    pub state: AccountingState,
    /// Currently live deduplicated bytes charged to the global pool.
    pub live_bytes: u64,
    /// High-water mark of deduplicated bytes charged over the ledger's lifetime.
    pub peak_live_bytes: u64,
    /// Currently live buffer handles (including shared views).
    pub live_buffers: u32,
    /// High-water mark of live buffer handles.
    pub peak_live_buffers: u32,
    /// Total reservations admitted over the ledger's lifetime (excluding idempotent replays).
    pub total_reservations: u64,
    /// Total releases completed over the ledger's lifetime.
    pub total_releases: u64,
    /// Total shared-storage views deduplicated without double-charging bytes.
    pub deduplicated_shared_views: u64,
    /// Per-class live bytes attributed to active handles.
    pub class_live_bytes: BTreeMap<BufferClass, u64>,
    /// Current deterministic pressure band.
    pub pressure_band: BufferPressureBand,
    /// Current pool utilization in basis points (`0..=10_000`).
    pub utilization_bps: u32,
}

impl BufferAccountingReceipt {
    /// INV-010: accounting snapshots describe derived memory budgets, never source evidence.
    #[must_use]
    pub const fn may_claim_source_evidence(&self) -> bool {
        false
    }

    /// Canonical domain-separated SHA-256 digest of this snapshot.
    #[must_use]
    pub fn receipt_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(BUFFER_ACCOUNTING_SNAPSHOT_DOMAIN);
        enc.digest(self.policy_digest);
        enc.u64(self.leased_generation.get());
        enc.u8(self.state.tag());
        enc.u64(self.live_bytes);
        enc.u64(self.peak_live_bytes);
        enc.u32(self.live_buffers);
        enc.u32(self.peak_live_buffers);
        enc.u64(self.total_reservations);
        enc.u64(self.total_releases);
        enc.u64(self.deduplicated_shared_views);
        enc.u64(self.class_live_bytes.len() as u64);
        for (&class, &bytes) in &self.class_live_bytes {
            enc.u8(class.tag());
            enc.u64(bytes);
        }
        enc.u8(self.pressure_band.tag());
        enc.u32(self.utilization_bps);
        enc.bool(self.may_claim_source_evidence());
        ContentDigest::sha256(&enc.finish())
    }

    /// Secret-free single-line JSONL record for structured E2E and audit transcripts.
    #[must_use]
    pub fn to_jsonl_line(&self, scenario: &str, repro: &str) -> String {
        format!(
            "{{\"schema\":\"{}\",\"scenario\":{},\"policyDigest\":\"{}\",\"leasedGeneration\":{},\"state\":\"{}\",\"liveBytes\":{},\"peakLiveBytes\":{},\"liveBuffers\":{},\"peakLiveBuffers\":{},\"totalReservations\":{},\"totalReleases\":{},\"deduplicatedSharedViews\":{},\"pressureBand\":\"{}\",\"utilizationBps\":{},\"mayClaimSourceEvidence\":false,\"receiptDigest\":\"{}\",\"repro\":{}}}",
            BUFFER_ACCOUNTING_SNAPSHOT_DOMAIN,
            json_escape(scenario),
            self.policy_digest.to_text(),
            self.leased_generation.get(),
            self.state.as_str(),
            self.live_bytes,
            self.peak_live_bytes,
            self.live_buffers,
            self.peak_live_buffers,
            self.total_reservations,
            self.total_releases,
            self.deduplicated_shared_views,
            self.pressure_band.as_str(),
            self.utilization_bps,
            self.receipt_digest().to_text(),
            json_escape(repro),
        )
    }
}

#[derive(Clone, Copy, Debug)]
struct LiveAllocation {
    owner: BufferOwnerId,
    class: BufferClass,
    generation: Generation,
    bytes: u64,
    net_pool_bytes: u64,
    state: AllocationState,
    storage_id: Option<StorageId>,
    source_lineage_digest: ContentDigest,
    idempotency_key: u64,
}

#[derive(Clone, Copy, Debug)]
struct SharedStorageEntry {
    bytes: u64,
    generation: Generation,
    primary_class: BufferClass,
    refcount: u32,
}

#[derive(Clone, Copy, Debug, Default)]
struct OwnerUsage {
    live_bytes: u64,
    live_buffers: u32,
}

/// Deterministic decoded-frame and tensor buffer accounting ledger (`FSS-058`).
#[derive(Debug)]
pub struct BufferAccountingLedger {
    policy: BufferAccountingPolicy,
    policy_digest: ContentDigest,
    leased_generation: Generation,
    state: AccountingState,
    next_allocation_id: u64,
    live_bytes: u64,
    peak_live_bytes: u64,
    live_buffers: u32,
    peak_live_buffers: u32,
    total_reservations: u64,
    total_releases: u64,
    deduplicated_shared_views: u64,
    allocations: BTreeMap<AllocationId, LiveAllocation>,
    idempotency_index: BTreeMap<(BufferOwnerId, Generation, u64), AllocationId>,
    shared_storage: BTreeMap<StorageId, SharedStorageEntry>,
    class_live_bytes: BTreeMap<BufferClass, u64>,
    owner_usage: BTreeMap<BufferOwnerId, OwnerUsage>,
}

impl BufferAccountingLedger {
    /// Constructs a validated buffer accounting ledger bound to an explicit generation and policy.
    ///
    /// # Errors
    /// Returns [`AccountingError::Unauthorized`], [`AccountingError::InvalidMetadata`], or
    /// [`AccountingError::InvalidPolicy`].
    pub fn new(
        authorized: bool,
        leased_generation: Generation,
        policy: BufferAccountingPolicy,
    ) -> Result<Self, AccountingError> {
        if !authorized {
            return Err(AccountingError::Unauthorized);
        }
        if leased_generation.get() == 0 {
            return Err(AccountingError::InvalidMetadata);
        }
        policy.validate()?;
        let policy_digest = policy.digest();
        Ok(Self {
            policy,
            policy_digest,
            leased_generation,
            state: AccountingState::Active,
            next_allocation_id: 1,
            live_bytes: 0,
            peak_live_bytes: 0,
            live_buffers: 0,
            peak_live_buffers: 0,
            total_reservations: 0,
            total_releases: 0,
            deduplicated_shared_views: 0,
            allocations: BTreeMap::new(),
            idempotency_index: BTreeMap::new(),
            shared_storage: BTreeMap::new(),
            class_live_bytes: BTreeMap::new(),
            owner_usage: BTreeMap::new(),
        })
    }

    /// Current ledger lifecycle state.
    #[must_use]
    pub const fn state(&self) -> AccountingState {
        self.state
    }

    /// Active accounting policy.
    #[must_use]
    pub const fn policy(&self) -> &BufferAccountingPolicy {
        &self.policy
    }

    /// Current deterministic pressure band.
    #[must_use]
    pub fn pressure_band(&self) -> BufferPressureBand {
        self.policy.pressure_band(self.live_bytes)
    }

    /// Transitions an active ledger into [`AccountingState::Draining`].
    pub fn begin_drain(&mut self) {
        if self.state == AccountingState::Active {
            self.state = AccountingState::Draining;
        }
    }

    /// Transitions an active or draining ledger into [`AccountingState::Cancelled`].
    pub fn cancel(&mut self) {
        if matches!(
            self.state,
            AccountingState::Active | AccountingState::Draining
        ) {
            self.state = AccountingState::Cancelled;
        }
    }

    /// Marks the ledger [`AccountingState::Indeterminate`], fencing mutations until reconciled.
    pub fn mark_indeterminate(&mut self) {
        if matches!(
            self.state,
            AccountingState::Active | AccountingState::Draining
        ) {
            self.state = AccountingState::Indeterminate;
        }
    }

    /// Permanently quarantines the ledger fail-closed.
    pub fn quarantine(&mut self) {
        self.state = AccountingState::Quarantined;
    }

    /// Reserves accounting headroom prior to concrete backing buffer allocation.
    ///
    /// Enforces authority, pre- and post-check generation fencing, cooperative cancellation,
    /// non-laboratory lineage digests, idempotent retries, shared-storage deduplication, and
    /// global/per-class/per-owner byte and buffer ceilings.
    ///
    /// # Errors
    /// Returns a typed [`AccountingError`] without mutating ledger totals on refusal.
    pub fn reserve(
        &mut self,
        authorized: bool,
        spec: BufferReservationSpec,
        mut current_generation: impl FnMut() -> Generation,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> Result<AllocationReceipt, AccountingError> {
        self.ensure_active_for_reserve()?;
        if !authorized {
            return Err(AccountingError::Unauthorized);
        }
        spec.validate()?;
        self.revalidate_generation(current_generation())?;
        if spec.generation != self.leased_generation {
            return Err(AccountingError::GenerationMismatch {
                expected: self.leased_generation,
                actual: spec.generation,
            });
        }
        if is_cancelled() {
            self.state = AccountingState::Cancelled;
            return Err(AccountingError::Cancelled);
        }

        // Idempotent retry check for live allocations under `(owner, generation, idempotency_key)`.
        let idem_key = (spec.owner, spec.generation, spec.idempotency_key);
        if let Some(&existing_id) = self.idempotency_index.get(&idem_key)
            && let Some(existing) = self.allocations.get(&existing_id)
        {
            if existing.class != spec.class
                || existing.bytes != spec.bytes
                || existing.source_lineage_digest != spec.source_lineage_digest
                || (spec.shared_storage.is_some() && existing.storage_id != spec.shared_storage)
            {
                return Err(AccountingError::IdempotencyConflict);
            }
            return Ok(self.receipt_for(existing_id, *existing, true));
        }

        // Determine net unique backing bytes (shared views over already-accounted StorageId do not
        // double-charge unique backing RAM, but MUST match exact byte size and generation).
        let is_dedup_shared = if let Some(sid) = spec.shared_storage {
            if let Some(entry) = self.shared_storage.get(&sid) {
                if entry.generation != spec.generation {
                    return Err(AccountingError::GenerationMismatch {
                        expected: entry.generation,
                        actual: spec.generation,
                    });
                }
                if entry.bytes != spec.bytes {
                    return Err(AccountingError::StorageSizeMismatch {
                        expected: entry.bytes,
                        actual: spec.bytes,
                    });
                }
                true
            } else {
                false
            }
        } else {
            false
        };
        let net_bytes = if is_dedup_shared { 0 } else { spec.bytes };

        // Checked quota checks BEFORE any state mutation.
        let next_buffers = self
            .live_buffers
            .checked_add(1)
            .ok_or(AccountingError::ArithmeticOverflow)?;
        if next_buffers > self.policy.max_total_buffers {
            return Err(AccountingError::BufferCountExceeded {
                scope: BudgetScope::Global,
                max_buffers: self.policy.max_total_buffers,
            });
        }

        let next_live_bytes = self
            .live_bytes
            .checked_add(net_bytes)
            .ok_or(AccountingError::ArithmeticOverflow)?;
        if next_live_bytes > self.policy.max_total_bytes {
            return Err(AccountingError::ByteBudgetExceeded {
                scope: BudgetScope::Global,
                requested: net_bytes,
                available: self.policy.max_total_bytes.saturating_sub(self.live_bytes),
            });
        }

        let class_current = self.class_live_bytes.get(&spec.class).copied().unwrap_or(0);
        let class_cap = self.policy.class_cap(spec.class);
        let next_class_bytes = class_current
            .checked_add(net_bytes)
            .ok_or(AccountingError::ArithmeticOverflow)?;
        if next_class_bytes > class_cap {
            return Err(AccountingError::ByteBudgetExceeded {
                scope: BudgetScope::Class(spec.class),
                requested: net_bytes,
                available: class_cap.saturating_sub(class_current),
            });
        }

        let owner_current = self
            .owner_usage
            .get(&spec.owner)
            .copied()
            .unwrap_or_default();
        let next_owner_buffers = owner_current
            .live_buffers
            .checked_add(1)
            .ok_or(AccountingError::ArithmeticOverflow)?;
        if next_owner_buffers > self.policy.max_buffers_per_owner {
            return Err(AccountingError::BufferCountExceeded {
                scope: BudgetScope::Owner(spec.owner),
                max_buffers: self.policy.max_buffers_per_owner,
            });
        }
        let next_owner_bytes = owner_current
            .live_bytes
            .checked_add(net_bytes)
            .ok_or(AccountingError::ArithmeticOverflow)?;
        if next_owner_bytes > self.policy.max_bytes_per_owner {
            return Err(AccountingError::ByteBudgetExceeded {
                scope: BudgetScope::Owner(spec.owner),
                requested: net_bytes,
                available: self
                    .policy
                    .max_bytes_per_owner
                    .saturating_sub(owner_current.live_bytes),
            });
        }

        // Post-validation generation & cancellation fence prior to committing state.
        self.revalidate_generation(current_generation())?;
        if is_cancelled() {
            self.state = AccountingState::Cancelled;
            return Err(AccountingError::Cancelled);
        }

        let id = AllocationId(self.next_allocation_id);
        self.next_allocation_id = self
            .next_allocation_id
            .checked_add(1)
            .ok_or(AccountingError::ArithmeticOverflow)?;

        if let Some(sid) = spec.shared_storage {
            if let Some(entry) = self.shared_storage.get_mut(&sid) {
                entry.refcount = entry
                    .refcount
                    .checked_add(1)
                    .ok_or(AccountingError::ArithmeticOverflow)?;
                self.deduplicated_shared_views = self.deduplicated_shared_views.saturating_add(1);
            } else {
                self.shared_storage.insert(
                    sid,
                    SharedStorageEntry {
                        bytes: spec.bytes,
                        generation: spec.generation,
                        primary_class: spec.class,
                        refcount: 1,
                    },
                );
            }
        }

        self.live_bytes = next_live_bytes;
        self.peak_live_bytes = self.peak_live_bytes.max(self.live_bytes);
        self.live_buffers = next_buffers;
        self.peak_live_buffers = self.peak_live_buffers.max(self.live_buffers);
        self.total_reservations = self.total_reservations.saturating_add(1);
        if next_class_bytes > 0 {
            self.class_live_bytes.insert(spec.class, next_class_bytes);
        }
        self.owner_usage.insert(
            spec.owner,
            OwnerUsage {
                live_bytes: next_owner_bytes,
                live_buffers: next_owner_buffers,
            },
        );

        let record = LiveAllocation {
            owner: spec.owner,
            class: spec.class,
            generation: spec.generation,
            bytes: spec.bytes,
            net_pool_bytes: net_bytes,
            state: AllocationState::Reserved,
            storage_id: spec.shared_storage,
            source_lineage_digest: spec.source_lineage_digest,
            idempotency_key: spec.idempotency_key,
        };
        self.allocations.insert(id, record);
        self.idempotency_index.insert(idem_key, id);

        Ok(self.receipt_for(id, record, false))
    }

    /// Commits a concrete immutable [`Tensor`] against a prior `Reserved` allocation handle.
    ///
    /// # Errors
    /// Refuses generation mismatch, backing byte-size mismatch, unauthorized caller, or
    /// quarantined/closed/indeterminate state.
    pub fn commit_tensor(
        &mut self,
        authorized: bool,
        allocation_id: AllocationId,
        tensor: &Tensor,
        mut current_generation: impl FnMut() -> Generation,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> Result<AllocationReceipt, AccountingError> {
        self.ensure_mutable_for_commit()?;
        if !authorized {
            return Err(AccountingError::Unauthorized);
        }
        self.revalidate_generation(current_generation())?;
        if is_cancelled() {
            self.state = AccountingState::Cancelled;
            return Err(AccountingError::Cancelled);
        }
        let record = *self
            .allocations
            .get(&allocation_id)
            .ok_or(AccountingError::UnknownAllocation { allocation_id })?;
        if tensor.generation() != record.generation {
            return Err(AccountingError::GenerationMismatch {
                expected: record.generation,
                actual: tensor.generation(),
            });
        }
        let actual_bytes = tensor.view().storage().len() as u64;
        if actual_bytes != record.bytes {
            return Err(AccountingError::StorageSizeMismatch {
                expected: record.bytes,
                actual: actual_bytes,
            });
        }
        let sid = tensor.view().storage().id();
        if record.state == AllocationState::Committed {
            if record.storage_id == Some(sid) {
                return Ok(self.receipt_for(allocation_id, record, true));
            }
            return Err(AccountingError::IdempotencyConflict);
        }
        if let Some(existing_sid) = record.storage_id {
            if existing_sid != sid {
                return Err(AccountingError::InvalidMetadata);
            }
        } else if let std::collections::btree_map::Entry::Vacant(entry) =
            self.shared_storage.entry(sid)
        {
            entry.insert(SharedStorageEntry {
                bytes: actual_bytes,
                generation: record.generation,
                primary_class: record.class,
                refcount: 1,
            });
        } else {
            return Err(AccountingError::InvalidMetadata);
        }

        let mut updated = record;
        updated.state = AllocationState::Committed;
        updated.storage_id = Some(sid);
        self.allocations.insert(allocation_id, updated);
        Ok(self.receipt_for(allocation_id, updated, false))
    }

    /// Commits a decoded scalar picture's [`DecodedFrameLineage`] (`FSS-054`) against a prior
    /// `Reserved` allocation handle after verifying generation, lineage digest, and byte count.
    ///
    /// # Errors
    /// Refuses generation mismatch, lineage mismatch, byte-size mismatch, or non-mutable state.
    pub fn commit_decoded_frame(
        &mut self,
        authorized: bool,
        allocation_id: AllocationId,
        lineage: &DecodedFrameLineage,
        actual_bytes: u64,
        mut current_generation: impl FnMut() -> Generation,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> Result<AllocationReceipt, AccountingError> {
        self.ensure_mutable_for_commit()?;
        if !authorized {
            return Err(AccountingError::Unauthorized);
        }
        self.revalidate_generation(current_generation())?;
        if is_cancelled() {
            self.state = AccountingState::Cancelled;
            return Err(AccountingError::Cancelled);
        }
        let record = *self
            .allocations
            .get(&allocation_id)
            .ok_or(AccountingError::UnknownAllocation { allocation_id })?;
        if lineage.leased_generation != record.generation {
            return Err(AccountingError::GenerationMismatch {
                expected: record.generation,
                actual: lineage.leased_generation,
            });
        }
        if lineage.receipt_digest() != record.source_lineage_digest {
            return Err(AccountingError::InvalidMetadata);
        }
        if actual_bytes != record.bytes {
            return Err(AccountingError::StorageSizeMismatch {
                expected: record.bytes,
                actual: actual_bytes,
            });
        }
        if record.state == AllocationState::Committed {
            return Ok(self.receipt_for(allocation_id, record, true));
        }
        let mut updated = record;
        updated.state = AllocationState::Committed;
        self.allocations.insert(allocation_id, updated);
        Ok(self.receipt_for(allocation_id, updated, false))
    }

    /// Atomically reserves accounting budget, allocates a zeroed [`Tensor`], and commits its
    /// backing [`StorageId`]. Any allocation failure rolls back the reservation with zero leak.
    ///
    /// # Errors
    /// Returns [`AccountingError`] on quota, authority, generation, cancellation, or tensor errors.
    #[allow(clippy::too_many_arguments)]
    pub fn allocate_tensor_zeros(
        &mut self,
        authorized: bool,
        owner: BufferOwnerId,
        class: BufferClass,
        shape: Shape,
        dtype: DType,
        source_lineage_digest: ContentDigest,
        idempotency_key: u64,
        mut current_generation: impl FnMut() -> Generation,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> Result<(Tensor, AllocationReceipt), AccountingError> {
        let size_bytes = shape.size_bytes(dtype)?;
        let spec = BufferReservationSpec {
            owner,
            class,
            generation: self.leased_generation,
            bytes: size_bytes as u64,
            source_lineage_digest,
            shared_storage: None,
            idempotency_key,
        };
        let reserved =
            self.reserve(authorized, spec, &mut current_generation, &mut is_cancelled)?;
        if reserved.idempotent_replay && reserved.state == AllocationState::Committed {
            return Err(AccountingError::IdempotencyConflict);
        }
        match Tensor::zeros(shape, dtype, self.leased_generation) {
            Ok(tensor) => {
                let committed = self.commit_tensor(
                    authorized,
                    reserved.allocation_id,
                    &tensor,
                    &mut current_generation,
                    &mut is_cancelled,
                );
                match committed {
                    Ok(receipt) => Ok((tensor, receipt)),
                    Err(err) => {
                        if !reserved.idempotent_replay {
                            let _ = self.release_unchecked(reserved.allocation_id);
                        }
                        Err(err)
                    }
                }
            }
            Err(tensor_err) => {
                if !reserved.idempotent_replay {
                    let _ = self.release_unchecked(reserved.allocation_id);
                }
                Err(AccountingError::Tensor(tensor_err))
            }
        }
    }

    /// Releases a live reservation or committed buffer back to the ledger.
    ///
    /// Shared-storage backing bytes are only reclaimed once the final view referencing that
    /// [`StorageId`] is released, preventing premature budget reuse.
    ///
    /// # Errors
    /// Refuses unauthorized caller, unknown handle, owner mismatch, quarantined, closed, or
    /// indeterminate state.
    pub fn release(
        &mut self,
        authorized: bool,
        allocation_id: AllocationId,
        owner: BufferOwnerId,
        mut current_generation: impl FnMut() -> Generation,
    ) -> Result<AllocationReceipt, AccountingError> {
        self.ensure_mutable_for_release()?;
        if !authorized {
            return Err(AccountingError::Unauthorized);
        }
        self.revalidate_generation(current_generation())?;
        let record = *self
            .allocations
            .get(&allocation_id)
            .ok_or(AccountingError::UnknownAllocation { allocation_id })?;
        if record.owner != owner {
            return Err(AccountingError::OwnerMismatch);
        }
        self.release_unchecked(allocation_id)
    }

    /// Closes the ledger terminally ONLY when all live buffers have been released (quiescence proof).
    ///
    /// # Errors
    /// Returns [`AccountingError::LeakedAllocationsOnClose`] if any buffer remains live, or
    /// [`AccountingError::Quarantined`] / [`AccountingError::Indeterminate`] /
    /// [`AccountingError::Closed`].
    pub fn close(
        &mut self,
        authorized: bool,
        mut current_generation: impl FnMut() -> Generation,
    ) -> Result<BufferAccountingReceipt, AccountingError> {
        self.ensure_mutable_for_release()?;
        if !authorized {
            return Err(AccountingError::Unauthorized);
        }
        self.revalidate_generation(current_generation())?;
        if self.live_buffers != 0 || self.live_bytes != 0 || !self.allocations.is_empty() {
            return Err(AccountingError::LeakedAllocationsOnClose {
                live_buffers: self.live_buffers,
                live_bytes: self.live_bytes,
            });
        }
        self.state = AccountingState::Closed;
        Ok(self.snapshot())
    }

    /// Captures a canonical, deterministic accounting snapshot receipt (`INV-010`).
    #[must_use]
    pub fn snapshot(&self) -> BufferAccountingReceipt {
        BufferAccountingReceipt {
            policy_digest: self.policy_digest,
            leased_generation: self.leased_generation,
            state: self.state,
            live_bytes: self.live_bytes,
            peak_live_bytes: self.peak_live_bytes,
            live_buffers: self.live_buffers,
            peak_live_buffers: self.peak_live_buffers,
            total_reservations: self.total_reservations,
            total_releases: self.total_releases,
            deduplicated_shared_views: self.deduplicated_shared_views,
            class_live_bytes: self.class_live_bytes.clone(),
            pressure_band: self.policy.pressure_band(self.live_bytes),
            utilization_bps: self.policy.utilization_bps(self.live_bytes),
        }
    }

    fn release_unchecked(
        &mut self,
        allocation_id: AllocationId,
    ) -> Result<AllocationReceipt, AccountingError> {
        let Some(mut record) = self.allocations.remove(&allocation_id) else {
            return Err(AccountingError::UnknownAllocation { allocation_id });
        };
        let idem_key = (record.owner, record.generation, record.idempotency_key);
        if self.idempotency_index.get(&idem_key) == Some(&allocation_id) {
            self.idempotency_index.remove(&idem_key);
        }

        // Determine bytes actually freed and which class holds the backing bytes: if shared_storage
        // is present, only release backing bytes when the final reference drops, and credit the
        // primary class that originally paid for those backing bytes.
        let (bytes_to_free, class_to_credit) = if let Some(sid) = record.storage_id {
            if let Some(entry) = self.shared_storage.get_mut(&sid) {
                entry.refcount = entry.refcount.saturating_sub(1);
                if entry.refcount == 0 {
                    let freed = entry.bytes;
                    let primary_class = entry.primary_class;
                    self.shared_storage.remove(&sid);
                    (freed, primary_class)
                } else {
                    (0, entry.primary_class)
                }
            } else {
                (record.net_pool_bytes, record.class)
            }
        } else {
            (record.net_pool_bytes, record.class)
        };

        self.live_bytes = self.live_bytes.saturating_sub(bytes_to_free);
        self.live_buffers = self.live_buffers.saturating_sub(1);
        self.total_releases = self.total_releases.saturating_add(1);

        if bytes_to_free > 0
            && let Some(class_bytes) = self.class_live_bytes.get_mut(&class_to_credit)
        {
            *class_bytes = class_bytes.saturating_sub(bytes_to_free);
            if *class_bytes == 0 {
                self.class_live_bytes.remove(&class_to_credit);
            }
        }
        if let Some(owner_entry) = self.owner_usage.get_mut(&record.owner) {
            owner_entry.live_bytes = owner_entry.live_bytes.saturating_sub(record.net_pool_bytes);
            owner_entry.live_buffers = owner_entry.live_buffers.saturating_sub(1);
            if owner_entry.live_buffers == 0 && owner_entry.live_bytes == 0 {
                self.owner_usage.remove(&record.owner);
            }
        }

        record.state = AllocationState::Released;
        Ok(self.receipt_for(allocation_id, record, false))
    }

    fn ensure_active_for_reserve(&self) -> Result<(), AccountingError> {
        match self.state {
            AccountingState::Active => Ok(()),
            AccountingState::Draining => Err(AccountingError::Draining),
            AccountingState::Cancelled => Err(AccountingError::Cancelled),
            AccountingState::Closed => Err(AccountingError::Closed),
            AccountingState::Quarantined => Err(AccountingError::Quarantined),
            AccountingState::Indeterminate => Err(AccountingError::Indeterminate),
        }
    }

    fn ensure_mutable_for_commit(&self) -> Result<(), AccountingError> {
        match self.state {
            AccountingState::Active | AccountingState::Draining => Ok(()),
            AccountingState::Cancelled => Err(AccountingError::Cancelled),
            AccountingState::Closed => Err(AccountingError::Closed),
            AccountingState::Quarantined => Err(AccountingError::Quarantined),
            AccountingState::Indeterminate => Err(AccountingError::Indeterminate),
        }
    }

    fn ensure_mutable_for_release(&self) -> Result<(), AccountingError> {
        match self.state {
            AccountingState::Active | AccountingState::Draining | AccountingState::Cancelled => {
                Ok(())
            }
            AccountingState::Closed => Err(AccountingError::Closed),
            AccountingState::Quarantined => Err(AccountingError::Quarantined),
            AccountingState::Indeterminate => Err(AccountingError::Indeterminate),
        }
    }

    fn revalidate_generation(&self, current: Generation) -> Result<(), AccountingError> {
        if current != self.leased_generation {
            return Err(AccountingError::StaleGeneration {
                leased: self.leased_generation,
                current,
            });
        }
        Ok(())
    }

    fn receipt_for(
        &self,
        allocation_id: AllocationId,
        record: LiveAllocation,
        idempotent_replay: bool,
    ) -> AllocationReceipt {
        AllocationReceipt {
            allocation_id,
            owner: record.owner,
            class: record.class,
            generation: record.generation,
            bytes: record.bytes,
            net_pool_bytes_charged: record.net_pool_bytes,
            state: record.state,
            storage_id: record.storage_id,
            source_lineage_digest: record.source_lineage_digest,
            idempotent_replay,
            pressure_band: self.policy.pressure_band(self.live_bytes),
            utilization_bps: self.policy.utilization_bps(self.live_bytes),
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
    fn policy_validation_and_pressure_bands_are_exact_integer_bps() -> Result<(), AccountingError> {
        let bad = BufferAccountingPolicy {
            max_total_bytes: 0,
            ..BufferAccountingPolicy::default()
        };
        assert_eq!(bad.validate(), Err(AccountingError::InvalidPolicy));

        let inverted = BufferAccountingPolicy {
            elevated_bps: 9_000,
            high_bps: 8_000,
            ..BufferAccountingPolicy::default()
        };
        assert_eq!(inverted.validate(), Err(AccountingError::InvalidPolicy));

        let policy = BufferAccountingPolicy {
            max_total_bytes: 10_000,
            max_total_buffers: 16,
            max_bytes_per_owner: 10_000,
            max_buffers_per_owner: 16,
            class_byte_caps: BTreeMap::new(),
            elevated_bps: 6_000,
            high_bps: 8_000,
            critical_bps: 9_500,
        };
        policy.validate()?;
        assert_eq!(policy.utilization_bps(0), 0);
        assert_eq!(policy.pressure_band(5_999), BufferPressureBand::Nominal);
        assert_eq!(policy.pressure_band(6_000), BufferPressureBand::Elevated);
        assert_eq!(policy.pressure_band(8_000), BufferPressureBand::High);
        assert_eq!(policy.pressure_band(9_500), BufferPressureBand::Critical);
        assert_eq!(policy.utilization_bps(10_000), BPS_DENOMINATOR);
        assert_eq!(policy.digest(), policy.digest());
        Ok(())
    }

    #[test]
    fn allocate_tensor_zeros_replay_preserves_committed_allocation() -> Result<(), AccountingError>
    {
        let gen_id = Generation::from_u64(7);
        let owner = BufferOwnerId::new(1, 2)?;
        let lineage = ContentDigest::sha256(b"zeros-replay-lineage");
        let mut ledger =
            BufferAccountingLedger::new(true, gen_id, BufferAccountingPolicy::default())?;
        let shape = Shape::new([4, 4])?;

        let (_tensor, first) = ledger.allocate_tensor_zeros(
            true,
            owner,
            BufferClass::DecodedFrame,
            shape.clone(),
            DType::F32,
            lineage,
            99,
            || gen_id,
            || false,
        )?;
        assert_eq!(first.state, AllocationState::Committed);
        let snap_before = ledger.snapshot();
        assert_eq!(snap_before.live_buffers, 1);
        assert_eq!(snap_before.live_bytes, 64);

        // Retrying allocate_tensor_zeros with the same committed idempotency key must fail closed
        // without destroying or releasing the existing committed allocation.
        let retry = ledger.allocate_tensor_zeros(
            true,
            owner,
            BufferClass::DecodedFrame,
            shape,
            DType::F32,
            lineage,
            99,
            || gen_id,
            || false,
        );
        assert!(matches!(retry, Err(AccountingError::IdempotencyConflict)));
        let snap_after = ledger.snapshot();
        assert_eq!(snap_after.live_buffers, 1);
        assert_eq!(snap_after.live_bytes, 64);

        ledger.release(true, first.allocation_id, owner, || gen_id)?;
        let closed = ledger.close(true, || gen_id)?;
        assert_eq!(closed.live_buffers, 0);
        assert_eq!(closed.live_bytes, 0);
        Ok(())
    }
}
