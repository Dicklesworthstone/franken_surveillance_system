#![forbid(unsafe_code)]
//! Calibration invalidators, cascading cross-camera withdrawal, and two-phase atomic rollback
//! (`FSS-091`, bead `fss-x4a.17.4`, governing invariants `INV-004/016/054/063`).
//!
//! Semantic plane: `"authority"`.
//!
//! Composes directly with:
//! - [`crate::calibration::IntrinsicsCertificate`] (`FSS-089`)
//! - [`crate::extrinsics::ExtrinsicsCertificate`] (`FSS-090`)
//! - [`crate::clock_sync::ClockSyncEstimate`] (interval clock offset/skew sync)
//! - [`crate::ingest::calibration_invalidation::InvalidationReason`] (owner withdrawal reasons)
//! - [`fss_runtime::effect::EffectCoordinator`] (`FSS-027` two-phase prepare/revalidate/commit)
//! - [`fss_runtime::lease::LeaseRegistry`], [`fss_runtime::authority::AuthorityCx`],
//!   [`fss_core::RegionTree`], [`fss_runtime::observability::AppendOnlyAuditLog`], and
//!   [`fss_runtime::observability::PrivacyRedactionGate`].
//!
//! # Key safety guarantees
//! - **No silent resurrection:** A certificate invalidated by a physical/hardware/residual drift
//!   (`CameraMoved`, `OpticsChanged`, `CropChanged`, `FirmwareChanged`, `ResidualDrift`) is
//!   permanently **tombstoned** and can NEVER be restored via rollback or re-activation.
//! - **Safe rollback of bad candidates:** Rolling back a bad newly-activated candidate generation
//!   (or `OwnerRevoked` non-tombstoned candidate) restores the last compatible, non-tombstoned,
//!   still-valid generation only after verifying exact `precondition_digest`, lease fence,
//!   time validity (`validate_at_time`), and current observed device/firmware/crop compatibility.
//! - **Cascading cross-camera consistency (`INV-016`/`INV-054`):** Invalidating, changing, or
//!   rolling back camera `A`'s intrinsics automatically cascades invalidation to every active
//!   [`ExtrinsicsCertificate`] referencing `A` (as source or target) whose bound intrinsics no
//!   longer match, while preserving unrelated camera pairs untouched.
//! - **No silent uncertainty upgrade:** Querying an uncalibrated, staged, expired, or invalidated
//!   camera NEVER reports `KnowledgeState::Known`.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use fss_core::{
    CalibrationCertificateV1, CalibrationCertificateV1Params, CalibrationCoverageV1,
    CalibrationGeneration, CalibrationResidualsV1, CalibrationSensorEntryV1,
    CalibrationSensorEntryV1Params, CalibrationValidityV1, CanonicalDecoder, CanonicalEncoder,
    ContentDigest, ContractError, DeviceGeneration, DeviceId, FirmwareGeneration, IdempotencyKey,
    KnowledgeState, OperationId, ProvenanceClass, RecoveryClass, RegionTree, ResourcePressure,
    RuntimeGrant, TimestampNs,
};
use fss_runtime::authority::{AuthorityCx, AuthorityError};
use fss_runtime::effect::{
    CommitApproval, EffectCoordError, EffectCoordinator, PrepareSpec, PreparedEffect,
};
use fss_runtime::grant::GrantError;
use fss_runtime::lease::LeaseRegistry;
use fss_runtime::observability::{
    AppendOnlyAuditLog, AuditActionKind, AuditAppendOutcome, AuditAppendRequest, AuditChainReceipt,
    AuditConsequence, AuditSinkFault, CorrelationContext, GenerationKind, ObservabilityError,
    OperationOutcomeClass, PrivacyClassification, PrivacyRedactionGate, RetentionClass,
};

use crate::calibration::{CalibrationError, CalibrationSample, IntrinsicsCertificate};
use crate::clock_sync::{ClockSyncEstimate, TimeSyncSample};
use crate::extrinsics::{ExtrinsicsCertificate, ExtrinsicsCorrespondence, ExtrinsicsError};
use crate::ingest::calibration_invalidation::InvalidationReason;

// Internal computation tags (non-`fss.*.v1`).
const CAL_SNAP_MAGIC: &[u8; 8] = b"FSSCAL01";
const CAL_SNAP_VERSION: u32 = 1;
const CAL_RECEIPT_TAG: &str = "fss-internal-calibration-lifecycle-receipt-v1";
const CAL_SNAP_TAG: &str = "fss-internal-calibration-authority-snapshot-v1";
const CAL_PRECOND_TAG: &str = "fss-internal-calibration-precondition-v1";
const CAL_IDEM_TAG: &str = "fss-internal-calibration-idempotency-v1";
const CAL_EXPORT_EVIDENCE_TAG: &str = "fss-internal-calibration-cert-export-evidence-v1";

/// Maximum cameras tracked by one [`CalibrationAuthority`].
pub const MAX_TRACKED_CAMERAS: usize = 128;
/// Maximum cross-camera extrinsics pairs tracked by one [`CalibrationAuthority`].
pub const MAX_TRACKED_EXTRINSICS_PAIRS: usize = 512;
/// Maximum historical certified intrinsics generations retained per camera for rollback.
pub const MAX_CALIBRATION_HISTORY_PER_CAMERA: usize = 32;
/// Maximum historical certified extrinsics generations retained per pair for rollback.
pub const MAX_CALIBRATION_HISTORY_PER_PAIR: usize = 32;
/// Maximum tombstoned certificate digests retained across the site.
pub const MAX_TOMBSTONED_CERTIFICATES: usize = 4096;
/// Maximum seen calibration generation identifiers retained across the site.
pub const MAX_SEEN_CALIBRATION_GENERATIONS: usize = 4096;
/// Maximum canonical durable snapshot size in bytes (1 MiB).
pub const MAX_CALIBRATION_SNAPSHOT_BYTES: usize = 1024 * 1024;
/// Maximum retained idempotency entries.
pub const MAX_RETAINED_CAL_IDEMPOTENCY: usize = 1024;

/// Stable machine-readable `ERR-*` error IDs for calibration invalidation and rollback.
pub const ERR_CAL_INVALID_INPUT_001: &str = "ERR-CAL-INVALID-INPUT-001";
/// Stale, replayed, or `"latest"` calibration generation refused.
pub const ERR_CAL_STALE_GENERATION_001: &str = "ERR-CAL-STALE-GENERATION-001";
/// Calibration certificate invalidated, expired, or absent.
pub const ERR_CAL_INVALIDATED_001: &str = "ERR-CALIBRATION-INVALID-001";
/// Rollback target certificate was permanently tombstoned by physical/hardware/residual drift.
pub const ERR_CAL_ROLLBACK_TOMBSTONED_001: &str = "ERR-CAL-ROLLBACK-TOMBSTONED-001";
/// Rollback target certificate is expired or incompatible with observed hardware/firmware/crop.
pub const ERR_CAL_ROLLBACK_INCOMPATIBLE_001: &str = "ERR-CAL-ROLLBACK-INCOMPATIBLE-001";
/// Missing required `RuntimeGrant` or unbound `AuthorityCx`.
pub const ERR_CAL_UNAUTHORIZED_001: &str = "ERR-CAL-UNAUTHORIZED-001";
/// Non-essential activation shed under `ResourcePressure::Critical`.
pub const ERR_CAL_PRESSURE_SHED_001: &str = "ERR-CAL-PRESSURE-SHED-001";
/// Operation refused because runtime region cancellation was requested.
pub const ERR_CAL_CANCELLED_001: &str = "ERR-CAL-CANCELLED-001";
/// Consequential transition refused fail-closed on audit failure.
pub const ERR_CAL_AUDIT_FAIL_CLOSED_001: &str = "ERR-CAL-AUDIT-FAIL-CLOSED-001";
/// Idempotency key reused with conflicting calibration semantics.
pub const ERR_CAL_IDEMPOTENCY_CONFLICT_001: &str = "ERR-CAL-IDEMPOTENCY-CONFLICT-001";
/// Two-phase `EffectCoordinator` precondition/approval/lease/settlement refusal.
pub const ERR_CAL_EFFECT_CONFLICT_001: &str = "ERR-CAL-EFFECT-CONFLICT-001";
/// Persisted calibration authority snapshot failed integrity or canonical decode check.
pub const ERR_CAL_STATE_TAMPERED_001: &str = "ERR-CAL-STATE-TAMPERED-001";
/// Bounded table or history capacity exceeded.
pub const ERR_CAL_CAPACITY_EXCEEDED_001: &str = "ERR-CAL-CAPACITY-EXCEEDED-001";

/// Stable ordered cross-camera pair key `(source_camera, target_camera)`.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct CameraPairKey {
    /// Originating source camera identity.
    pub source_camera: DeviceId,
    /// Destination target camera identity.
    pub target_camera: DeviceId,
}

impl CameraPairKey {
    /// Constructs a validated cross-camera pair key (source and target must differ).
    pub fn new(
        source_camera: DeviceId,
        target_camera: DeviceId,
    ) -> Result<Self, CalibrationLifecycleError> {
        if source_camera == target_camera {
            return Err(CalibrationLifecycleError::InvalidInput {
                detail: "extrinsics camera pair must reference two distinct devices".to_string(),
            });
        }
        Ok(Self {
            source_camera,
            target_camera,
        })
    }

    /// Stable resource identifier for `LeaseRegistry` and `EffectCoordinator`.
    #[must_use]
    pub fn resource_name(&self) -> String {
        format!(
            "calibration:extrinsics:{}->{}",
            self.source_camera.as_str(),
            self.target_camera.as_str()
        )
    }

    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.text(self.source_camera.as_str());
        enc.text(self.target_camera.as_str());
    }

    fn decode_canonical(dec: &mut CanonicalDecoder<'_>) -> Result<Self, CalibrationLifecycleError> {
        let source_camera = DeviceId::parse(dec.text()?.to_string())?;
        let target_camera = DeviceId::parse(dec.text()?.to_string())?;
        Self::new(source_camera, target_camera)
    }
}

/// Latest observed physical/runtime baseline for a camera (used for drift detection and rollback
/// compatibility checks).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObservedCameraState {
    /// Camera device identity.
    pub device_id: DeviceId,
    /// Currently observed hardware generation.
    pub device_generation: DeviceGeneration,
    /// Currently observed firmware generation.
    pub firmware_generation: FirmwareGeneration,
    /// Currently observed frame/crop width in pixels.
    pub width_px: u32,
    /// Currently observed frame/crop height in pixels.
    pub height_px: u32,
    /// Timestamp when this runtime baseline was observed.
    pub observed_at: TimestampNs,
}

impl ObservedCameraState {
    /// Validates basic non-zero dimensions.
    pub fn validate(&self) -> Result<(), CalibrationLifecycleError> {
        if self.width_px == 0 || self.height_px == 0 {
            return Err(CalibrationLifecycleError::InvalidInput {
                detail: "observed camera dimensions must be strictly positive".to_string(),
            });
        }
        Ok(())
    }

    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.text(self.device_id.as_str());
        enc.text(self.device_generation.as_str());
        enc.text(self.firmware_generation.as_str());
        enc.u64(u64::from(self.width_px));
        enc.u64(u64::from(self.height_px));
        enc.i128(self.observed_at.0);
    }

    fn decode_canonical(dec: &mut CanonicalDecoder<'_>) -> Result<Self, CalibrationLifecycleError> {
        let device_id = DeviceId::parse(dec.text()?.to_string())?;
        let device_generation = DeviceGeneration::parse(dec.text()?.to_string())?;
        let firmware_generation = FirmwareGeneration::parse(dec.text()?.to_string())?;
        let width_px =
            u32::try_from(dec.u64()?).map_err(|_| CalibrationLifecycleError::StateTampered {
                detail: "observed width_px overflow".to_string(),
            })?;
        let height_px =
            u32::try_from(dec.u64()?).map_err(|_| CalibrationLifecycleError::StateTampered {
                detail: "observed height_px overflow".to_string(),
            })?;
        let observed_at = TimestampNs(dec.i128()?);
        Ok(Self {
            device_id,
            device_generation,
            firmware_generation,
            width_px,
            height_px,
            observed_at,
        })
    }
}

/// Typed calibration invalidator triggers (`FSS-091`).
#[derive(Clone, Debug)]
pub enum CalibrationInvalidator {
    /// Physical camera mount/pose movement detected (permanently tombstones active certificate).
    PhysicalMovement {
        /// Affected camera.
        device_id: DeviceId,
        /// Estimated translational or angular shift magnitude (milli-units, non-secret).
        shift_magnitude_milli: u64,
        /// Bounded diagnostic note.
        reason_note: String,
        /// Optional retained evidence digest.
        evidence_digest: Option<ContentDigest>,
    },
    /// Lens, zoom, focus, or optical path changed (permanently tombstones active certificate).
    OpticsChange {
        /// Affected camera.
        device_id: DeviceId,
        /// Bounded diagnostic note.
        optics_note: String,
        /// Optional retained evidence digest.
        evidence_digest: Option<ContentDigest>,
    },
    /// Observed image crop or pixel resolution changed (permanently tombstones active certificate).
    CropOrResolutionDrift {
        /// Affected camera.
        device_id: DeviceId,
        /// Newly observed width in pixels.
        observed_width_px: u32,
        /// Newly observed height in pixels.
        observed_height_px: u32,
        /// Optional retained evidence digest.
        evidence_digest: Option<ContentDigest>,
    },
    /// Hardware or firmware generation changed (permanently tombstones active certificate).
    FirmwareOrDeviceDrift {
        /// Affected camera.
        device_id: DeviceId,
        /// Newly observed device generation.
        observed_device_generation: DeviceGeneration,
        /// Newly observed firmware generation.
        observed_firmware_generation: FirmwareGeneration,
        /// Optional retained evidence digest.
        evidence_digest: Option<ContentDigest>,
    },
    /// Runtime intrinsics observation tested against active [`IntrinsicsCertificate`] (`FSS-089`).
    ///
    /// Evaluates [`IntrinsicsCertificate::verify_not_contradicted`]; only invalidates and
    /// tombstones if the residual actually exceeds `tolerance_upx`.
    IntrinsicsContradiction {
        /// Target camera.
        device_id: DeviceId,
        /// Runtime calibration observation sample.
        sample: Box<CalibrationSample>,
        /// Maximum allowed reprojection error in micro-pixels.
        tolerance_upx: u64,
    },
    /// Runtime cross-camera observation tested against active [`ExtrinsicsCertificate`] (`FSS-090`).
    ///
    /// Evaluates [`ExtrinsicsCertificate::verify_not_contradicted`]; only invalidates and
    /// tombstones the pair if the residual actually exceeds `tolerance_upx`.
    ExtrinsicsContradiction {
        /// Source camera.
        source_camera: DeviceId,
        /// Target camera.
        target_camera: DeviceId,
        /// Cross-camera correspondence observation.
        correspondence: Box<ExtrinsicsCorrespondence>,
        /// Maximum allowed reprojection error in micro-pixels.
        tolerance_upx: u64,
    },
    /// Checks certificate validity horizon at `now` (`validate_at_time(now)`).
    ValidityWindowCheck {
        /// Target camera.
        device_id: DeviceId,
        /// Current authority timestamp.
        now: TimestampNs,
    },
    /// Evaluates a live [`TimeSyncSample`] against a certified [`ClockSyncEstimate`].
    ///
    /// If clock offset/skew contradicts the estimate beyond `max_deviation_ns`, invalidates all
    /// active cross-camera [`ExtrinsicsCertificate`]s referencing `device_id` (since staggered
    /// multi-camera alignment is broken) while preserving single-camera static intrinsics!
    ClockSyncDrift {
        /// Affected camera.
        device_id: DeviceId,
        /// Active clock synchronization estimate.
        estimate: Box<ClockSyncEstimate>,
        /// New synchronization sample.
        sample: TimeSyncSample,
        /// Maximum tolerated offset deviation in nanoseconds.
        max_deviation_ns: u64,
    },
    /// Explicit owner revocation of a camera's active calibration.
    ///
    /// Set `tombstone_permanently = true` when the certificate itself is known physically broken;
    /// set `tombstone_permanently = false` when revoking a bad candidate prior to rollback.
    OwnerRevocation {
        /// Target camera.
        device_id: DeviceId,
        /// Bounded owner explanation.
        reason_note: String,
        /// Optional retained evidence digest.
        evidence_digest: Option<ContentDigest>,
        /// Whether to permanently tombstone the revoked certificate against future rollback.
        tombstone_permanently: bool,
    },
}

/// Result of evaluating a [`CalibrationInvalidator`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InvalidationEvaluation {
    /// Observation/sample/clock check was consistent with the active calibration; no state changed.
    Consistent {
        /// Evaluated certificate digest.
        certificate_digest: ContentDigest,
        /// Orthogonal epistemic state (`Known`).
        knowledge_state: KnowledgeState,
    },
    /// Invalidation fired, withdrew the target calibration, cascaded to dependent extrinsics,
    /// and committed a fail-closed audit record.
    Invalidated(Box<CalibrationLifecycleReceipt>),
}

/// Type-distinct lifecycle state for one camera's intrinsics calibration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CameraCalibrationState {
    /// Never calibrated (`KnowledgeState::Unknown`).
    Uncalibrated,
    /// Candidate prepared in two-phase coordinator; NOT YET ACTIVE (`KnowledgeState::Estimated`).
    Staged {
        /// Digest of staged certificate.
        certificate_digest: ContentDigest,
        /// Staged calibration generation.
        calibration_generation: CalibrationGeneration,
        /// Staging timestamp.
        staged_at: TimestampNs,
    },
    /// Active certified intrinsics (`KnowledgeState::Known` only while within validity window & matching hardware).
    Active {
        /// Active certificate.
        certificate: Box<IntrinsicsCertificate>,
        /// Activation timestamp.
        activated_at: TimestampNs,
        /// If activated via atomic rollback, digest of the superseded bad candidate.
        rolled_back_from: Option<ContentDigest>,
    },
    /// Explicitly invalidated (`KnowledgeState::Conflicted` or `Stale`; NEVER upgraded to `Known`).
    Invalidated {
        /// Digest of invalidated certificate.
        certificate_digest: ContentDigest,
        /// Generation of invalidated certificate.
        calibration_generation: CalibrationGeneration,
        /// Bounded invalidation cause.
        reason: InvalidationReason,
        /// Timestamp of invalidation.
        invalidated_at: TimestampNs,
        /// Whether this certificate is permanently tombstoned against rollback.
        tombstoned: bool,
        /// Canonical invalidation receipt digest.
        invalidation_receipt_digest: ContentDigest,
    },
}

/// Type-distinct lifecycle state for one cross-camera extrinsics pair.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PairExtrinsicsState {
    /// Never calibrated (`KnowledgeState::Unknown`).
    Uncalibrated,
    /// Candidate prepared in two-phase coordinator; NOT YET ACTIVE (`KnowledgeState::Estimated`).
    Staged {
        /// Digest of staged extrinsics certificate.
        certificate_digest: ContentDigest,
        /// Staged calibration generation.
        calibration_generation: CalibrationGeneration,
        /// Staging timestamp.
        staged_at: TimestampNs,
    },
    /// Active certified cross-camera extrinsics.
    Active {
        /// Active certificate.
        certificate: Box<ExtrinsicsCertificate>,
        /// Activation timestamp.
        activated_at: TimestampNs,
        /// If activated via atomic rollback, digest of the superseded bad candidate.
        rolled_back_from: Option<ContentDigest>,
    },
    /// Explicitly invalidated (direct contradiction, clock drift, owner revocation, or intrinsics cascade).
    Invalidated {
        /// Digest of invalidated certificate.
        certificate_digest: ContentDigest,
        /// Generation of invalidated certificate.
        calibration_generation: CalibrationGeneration,
        /// Bounded invalidation cause.
        reason: InvalidationReason,
        /// Timestamp of invalidation.
        invalidated_at: TimestampNs,
        /// Whether permanently tombstoned against rollback.
        tombstoned: bool,
        /// Camera whose intrinsics/clock invalidation triggered cascade, if cascaded.
        cascade_source: Option<DeviceId>,
        /// Canonical invalidation receipt digest.
        invalidation_receipt_digest: ContentDigest,
    },
}

/// Read-only validity projection preserving uncertainty without upgrading stale/invalidated state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CalibrationValidityView {
    /// Target camera or pair resource identifier.
    pub resource: String,
    /// Orthogonal epistemic knowledge state (`Known` ONLY when active, in-window, and hardware-matching).
    pub knowledge_state: KnowledgeState,
    /// Orthogonal provenance class (`Policy`).
    pub provenance: ProvenanceClass,
    /// Active certificate digest when `knowledge_state == Known` (or expired active digest when `Stale`).
    pub certificate_digest: Option<ContentDigest>,
    /// Active or last calibration generation, if any.
    pub calibration_generation: Option<CalibrationGeneration>,
    /// Last invalidation reason, if invalidated.
    pub invalidation_reason: Option<InvalidationReason>,
    /// Whether the last certificate is permanently tombstoned against rollback.
    pub tombstoned: bool,
    /// Whether an eligible non-tombstoned historical generation exists for safe rollback at `query_time`.
    pub rollback_available: bool,
    /// Next eligible rollback target generation, if any.
    pub rollback_candidate_generation: Option<CalibrationGeneration>,
    /// Safe actionable recovery guidance.
    pub recovery_class: RecoveryClass,
}

/// Request to synthesize a canonical [`CalibrationCertificateV1`] (`SCHEMA-CALIBRATION-CERT-001`,
/// `fss.calibration_certificate.v1`) from live active intrinsics, extrinsics, and clock sync.
#[derive(Clone, Debug, PartialEq)]
pub struct CalibrationCertificateExportRequest {
    /// Stable unique certificate identifier (forbids `"latest"`).
    pub certificate_id: String,
    /// Strictly positive immutable calibration generation (`>= 1`).
    pub generation: u64,
    /// Metric world coordinate frame name (1..=128 bytes).
    pub world_frame: String,
    /// Anchor camera defining the world coordinate frame (`extrinsics = I_4`).
    pub reference_camera: DeviceId,
    /// Non-empty unique set of cameras to include (must include `reference_camera`).
    pub cameras: Vec<DeviceId>,
    /// Active clock synchronization estimates keyed by camera device ID (required for all
    /// non-reference cameras; optional for `reference_camera`).
    pub clock_estimates: BTreeMap<DeviceId, ClockSyncEstimate>,
    /// Protected-volume and blind-spot coverage summary bound to the certificate.
    pub coverage: CalibrationCoverageV1,
    /// Explicit invalidator conditions; if empty, standard canonical invalidators are populated.
    pub invalidators: Vec<String>,
    /// Explicit authority evaluation timestamp (no ambient system clock).
    pub now: TimestampNs,
}

/// Prepared two-phase intrinsics activation token binding an exact [`PreparedEffect`] and precondition.
#[derive(Debug)]
pub struct PreparedIntrinsicsActivation {
    /// Inert handle from [`EffectCoordinator::prepare`].
    pub effect: PreparedEffect,
    /// Exact precondition digest bound at prepare time (must match at commit).
    pub precondition_digest: ContentDigest,
    /// Target camera identity.
    pub device_id: DeviceId,
    /// Candidate certificate staged for activation.
    certificate: Box<IntrinsicsCertificate>,
}

/// Prepared two-phase extrinsics activation token binding an exact [`PreparedEffect`] and precondition.
#[derive(Debug)]
pub struct PreparedExtrinsicsActivation {
    /// Inert handle from [`EffectCoordinator::prepare`].
    pub effect: PreparedEffect,
    /// Exact precondition digest bound at prepare time (must match at commit).
    pub precondition_digest: ContentDigest,
    /// Target camera pair.
    pub pair: CameraPairKey,
    /// Candidate certificate staged for activation.
    certificate: Box<ExtrinsicsCertificate>,
}

/// Prepared two-phase intrinsics rollback token binding an exact [`PreparedEffect`] and precondition.
#[derive(Debug)]
pub struct PreparedIntrinsicsRollback {
    /// Inert handle from [`EffectCoordinator::prepare`].
    pub effect: PreparedEffect,
    /// Exact precondition digest bound at prepare time.
    pub precondition_digest: ContentDigest,
    /// Target camera identity.
    pub device_id: DeviceId,
    /// Digest of the certificate being rolled back FROM (if active/invalidated).
    pub from_certificate_digest: Option<ContentDigest>,
    /// Digest of the historical non-tombstoned target certificate to restore.
    pub target_certificate_digest: ContentDigest,
    /// Calibration generation of the target certificate to restore.
    pub target_generation: CalibrationGeneration,
}

/// Prepared two-phase extrinsics rollback token binding an exact [`PreparedEffect`] and precondition.
#[derive(Debug)]
pub struct PreparedExtrinsicsRollback {
    /// Inert handle from [`EffectCoordinator::prepare`].
    pub effect: PreparedEffect,
    /// Exact precondition digest bound at prepare time.
    pub precondition_digest: ContentDigest,
    /// Target camera pair.
    pub pair: CameraPairKey,
    /// Digest of the certificate being rolled back FROM (if active/invalidated).
    pub from_certificate_digest: Option<ContentDigest>,
    /// Digest of the historical non-tombstoned target certificate to restore.
    pub target_certificate_digest: ContentDigest,
    /// Calibration generation of the target certificate to restore.
    pub target_generation: CalibrationGeneration,
}

/// Lifecycle operation recorded on a [`CalibrationLifecycleReceipt`].
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum CalibrationLifecycleOp {
    /// Activated a certified intrinsics generation via two-phase coordinator.
    ActivateIntrinsics,
    /// Activated a certified extrinsics generation via two-phase coordinator.
    ActivateExtrinsics,
    /// Invalidated an intrinsics certificate (and cascaded dependent extrinsics).
    InvalidateIntrinsics,
    /// Invalidated a cross-camera extrinsics certificate.
    InvalidateExtrinsics,
    /// Clock sync drift invalidated affected cross-camera extrinsics while preserving static intrinsics.
    InvalidateClockSyncCascade,
    /// Atomically rolled back a camera's intrinsics to a verified non-tombstoned prior generation.
    RollbackIntrinsics,
    /// Atomically rolled back a camera pair's extrinsics to a verified non-tombstoned prior generation.
    RollbackExtrinsics,
}

impl CalibrationLifecycleOp {
    /// Stable string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ActivateIntrinsics => "activate_intrinsics",
            Self::ActivateExtrinsics => "activate_extrinsics",
            Self::InvalidateIntrinsics => "invalidate_intrinsics",
            Self::InvalidateExtrinsics => "invalidate_extrinsics",
            Self::InvalidateClockSyncCascade => "invalidate_clock_sync_cascade",
            Self::RollbackIntrinsics => "rollback_intrinsics",
            Self::RollbackExtrinsics => "rollback_extrinsics",
        }
    }
}

/// Canonical authority-plane receipt emitted for every calibration activation, invalidation,
/// cascade, and rollback transition (`FSS-091`; registered in
/// `architecture/semantic_plane_registry.json` under `plane: "authority"`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CalibrationLifecycleReceipt {
    /// Lifecycle transition performed.
    pub operation: CalibrationLifecycleOp,
    /// Resource affected (`calibration:intrinsics:<dev>` or `calibration:extrinsics:<src>-><dst>`).
    pub resource: String,
    /// Active or invalidated certificate digest.
    pub certificate_digest: ContentDigest,
    /// Previous or rolled-back-from certificate digest, if applicable.
    pub previous_certificate_digest: Option<ContentDigest>,
    /// Target calibration generation identifier.
    pub calibration_generation: CalibrationGeneration,
    /// Bounded invalidation reason if this receipt records an invalidation.
    pub invalidation_reason: Option<InvalidationReason>,
    /// Whether the target certificate was permanently tombstoned.
    pub tombstoned: bool,
    /// Number of dependent cross-camera extrinsics certificates cascaded to `Invalidated`.
    pub cascaded_extrinsics_count: u32,
    /// Exact pairs cascaded to `Invalidated` (deterministic sorted order).
    pub cascaded_pairs: Vec<CameraPairKey>,
    /// Two-phase `EffectCoordinator` operation ID, if executed via two-phase protocol.
    pub effect_operation_id: Option<OperationId>,
    /// Committed append-only audit log sequence number.
    pub audit_sequence: u64,
    /// Cryptographic digest of the committed audit log entry.
    pub audit_entry_digest: ContentDigest,
    /// Orthogonal epistemic knowledge state resulting from this transition.
    pub knowledge_state: KnowledgeState,
    /// Orthogonal provenance class (`Policy`).
    pub provenance: ProvenanceClass,
    /// Orthogonal outcome class (`Succeeded`).
    pub outcome_class: OperationOutcomeClass,
    /// Whether served from idempotency cache.
    pub deduplicated: bool,
    /// Structural invariant: receipts NEVER carry secret bytes (`false`).
    pub contains_secret_bytes: bool,
    /// Structural invariant: receipts NEVER grant ambient authority (`false`).
    pub grants_ambient_authority: bool,
    /// Canonical SHA-256 commitment digest across all receipt fields.
    pub receipt_digest: ContentDigest,
}

impl CalibrationLifecycleReceipt {
    #[allow(clippy::too_many_arguments)]
    fn build(
        operation: CalibrationLifecycleOp,
        resource: String,
        certificate_digest: ContentDigest,
        previous_certificate_digest: Option<ContentDigest>,
        calibration_generation: CalibrationGeneration,
        invalidation_reason: Option<InvalidationReason>,
        tombstoned: bool,
        cascaded_pairs: Vec<CameraPairKey>,
        effect_operation_id: Option<OperationId>,
        audit_sequence: u64,
        audit_entry_digest: ContentDigest,
        knowledge_state: KnowledgeState,
        deduplicated: bool,
    ) -> Self {
        let cascaded_extrinsics_count = cascaded_pairs.len() as u32;
        let mut enc = CanonicalEncoder::new();
        enc.text(CAL_RECEIPT_TAG);
        enc.text(operation.as_str());
        enc.text(&resource);
        enc.digest(certificate_digest);
        encode_opt_digest(&mut enc, previous_certificate_digest);
        enc.text(calibration_generation.as_str());
        match invalidation_reason {
            Some(r) => {
                enc.bool(true);
                enc.text(r.as_str());
            }
            None => enc.bool(false),
        }
        enc.bool(tombstoned);
        enc.u64(u64::from(cascaded_extrinsics_count));
        for pair in &cascaded_pairs {
            pair.encode_canonical(&mut enc);
        }
        match &effect_operation_id {
            Some(op) => {
                enc.bool(true);
                enc.text(op.as_str());
            }
            None => enc.bool(false),
        }
        enc.u64(audit_sequence);
        enc.digest(audit_entry_digest);
        enc.text(knowledge_state.as_str());
        enc.text(ProvenanceClass::Policy.as_str());
        enc.text(OperationOutcomeClass::Succeeded.as_str());
        enc.bool(false);
        enc.bool(false);
        let receipt_digest = ContentDigest::sha256(&enc.finish());
        Self {
            operation,
            resource,
            certificate_digest,
            previous_certificate_digest,
            calibration_generation,
            invalidation_reason,
            tombstoned,
            cascaded_extrinsics_count,
            cascaded_pairs,
            effect_operation_id,
            audit_sequence,
            audit_entry_digest,
            knowledge_state,
            provenance: ProvenanceClass::Policy,
            outcome_class: OperationOutcomeClass::Succeeded,
            deduplicated,
            contains_secret_bytes: false,
            grants_ambient_authority: false,
            receipt_digest,
        }
    }
}

/// Typed, redaction-safe error surface for calibration invalidators and rollback (`FSS-091`).
#[derive(Clone, Debug, PartialEq)]
pub enum CalibrationLifecycleError {
    /// Invalid caller input or certificate bounds.
    InvalidInput {
        /// Non-secret detail.
        detail: String,
    },
    /// Stale, replayed, or `"latest"` calibration generation rejected.
    StaleGeneration {
        /// Expected constraint.
        expected: String,
        /// Observed value.
        observed: String,
    },
    /// Calibration is uncalibrated, expired, staged, or invalidated.
    CalibrationInvalidated {
        /// Non-secret explanation.
        detail: String,
    },
    /// Target rollback certificate was permanently tombstoned (physical/hardware/residual drift).
    RollbackTombstoned {
        /// Tombstoned certificate digest.
        certificate_digest: ContentDigest,
        /// Non-secret explanation.
        detail: String,
    },
    /// Target rollback certificate is expired or incompatible with observed device/firmware/crop.
    RollbackIncompatible {
        /// Non-secret explanation.
        detail: String,
    },
    /// Missing required `RuntimeGrant` or unbound `AuthorityCx`.
    AuthorityDenied {
        /// Non-secret detail.
        detail: String,
    },
    /// Non-essential activation shed under `ResourcePressure::Critical`.
    PressureShed {
        /// Active resource pressure tier.
        pressure: ResourcePressure,
        /// Operation shed.
        operation: &'static str,
    },
    /// Operation refused due to region cancellation.
    Cancelled {
        /// Non-secret reason.
        reason: String,
    },
    /// Consequential transition refused fail-closed on audit failure.
    AuditFailClosed {
        /// Audit failure detail.
        detail: String,
    },
    /// Idempotency key reused with conflicting semantics.
    IdempotencyConflict {
        /// Conflicting key.
        key: String,
    },
    /// Two-phase `EffectCoordinator` refusal (stale precondition, approval mismatch, lease fence, etc.).
    EffectCoordinator {
        /// Non-secret detail.
        detail: String,
    },
    /// Persisted snapshot failed canonical decode or cryptographic digest verification.
    StateTampered {
        /// Non-secret detail.
        detail: String,
    },
    /// Bounded table or history capacity exceeded.
    CapacityExceeded {
        /// Table name.
        table: &'static str,
        /// Hard limit.
        limit: usize,
    },
    /// Underlying intrinsics certificate error (`FSS-089`).
    Intrinsics(CalibrationError),
    /// Underlying extrinsics certificate error (`FSS-090`).
    Extrinsics(ExtrinsicsError),
    /// Underlying observability/audit error.
    Observability(ObservabilityError),
}

impl CalibrationLifecycleError {
    /// Stable machine-readable `ERR-*` identity.
    #[must_use]
    pub const fn error_id(&self) -> &'static str {
        match self {
            Self::InvalidInput { .. } => ERR_CAL_INVALID_INPUT_001,
            Self::StaleGeneration { .. } => ERR_CAL_STALE_GENERATION_001,
            Self::CalibrationInvalidated { .. } | Self::Intrinsics(_) | Self::Extrinsics(_) => {
                ERR_CAL_INVALIDATED_001
            }
            Self::RollbackTombstoned { .. } => ERR_CAL_ROLLBACK_TOMBSTONED_001,
            Self::RollbackIncompatible { .. } => ERR_CAL_ROLLBACK_INCOMPATIBLE_001,
            Self::AuthorityDenied { .. } => ERR_CAL_UNAUTHORIZED_001,
            Self::PressureShed { .. } => ERR_CAL_PRESSURE_SHED_001,
            Self::Cancelled { .. } => ERR_CAL_CANCELLED_001,
            Self::AuditFailClosed { .. } => ERR_CAL_AUDIT_FAIL_CLOSED_001,
            Self::IdempotencyConflict { .. } => ERR_CAL_IDEMPOTENCY_CONFLICT_001,
            Self::EffectCoordinator { .. } => ERR_CAL_EFFECT_CONFLICT_001,
            Self::StateTampered { .. } => ERR_CAL_STATE_TAMPERED_001,
            Self::CapacityExceeded { .. } => ERR_CAL_CAPACITY_EXCEEDED_001,
            Self::Observability(e) => e.error_id(),
        }
    }

    /// Actionable recovery guidance class.
    #[must_use]
    pub const fn recovery_class(&self) -> RecoveryClass {
        match self {
            Self::InvalidInput { .. }
            | Self::RollbackTombstoned { .. }
            | Self::RollbackIncompatible { .. }
            | Self::AuthorityDenied { .. }
            | Self::Cancelled { .. }
            | Self::IdempotencyConflict { .. } => RecoveryClass::NeverUnchanged,
            Self::StaleGeneration { .. } | Self::EffectCoordinator { .. } => {
                RecoveryClass::RefreshAndRetry
            }
            Self::PressureShed { .. } => RecoveryClass::Backoff,
            Self::CalibrationInvalidated { .. }
            | Self::AuditFailClosed { .. }
            | Self::StateTampered { .. }
            | Self::CapacityExceeded { .. }
            | Self::Intrinsics(_)
            | Self::Extrinsics(_) => RecoveryClass::OperatorActionRequired,
            Self::Observability(e) => e.recovery_class(),
        }
    }

    /// Formats a diagnostic string sanitized through [`PrivacyRedactionGate`].
    pub fn redacted_diagnostic(&self, gate: &mut PrivacyRedactionGate) -> String {
        let raw = format!("[{}] {}", self.error_id(), self);
        gate.sanitize_text(
            PrivacyClassification::OperationalInterior,
            RetentionClass::OperationalRing,
            &raw,
        )
        .text
    }
}

impl fmt::Display for CalibrationLifecycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput { detail } => write!(f, "invalid calibration input: {detail}"),
            Self::StaleGeneration { expected, observed } => write!(
                f,
                "stale calibration generation: expected '{expected}', observed '{observed}'"
            ),
            Self::CalibrationInvalidated { detail } => {
                write!(f, "calibration invalidated/unavailable: {detail}")
            }
            Self::RollbackTombstoned {
                certificate_digest,
                detail,
            } => write!(
                f,
                "rollback refused: certificate {certificate_digest} is permanently tombstoned ({detail})"
            ),
            Self::RollbackIncompatible { detail } => {
                write!(f, "rollback refused: target incompatible ({detail})")
            }
            Self::AuthorityDenied { detail } => write!(f, "calibration authority denied: {detail}"),
            Self::PressureShed {
                pressure,
                operation,
            } => write!(
                f,
                "calibration operation '{operation}' shed under {} pressure",
                pressure.as_str()
            ),
            Self::Cancelled { reason } => write!(f, "calibration operation cancelled: {reason}"),
            Self::AuditFailClosed { detail } => {
                write!(
                    f,
                    "calibration transition refused fail-closed on audit: {detail}"
                )
            }
            Self::IdempotencyConflict { key } => {
                write!(
                    f,
                    "idempotency key '{key}' reused with conflicting calibration semantics"
                )
            }
            Self::EffectCoordinator { detail } => {
                write!(
                    f,
                    "two-phase effect coordinator refused calibration transition: {detail}"
                )
            }
            Self::StateTampered { detail } => {
                write!(
                    f,
                    "persisted calibration authority state tampered: {detail}"
                )
            }
            Self::CapacityExceeded { table, limit } => {
                write!(
                    f,
                    "calibration authority table '{table}' exceeded bound {limit}"
                )
            }
            Self::Intrinsics(e) => write!(f, "intrinsics certificate error: {e}"),
            Self::Extrinsics(e) => write!(f, "extrinsics certificate error: {e}"),
            Self::Observability(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for CalibrationLifecycleError {}

impl From<AuthorityError> for CalibrationLifecycleError {
    fn from(value: AuthorityError) -> Self {
        Self::AuthorityDenied {
            detail: value.to_string(),
        }
    }
}

impl From<GrantError> for CalibrationLifecycleError {
    fn from(value: GrantError) -> Self {
        Self::AuthorityDenied {
            detail: value.to_string(),
        }
    }
}

impl From<ContractError> for CalibrationLifecycleError {
    fn from(value: ContractError) -> Self {
        Self::StateTampered {
            detail: value.to_string(),
        }
    }
}

impl From<EffectCoordError> for CalibrationLifecycleError {
    fn from(value: EffectCoordError) -> Self {
        Self::EffectCoordinator {
            detail: value.to_string(),
        }
    }
}

impl From<CalibrationError> for CalibrationLifecycleError {
    fn from(value: CalibrationError) -> Self {
        Self::Intrinsics(value)
    }
}

impl From<ExtrinsicsError> for CalibrationLifecycleError {
    fn from(value: ExtrinsicsError) -> Self {
        Self::Extrinsics(value)
    }
}

impl From<ObservabilityError> for CalibrationLifecycleError {
    fn from(value: ObservabilityError) -> Self {
        match value {
            ObservabilityError::AuditFailClosed { fault, guidance } => Self::AuditFailClosed {
                detail: format!("{fault}: {guidance}"),
            },
            other => Self::Observability(other),
        }
    }
}

/// Durable summary of one camera's calibration status, persisted inside
/// [`CalibrationAuthoritySnapshot`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CameraCalibrationSnapshotEntry {
    /// Camera device identity.
    pub device_id: DeviceId,
    /// Status tag (`1=Uncalibrated`, `2=Staged`, `3=Active`, `4=Invalidated`).
    pub state_tag: u8,
    /// Active or invalidated certificate digest, if any.
    pub certificate_digest: Option<ContentDigest>,
    /// Active or invalidated calibration generation, if any.
    pub calibration_generation: Option<CalibrationGeneration>,
    /// Last invalidation reason, if invalidated.
    pub invalidation_reason: Option<InvalidationReason>,
    /// Whether the last certificate is permanently tombstoned.
    pub tombstoned: bool,
    /// Invalidation receipt digest, if invalidated.
    pub invalidation_receipt_digest: Option<ContentDigest>,
    /// Timestamp of last transition.
    pub updated_at: TimestampNs,
}

/// Durable summary of one extrinsics pair's status, persisted inside
/// [`CalibrationAuthoritySnapshot`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairExtrinsicsSnapshotEntry {
    /// Camera pair identity.
    pub pair: CameraPairKey,
    /// Status tag (`1=Uncalibrated`, `2=Staged`, `3=Active`, `4=Invalidated`).
    pub state_tag: u8,
    /// Active or invalidated certificate digest, if any.
    pub certificate_digest: Option<ContentDigest>,
    /// Active or invalidated calibration generation, if any.
    pub calibration_generation: Option<CalibrationGeneration>,
    /// Last invalidation reason, if invalidated.
    pub invalidation_reason: Option<InvalidationReason>,
    /// Whether the last certificate is permanently tombstoned.
    pub tombstoned: bool,
    /// Source camera that caused cascaded invalidation, if any.
    pub cascade_source: Option<DeviceId>,
    /// Invalidation receipt digest, if invalidated.
    pub invalidation_receipt_digest: Option<ContentDigest>,
    /// Timestamp of last transition.
    pub updated_at: TimestampNs,
}

/// Self-verifying canonical durable snapshot of site calibration authority state (`FSSCAL01`).
///
/// Preserves all active/invalidated camera states, cascaded extrinsics states, observed hardware
/// baselines, permanent tombstones, and seen generations across cold crashes/restarts.
/// Verifies SHA-256 integrity BEFORE semantic validation so any 1-byte mutation fails closed with
/// [`ERR_CAL_STATE_TAMPERED_001`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CalibrationAuthoritySnapshot {
    /// Site identifier.
    pub site_id: String,
    /// Persisted per-camera calibration state summaries.
    pub cameras: Vec<CameraCalibrationSnapshotEntry>,
    /// Persisted per-pair extrinsics state summaries.
    pub pairs: Vec<PairExtrinsicsSnapshotEntry>,
    /// Persisted observed hardware/firmware/crop baselines.
    pub observed_baselines: Vec<ObservedCameraState>,
    /// Permanently tombstoned certificate digests (never resurrected on rollback).
    pub tombstoned_certificates: BTreeSet<ContentDigest>,
    /// Previously activated calibration generation identifiers (never replayed as new).
    pub seen_generations: BTreeSet<String>,
    /// Snapshot creation timestamp.
    pub captured_at: TimestampNs,
    /// Cryptographic SHA-256 commitment digest across all snapshot fields.
    pub snapshot_digest: ContentDigest,
}

impl CalibrationAuthoritySnapshot {
    fn build(
        site_id: String,
        cameras: Vec<CameraCalibrationSnapshotEntry>,
        pairs: Vec<PairExtrinsicsSnapshotEntry>,
        observed_baselines: Vec<ObservedCameraState>,
        tombstoned_certificates: BTreeSet<ContentDigest>,
        seen_generations: BTreeSet<String>,
        captured_at: TimestampNs,
    ) -> Self {
        let snapshot_digest = compute_authority_snapshot_digest(
            &site_id,
            &cameras,
            &pairs,
            &observed_baselines,
            &tombstoned_certificates,
            &seen_generations,
            captured_at,
        );
        Self {
            site_id,
            cameras,
            pairs,
            observed_baselines,
            tombstoned_certificates,
            seen_generations,
            captured_at,
            snapshot_digest,
        }
    }

    /// Encodes into self-verifying canonical binary bytes (`FSSCAL01`).
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, CalibrationLifecycleError> {
        let mut enc = CanonicalEncoder::new();
        enc.bytes(CAL_SNAP_MAGIC);
        enc.u64(u64::from(CAL_SNAP_VERSION));
        enc.text(&self.site_id);
        enc.u64(self.cameras.len() as u64);
        for c in &self.cameras {
            encode_camera_snapshot_entry(&mut enc, c);
        }
        enc.u64(self.pairs.len() as u64);
        for p in &self.pairs {
            encode_pair_snapshot_entry(&mut enc, p);
        }
        enc.u64(self.observed_baselines.len() as u64);
        for obs in &self.observed_baselines {
            obs.encode_canonical(&mut enc);
        }
        enc.u64(self.tombstoned_certificates.len() as u64);
        for d in &self.tombstoned_certificates {
            enc.digest(*d);
        }
        enc.u64(self.seen_generations.len() as u64);
        for generation in &self.seen_generations {
            enc.text(generation);
        }
        enc.i128(self.captured_at.0);
        enc.digest(self.snapshot_digest);
        let bytes = enc
            .finish_checked()
            .map_err(|e| CalibrationLifecycleError::InvalidInput {
                detail: e.to_string(),
            })?;
        if bytes.len() > MAX_CALIBRATION_SNAPSHOT_BYTES {
            return Err(CalibrationLifecycleError::CapacityExceeded {
                table: "calibration_snapshot_bytes",
                limit: MAX_CALIBRATION_SNAPSHOT_BYTES,
            });
        }
        Ok(bytes)
    }

    /// Decodes and cryptographically verifies canonical snapshot bytes.
    ///
    /// Checks SHA-256 digest BEFORE semantic validation so any 1-byte mutation fails closed with
    /// [`CalibrationLifecycleError::StateTampered`].
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CalibrationLifecycleError> {
        if bytes.len() > MAX_CALIBRATION_SNAPSHOT_BYTES {
            return Err(CalibrationLifecycleError::StateTampered {
                detail: "calibration snapshot exceeds MAX_CALIBRATION_SNAPSHOT_BYTES".to_string(),
            });
        }
        let mut dec = CanonicalDecoder::new(bytes);
        if dec.bytes()? != CAL_SNAP_MAGIC {
            return Err(CalibrationLifecycleError::StateTampered {
                detail: "invalid calibration snapshot magic".to_string(),
            });
        }
        let ver = dec.u64()?;
        if ver != u64::from(CAL_SNAP_VERSION) {
            return Err(CalibrationLifecycleError::StateTampered {
                detail: format!("unsupported calibration snapshot version {ver}"),
            });
        }
        let site_id = dec.text()?.to_string();
        let cam_len =
            usize::try_from(dec.u64()?).map_err(|_| CalibrationLifecycleError::StateTampered {
                detail: "camera count overflow".to_string(),
            })?;
        if cam_len > MAX_TRACKED_CAMERAS {
            return Err(CalibrationLifecycleError::StateTampered {
                detail: "camera count exceeds MAX_TRACKED_CAMERAS".to_string(),
            });
        }
        let mut cameras = Vec::with_capacity(cam_len);
        for _ in 0..cam_len {
            cameras.push(decode_camera_snapshot_entry(&mut dec)?);
        }

        let pair_len =
            usize::try_from(dec.u64()?).map_err(|_| CalibrationLifecycleError::StateTampered {
                detail: "pair count overflow".to_string(),
            })?;
        if pair_len > MAX_TRACKED_EXTRINSICS_PAIRS {
            return Err(CalibrationLifecycleError::StateTampered {
                detail: "pair count exceeds MAX_TRACKED_EXTRINSICS_PAIRS".to_string(),
            });
        }
        let mut pairs = Vec::with_capacity(pair_len);
        for _ in 0..pair_len {
            pairs.push(decode_pair_snapshot_entry(&mut dec)?);
        }

        let obs_len =
            usize::try_from(dec.u64()?).map_err(|_| CalibrationLifecycleError::StateTampered {
                detail: "observed_baselines length overflow".to_string(),
            })?;
        if obs_len > MAX_TRACKED_CAMERAS {
            return Err(CalibrationLifecycleError::StateTampered {
                detail: "observed_baselines exceeds MAX_TRACKED_CAMERAS".to_string(),
            });
        }
        let mut observed_baselines = Vec::with_capacity(obs_len);
        for _ in 0..obs_len {
            observed_baselines.push(ObservedCameraState::decode_canonical(&mut dec)?);
        }

        let tomb_len =
            usize::try_from(dec.u64()?).map_err(|_| CalibrationLifecycleError::StateTampered {
                detail: "tombstoned_certificates length overflow".to_string(),
            })?;
        if tomb_len > MAX_TOMBSTONED_CERTIFICATES {
            return Err(CalibrationLifecycleError::StateTampered {
                detail: "tombstoned_certificates exceeds bound".to_string(),
            });
        }
        let mut tombstoned_certificates = BTreeSet::new();
        for _ in 0..tomb_len {
            let d = dec.digest()?;
            if !tombstoned_certificates.insert(d) {
                return Err(CalibrationLifecycleError::StateTampered {
                    detail: "duplicate tombstone digest in snapshot".to_string(),
                });
            }
        }

        let seen_len =
            usize::try_from(dec.u64()?).map_err(|_| CalibrationLifecycleError::StateTampered {
                detail: "seen_generations length overflow".to_string(),
            })?;
        if seen_len > MAX_SEEN_CALIBRATION_GENERATIONS {
            return Err(CalibrationLifecycleError::StateTampered {
                detail: "seen_generations exceeds bound".to_string(),
            });
        }
        let mut seen_generations = BTreeSet::new();
        for _ in 0..seen_len {
            let g = dec.text()?.to_string();
            if !seen_generations.insert(g) {
                return Err(CalibrationLifecycleError::StateTampered {
                    detail: "duplicate seen generation in snapshot".to_string(),
                });
            }
        }

        let captured_at = TimestampNs(dec.i128()?);
        let stored_digest = dec.digest()?;
        dec.ensure_finished()?;

        let expected = compute_authority_snapshot_digest(
            &site_id,
            &cameras,
            &pairs,
            &observed_baselines,
            &tombstoned_certificates,
            &seen_generations,
            captured_at,
        );
        if expected != stored_digest {
            return Err(CalibrationLifecycleError::StateTampered {
                detail: "calibration authority snapshot commitment digest mismatch".to_string(),
            });
        }
        let mut seen_cam_ids = BTreeSet::new();
        for c in &cameras {
            if !seen_cam_ids.insert(&c.device_id) {
                return Err(CalibrationLifecycleError::StateTampered {
                    detail: "duplicate camera entry in snapshot".to_string(),
                });
            }
            if c.tombstoned
                && let Some(d) = c.certificate_digest
                && !tombstoned_certificates.contains(&d)
            {
                return Err(CalibrationLifecycleError::StateTampered {
                    detail: "snapshot marks camera tombstoned without matching tombstone digest"
                        .to_string(),
                });
            }
        }
        let mut seen_pair_keys = BTreeSet::new();
        for p in &pairs {
            if !seen_pair_keys.insert(&p.pair) {
                return Err(CalibrationLifecycleError::StateTampered {
                    detail: "duplicate extrinsics pair entry in snapshot".to_string(),
                });
            }
            if p.tombstoned
                && let Some(d) = p.certificate_digest
                && !tombstoned_certificates.contains(&d)
            {
                return Err(CalibrationLifecycleError::StateTampered {
                    detail: "snapshot marks pair tombstoned without matching tombstone digest"
                        .to_string(),
                });
            }
        }
        let mut seen_obs_ids = BTreeSet::new();
        for obs in &observed_baselines {
            if !seen_obs_ids.insert(&obs.device_id) {
                return Err(CalibrationLifecycleError::StateTampered {
                    detail: "duplicate observed baseline entry in snapshot".to_string(),
                });
            }
            obs.validate()
                .map_err(|_| CalibrationLifecycleError::StateTampered {
                    detail: "invalid observed baseline inside snapshot".to_string(),
                })?;
        }
        Ok(Self {
            site_id,
            cameras,
            pairs,
            observed_baselines,
            tombstoned_certificates,
            seen_generations,
            captured_at,
            snapshot_digest: stored_digest,
        })
    }
}

#[derive(Clone, Debug)]
struct CameraRecord {
    state: CameraCalibrationState,
    /// Ordered bounded history of previously activated certified intrinsics (oldest -> newest).
    history: VecDeque<IntrinsicsCertificate>,
    last_updated_at: TimestampNs,
}

#[derive(Clone, Debug)]
struct PairRecord {
    state: PairExtrinsicsState,
    /// Ordered bounded history of previously activated certified extrinsics (oldest -> newest).
    history: VecDeque<ExtrinsicsCertificate>,
    last_updated_at: TimestampNs,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RetainedCalReceipt {
    fingerprint: ContentDigest,
    receipt: CalibrationLifecycleReceipt,
}

/// Site-wide calibration invalidation, cascade, and two-phase atomic rollback authority (`FSS-091`).
pub struct CalibrationAuthority {
    site_id: String,
    cameras: BTreeMap<DeviceId, CameraRecord>,
    pairs: BTreeMap<CameraPairKey, PairRecord>,
    observed_baselines: BTreeMap<DeviceId, ObservedCameraState>,
    tombstoned_certificates: BTreeSet<ContentDigest>,
    seen_generations: BTreeSet<String>,
    audit: AppendOnlyAuditLog,
    gate: PrivacyRedactionGate,
    idempotency: BTreeMap<String, RetainedCalReceipt>,
    idempotency_order: VecDeque<String>,
}

impl CalibrationAuthority {
    /// Opens a fresh calibration authority for `site_id` with a bounded append-only audit log.
    pub fn open(
        site_id: impl Into<String>,
        audit_log_id: impl Into<String>,
        max_audit_entries: usize,
    ) -> Result<Self, CalibrationLifecycleError> {
        let site_id = site_id.into();
        if site_id.trim().is_empty() || site_id.len() > 256 {
            return Err(CalibrationLifecycleError::InvalidInput {
                detail: "site_id must be non-empty (<= 256 bytes)".to_string(),
            });
        }
        let audit = AppendOnlyAuditLog::open(audit_log_id, max_audit_entries)?;
        Ok(Self {
            site_id,
            cameras: BTreeMap::new(),
            pairs: BTreeMap::new(),
            observed_baselines: BTreeMap::new(),
            tombstoned_certificates: BTreeSet::new(),
            seen_generations: BTreeSet::new(),
            audit,
            gate: PrivacyRedactionGate::new(),
            idempotency: BTreeMap::new(),
            idempotency_order: VecDeque::new(),
        })
    }

    /// Reconstructs cold authority state from a verified [`CalibrationAuthoritySnapshot`] plus
    /// caller-supplied immutable certificates loaded from content-addressed custody.
    ///
    /// Guarantees that every tombstoned certificate, invalidated camera, cascaded extrinsics
    /// withdrawal, observed hardware baseline, and seen generation survives crash/restart!
    pub fn restore_from_snapshot_bytes(
        snapshot_bytes: &[u8],
        intrinsics_certs: &[IntrinsicsCertificate],
        extrinsics_certs: &[ExtrinsicsCertificate],
        audit_log_id: impl Into<String>,
        max_audit_entries: usize,
    ) -> Result<Self, CalibrationLifecycleError> {
        let snap = CalibrationAuthoritySnapshot::from_canonical_bytes(snapshot_bytes)?;
        let mut mgr = Self::open(snap.site_id, audit_log_id, max_audit_entries)?;
        mgr.tombstoned_certificates = snap.tombstoned_certificates;
        mgr.seen_generations = snap.seen_generations;
        for obs in snap.observed_baselines {
            mgr.observed_baselines.insert(obs.device_id.clone(), obs);
        }

        let mut intr_by_digest: BTreeMap<ContentDigest, &IntrinsicsCertificate> = BTreeMap::new();
        for cert in intrinsics_certs {
            let canonical =
                cert.canonical_bytes()
                    .map_err(|_| CalibrationLifecycleError::StateTampered {
                        detail: "failed to encode supplied IntrinsicsCertificate canonically"
                            .to_string(),
                    })?;
            if ContentDigest::sha256(&canonical) != cert.certificate_digest {
                return Err(CalibrationLifecycleError::StateTampered {
                    detail: format!(
                        "supplied IntrinsicsCertificate '{}' digest mismatch",
                        cert.certificate_id
                    ),
                });
            }
            if let Some(prev) = intr_by_digest.insert(cert.certificate_digest, cert)
                && prev != cert
            {
                return Err(CalibrationLifecycleError::StateTampered {
                    detail: "conflicting IntrinsicsCertificate entries for identical digest"
                        .to_string(),
                });
            }
        }
        let mut ext_by_digest: BTreeMap<ContentDigest, &ExtrinsicsCertificate> = BTreeMap::new();
        for cert in extrinsics_certs {
            let canonical =
                cert.canonical_bytes()
                    .map_err(|_| CalibrationLifecycleError::StateTampered {
                        detail: "failed to encode supplied ExtrinsicsCertificate canonically"
                            .to_string(),
                    })?;
            if ContentDigest::sha256(&canonical) != cert.certificate_digest {
                return Err(CalibrationLifecycleError::StateTampered {
                    detail: format!(
                        "supplied ExtrinsicsCertificate '{}' digest mismatch",
                        cert.certificate_id
                    ),
                });
            }
            if let Some(prev) = ext_by_digest.insert(cert.certificate_digest, cert)
                && prev != cert
            {
                return Err(CalibrationLifecycleError::StateTampered {
                    detail: "conflicting ExtrinsicsCertificate entries for identical digest"
                        .to_string(),
                });
            }
        }

        for entry in snap.cameras {
            let state = match entry.state_tag {
                1 => CameraCalibrationState::Uncalibrated,
                2 => {
                    let Some(digest) = entry.certificate_digest else {
                        return Err(CalibrationLifecycleError::StateTampered {
                            detail: "staged camera snapshot missing certificate_digest".to_string(),
                        });
                    };
                    let Some(cal_gen) = entry.calibration_generation else {
                        return Err(CalibrationLifecycleError::StateTampered {
                            detail: "staged camera snapshot missing calibration_generation"
                                .to_string(),
                        });
                    };
                    CameraCalibrationState::Staged {
                        certificate_digest: digest,
                        calibration_generation: cal_gen,
                        staged_at: entry.updated_at,
                    }
                }
                3 => {
                    let Some(digest) = entry.certificate_digest else {
                        return Err(CalibrationLifecycleError::StateTampered {
                            detail: "active camera snapshot missing certificate_digest".to_string(),
                        });
                    };
                    if mgr.tombstoned_certificates.contains(&digest) {
                        return Err(CalibrationLifecycleError::StateTampered {
                            detail: "snapshot marks tombstoned intrinsics certificate active"
                                .to_string(),
                        });
                    }
                    let Some(cert) = intr_by_digest.get(&digest) else {
                        return Err(CalibrationLifecycleError::StateTampered {
                            detail: format!(
                                "missing retained IntrinsicsCertificate {digest} required by snapshot"
                            ),
                        });
                    };
                    if cert.device_id != entry.device_id
                        || entry.calibration_generation.as_ref()
                            != Some(&cert.calibration_generation)
                    {
                        return Err(CalibrationLifecycleError::StateTampered {
                            detail: "supplied active IntrinsicsCertificate disagrees with snapshot binding"
                                .to_string(),
                        });
                    }
                    CameraCalibrationState::Active {
                        certificate: Box::new((*cert).clone()),
                        activated_at: entry.updated_at,
                        rolled_back_from: None,
                    }
                }
                4 => {
                    let Some(digest) = entry.certificate_digest else {
                        return Err(CalibrationLifecycleError::StateTampered {
                            detail: "invalidated camera snapshot missing certificate_digest"
                                .to_string(),
                        });
                    };
                    let Some(cal_gen) = entry.calibration_generation else {
                        return Err(CalibrationLifecycleError::StateTampered {
                            detail: "invalidated camera snapshot missing calibration_generation"
                                .to_string(),
                        });
                    };
                    let Some(reason) = entry.invalidation_reason else {
                        return Err(CalibrationLifecycleError::StateTampered {
                            detail: "invalidated camera snapshot missing reason".to_string(),
                        });
                    };
                    let Some(rec_digest) = entry.invalidation_receipt_digest else {
                        return Err(CalibrationLifecycleError::StateTampered {
                            detail:
                                "invalidated camera snapshot missing invalidation_receipt_digest"
                                    .to_string(),
                        });
                    };
                    CameraCalibrationState::Invalidated {
                        certificate_digest: digest,
                        calibration_generation: cal_gen,
                        reason,
                        invalidated_at: entry.updated_at,
                        tombstoned: entry.tombstoned,
                        invalidation_receipt_digest: rec_digest,
                    }
                }
                other => {
                    return Err(CalibrationLifecycleError::StateTampered {
                        detail: format!("unknown camera calibration state tag {other}"),
                    });
                }
            };
            mgr.cameras.insert(
                entry.device_id,
                CameraRecord {
                    state,
                    history: VecDeque::new(),
                    last_updated_at: entry.updated_at,
                },
            );
        }

        for entry in snap.pairs {
            let state = match entry.state_tag {
                1 => PairExtrinsicsState::Uncalibrated,
                2 => {
                    let Some(digest) = entry.certificate_digest else {
                        return Err(CalibrationLifecycleError::StateTampered {
                            detail: "staged pair snapshot missing certificate_digest".to_string(),
                        });
                    };
                    let Some(cal_gen) = entry.calibration_generation else {
                        return Err(CalibrationLifecycleError::StateTampered {
                            detail: "staged pair snapshot missing calibration_generation"
                                .to_string(),
                        });
                    };
                    PairExtrinsicsState::Staged {
                        certificate_digest: digest,
                        calibration_generation: cal_gen,
                        staged_at: entry.updated_at,
                    }
                }
                3 => {
                    let Some(digest) = entry.certificate_digest else {
                        return Err(CalibrationLifecycleError::StateTampered {
                            detail: "active pair snapshot missing certificate_digest".to_string(),
                        });
                    };
                    if mgr.tombstoned_certificates.contains(&digest) {
                        return Err(CalibrationLifecycleError::StateTampered {
                            detail: "snapshot marks tombstoned extrinsics certificate active"
                                .to_string(),
                        });
                    }
                    let Some(cert) = ext_by_digest.get(&digest) else {
                        return Err(CalibrationLifecycleError::StateTampered {
                            detail: format!(
                                "missing retained ExtrinsicsCertificate {digest} required by snapshot"
                            ),
                        });
                    };
                    if cert.source_camera != entry.pair.source_camera
                        || cert.target_camera != entry.pair.target_camera
                        || entry.calibration_generation.as_ref()
                            != Some(&cert.calibration_generation)
                    {
                        return Err(CalibrationLifecycleError::StateTampered {
                            detail: "supplied active ExtrinsicsCertificate disagrees with snapshot binding"
                                .to_string(),
                        });
                    }
                    PairExtrinsicsState::Active {
                        certificate: Box::new((*cert).clone()),
                        activated_at: entry.updated_at,
                        rolled_back_from: None,
                    }
                }
                4 => {
                    let Some(digest) = entry.certificate_digest else {
                        return Err(CalibrationLifecycleError::StateTampered {
                            detail: "invalidated pair snapshot missing certificate_digest"
                                .to_string(),
                        });
                    };
                    let Some(cal_gen) = entry.calibration_generation else {
                        return Err(CalibrationLifecycleError::StateTampered {
                            detail: "invalidated pair snapshot missing calibration_generation"
                                .to_string(),
                        });
                    };
                    let Some(reason) = entry.invalidation_reason else {
                        return Err(CalibrationLifecycleError::StateTampered {
                            detail: "invalidated pair snapshot missing reason".to_string(),
                        });
                    };
                    let Some(rec_digest) = entry.invalidation_receipt_digest else {
                        return Err(CalibrationLifecycleError::StateTampered {
                            detail: "invalidated pair snapshot missing invalidation_receipt_digest"
                                .to_string(),
                        });
                    };
                    PairExtrinsicsState::Invalidated {
                        certificate_digest: digest,
                        calibration_generation: cal_gen,
                        reason,
                        invalidated_at: entry.updated_at,
                        tombstoned: entry.tombstoned,
                        cascade_source: entry.cascade_source,
                        invalidation_receipt_digest: rec_digest,
                    }
                }
                other => {
                    return Err(CalibrationLifecycleError::StateTampered {
                        detail: format!("unknown pair extrinsics state tag {other}"),
                    });
                }
            };
            mgr.pairs.insert(
                entry.pair,
                PairRecord {
                    state,
                    history: VecDeque::new(),
                    last_updated_at: entry.updated_at,
                },
            );
        }

        // Re-populate non-active historical certificates supplied by custody (preserving order).
        for cert in intrinsics_certs {
            if let Some(rec) = mgr.cameras.get_mut(&cert.device_id) {
                let is_active = matches!(
                    &rec.state,
                    CameraCalibrationState::Active { certificate, .. }
                        if certificate.certificate_digest == cert.certificate_digest
                );
                if !is_active
                    && !rec
                        .history
                        .iter()
                        .any(|h| h.certificate_digest == cert.certificate_digest)
                    && rec.history.len() < MAX_CALIBRATION_HISTORY_PER_CAMERA
                {
                    rec.history.push_back(cert.clone());
                }
            }
        }
        for cert in extrinsics_certs {
            if let Ok(pair) =
                CameraPairKey::new(cert.source_camera.clone(), cert.target_camera.clone())
                && let Some(rec) = mgr.pairs.get_mut(&pair)
            {
                let is_active = matches!(
                    &rec.state,
                    PairExtrinsicsState::Active { certificate, .. }
                        if certificate.certificate_digest == cert.certificate_digest
                );
                if !is_active
                    && !rec
                        .history
                        .iter()
                        .any(|h| h.certificate_digest == cert.certificate_digest)
                    && rec.history.len() < MAX_CALIBRATION_HISTORY_PER_PAIR
                {
                    rec.history.push_back(cert.clone());
                }
            }
        }

        Ok(mgr)
    }

    /// Borrows the append-only cryptographic audit log.
    #[must_use]
    pub const fn audit_log(&self) -> &AppendOnlyAuditLog {
        &self.audit
    }

    /// Borrows the privacy redaction gate mutably.
    pub fn redaction_gate_mut(&mut self) -> &mut PrivacyRedactionGate {
        &mut self.gate
    }

    /// Injects or clears an audit sink fault for fail-closed testing.
    pub fn set_audit_sink_fault(&mut self, fault: Option<AuditSinkFault>) {
        self.audit.set_sink_fault(fault);
    }

    /// Verifies the complete cryptographic audit hash chain.
    pub fn verify_audit_chain(&self) -> Result<AuditChainReceipt, CalibrationLifecycleError> {
        Ok(self.audit.verify_chain()?)
    }

    /// Returns whether `certificate_digest` has been permanently tombstoned.
    #[must_use]
    pub fn is_tombstoned(&self, certificate_digest: ContentDigest) -> bool {
        self.tombstoned_certificates.contains(&certificate_digest)
    }

    /// Captures a canonical self-verifying durable snapshot (`FSSCAL01`) at `captured_at`.
    #[must_use]
    pub fn snapshot(&self, captured_at: TimestampNs) -> CalibrationAuthoritySnapshot {
        let cameras = self
            .cameras
            .iter()
            .map(|(device_id, rec)| match &rec.state {
                CameraCalibrationState::Uncalibrated => CameraCalibrationSnapshotEntry {
                    device_id: device_id.clone(),
                    state_tag: 1,
                    certificate_digest: None,
                    calibration_generation: None,
                    invalidation_reason: None,
                    tombstoned: false,
                    invalidation_receipt_digest: None,
                    updated_at: rec.last_updated_at,
                },
                CameraCalibrationState::Staged {
                    certificate_digest,
                    calibration_generation,
                    staged_at,
                } => CameraCalibrationSnapshotEntry {
                    device_id: device_id.clone(),
                    state_tag: 2,
                    certificate_digest: Some(*certificate_digest),
                    calibration_generation: Some(calibration_generation.clone()),
                    invalidation_reason: None,
                    tombstoned: false,
                    invalidation_receipt_digest: None,
                    updated_at: *staged_at,
                },
                CameraCalibrationState::Active {
                    certificate,
                    activated_at,
                    ..
                } => CameraCalibrationSnapshotEntry {
                    device_id: device_id.clone(),
                    state_tag: 3,
                    certificate_digest: Some(certificate.certificate_digest),
                    calibration_generation: Some(certificate.calibration_generation.clone()),
                    invalidation_reason: None,
                    tombstoned: false,
                    invalidation_receipt_digest: None,
                    updated_at: *activated_at,
                },
                CameraCalibrationState::Invalidated {
                    certificate_digest,
                    calibration_generation,
                    reason,
                    invalidated_at,
                    tombstoned,
                    invalidation_receipt_digest,
                } => CameraCalibrationSnapshotEntry {
                    device_id: device_id.clone(),
                    state_tag: 4,
                    certificate_digest: Some(*certificate_digest),
                    calibration_generation: Some(calibration_generation.clone()),
                    invalidation_reason: Some(*reason),
                    tombstoned: *tombstoned,
                    invalidation_receipt_digest: Some(*invalidation_receipt_digest),
                    updated_at: *invalidated_at,
                },
            })
            .collect();

        let pairs = self
            .pairs
            .iter()
            .map(|(pair, rec)| match &rec.state {
                PairExtrinsicsState::Uncalibrated => PairExtrinsicsSnapshotEntry {
                    pair: pair.clone(),
                    state_tag: 1,
                    certificate_digest: None,
                    calibration_generation: None,
                    invalidation_reason: None,
                    tombstoned: false,
                    cascade_source: None,
                    invalidation_receipt_digest: None,
                    updated_at: rec.last_updated_at,
                },
                PairExtrinsicsState::Staged {
                    certificate_digest,
                    calibration_generation,
                    staged_at,
                } => PairExtrinsicsSnapshotEntry {
                    pair: pair.clone(),
                    state_tag: 2,
                    certificate_digest: Some(*certificate_digest),
                    calibration_generation: Some(calibration_generation.clone()),
                    invalidation_reason: None,
                    tombstoned: false,
                    cascade_source: None,
                    invalidation_receipt_digest: None,
                    updated_at: *staged_at,
                },
                PairExtrinsicsState::Active {
                    certificate,
                    activated_at,
                    ..
                } => PairExtrinsicsSnapshotEntry {
                    pair: pair.clone(),
                    state_tag: 3,
                    certificate_digest: Some(certificate.certificate_digest),
                    calibration_generation: Some(certificate.calibration_generation.clone()),
                    invalidation_reason: None,
                    tombstoned: false,
                    cascade_source: None,
                    invalidation_receipt_digest: None,
                    updated_at: *activated_at,
                },
                PairExtrinsicsState::Invalidated {
                    certificate_digest,
                    calibration_generation,
                    reason,
                    invalidated_at,
                    tombstoned,
                    cascade_source,
                    invalidation_receipt_digest,
                } => PairExtrinsicsSnapshotEntry {
                    pair: pair.clone(),
                    state_tag: 4,
                    certificate_digest: Some(*certificate_digest),
                    calibration_generation: Some(calibration_generation.clone()),
                    invalidation_reason: Some(*reason),
                    tombstoned: *tombstoned,
                    cascade_source: cascade_source.clone(),
                    invalidation_receipt_digest: Some(*invalidation_receipt_digest),
                    updated_at: *invalidated_at,
                },
            })
            .collect();

        let observed_baselines = self.observed_baselines.values().cloned().collect();
        CalibrationAuthoritySnapshot::build(
            self.site_id.clone(),
            cameras,
            pairs,
            observed_baselines,
            self.tombstoned_certificates.clone(),
            self.seen_generations.clone(),
            captured_at,
        )
    }

    /// Computes the exact current precondition digest for `device_id` (used to bind two-phase
    /// `EffectCoordinator` prepare/commit transitions so concurrent drift invalidates stale approvals).
    #[must_use]
    pub fn camera_precondition_digest(&self, device_id: &DeviceId) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(CAL_PRECOND_TAG);
        enc.text("camera");
        enc.text(&self.site_id);
        enc.text(device_id.as_str());
        match self.cameras.get(device_id) {
            None
            | Some(CameraRecord {
                state: CameraCalibrationState::Uncalibrated | CameraCalibrationState::Staged { .. },
                ..
            }) => enc.tag(1),
            Some(rec) => match &rec.state {
                CameraCalibrationState::Active { certificate, .. } => {
                    enc.tag(3);
                    enc.digest(certificate.certificate_digest);
                    enc.text(certificate.calibration_generation.as_str());
                }
                CameraCalibrationState::Invalidated {
                    certificate_digest,
                    reason,
                    tombstoned,
                    invalidation_receipt_digest,
                    ..
                } => {
                    enc.tag(4);
                    enc.digest(*certificate_digest);
                    enc.text(reason.as_str());
                    enc.bool(*tombstoned);
                    enc.digest(*invalidation_receipt_digest);
                }
                CameraCalibrationState::Uncalibrated | CameraCalibrationState::Staged { .. } => {
                    enc.tag(1);
                }
            },
        }
        match self.observed_baselines.get(device_id) {
            None => enc.bool(false),
            Some(obs) => {
                enc.bool(true);
                obs.encode_canonical(&mut enc);
            }
        }
        ContentDigest::sha256(&enc.finish())
    }

    /// Computes the exact current precondition digest for a cross-camera extrinsics `pair`,
    /// binding both endpoints' active intrinsics digests as well as the pair's own state!
    #[must_use]
    pub fn pair_precondition_digest(&self, pair: &CameraPairKey) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(CAL_PRECOND_TAG);
        enc.text("pair");
        enc.text(&self.site_id);
        pair.encode_canonical(&mut enc);
        enc.digest(self.camera_precondition_digest(&pair.source_camera));
        enc.digest(self.camera_precondition_digest(&pair.target_camera));
        match self.pairs.get(pair) {
            None
            | Some(PairRecord {
                state: PairExtrinsicsState::Uncalibrated | PairExtrinsicsState::Staged { .. },
                ..
            }) => enc.tag(1),
            Some(rec) => match &rec.state {
                PairExtrinsicsState::Active { certificate, .. } => {
                    enc.tag(3);
                    enc.digest(certificate.certificate_digest);
                    enc.text(certificate.calibration_generation.as_str());
                }
                PairExtrinsicsState::Invalidated {
                    certificate_digest,
                    reason,
                    tombstoned,
                    invalidation_receipt_digest,
                    ..
                } => {
                    enc.tag(4);
                    enc.digest(*certificate_digest);
                    enc.text(reason.as_str());
                    enc.bool(*tombstoned);
                    enc.digest(*invalidation_receipt_digest);
                }
                PairExtrinsicsState::Uncalibrated | PairExtrinsicsState::Staged { .. } => {
                    enc.tag(1);
                }
            },
        }
        ContentDigest::sha256(&enc.finish())
    }

    /// Records the latest observed hardware/firmware/crop baseline for a camera.
    ///
    /// If the camera currently has an `Active` [`IntrinsicsCertificate`] whose bound
    /// `device_generation`, `firmware_generation`, or `(width_px, height_px)` disagrees with
    /// `observed`, this AUTOMATICALLY invalidates & tombstones the intrinsics certificate and
    /// cascades invalidation to all dependent cross-camera extrinsics certificates!
    pub fn observe_camera_state(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        observed: ObservedCameraState,
        correlation: CorrelationContext,
    ) -> Result<Option<CalibrationLifecycleReceipt>, CalibrationLifecycleError> {
        let _ = authority.is_cancel_requested(tree)?;
        authority.require_grant(RuntimeGrant::Calibrate)?;
        observed.validate()?;

        if !self.observed_baselines.contains_key(&observed.device_id)
            && self.observed_baselines.len() >= MAX_TRACKED_CAMERAS
        {
            return Err(CalibrationLifecycleError::CapacityExceeded {
                table: "observed_baselines",
                limit: MAX_TRACKED_CAMERAS,
            });
        }

        // Check whether active intrinsics conflicts with newly observed hardware/firmware/crop.
        let drift_trigger = match self.cameras.get(&observed.device_id).map(|r| &r.state) {
            Some(CameraCalibrationState::Active { certificate, .. }) => {
                if certificate.device_generation != observed.device_generation
                    || certificate.firmware_generation != observed.firmware_generation
                {
                    Some(CalibrationInvalidator::FirmwareOrDeviceDrift {
                        device_id: observed.device_id.clone(),
                        observed_device_generation: observed.device_generation.clone(),
                        observed_firmware_generation: observed.firmware_generation.clone(),
                        evidence_digest: None,
                    })
                } else if certificate.intrinsics.width_px != observed.width_px
                    || certificate.intrinsics.height_px != observed.height_px
                {
                    Some(CalibrationInvalidator::CropOrResolutionDrift {
                        device_id: observed.device_id.clone(),
                        observed_width_px: observed.width_px,
                        observed_height_px: observed.height_px,
                        evidence_digest: None,
                    })
                } else {
                    None
                }
            }
            _ => None,
        };

        let observed_at = observed.observed_at;
        if let Some(trigger) = drift_trigger {
            match self.apply_invalidator(
                authority,
                tree,
                trigger,
                correlation,
                None,
                observed_at,
            )? {
                InvalidationEvaluation::Invalidated(rec) => {
                    self.observed_baselines
                        .insert(observed.device_id.clone(), observed);
                    Ok(Some(*rec))
                }
                InvalidationEvaluation::Consistent { .. } => {
                    self.observed_baselines
                        .insert(observed.device_id.clone(), observed);
                    Ok(None)
                }
            }
        } else {
            self.observed_baselines
                .insert(observed.device_id.clone(), observed);
            Ok(None)
        }
    }

    /// Phase 1: Prepares a certified [`IntrinsicsCertificate`] activation inside
    /// [`EffectCoordinator`] (`FSS-027`) under explicit `RuntimeGrant::Calibrate` +
    /// `RuntimeGrant::RepairPrepare` and a live [`LeaseRegistry`] fence.
    ///
    /// Does NOT activate the certificate yet; records `Staged` only if currently `Uncalibrated`.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_intrinsics_activation(
        &mut self,
        authority: &AuthorityCx,
        tree: &mut RegionTree,
        leases: &mut LeaseRegistry,
        coordinator: &mut EffectCoordinator,
        certificate: IntrinsicsCertificate,
        operation_id: &OperationId,
        idempotency_key: IdempotencyKey,
        fence: u64,
        pressure: ResourcePressure,
        now: TimestampNs,
    ) -> Result<PreparedIntrinsicsActivation, CalibrationLifecycleError> {
        if authority.is_cancel_requested(tree)? {
            return Err(CalibrationLifecycleError::Cancelled {
                reason: "cannot prepare intrinsics activation during region cancellation"
                    .to_string(),
            });
        }
        authority.require_grant(RuntimeGrant::Calibrate)?;
        if pressure == ResourcePressure::Critical {
            return Err(CalibrationLifecycleError::PressureShed {
                pressure,
                operation: CalibrationLifecycleOp::ActivateIntrinsics.as_str(),
            });
        }
        if !self.cameras.contains_key(&certificate.device_id)
            && self.cameras.len() >= MAX_TRACKED_CAMERAS
        {
            return Err(CalibrationLifecycleError::CapacityExceeded {
                table: "cameras",
                limit: MAX_TRACKED_CAMERAS,
            });
        }
        self.validate_intrinsics_candidate(&certificate, now, true)?;

        let resource = intrinsics_resource(&certificate.device_id);
        let precondition_digest = self.camera_precondition_digest(&certificate.device_id);
        let request_digest = compute_cal_request_digest(
            CalibrationLifecycleOp::ActivateIntrinsics,
            &resource,
            certificate.certificate_digest,
            certificate.calibration_generation.as_str(),
        );
        let prepared = coordinator.prepare(
            authority,
            tree,
            leases,
            PrepareSpec {
                operation: operation_id,
                idempotency_key,
                request_digest,
                precondition_digest,
                resource: &resource,
                fence,
                prepare_grant: RuntimeGrant::RepairPrepare,
                commit_grant: RuntimeGrant::RepairCommit,
                terminal_predicate: "calibration.intrinsics.activated_or_cancelled",
            },
            now,
        )?;

        let device_id = certificate.device_id.clone();
        // Mark Uncalibrated camera as explicitly Staged (never overwriting an Active/Invalidated
        // camera before commit, even after an earlier cancel_prepared reset it to Uncalibrated!).
        let staged_state = CameraCalibrationState::Staged {
            certificate_digest: certificate.certificate_digest,
            calibration_generation: certificate.calibration_generation.clone(),
            staged_at: now,
        };
        match self.cameras.get_mut(&device_id) {
            None => {
                self.cameras.insert(
                    device_id.clone(),
                    CameraRecord {
                        state: staged_state,
                        history: VecDeque::new(),
                        last_updated_at: now,
                    },
                );
            }
            Some(rec) if matches!(rec.state, CameraCalibrationState::Uncalibrated) => {
                rec.state = staged_state;
                rec.last_updated_at = now;
            }
            Some(_) => {}
        }

        Ok(PreparedIntrinsicsActivation {
            effect: prepared,
            precondition_digest,
            device_id,
            certificate: Box::new(certificate),
        })
    }

    /// Phase 2: Revalidates exact precondition, approval, lease fence, and audit readiness,
    /// commits through [`EffectCoordinator`] (`Prepared -> Committed -> AdapterAccepted -> Observed
    /// -> Verified`), activates the [`IntrinsicsCertificate`], archives the prior generation, and
    /// cascades invalidation to any active [`ExtrinsicsCertificate`] bound to the old intrinsics!
    #[allow(clippy::too_many_arguments)]
    pub fn commit_intrinsics_activation(
        &mut self,
        authority: &AuthorityCx,
        tree: &mut RegionTree,
        leases: &mut LeaseRegistry,
        coordinator: &mut EffectCoordinator,
        prepared: PreparedIntrinsicsActivation,
        prepared_digest: ContentDigest,
        correlation: CorrelationContext,
        pressure: ResourcePressure,
        now: TimestampNs,
    ) -> Result<CalibrationLifecycleReceipt, CalibrationLifecycleError> {
        if authority.is_cancel_requested(tree)? {
            return Err(CalibrationLifecycleError::Cancelled {
                reason: "cannot commit intrinsics activation during region cancellation"
                    .to_string(),
            });
        }
        authority.require_grant(RuntimeGrant::Calibrate)?;
        if pressure == ResourcePressure::Critical {
            return Err(CalibrationLifecycleError::PressureShed {
                pressure,
                operation: CalibrationLifecycleOp::ActivateIntrinsics.as_str(),
            });
        }
        if now.0.checked_add(3).is_none() {
            return Err(CalibrationLifecycleError::InvalidInput {
                detail: "commit timestamp too close to i128::MAX for strictly monotone lifecycle"
                    .to_string(),
            });
        }

        self.validate_intrinsics_candidate(&prepared.certificate, now, true)?;
        self.audit
            .preflight_consequential(authority, tree, &correlation, now)?;

        // Recompute live precondition (if camera drifted or changed after prepare, EffectCoordinator refuses!).
        let current_precondition = self.camera_precondition_digest(&prepared.device_id);
        let operation_id = prepared.effect.operation().clone();
        let mut committed = coordinator
            .commit(
                authority,
                tree,
                leases,
                prepared.effect,
                now,
                CommitApproval {
                    prepared_digest,
                    current_precondition_digest: current_precondition,
                },
            )
            .map_err(|e| CalibrationLifecycleError::EffectCoordinator {
                detail: e.error().to_string(),
            })?;

        let cert = *prepared.certificate;
        let cert_digest = cert.certificate_digest;
        let cal_gen = cert.calibration_generation.clone();
        let resource = intrinsics_resource(&prepared.device_id);

        // Determine previous active generation (if any) and archive into bounded history.
        let prev_cert_digest = match self.cameras.get(&prepared.device_id).map(|r| &r.state) {
            Some(CameraCalibrationState::Active { certificate, .. }) => {
                Some(certificate.certificate_digest)
            }
            _ => None,
        };
        let prev_gen_str = match self.cameras.get(&prepared.device_id).map(|r| &r.state) {
            Some(CameraCalibrationState::Active { certificate, .. }) => {
                Some(certificate.calibration_generation.as_str().to_string())
            }
            _ => None,
        };

        let (audit_seq, audit_digest) = match self.commit_audit(
            authority,
            tree,
            correlation,
            AuditActionKind::GenerationActivation {
                kind: GenerationKind::Device,
                previous_generation: prev_gen_str,
                activated_generation: cal_gen.as_str().to_string(),
                artifact_digest: cert_digest,
            },
            now,
            format!(
                "activated_intrinsics {} gen={}",
                prepared.device_id.as_str(),
                cal_gen.as_str()
            ),
        ) {
            Ok(committed_audit) => committed_audit,
            Err(err) => {
                let fail_proof = ContentDigest::sha256(err.error_id().as_bytes());
                let _ = coordinator.failed(
                    tree,
                    authority,
                    committed,
                    Some(fail_proof),
                    "audit_fail_closed",
                    TimestampNs(now.0.saturating_add(1)),
                );
                return Err(err);
            }
        };

        // Transition state atomically and push prior active cert into bounded history.
        let rec = self
            .cameras
            .entry(prepared.device_id.clone())
            .or_insert_with(|| CameraRecord {
                state: CameraCalibrationState::Uncalibrated,
                history: VecDeque::new(),
                last_updated_at: now,
            });
        if let CameraCalibrationState::Active { certificate, .. } = &rec.state {
            push_bounded_history(
                &mut rec.history,
                (**certificate).clone(),
                MAX_CALIBRATION_HISTORY_PER_CAMERA,
            );
        }
        rec.state = CameraCalibrationState::Active {
            certificate: Box::new(cert),
            activated_at: now,
            rolled_back_from: None,
        };
        rec.last_updated_at = now;
        if self.seen_generations.len() < MAX_SEEN_CALIBRATION_GENERATIONS {
            self.seen_generations.insert(cal_gen.as_str().to_string());
        }

        // Cascade invalidation to any active ExtrinsicsCertificate whose bound intrinsics no longer match!
        let cascaded_pairs = self.cascade_extrinsics_for_camera(
            &prepared.device_id,
            InvalidationReason::OpticsChanged,
            false,
            false,
            now,
            audit_digest,
        );

        let receipt = CalibrationLifecycleReceipt::build(
            CalibrationLifecycleOp::ActivateIntrinsics,
            resource,
            cert_digest,
            prev_cert_digest,
            cal_gen,
            None,
            false,
            cascaded_pairs,
            Some(operation_id),
            audit_seq,
            audit_digest,
            KnowledgeState::Known,
            false,
        );

        // Settle two-phase EffectCoordinator cleanly to Verified so 0 unsettled obligations remain!
        coordinator.adapter_accepted(
            &mut committed,
            Some(audit_digest),
            TimestampNs(now.0.saturating_add(1)),
        )?;
        coordinator.observed(
            &mut committed,
            receipt.receipt_digest,
            TimestampNs(now.0.saturating_add(2)),
        )?;
        coordinator
            .verified(
                tree,
                authority,
                committed,
                receipt.receipt_digest,
                TimestampNs(now.0.saturating_add(3)),
            )
            .map_err(|e| CalibrationLifecycleError::EffectCoordinator {
                detail: e.error().to_string(),
            })?;

        Ok(receipt)
    }

    /// Cancels a prepared intrinsics activation cleanly inside [`EffectCoordinator`] without
    /// altering any active camera calibration (and resetting a `Staged` entry to `Uncalibrated`).
    pub fn cancel_prepared_intrinsics_activation(
        &mut self,
        authority: &AuthorityCx,
        tree: &mut RegionTree,
        coordinator: &mut EffectCoordinator,
        prepared: PreparedIntrinsicsActivation,
        evidence_digest: ContentDigest,
        now: TimestampNs,
    ) -> Result<(), CalibrationLifecycleError> {
        let device_id = prepared.device_id.clone();
        let staged_digest = prepared.certificate.certificate_digest;
        coordinator
            .cancel_prepared(tree, authority, prepared.effect, evidence_digest, now)
            .map_err(|e| CalibrationLifecycleError::EffectCoordinator {
                detail: e.error().to_string(),
            })?;
        if let Some(rec) = self.cameras.get_mut(&device_id)
            && matches!(
                rec.state,
                CameraCalibrationState::Staged {
                    certificate_digest, ..
                } if certificate_digest == staged_digest
            )
        {
            rec.state = CameraCalibrationState::Uncalibrated;
            rec.last_updated_at = now;
        }
        Ok(())
    }

    /// Phase 1: Prepares a cross-camera [`ExtrinsicsCertificate`] activation inside
    /// [`EffectCoordinator`] (`FSS-027`).
    ///
    /// Verifies BOTH source and target cameras currently hold valid `Active` intrinsics matching
    /// `certificate.validate_intrinsics(...)` at `now`!
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_extrinsics_activation(
        &mut self,
        authority: &AuthorityCx,
        tree: &mut RegionTree,
        leases: &mut LeaseRegistry,
        coordinator: &mut EffectCoordinator,
        certificate: ExtrinsicsCertificate,
        operation_id: &OperationId,
        idempotency_key: IdempotencyKey,
        fence: u64,
        pressure: ResourcePressure,
        now: TimestampNs,
    ) -> Result<PreparedExtrinsicsActivation, CalibrationLifecycleError> {
        if authority.is_cancel_requested(tree)? {
            return Err(CalibrationLifecycleError::Cancelled {
                reason: "cannot prepare extrinsics activation during region cancellation"
                    .to_string(),
            });
        }
        authority.require_grant(RuntimeGrant::Calibrate)?;
        if pressure == ResourcePressure::Critical {
            return Err(CalibrationLifecycleError::PressureShed {
                pressure,
                operation: CalibrationLifecycleOp::ActivateExtrinsics.as_str(),
            });
        }
        let pair = CameraPairKey::new(
            certificate.source_camera.clone(),
            certificate.target_camera.clone(),
        )?;
        if !self.pairs.contains_key(&pair) && self.pairs.len() >= MAX_TRACKED_EXTRINSICS_PAIRS {
            return Err(CalibrationLifecycleError::CapacityExceeded {
                table: "extrinsics_pairs",
                limit: MAX_TRACKED_EXTRINSICS_PAIRS,
            });
        }
        self.validate_extrinsics_candidate(&certificate, now, true)?;

        let resource = pair.resource_name();
        let precondition_digest = self.pair_precondition_digest(&pair);
        let request_digest = compute_cal_request_digest(
            CalibrationLifecycleOp::ActivateExtrinsics,
            &resource,
            certificate.certificate_digest,
            certificate.calibration_generation.as_str(),
        );
        let prepared = coordinator.prepare(
            authority,
            tree,
            leases,
            PrepareSpec {
                operation: operation_id,
                idempotency_key,
                request_digest,
                precondition_digest,
                resource: &resource,
                fence,
                prepare_grant: RuntimeGrant::RepairPrepare,
                commit_grant: RuntimeGrant::RepairCommit,
                terminal_predicate: "calibration.extrinsics.activated_or_cancelled",
            },
            now,
        )?;

        let staged_state = PairExtrinsicsState::Staged {
            certificate_digest: certificate.certificate_digest,
            calibration_generation: certificate.calibration_generation.clone(),
            staged_at: now,
        };
        match self.pairs.get_mut(&pair) {
            None => {
                self.pairs.insert(
                    pair.clone(),
                    PairRecord {
                        state: staged_state,
                        history: VecDeque::new(),
                        last_updated_at: now,
                    },
                );
            }
            Some(rec) if matches!(rec.state, PairExtrinsicsState::Uncalibrated) => {
                rec.state = staged_state;
                rec.last_updated_at = now;
            }
            Some(_) => {}
        }

        Ok(PreparedExtrinsicsActivation {
            effect: prepared,
            precondition_digest,
            pair,
            certificate: Box::new(certificate),
        })
    }

    /// Phase 2: Commits a prepared [`ExtrinsicsCertificate`] activation after revalidating live
    /// source/target intrinsics, precondition digest, lease fence, and audit readiness.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_extrinsics_activation(
        &mut self,
        authority: &AuthorityCx,
        tree: &mut RegionTree,
        leases: &mut LeaseRegistry,
        coordinator: &mut EffectCoordinator,
        prepared: PreparedExtrinsicsActivation,
        prepared_digest: ContentDigest,
        correlation: CorrelationContext,
        pressure: ResourcePressure,
        now: TimestampNs,
    ) -> Result<CalibrationLifecycleReceipt, CalibrationLifecycleError> {
        if authority.is_cancel_requested(tree)? {
            return Err(CalibrationLifecycleError::Cancelled {
                reason: "cannot commit extrinsics activation during region cancellation"
                    .to_string(),
            });
        }
        authority.require_grant(RuntimeGrant::Calibrate)?;
        if pressure == ResourcePressure::Critical {
            return Err(CalibrationLifecycleError::PressureShed {
                pressure,
                operation: CalibrationLifecycleOp::ActivateExtrinsics.as_str(),
            });
        }
        if now.0.checked_add(3).is_none() {
            return Err(CalibrationLifecycleError::InvalidInput {
                detail: "commit timestamp too close to i128::MAX for strictly monotone lifecycle"
                    .to_string(),
            });
        }

        self.validate_extrinsics_candidate(&prepared.certificate, now, true)?;
        self.audit
            .preflight_consequential(authority, tree, &correlation, now)?;

        let current_precondition = self.pair_precondition_digest(&prepared.pair);
        let operation_id = prepared.effect.operation().clone();
        let mut committed = coordinator
            .commit(
                authority,
                tree,
                leases,
                prepared.effect,
                now,
                CommitApproval {
                    prepared_digest,
                    current_precondition_digest: current_precondition,
                },
            )
            .map_err(|e| CalibrationLifecycleError::EffectCoordinator {
                detail: e.error().to_string(),
            })?;

        let cert = *prepared.certificate;
        let cert_digest = cert.certificate_digest;
        let cal_gen = cert.calibration_generation.clone();
        let resource = prepared.pair.resource_name();

        let prev_cert_digest = match self.pairs.get(&prepared.pair).map(|r| &r.state) {
            Some(PairExtrinsicsState::Active { certificate, .. }) => {
                Some(certificate.certificate_digest)
            }
            _ => None,
        };
        let prev_gen_str = match self.pairs.get(&prepared.pair).map(|r| &r.state) {
            Some(PairExtrinsicsState::Active { certificate, .. }) => {
                Some(certificate.calibration_generation.as_str().to_string())
            }
            _ => None,
        };

        let (audit_seq, audit_digest) = match self.commit_audit(
            authority,
            tree,
            correlation,
            AuditActionKind::GenerationActivation {
                kind: GenerationKind::Device,
                previous_generation: prev_gen_str,
                activated_generation: cal_gen.as_str().to_string(),
                artifact_digest: cert_digest,
            },
            now,
            format!("activated_extrinsics {} gen={}", resource, cal_gen.as_str()),
        ) {
            Ok(committed_audit) => committed_audit,
            Err(err) => {
                let fail_proof = ContentDigest::sha256(err.error_id().as_bytes());
                let _ = coordinator.failed(
                    tree,
                    authority,
                    committed,
                    Some(fail_proof),
                    "audit_fail_closed",
                    TimestampNs(now.0.saturating_add(1)),
                );
                return Err(err);
            }
        };

        let rec = self
            .pairs
            .entry(prepared.pair.clone())
            .or_insert_with(|| PairRecord {
                state: PairExtrinsicsState::Uncalibrated,
                history: VecDeque::new(),
                last_updated_at: now,
            });
        if let PairExtrinsicsState::Active { certificate, .. } = &rec.state {
            push_bounded_history(
                &mut rec.history,
                (**certificate).clone(),
                MAX_CALIBRATION_HISTORY_PER_PAIR,
            );
        }
        rec.state = PairExtrinsicsState::Active {
            certificate: Box::new(cert),
            activated_at: now,
            rolled_back_from: None,
        };
        rec.last_updated_at = now;
        if self.seen_generations.len() < MAX_SEEN_CALIBRATION_GENERATIONS {
            self.seen_generations.insert(cal_gen.as_str().to_string());
        }

        let receipt = CalibrationLifecycleReceipt::build(
            CalibrationLifecycleOp::ActivateExtrinsics,
            resource,
            cert_digest,
            prev_cert_digest,
            cal_gen,
            None,
            false,
            Vec::new(),
            Some(operation_id),
            audit_seq,
            audit_digest,
            KnowledgeState::Known,
            false,
        );

        coordinator.adapter_accepted(
            &mut committed,
            Some(audit_digest),
            TimestampNs(now.0.saturating_add(1)),
        )?;
        coordinator.observed(
            &mut committed,
            receipt.receipt_digest,
            TimestampNs(now.0.saturating_add(2)),
        )?;
        coordinator
            .verified(
                tree,
                authority,
                committed,
                receipt.receipt_digest,
                TimestampNs(now.0.saturating_add(3)),
            )
            .map_err(|e| CalibrationLifecycleError::EffectCoordinator {
                detail: e.error().to_string(),
            })?;

        Ok(receipt)
    }

    /// Cancels a prepared extrinsics activation cleanly inside [`EffectCoordinator`] without
    /// altering any active pair extrinsics (resetting a matching `Staged` entry to `Uncalibrated`).
    pub fn cancel_prepared_extrinsics_activation(
        &mut self,
        authority: &AuthorityCx,
        tree: &mut RegionTree,
        coordinator: &mut EffectCoordinator,
        prepared: PreparedExtrinsicsActivation,
        evidence_digest: ContentDigest,
        now: TimestampNs,
    ) -> Result<(), CalibrationLifecycleError> {
        let pair = prepared.pair.clone();
        let staged_digest = prepared.certificate.certificate_digest;
        coordinator
            .cancel_prepared(tree, authority, prepared.effect, evidence_digest, now)
            .map_err(|e| CalibrationLifecycleError::EffectCoordinator {
                detail: e.error().to_string(),
            })?;
        if let Some(rec) = self.pairs.get_mut(&pair)
            && matches!(
                rec.state,
                PairExtrinsicsState::Staged {
                    certificate_digest, ..
                } if certificate_digest == staged_digest
            )
        {
            rec.state = PairExtrinsicsState::Uncalibrated;
            rec.last_updated_at = now;
        }
        Ok(())
    }

    /// Evaluates and executes a typed [`CalibrationInvalidator`].
    ///
    /// **Always permitted even under `ResourcePressure::Critical` and during cooperative
    /// cancellation drain** (safety invalidation must never be shed!).
    #[allow(clippy::too_many_lines)]
    pub fn apply_invalidator(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        invalidator: CalibrationInvalidator,
        correlation: CorrelationContext,
        idempotency_key: Option<&IdempotencyKey>,
        recorded_at: TimestampNs,
    ) -> Result<InvalidationEvaluation, CalibrationLifecycleError> {
        let _ = authority.is_cancel_requested(tree)?;
        authority.require_grant(RuntimeGrant::Calibrate)?;

        let fingerprint =
            compute_invalidator_fingerprint(authority.region().as_str(), &invalidator);
        if let Some(existing) = self.check_idempotency(idempotency_key, fingerprint)? {
            return Ok(InvalidationEvaluation::Invalidated(Box::new(existing)));
        }

        match invalidator {
            CalibrationInvalidator::PhysicalMovement {
                device_id,
                shift_magnitude_milli,
                reason_note,
                ..
            } => {
                let rec = self.invalidate_camera_internal(
                    authority,
                    tree,
                    &device_id,
                    InvalidationReason::CameraMoved,
                    true,
                    correlation,
                    recorded_at,
                    format!(
                        "camera_moved {} shift_milli={} note={}",
                        device_id.as_str(),
                        shift_magnitude_milli,
                        reason_note
                    ),
                )?;
                self.record_idempotency(idempotency_key, fingerprint, rec.clone());
                Ok(InvalidationEvaluation::Invalidated(Box::new(rec)))
            }
            CalibrationInvalidator::OpticsChange {
                device_id,
                optics_note,
                ..
            } => {
                let rec = self.invalidate_camera_internal(
                    authority,
                    tree,
                    &device_id,
                    InvalidationReason::OpticsChanged,
                    true,
                    correlation,
                    recorded_at,
                    format!("optics_changed {} note={}", device_id.as_str(), optics_note),
                )?;
                self.record_idempotency(idempotency_key, fingerprint, rec.clone());
                Ok(InvalidationEvaluation::Invalidated(Box::new(rec)))
            }
            CalibrationInvalidator::CropOrResolutionDrift {
                device_id,
                observed_width_px,
                observed_height_px,
                ..
            } => {
                if observed_width_px == 0 || observed_height_px == 0 {
                    return Err(CalibrationLifecycleError::InvalidInput {
                        detail: "observed crop dimensions must be strictly positive".to_string(),
                    });
                }
                let (active_digest, active_w, active_h, dev_gen, fw_gen) = {
                    let active_cert = self.require_active_intrinsics_ref(&device_id)?;
                    (
                        active_cert.certificate_digest,
                        active_cert.intrinsics.width_px,
                        active_cert.intrinsics.height_px,
                        active_cert.device_generation.clone(),
                        active_cert.firmware_generation.clone(),
                    )
                };
                if active_w == observed_width_px && active_h == observed_height_px {
                    return Ok(InvalidationEvaluation::Consistent {
                        certificate_digest: active_digest,
                        knowledge_state: KnowledgeState::Known,
                    });
                }
                if !self.observed_baselines.contains_key(&device_id)
                    && self.observed_baselines.len() >= MAX_TRACKED_CAMERAS
                {
                    return Err(CalibrationLifecycleError::CapacityExceeded {
                        table: "observed_baselines",
                        limit: MAX_TRACKED_CAMERAS,
                    });
                }
                let updated_baseline = match self.observed_baselines.get(&device_id) {
                    Some(prev) => ObservedCameraState {
                        device_id: device_id.clone(),
                        device_generation: prev.device_generation.clone(),
                        firmware_generation: prev.firmware_generation.clone(),
                        width_px: observed_width_px,
                        height_px: observed_height_px,
                        observed_at: recorded_at,
                    },
                    None => ObservedCameraState {
                        device_id: device_id.clone(),
                        device_generation: dev_gen,
                        firmware_generation: fw_gen,
                        width_px: observed_width_px,
                        height_px: observed_height_px,
                        observed_at: recorded_at,
                    },
                };
                let rec = self.invalidate_camera_internal(
                    authority,
                    tree,
                    &device_id,
                    InvalidationReason::CropChanged,
                    true,
                    correlation,
                    recorded_at,
                    format!(
                        "crop_changed {} observed={}x{}",
                        device_id.as_str(),
                        observed_width_px,
                        observed_height_px
                    ),
                )?;
                // Update observed baseline atomically AFTER audit + invalidation succeed so
                // rollback can NEVER bypass a crop/resolution drift!
                self.observed_baselines.insert(device_id, updated_baseline);
                self.record_idempotency(idempotency_key, fingerprint, rec.clone());
                Ok(InvalidationEvaluation::Invalidated(Box::new(rec)))
            }
            CalibrationInvalidator::FirmwareOrDeviceDrift {
                device_id,
                observed_device_generation,
                observed_firmware_generation,
                ..
            } => {
                let (active_digest, active_dev, active_fw, active_w, active_h) = {
                    let active_cert = self.require_active_intrinsics_ref(&device_id)?;
                    (
                        active_cert.certificate_digest,
                        active_cert.device_generation.clone(),
                        active_cert.firmware_generation.clone(),
                        active_cert.intrinsics.width_px,
                        active_cert.intrinsics.height_px,
                    )
                };
                if active_dev == observed_device_generation
                    && active_fw == observed_firmware_generation
                {
                    return Ok(InvalidationEvaluation::Consistent {
                        certificate_digest: active_digest,
                        knowledge_state: KnowledgeState::Known,
                    });
                }
                if !self.observed_baselines.contains_key(&device_id)
                    && self.observed_baselines.len() >= MAX_TRACKED_CAMERAS
                {
                    return Err(CalibrationLifecycleError::CapacityExceeded {
                        table: "observed_baselines",
                        limit: MAX_TRACKED_CAMERAS,
                    });
                }
                let updated_baseline = match self.observed_baselines.get(&device_id) {
                    Some(prev) => ObservedCameraState {
                        device_id: device_id.clone(),
                        device_generation: observed_device_generation.clone(),
                        firmware_generation: observed_firmware_generation.clone(),
                        width_px: prev.width_px,
                        height_px: prev.height_px,
                        observed_at: recorded_at,
                    },
                    None => ObservedCameraState {
                        device_id: device_id.clone(),
                        device_generation: observed_device_generation.clone(),
                        firmware_generation: observed_firmware_generation.clone(),
                        width_px: active_w,
                        height_px: active_h,
                        observed_at: recorded_at,
                    },
                };
                let rec = self.invalidate_camera_internal(
                    authority,
                    tree,
                    &device_id,
                    InvalidationReason::FirmwareChanged,
                    true,
                    correlation,
                    recorded_at,
                    format!(
                        "firmware_or_device_changed {} dev={} fw={}",
                        device_id.as_str(),
                        observed_device_generation.as_str(),
                        observed_firmware_generation.as_str()
                    ),
                )?;
                // Update observed baseline atomically AFTER audit + invalidation succeed so
                // rollback can NEVER bypass a firmware/device generation change!
                self.observed_baselines.insert(device_id, updated_baseline);
                self.record_idempotency(idempotency_key, fingerprint, rec.clone());
                Ok(InvalidationEvaluation::Invalidated(Box::new(rec)))
            }
            CalibrationInvalidator::IntrinsicsContradiction {
                device_id,
                sample,
                tolerance_upx,
            } => {
                let active_cert = self.require_active_intrinsics_ref(&device_id)?;
                active_cert.validate_at_time(sample.capture_time)?;
                match active_cert.verify_not_contradicted(&sample, tolerance_upx) {
                    Ok(()) => Ok(InvalidationEvaluation::Consistent {
                        certificate_digest: active_cert.certificate_digest,
                        knowledge_state: KnowledgeState::Known,
                    }),
                    Err(contradiction) => {
                        let rec = self.invalidate_camera_internal(
                            authority,
                            tree,
                            &device_id,
                            InvalidationReason::ResidualDrift,
                            true,
                            correlation,
                            recorded_at,
                            format!(
                                "intrinsics_contradiction {} err={}",
                                device_id.as_str(),
                                contradiction
                            ),
                        )?;
                        self.record_idempotency(idempotency_key, fingerprint, rec.clone());
                        Ok(InvalidationEvaluation::Invalidated(Box::new(rec)))
                    }
                }
            }
            CalibrationInvalidator::ExtrinsicsContradiction {
                source_camera,
                target_camera,
                correspondence,
                tolerance_upx,
            } => {
                let pair = CameraPairKey::new(source_camera, target_camera)?;
                let target_intrinsics = self
                    .require_active_intrinsics_ref(&pair.target_camera)?
                    .intrinsics
                    .clone();
                let active_ext = self.require_active_extrinsics_ref(&pair)?;
                active_ext.validate_at_time(correspondence.capture_time)?;
                match active_ext.verify_not_contradicted(
                    &correspondence,
                    &target_intrinsics,
                    tolerance_upx,
                ) {
                    Ok(()) => Ok(InvalidationEvaluation::Consistent {
                        certificate_digest: active_ext.certificate_digest,
                        knowledge_state: KnowledgeState::Known,
                    }),
                    Err(contradiction) => {
                        let rec = self.invalidate_pair_internal(
                            authority,
                            tree,
                            &pair,
                            InvalidationReason::ResidualDrift,
                            true,
                            None,
                            correlation,
                            recorded_at,
                            format!(
                                "extrinsics_contradiction {} err={}",
                                pair.resource_name(),
                                contradiction
                            ),
                        )?;
                        self.record_idempotency(idempotency_key, fingerprint, rec.clone());
                        Ok(InvalidationEvaluation::Invalidated(Box::new(rec)))
                    }
                }
            }
            CalibrationInvalidator::ValidityWindowCheck { device_id, now } => {
                let active_cert = self.require_active_intrinsics_ref(&device_id)?;
                match active_cert.validate_at_time(now) {
                    Ok(()) => Ok(InvalidationEvaluation::Consistent {
                        certificate_digest: active_cert.certificate_digest,
                        knowledge_state: KnowledgeState::Known,
                    }),
                    Err(_) => {
                        let rec = self.invalidate_camera_internal(
                            authority,
                            tree,
                            &device_id,
                            InvalidationReason::ResidualDrift,
                            true,
                            correlation,
                            recorded_at,
                            format!(
                                "validity_window_expired {} at={}",
                                device_id.as_str(),
                                now.0
                            ),
                        )?;
                        self.record_idempotency(idempotency_key, fingerprint, rec.clone());
                        Ok(InvalidationEvaluation::Invalidated(Box::new(rec)))
                    }
                }
            }
            CalibrationInvalidator::ClockSyncDrift {
                device_id,
                estimate,
                sample,
                max_deviation_ns,
            } => {
                let active_cert = self.require_active_intrinsics_ref(&device_id)?;
                let cert_digest = active_cert.certificate_digest;
                let cal_gen = active_cert.calibration_generation.clone();
                let in_validity = sample.reference_time >= estimate.validity.earliest
                    && sample.reference_time <= estimate.validity.latest;
                let drift_reason: Option<String> = if !in_validity {
                    Some(format!(
                        "clock_sync_estimate_validity_expired sample={} outside [{}, {}]",
                        sample.reference_time.0,
                        estimate.validity.earliest.0,
                        estimate.validity.latest.0
                    ))
                } else {
                    estimate
                        .validate_sample(&sample, max_deviation_ns)
                        .err()
                        .map(|e| e.to_string())
                };
                match drift_reason {
                    None => Ok(InvalidationEvaluation::Consistent {
                        certificate_digest: cert_digest,
                        knowledge_state: KnowledgeState::Known,
                    }),
                    Some(drift_err) => {
                        self.audit.preflight_consequential(
                            authority,
                            tree,
                            &correlation,
                            recorded_at,
                        )?;
                        let (audit_seq, audit_digest) = self.commit_audit(
                            authority,
                            tree,
                            correlation,
                            AuditActionKind::AuthorityCapabilityCheck {
                                required_grant: RuntimeGrant::Calibrate,
                                resource: format!("calibration:clock_drift:{}", device_id.as_str()),
                                granted: true,
                            },
                            recorded_at,
                            format!(
                                "clock_sync_drift_cascade {} err={}",
                                device_id.as_str(),
                                drift_err
                            ),
                        )?;
                        // Invalidate dependent cross-camera extrinsics ONLY; preserve valid static intrinsics!
                        let cascaded_pairs = self.cascade_extrinsics_for_camera(
                            &device_id,
                            InvalidationReason::ResidualDrift,
                            false,
                            true,
                            recorded_at,
                            audit_digest,
                        );
                        let rec = CalibrationLifecycleReceipt::build(
                            CalibrationLifecycleOp::InvalidateClockSyncCascade,
                            intrinsics_resource(&device_id),
                            cert_digest,
                            None,
                            cal_gen,
                            Some(InvalidationReason::ResidualDrift),
                            false,
                            cascaded_pairs,
                            None,
                            audit_seq,
                            audit_digest,
                            KnowledgeState::Known,
                            false,
                        );
                        self.record_idempotency(idempotency_key, fingerprint, rec.clone());
                        Ok(InvalidationEvaluation::Invalidated(Box::new(rec)))
                    }
                }
            }
            CalibrationInvalidator::OwnerRevocation {
                device_id,
                reason_note,
                tombstone_permanently,
                ..
            } => {
                let rec = self.invalidate_camera_internal(
                    authority,
                    tree,
                    &device_id,
                    InvalidationReason::OwnerRevoked,
                    tombstone_permanently,
                    correlation,
                    recorded_at,
                    format!(
                        "owner_revoked {} tombstone={} note={}",
                        device_id.as_str(),
                        tombstone_permanently,
                        reason_note
                    ),
                )?;
                self.record_idempotency(idempotency_key, fingerprint, rec.clone());
                Ok(InvalidationEvaluation::Invalidated(Box::new(rec)))
            }
        }
    }

    /// Phase 1: Prepares a safe two-phase intrinsics rollback to an explicit prior generation (or
    /// the latest compatible non-tombstoned historical generation if `target_generation` is `None`).
    ///
    /// **Always permitted under `ResourcePressure::Critical`!**
    /// Fails closed if the target is tombstoned (`ERR-CAL-ROLLBACK-TOMBSTONED-001`), expired, or
    /// incompatible with the camera's currently observed hardware/firmware/crop (`ERR-CAL-ROLLBACK-INCOMPATIBLE-001`).
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_intrinsics_rollback(
        &mut self,
        authority: &AuthorityCx,
        tree: &mut RegionTree,
        leases: &mut LeaseRegistry,
        coordinator: &mut EffectCoordinator,
        device_id: &DeviceId,
        target_generation: Option<&CalibrationGeneration>,
        operation_id: &OperationId,
        idempotency_key: IdempotencyKey,
        fence: u64,
        now: TimestampNs,
    ) -> Result<PreparedIntrinsicsRollback, CalibrationLifecycleError> {
        if authority.is_cancel_requested(tree)? {
            return Err(CalibrationLifecycleError::Cancelled {
                reason: "cannot prepare intrinsics rollback during region cancellation".to_string(),
            });
        }
        authority.require_grant(RuntimeGrant::Calibrate)?;

        let target = self.select_intrinsics_rollback_target(device_id, target_generation, now)?;
        let from_digest = self.current_camera_digest(device_id);
        let resource = intrinsics_resource(device_id);
        let precondition_digest = self.camera_precondition_digest(device_id);
        let request_digest = compute_cal_request_digest(
            CalibrationLifecycleOp::RollbackIntrinsics,
            &resource,
            target.certificate_digest,
            target.calibration_generation.as_str(),
        );
        let prepared = coordinator.prepare(
            authority,
            tree,
            leases,
            PrepareSpec {
                operation: operation_id,
                idempotency_key,
                request_digest,
                precondition_digest,
                resource: &resource,
                fence,
                prepare_grant: RuntimeGrant::RepairPrepare,
                commit_grant: RuntimeGrant::RepairCommit,
                terminal_predicate: "calibration.intrinsics.rolled_back_or_cancelled",
            },
            now,
        )?;

        Ok(PreparedIntrinsicsRollback {
            effect: prepared,
            precondition_digest,
            device_id: device_id.clone(),
            from_certificate_digest: from_digest,
            target_certificate_digest: target.certificate_digest,
            target_generation: target.calibration_generation,
        })
    }

    /// Phase 2: Commits a prepared safe intrinsics rollback after revalidating live preconditions,
    /// non-tombstone invariant, validity horizon, observed hardware/crop compatibility, lease fence,
    /// and fail-closed audit; cascades invalidation to any active extrinsics bound to the rolled-back-from
    /// generation!
    #[allow(clippy::too_many_arguments)]
    pub fn commit_intrinsics_rollback(
        &mut self,
        authority: &AuthorityCx,
        tree: &mut RegionTree,
        leases: &mut LeaseRegistry,
        coordinator: &mut EffectCoordinator,
        prepared: PreparedIntrinsicsRollback,
        prepared_digest: ContentDigest,
        correlation: CorrelationContext,
        now: TimestampNs,
    ) -> Result<CalibrationLifecycleReceipt, CalibrationLifecycleError> {
        if authority.is_cancel_requested(tree)? {
            return Err(CalibrationLifecycleError::Cancelled {
                reason: "cannot commit intrinsics rollback during region cancellation".to_string(),
            });
        }
        authority.require_grant(RuntimeGrant::Calibrate)?;
        if now.0.checked_add(3).is_none() {
            return Err(CalibrationLifecycleError::InvalidInput {
                detail: "commit timestamp too close to i128::MAX for strictly monotone lifecycle"
                    .to_string(),
            });
        }

        let target = self.select_intrinsics_rollback_target(
            &prepared.device_id,
            Some(&prepared.target_generation),
            now,
        )?;
        if target.certificate_digest != prepared.target_certificate_digest {
            return Err(CalibrationLifecycleError::RollbackIncompatible {
                detail: "target rollback certificate digest drifted since prepare".to_string(),
            });
        }
        self.audit
            .preflight_consequential(authority, tree, &correlation, now)?;

        let current_precondition = self.camera_precondition_digest(&prepared.device_id);
        let operation_id = prepared.effect.operation().clone();
        let mut committed = coordinator
            .commit(
                authority,
                tree,
                leases,
                prepared.effect,
                now,
                CommitApproval {
                    prepared_digest,
                    current_precondition_digest: current_precondition,
                },
            )
            .map_err(|e| CalibrationLifecycleError::EffectCoordinator {
                detail: e.error().to_string(),
            })?;

        let resource = intrinsics_resource(&prepared.device_id);
        let from_gen_str = match self.cameras.get(&prepared.device_id).map(|r| &r.state) {
            Some(CameraCalibrationState::Active { certificate, .. }) => {
                Some(certificate.calibration_generation.as_str().to_string())
            }
            Some(CameraCalibrationState::Invalidated {
                calibration_generation,
                ..
            }) => Some(calibration_generation.as_str().to_string()),
            _ => None,
        };

        let (audit_seq, audit_digest) = match self.commit_audit(
            authority,
            tree,
            correlation,
            AuditActionKind::GenerationActivation {
                kind: GenerationKind::Device,
                previous_generation: from_gen_str,
                activated_generation: target.calibration_generation.as_str().to_string(),
                artifact_digest: target.certificate_digest,
            },
            now,
            format!(
                "rolled_back_intrinsics {} -> {}",
                prepared.device_id.as_str(),
                target.calibration_generation.as_str()
            ),
        ) {
            Ok(committed_audit) => committed_audit,
            Err(err) => {
                let fail_proof = ContentDigest::sha256(err.error_id().as_bytes());
                let _ = coordinator.failed(
                    tree,
                    authority,
                    committed,
                    Some(fail_proof),
                    "audit_fail_closed",
                    TimestampNs(now.0.saturating_add(1)),
                );
                return Err(err);
            }
        };

        // Archive superseded non-tombstoned Active cert (if rolling back directly from Active),
        // remove target from history, and install target as Active (marking rolled_back_from).
        if let Some(rec) = self.cameras.get_mut(&prepared.device_id) {
            if let CameraCalibrationState::Active { certificate, .. } = &rec.state
                && certificate.certificate_digest != target.certificate_digest
                && !self
                    .tombstoned_certificates
                    .contains(&certificate.certificate_digest)
            {
                let prior = (**certificate).clone();
                if !rec
                    .history
                    .iter()
                    .any(|c| c.certificate_digest == prior.certificate_digest)
                {
                    push_bounded_history(
                        &mut rec.history,
                        prior,
                        MAX_CALIBRATION_HISTORY_PER_CAMERA,
                    );
                }
            }
            rec.history
                .retain(|c| c.certificate_digest != target.certificate_digest);
            rec.state = CameraCalibrationState::Active {
                certificate: Box::new(target.clone()),
                activated_at: now,
                rolled_back_from: prepared.from_certificate_digest,
            };
            rec.last_updated_at = now;
        }

        // Cascade invalidation to any active ExtrinsicsCertificate whose bound intrinsics no longer match!
        let cascaded_pairs = self.cascade_extrinsics_for_camera(
            &prepared.device_id,
            InvalidationReason::OwnerRevoked,
            false,
            false,
            now,
            audit_digest,
        );

        let receipt = CalibrationLifecycleReceipt::build(
            CalibrationLifecycleOp::RollbackIntrinsics,
            resource,
            target.certificate_digest,
            prepared.from_certificate_digest,
            target.calibration_generation,
            None,
            false,
            cascaded_pairs,
            Some(operation_id),
            audit_seq,
            audit_digest,
            KnowledgeState::Known,
            false,
        );

        coordinator.adapter_accepted(
            &mut committed,
            Some(audit_digest),
            TimestampNs(now.0.saturating_add(1)),
        )?;
        coordinator.observed(
            &mut committed,
            receipt.receipt_digest,
            TimestampNs(now.0.saturating_add(2)),
        )?;
        coordinator
            .verified(
                tree,
                authority,
                committed,
                receipt.receipt_digest,
                TimestampNs(now.0.saturating_add(3)),
            )
            .map_err(|e| CalibrationLifecycleError::EffectCoordinator {
                detail: e.error().to_string(),
            })?;

        Ok(receipt)
    }

    /// Cancels a prepared intrinsics rollback cleanly inside [`EffectCoordinator`].
    pub fn cancel_prepared_intrinsics_rollback(
        &mut self,
        authority: &AuthorityCx,
        tree: &mut RegionTree,
        coordinator: &mut EffectCoordinator,
        prepared: PreparedIntrinsicsRollback,
        evidence_digest: ContentDigest,
        now: TimestampNs,
    ) -> Result<(), CalibrationLifecycleError> {
        coordinator
            .cancel_prepared(tree, authority, prepared.effect, evidence_digest, now)
            .map_err(|e| CalibrationLifecycleError::EffectCoordinator {
                detail: e.error().to_string(),
            })?;
        Ok(())
    }

    /// Phase 1: Prepares a safe two-phase extrinsics rollback to a non-tombstoned prior generation
    /// compatible with BOTH endpoints' current active intrinsics at `now`.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_extrinsics_rollback(
        &mut self,
        authority: &AuthorityCx,
        tree: &mut RegionTree,
        leases: &mut LeaseRegistry,
        coordinator: &mut EffectCoordinator,
        pair: &CameraPairKey,
        target_generation: Option<&CalibrationGeneration>,
        operation_id: &OperationId,
        idempotency_key: IdempotencyKey,
        fence: u64,
        now: TimestampNs,
    ) -> Result<PreparedExtrinsicsRollback, CalibrationLifecycleError> {
        if authority.is_cancel_requested(tree)? {
            return Err(CalibrationLifecycleError::Cancelled {
                reason: "cannot prepare extrinsics rollback during region cancellation".to_string(),
            });
        }
        authority.require_grant(RuntimeGrant::Calibrate)?;

        let target = self.select_extrinsics_rollback_target(pair, target_generation, now)?;
        let from_digest = self.current_pair_digest(pair);
        let resource = pair.resource_name();
        let precondition_digest = self.pair_precondition_digest(pair);
        let request_digest = compute_cal_request_digest(
            CalibrationLifecycleOp::RollbackExtrinsics,
            &resource,
            target.certificate_digest,
            target.calibration_generation.as_str(),
        );
        let prepared = coordinator.prepare(
            authority,
            tree,
            leases,
            PrepareSpec {
                operation: operation_id,
                idempotency_key,
                request_digest,
                precondition_digest,
                resource: &resource,
                fence,
                prepare_grant: RuntimeGrant::RepairPrepare,
                commit_grant: RuntimeGrant::RepairCommit,
                terminal_predicate: "calibration.extrinsics.rolled_back_or_cancelled",
            },
            now,
        )?;

        Ok(PreparedExtrinsicsRollback {
            effect: prepared,
            precondition_digest,
            pair: pair.clone(),
            from_certificate_digest: from_digest,
            target_certificate_digest: target.certificate_digest,
            target_generation: target.calibration_generation,
        })
    }

    /// Phase 2: Commits a prepared safe extrinsics rollback after revalidating live source/target
    /// intrinsics, precondition digest, lease fence, and audit readiness.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_extrinsics_rollback(
        &mut self,
        authority: &AuthorityCx,
        tree: &mut RegionTree,
        leases: &mut LeaseRegistry,
        coordinator: &mut EffectCoordinator,
        prepared: PreparedExtrinsicsRollback,
        prepared_digest: ContentDigest,
        correlation: CorrelationContext,
        now: TimestampNs,
    ) -> Result<CalibrationLifecycleReceipt, CalibrationLifecycleError> {
        if authority.is_cancel_requested(tree)? {
            return Err(CalibrationLifecycleError::Cancelled {
                reason: "cannot commit extrinsics rollback during region cancellation".to_string(),
            });
        }
        authority.require_grant(RuntimeGrant::Calibrate)?;
        if now.0.checked_add(3).is_none() {
            return Err(CalibrationLifecycleError::InvalidInput {
                detail: "commit timestamp too close to i128::MAX for strictly monotone lifecycle"
                    .to_string(),
            });
        }

        let target = self.select_extrinsics_rollback_target(
            &prepared.pair,
            Some(&prepared.target_generation),
            now,
        )?;
        if target.certificate_digest != prepared.target_certificate_digest {
            return Err(CalibrationLifecycleError::RollbackIncompatible {
                detail: "target rollback extrinsics digest drifted since prepare".to_string(),
            });
        }
        self.audit
            .preflight_consequential(authority, tree, &correlation, now)?;

        let current_precondition = self.pair_precondition_digest(&prepared.pair);
        let operation_id = prepared.effect.operation().clone();
        let mut committed = coordinator
            .commit(
                authority,
                tree,
                leases,
                prepared.effect,
                now,
                CommitApproval {
                    prepared_digest,
                    current_precondition_digest: current_precondition,
                },
            )
            .map_err(|e| CalibrationLifecycleError::EffectCoordinator {
                detail: e.error().to_string(),
            })?;

        let resource = prepared.pair.resource_name();
        let from_gen_str = match self.pairs.get(&prepared.pair).map(|r| &r.state) {
            Some(PairExtrinsicsState::Active { certificate, .. }) => {
                Some(certificate.calibration_generation.as_str().to_string())
            }
            Some(PairExtrinsicsState::Invalidated {
                calibration_generation,
                ..
            }) => Some(calibration_generation.as_str().to_string()),
            _ => None,
        };
        let (audit_seq, audit_digest) = match self.commit_audit(
            authority,
            tree,
            correlation,
            AuditActionKind::GenerationActivation {
                kind: GenerationKind::Device,
                previous_generation: from_gen_str,
                activated_generation: target.calibration_generation.as_str().to_string(),
                artifact_digest: target.certificate_digest,
            },
            now,
            format!(
                "rolled_back_extrinsics {} -> {}",
                resource,
                target.calibration_generation.as_str()
            ),
        ) {
            Ok(committed_audit) => committed_audit,
            Err(err) => {
                let fail_proof = ContentDigest::sha256(err.error_id().as_bytes());
                let _ = coordinator.failed(
                    tree,
                    authority,
                    committed,
                    Some(fail_proof),
                    "audit_fail_closed",
                    TimestampNs(now.0.saturating_add(1)),
                );
                return Err(err);
            }
        };

        if let Some(rec) = self.pairs.get_mut(&prepared.pair) {
            if let PairExtrinsicsState::Active { certificate, .. } = &rec.state
                && certificate.certificate_digest != target.certificate_digest
                && !self
                    .tombstoned_certificates
                    .contains(&certificate.certificate_digest)
            {
                let prior = (**certificate).clone();
                if !rec
                    .history
                    .iter()
                    .any(|c| c.certificate_digest == prior.certificate_digest)
                {
                    push_bounded_history(&mut rec.history, prior, MAX_CALIBRATION_HISTORY_PER_PAIR);
                }
            }
            rec.history
                .retain(|c| c.certificate_digest != target.certificate_digest);
            rec.state = PairExtrinsicsState::Active {
                certificate: Box::new(target.clone()),
                activated_at: now,
                rolled_back_from: prepared.from_certificate_digest,
            };
            rec.last_updated_at = now;
        }

        let receipt = CalibrationLifecycleReceipt::build(
            CalibrationLifecycleOp::RollbackExtrinsics,
            resource,
            target.certificate_digest,
            prepared.from_certificate_digest,
            target.calibration_generation,
            None,
            false,
            Vec::new(),
            Some(operation_id),
            audit_seq,
            audit_digest,
            KnowledgeState::Known,
            false,
        );

        coordinator.adapter_accepted(
            &mut committed,
            Some(audit_digest),
            TimestampNs(now.0.saturating_add(1)),
        )?;
        coordinator.observed(
            &mut committed,
            receipt.receipt_digest,
            TimestampNs(now.0.saturating_add(2)),
        )?;
        coordinator
            .verified(
                tree,
                authority,
                committed,
                receipt.receipt_digest,
                TimestampNs(now.0.saturating_add(3)),
            )
            .map_err(|e| CalibrationLifecycleError::EffectCoordinator {
                detail: e.error().to_string(),
            })?;

        Ok(receipt)
    }

    /// Cancels a prepared extrinsics rollback cleanly inside [`EffectCoordinator`].
    pub fn cancel_prepared_extrinsics_rollback(
        &mut self,
        authority: &AuthorityCx,
        tree: &mut RegionTree,
        coordinator: &mut EffectCoordinator,
        prepared: PreparedExtrinsicsRollback,
        evidence_digest: ContentDigest,
        now: TimestampNs,
    ) -> Result<(), CalibrationLifecycleError> {
        coordinator
            .cancel_prepared(tree, authority, prepared.effect, evidence_digest, now)
            .map_err(|e| CalibrationLifecycleError::EffectCoordinator {
                detail: e.error().to_string(),
            })?;
        Ok(())
    }

    /// Read-only validity query for a camera (`RuntimeGrant::ObserveStatus`, allowed under
    /// `ResourcePressure::Critical` and cancellation drain). Never upgrades stale/invalidated state!
    pub fn query_camera_validity(
        &self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        device_id: &DeviceId,
        query_time: TimestampNs,
    ) -> Result<CalibrationValidityView, CalibrationLifecycleError> {
        let _ = authority.is_cancel_requested(tree)?;
        authority.require_grant(RuntimeGrant::ObserveStatus)?;

        let resource = intrinsics_resource(device_id);
        let rollback_cand = self
            .select_intrinsics_rollback_target(device_id, None, query_time)
            .ok();
        match self.cameras.get(device_id).map(|r| &r.state) {
            None | Some(CameraCalibrationState::Uncalibrated) => Ok(CalibrationValidityView {
                resource,
                knowledge_state: KnowledgeState::Unknown,
                provenance: ProvenanceClass::Policy,
                certificate_digest: None,
                calibration_generation: None,
                invalidation_reason: None,
                tombstoned: false,
                rollback_available: false,
                rollback_candidate_generation: None,
                recovery_class: RecoveryClass::OperatorActionRequired,
            }),
            Some(CameraCalibrationState::Staged {
                certificate_digest,
                calibration_generation,
                ..
            }) => Ok(CalibrationValidityView {
                resource,
                knowledge_state: KnowledgeState::Estimated,
                provenance: ProvenanceClass::Policy,
                certificate_digest: Some(*certificate_digest),
                calibration_generation: Some(calibration_generation.clone()),
                invalidation_reason: None,
                tombstoned: false,
                rollback_available: false,
                rollback_candidate_generation: None,
                recovery_class: RecoveryClass::RefreshAndRetry,
            }),
            Some(CameraCalibrationState::Active { certificate, .. }) => {
                let in_window = certificate.validate_at_time(query_time).is_ok();
                let hw_ok = self.check_observed_compatibility(certificate).is_ok();
                let knowledge = if in_window && hw_ok {
                    KnowledgeState::Known
                } else {
                    KnowledgeState::Stale
                };
                Ok(CalibrationValidityView {
                    resource,
                    knowledge_state: knowledge,
                    provenance: ProvenanceClass::Policy,
                    certificate_digest: Some(certificate.certificate_digest),
                    calibration_generation: Some(certificate.calibration_generation.clone()),
                    invalidation_reason: None,
                    tombstoned: false,
                    rollback_available: rollback_cand.is_some(),
                    rollback_candidate_generation: rollback_cand.map(|c| c.calibration_generation),
                    recovery_class: if knowledge == KnowledgeState::Known {
                        RecoveryClass::NeverUnchanged
                    } else {
                        RecoveryClass::OperatorActionRequired
                    },
                })
            }
            Some(CameraCalibrationState::Invalidated {
                certificate_digest,
                calibration_generation,
                reason,
                tombstoned,
                ..
            }) => Ok(CalibrationValidityView {
                resource,
                knowledge_state: KnowledgeState::Conflicted,
                provenance: ProvenanceClass::Policy,
                certificate_digest: Some(*certificate_digest),
                calibration_generation: Some(calibration_generation.clone()),
                invalidation_reason: Some(*reason),
                tombstoned: *tombstoned,
                rollback_available: rollback_cand.is_some(),
                rollback_candidate_generation: rollback_cand.map(|c| c.calibration_generation),
                recovery_class: RecoveryClass::OperatorActionRequired,
            }),
        }
    }

    /// Read-only validity query for a cross-camera extrinsics pair (`RuntimeGrant::ObserveStatus`).
    pub fn query_extrinsics_validity(
        &self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        pair: &CameraPairKey,
        query_time: TimestampNs,
    ) -> Result<CalibrationValidityView, CalibrationLifecycleError> {
        let _ = authority.is_cancel_requested(tree)?;
        authority.require_grant(RuntimeGrant::ObserveStatus)?;

        let resource = pair.resource_name();
        let rollback_cand = self
            .select_extrinsics_rollback_target(pair, None, query_time)
            .ok();
        match self.pairs.get(pair).map(|r| &r.state) {
            None | Some(PairExtrinsicsState::Uncalibrated) => Ok(CalibrationValidityView {
                resource,
                knowledge_state: KnowledgeState::Unknown,
                provenance: ProvenanceClass::Policy,
                certificate_digest: None,
                calibration_generation: None,
                invalidation_reason: None,
                tombstoned: false,
                rollback_available: false,
                rollback_candidate_generation: None,
                recovery_class: RecoveryClass::OperatorActionRequired,
            }),
            Some(PairExtrinsicsState::Staged {
                certificate_digest,
                calibration_generation,
                ..
            }) => Ok(CalibrationValidityView {
                resource,
                knowledge_state: KnowledgeState::Estimated,
                provenance: ProvenanceClass::Policy,
                certificate_digest: Some(*certificate_digest),
                calibration_generation: Some(calibration_generation.clone()),
                invalidation_reason: None,
                tombstoned: false,
                rollback_available: false,
                rollback_candidate_generation: None,
                recovery_class: RecoveryClass::RefreshAndRetry,
            }),
            Some(PairExtrinsicsState::Active { certificate, .. }) => {
                let in_window = certificate.validate_at_time(query_time).is_ok();
                let endpoints_ok = self
                    .verify_extrinsics_endpoints(certificate, query_time)
                    .is_ok();
                let knowledge = if in_window && endpoints_ok {
                    KnowledgeState::Known
                } else {
                    KnowledgeState::Stale
                };
                Ok(CalibrationValidityView {
                    resource,
                    knowledge_state: knowledge,
                    provenance: ProvenanceClass::Policy,
                    certificate_digest: Some(certificate.certificate_digest),
                    calibration_generation: Some(certificate.calibration_generation.clone()),
                    invalidation_reason: None,
                    tombstoned: false,
                    rollback_available: rollback_cand.is_some(),
                    rollback_candidate_generation: rollback_cand.map(|c| c.calibration_generation),
                    recovery_class: if knowledge == KnowledgeState::Known {
                        RecoveryClass::NeverUnchanged
                    } else {
                        RecoveryClass::OperatorActionRequired
                    },
                })
            }
            Some(PairExtrinsicsState::Invalidated {
                certificate_digest,
                calibration_generation,
                reason,
                tombstoned,
                ..
            }) => Ok(CalibrationValidityView {
                resource,
                knowledge_state: KnowledgeState::Conflicted,
                provenance: ProvenanceClass::Policy,
                certificate_digest: Some(*certificate_digest),
                calibration_generation: Some(calibration_generation.clone()),
                invalidation_reason: Some(*reason),
                tombstoned: *tombstoned,
                rollback_available: rollback_cand.is_some(),
                rollback_candidate_generation: rollback_cand.map(|c| c.calibration_generation),
                recovery_class: RecoveryClass::OperatorActionRequired,
            }),
        }
    }

    /// Returns the live active valid [`IntrinsicsCertificate`] at `query_time`, or fails closed.
    pub fn require_valid_intrinsics(
        &self,
        device_id: &DeviceId,
        query_time: TimestampNs,
    ) -> Result<&IntrinsicsCertificate, CalibrationLifecycleError> {
        let cert = self.require_active_intrinsics_ref(device_id)?;
        cert.validate_at_time(query_time)?;
        self.check_observed_compatibility(cert)?;
        Ok(cert)
    }

    /// Returns the live active valid [`ExtrinsicsCertificate`] at `query_time`, verifying both
    /// endpoint cameras still match, or fails closed.
    pub fn require_valid_extrinsics(
        &self,
        pair: &CameraPairKey,
        query_time: TimestampNs,
    ) -> Result<&ExtrinsicsCertificate, CalibrationLifecycleError> {
        let cert = self.require_active_extrinsics_ref(pair)?;
        cert.validate_at_time(query_time)?;
        self.verify_extrinsics_endpoints(cert, query_time)?;
        Ok(cert)
    }

    /// Synthesizes a canonical [`CalibrationCertificateV1`] (`SCHEMA-CALIBRATION-CERT-001`,
    /// `fss.calibration_certificate.v1`) directly from live active, non-tombstoned, currently
    /// valid intrinsics (`FSS-089`), cross-camera extrinsics (`FSS-090`), and clock-sync
    /// estimates (`FSS-088`).
    ///
    /// Fails closed if any requested camera is uncalibrated, staged, invalidated, tombstoned,
    /// mismatched against its observed hardware/firmware/crop baseline, missing valid extrinsics
    /// into `world_frame`, missing valid clock sync, or expired at `req.now`.
    pub fn export_calibration_certificate_v1(
        &self,
        req: &CalibrationCertificateExportRequest,
    ) -> Result<CalibrationCertificateV1, CalibrationLifecycleError> {
        if req.cameras.is_empty() {
            return Err(CalibrationLifecycleError::InvalidInput {
                detail: "calibration certificate export requires at least one camera".to_string(),
            });
        }
        let mut unique_cameras = BTreeSet::new();
        for cam in &req.cameras {
            if !unique_cameras.insert(cam.clone()) {
                return Err(CalibrationLifecycleError::InvalidInput {
                    detail: format!(
                        "duplicate camera '{}' in calibration certificate export request",
                        cam.as_str()
                    ),
                });
            }
        }
        if !unique_cameras.contains(&req.reference_camera) {
            return Err(CalibrationLifecycleError::InvalidInput {
                detail: format!(
                    "reference_camera '{}' must be included in cameras",
                    req.reference_camera.as_str()
                ),
            });
        }

        let now_i64 =
            i64::try_from(req.now.0).map_err(|_| CalibrationLifecycleError::InvalidInput {
                detail: "export timestamp out of i64 nanosecond range".to_string(),
            })?;

        let mut issued_max: Option<i128> = None;
        let mut expires_min: Option<i128> = None;
        let mut mean_reproj_px: Vec<f64> = Vec::new();
        let mut max_reproj_px: f64 = 0.0;
        let mut max_time_align_ms: f64 = 0.0;
        let mut sensors: Vec<CalibrationSensorEntryV1> = Vec::with_capacity(unique_cameras.len());

        let mut ev_enc = CanonicalEncoder::new();
        ev_enc.text(CAL_EXPORT_EVIDENCE_TAG);
        ev_enc.text(&self.site_id);
        ev_enc.text(&req.world_frame);
        ev_enc.u64(req.generation);
        ev_enc.u64(unique_cameras.len() as u64);

        for cam in &unique_cameras {
            let intr = self.require_valid_intrinsics(cam, req.now)?;
            issued_max = Some(issued_max.map_or(intr.validity.earliest.0, |v| {
                v.max(intr.validity.earliest.0)
            }));
            expires_min =
                Some(expires_min.map_or(intr.validity.latest.0, |v| v.min(intr.validity.latest.0)));
            mean_reproj_px.push(intr.residual.mean_reprojection_error_upx as f64 / 1_000_000.0);
            max_reproj_px =
                max_reproj_px.max(intr.residual.max_reprojection_error_upx as f64 / 1_000_000.0);

            ev_enc.text(cam.as_str());
            ev_enc.digest(intr.certificate_digest);
            ev_enc.digest(intr.evidence_root);

            let (extrinsics, uncertainty) = if cam == &req.reference_camera {
                ev_enc.tag(0);
                let identity = [
                    1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0,
                ];
                let cov = &intr.residual.covariance;
                let max_err_px = intr.residual.max_reprojection_error_upx as f64 / 1_000_000.0;
                let diag = vec![
                    cov.fx_variance_upx2 as f64 * 1e-12,
                    cov.fy_variance_upx2 as f64 * 1e-12,
                    cov.cx_variance_upx2 as f64 * 1e-12,
                    cov.cy_variance_upx2 as f64 * 1e-12,
                    cov.skew_variance_u2 as f64 * 1e-12,
                    max_err_px * max_err_px,
                ];
                (identity, diag)
            } else {
                let fwd_key = CameraPairKey::new(cam.clone(), req.reference_camera.clone())?;
                let rev_key = CameraPairKey::new(req.reference_camera.clone(), cam.clone())?;
                let has_fwd_binding = self
                    .pairs
                    .get(&fwd_key)
                    .is_some_and(|rec| !matches!(rec.state, PairExtrinsicsState::Uncalibrated));
                let rev_explicitly_invalidated = self.pairs.get(&rev_key).is_some_and(|rec| {
                    matches!(rec.state, PairExtrinsicsState::Invalidated { .. })
                });
                if rev_explicitly_invalidated {
                    return Err(CalibrationLifecycleError::CalibrationInvalidated {
                        detail: format!(
                            "reverse extrinsics pair {}->{} is invalidated; refusing asymmetric export",
                            rev_key.source_camera.as_str(),
                            rev_key.target_camera.as_str()
                        ),
                    });
                }
                let (transform, ext_cert, dir_tag, is_inverted) = if has_fwd_binding {
                    let ext = self.require_valid_extrinsics(&fwd_key, req.now)?;
                    (ext.transform.clone(), ext, 1_u8, false)
                } else {
                    let ext = self.require_valid_extrinsics(&rev_key, req.now)?;
                    let inv = ext.transform.inverse()?;
                    (inv, ext, 2_u8, true)
                };
                issued_max = Some(issued_max.map_or(ext_cert.validity.earliest.0, |v| {
                    v.max(ext_cert.validity.earliest.0)
                }));
                expires_min = Some(expires_min.map_or(ext_cert.validity.latest.0, |v| {
                    v.min(ext_cert.validity.latest.0)
                }));
                mean_reproj_px
                    .push(ext_cert.residual.mean_reprojection_error_upx as f64 / 1_000_000.0);
                max_reproj_px = max_reproj_px
                    .max(ext_cert.residual.max_reprojection_error_upx as f64 / 1_000_000.0);

                ev_enc.tag(dir_tag);
                ev_enc.digest(ext_cert.certificate_digest);
                ev_enc.digest(ext_cert.evidence_root);

                let r = &transform.rotation;
                let t = &transform.translation_mm;
                let r_f64 = [
                    [r[0][0].to_f64(), r[0][1].to_f64(), r[0][2].to_f64()],
                    [r[1][0].to_f64(), r[1][1].to_f64(), r[1][2].to_f64()],
                    [r[2][0].to_f64(), r[2][1].to_f64(), r[2][2].to_f64()],
                ];
                let t_m = [
                    t[0].to_f64() / 1000.0,
                    t[1].to_f64() / 1000.0,
                    t[2].to_f64() / 1000.0,
                ];
                let mat = [
                    r_f64[0][0],
                    r_f64[0][1],
                    r_f64[0][2],
                    t_m[0],
                    r_f64[1][0],
                    r_f64[1][1],
                    r_f64[1][2],
                    t_m[1],
                    r_f64[2][0],
                    r_f64[2][1],
                    r_f64[2][2],
                    t_m[2],
                    0.0,
                    0.0,
                    0.0,
                    1.0,
                ];
                let cov = &ext_cert.residual.covariance;
                let var_r_src = [
                    cov.rotation_variance_urad2[0] as f64 * 1e-12,
                    cov.rotation_variance_urad2[1] as f64 * 1e-12,
                    cov.rotation_variance_urad2[2] as f64 * 1e-12,
                ];
                let var_t_src = [
                    cov.translation_variance_umm2[0] as f64 * 1e-18,
                    cov.translation_variance_umm2[1] as f64 * 1e-18,
                    cov.translation_variance_umm2[2] as f64 * 1e-18,
                ];
                let diag = if is_inverted {
                    // Propagate covariance through inverse rigid transform (R^T, -R^T t),
                    // including first-order lever-arm coupling (t_inv x delta_theta).
                    let mut var_r_inv = [0.0_f64; 3];
                    let mut var_t_base = [0.0_f64; 3];
                    for i in 0..3 {
                        for k in 0..3 {
                            let w = r_f64[i][k] * r_f64[i][k];
                            var_r_inv[i] += w * var_r_src[k];
                            var_t_base[i] += w * var_t_src[k];
                        }
                    }
                    let lever = [
                        t_m[2] * t_m[2] * var_r_inv[1] + t_m[1] * t_m[1] * var_r_inv[2],
                        t_m[0] * t_m[0] * var_r_inv[2] + t_m[2] * t_m[2] * var_r_inv[0],
                        t_m[1] * t_m[1] * var_r_inv[0] + t_m[0] * t_m[0] * var_r_inv[1],
                    ];
                    vec![
                        var_r_inv[0],
                        var_r_inv[1],
                        var_r_inv[2],
                        var_t_base[0] + lever[0],
                        var_t_base[1] + lever[1],
                        var_t_base[2] + lever[2],
                    ]
                } else {
                    vec![
                        var_r_src[0],
                        var_r_src[1],
                        var_r_src[2],
                        var_t_src[0],
                        var_t_src[1],
                        var_t_src[2],
                    ]
                };
                (mat, diag)
            };

            let time_offset_ns = if let Some(clock) = req.clock_estimates.get(cam) {
                if req.now.0 < clock.validity.earliest.0 || req.now.0 > clock.validity.latest.0 {
                    return Err(CalibrationLifecycleError::CalibrationInvalidated {
                        detail: format!(
                            "clock sync estimate for camera '{}' expired at {}",
                            cam.as_str(),
                            req.now.0
                        ),
                    });
                }
                let dt_ns = req
                    .now
                    .0
                    .checked_sub(clock.reference_anchor.0)
                    .ok_or_else(|| CalibrationLifecycleError::InvalidInput {
                        detail: format!(
                            "clock reference_anchor delta overflow for camera '{}'",
                            cam.as_str()
                        ),
                    })?;
                let skew_delta_ns =
                    dt_ns
                        .checked_mul(i128::from(clock.skew_ppm))
                        .ok_or_else(|| CalibrationLifecycleError::InvalidInput {
                            detail: format!(
                                "clock skew propagation overflow for camera '{}'",
                                cam.as_str()
                            ),
                        })? as f64
                        / 1_000_000.0;
                let effective_offset_ns = (clock.offset_ns as f64) + skew_delta_ns;
                if !effective_offset_ns.is_finite() {
                    return Err(CalibrationLifecycleError::InvalidInput {
                        detail: format!(
                            "non-finite effective clock offset for camera '{}'",
                            cam.as_str()
                        ),
                    });
                }
                issued_max = Some(issued_max.map_or(clock.validity.earliest.0, |v| {
                    v.max(clock.validity.earliest.0)
                }));
                expires_min = Some(
                    expires_min.map_or(clock.validity.latest.0, |v| v.min(clock.validity.latest.0)),
                );
                let dt_ms = dt_ns.unsigned_abs() as f64 / 1_000_000.0;
                let drift_2sigma_ms =
                    2.0 * dt_ms * (clock.residual.skew_variance_ppm2 as f64).sqrt() / 1_000_000.0;
                let clock_p95_ms =
                    (clock.residual.max_residual_ns as f64 / 1_000_000.0) + drift_2sigma_ms;
                max_time_align_ms = max_time_align_ms.max(clock_p95_ms);
                ev_enc.tag(1);
                ev_enc.i128(clock.reference_anchor.0);
                ev_enc.i128(i128::from(clock.offset_ns));
                ev_enc.i128(i128::from(clock.skew_ppm));
                ev_enc.u64(clock.generation);
                ev_enc.digest(clock.evidence_root);
                effective_offset_ns
            } else if cam == &req.reference_camera {
                ev_enc.tag(0);
                0.0
            } else {
                return Err(CalibrationLifecycleError::CalibrationInvalidated {
                    detail: format!(
                        "missing active ClockSyncEstimate for non-reference camera '{}'",
                        cam.as_str()
                    ),
                });
            };

            let entry = CalibrationSensorEntryV1::new(CalibrationSensorEntryV1Params {
                sensor_id: cam.as_str().to_owned(),
                intrinsics_digest: intr.certificate_digest,
                extrinsics,
                time_offset_ns,
                uncertainty,
            })
            .map_err(|err| CalibrationLifecycleError::InvalidInput {
                detail: format!("sensor '{}' export failed: {err}", cam.as_str()),
            })?;
            sensors.push(entry);
        }

        let issued_at_ns =
            i64::try_from(
                issued_max.ok_or_else(|| CalibrationLifecycleError::InvalidInput {
                    detail: "no validity window derived".to_string(),
                })?,
            )
            .map_err(|_| CalibrationLifecycleError::InvalidInput {
                detail: "issuedAtNs out of i64 range".to_string(),
            })?;
        let expires_at_ns =
            i64::try_from(
                expires_min.ok_or_else(|| CalibrationLifecycleError::InvalidInput {
                    detail: "no validity expiry derived".to_string(),
                })?,
            )
            .map_err(|_| CalibrationLifecycleError::InvalidInput {
                detail: "expiresAtNs out of i64 range".to_string(),
            })?;

        mean_reproj_px.sort_by(f64::total_cmp);
        let p50_px = if !mean_reproj_px.len().is_multiple_of(2) {
            mean_reproj_px[mean_reproj_px.len() / 2]
        } else {
            let hi = mean_reproj_px.len() / 2;
            0.5 * (mean_reproj_px[hi - 1] + mean_reproj_px[hi])
        };
        let p95_px = max_reproj_px.max(p50_px);

        let invalidators = if req.invalidators.is_empty() {
            vec![
                "camera_moved".to_owned(),
                "clock_sync_drift".to_owned(),
                "crop_changed".to_owned(),
                "firmware_changed".to_owned(),
                "optics_changed".to_owned(),
                "owner_revoked".to_owned(),
                "residual_drift".to_owned(),
            ]
        } else {
            req.invalidators.clone()
        };

        let residuals =
            CalibrationResidualsV1::new(p50_px, p95_px, max_time_align_ms).map_err(|err| {
                CalibrationLifecycleError::InvalidInput {
                    detail: format!("calibration residuals invalid: {err}"),
                }
            })?;
        let validity = CalibrationValidityV1::new(issued_at_ns, expires_at_ns, invalidators)
            .map_err(|err| CalibrationLifecycleError::CalibrationInvalidated {
                detail: format!("intersected calibration validity window invalid: {err}"),
            })?;
        let evidence_root = ContentDigest::sha256(&ev_enc.finish_checked()?);

        let cert = CalibrationCertificateV1::new(CalibrationCertificateV1Params {
            certificate_id: req.certificate_id.clone(),
            generation: req.generation,
            world_frame: req.world_frame.clone(),
            sensors,
            coverage: req.coverage.clone(),
            residuals,
            validity,
            evidence_root,
        })
        .map_err(|err| CalibrationLifecycleError::InvalidInput {
            detail: format!("calibration certificate v1 construction failed: {err}"),
        })?;

        cert.verify_validity_at(now_i64).map_err(|err| {
            CalibrationLifecycleError::CalibrationInvalidated {
                detail: format!("exported calibration certificate not valid at query time: {err}"),
            }
        })?;

        Ok(cert)
    }

    fn require_active_intrinsics_ref(
        &self,
        device_id: &DeviceId,
    ) -> Result<&IntrinsicsCertificate, CalibrationLifecycleError> {
        match self.cameras.get(device_id).map(|r| &r.state) {
            Some(CameraCalibrationState::Active { certificate, .. }) => Ok(certificate.as_ref()),
            Some(CameraCalibrationState::Invalidated { reason, .. }) => {
                Err(CalibrationLifecycleError::CalibrationInvalidated {
                    detail: format!(
                        "camera '{}' intrinsics invalidated ({})",
                        device_id.as_str(),
                        reason.as_str()
                    ),
                })
            }
            Some(CameraCalibrationState::Staged { .. }) => {
                Err(CalibrationLifecycleError::CalibrationInvalidated {
                    detail: format!(
                        "camera '{}' intrinsics is staged only and not yet active",
                        device_id.as_str()
                    ),
                })
            }
            None | Some(CameraCalibrationState::Uncalibrated) => {
                Err(CalibrationLifecycleError::CalibrationInvalidated {
                    detail: format!("camera '{}' is uncalibrated", device_id.as_str()),
                })
            }
        }
    }

    fn require_active_extrinsics_ref(
        &self,
        pair: &CameraPairKey,
    ) -> Result<&ExtrinsicsCertificate, CalibrationLifecycleError> {
        match self.pairs.get(pair).map(|r| &r.state) {
            Some(PairExtrinsicsState::Active { certificate, .. }) => Ok(certificate.as_ref()),
            Some(PairExtrinsicsState::Invalidated { reason, .. }) => {
                Err(CalibrationLifecycleError::CalibrationInvalidated {
                    detail: format!(
                        "pair '{}' extrinsics invalidated ({})",
                        pair.resource_name(),
                        reason.as_str()
                    ),
                })
            }
            Some(PairExtrinsicsState::Staged { .. }) => {
                Err(CalibrationLifecycleError::CalibrationInvalidated {
                    detail: format!(
                        "pair '{}' extrinsics is staged only and not yet active",
                        pair.resource_name()
                    ),
                })
            }
            None | Some(PairExtrinsicsState::Uncalibrated) => {
                Err(CalibrationLifecycleError::CalibrationInvalidated {
                    detail: format!("pair '{}' is uncalibrated", pair.resource_name()),
                })
            }
        }
    }

    fn validate_intrinsics_candidate(
        &self,
        cert: &IntrinsicsCertificate,
        now: TimestampNs,
        require_unseen_generation: bool,
    ) -> Result<(), CalibrationLifecycleError> {
        validate_not_latest(cert.calibration_generation.as_str())?;
        if self
            .tombstoned_certificates
            .contains(&cert.certificate_digest)
        {
            return Err(CalibrationLifecycleError::RollbackTombstoned {
                certificate_digest: cert.certificate_digest,
                detail: "cannot activate permanently tombstoned intrinsics certificate".to_string(),
            });
        }
        if require_unseen_generation {
            if self
                .seen_generations
                .contains(cert.calibration_generation.as_str())
            {
                return Err(CalibrationLifecycleError::StaleGeneration {
                    expected: "strictly_new_unseen_calibration_generation".to_string(),
                    observed: cert.calibration_generation.as_str().to_string(),
                });
            }
            self.ensure_seen_generation_capacity(cert.calibration_generation.as_str())?;
        }
        cert.intrinsics.validate()?;
        cert.residual.validate()?;
        cert.validate_at_time(now)?;
        self.check_observed_compatibility(cert)?;
        Ok(())
    }

    fn validate_extrinsics_candidate(
        &self,
        cert: &ExtrinsicsCertificate,
        now: TimestampNs,
        require_unseen_generation: bool,
    ) -> Result<(), CalibrationLifecycleError> {
        validate_not_latest(cert.calibration_generation.as_str())?;
        if self
            .tombstoned_certificates
            .contains(&cert.certificate_digest)
        {
            return Err(CalibrationLifecycleError::RollbackTombstoned {
                certificate_digest: cert.certificate_digest,
                detail: "cannot activate permanently tombstoned extrinsics certificate".to_string(),
            });
        }
        if require_unseen_generation {
            if self
                .seen_generations
                .contains(cert.calibration_generation.as_str())
            {
                return Err(CalibrationLifecycleError::StaleGeneration {
                    expected: "strictly_new_unseen_calibration_generation".to_string(),
                    observed: cert.calibration_generation.as_str().to_string(),
                });
            }
            self.ensure_seen_generation_capacity(cert.calibration_generation.as_str())?;
        }
        cert.transform.validate_orthogonality()?;
        cert.validate_at_time(now)?;
        self.verify_extrinsics_endpoints(cert, now)?;
        Ok(())
    }

    fn check_observed_compatibility(
        &self,
        cert: &IntrinsicsCertificate,
    ) -> Result<(), CalibrationLifecycleError> {
        if let Some(obs) = self.observed_baselines.get(&cert.device_id) {
            if cert.device_generation != obs.device_generation
                || cert.firmware_generation != obs.firmware_generation
            {
                return Err(CalibrationLifecycleError::RollbackIncompatible {
                    detail: format!(
                        "certificate device/firmware ({}/{}) disagrees with observed ({}/{})",
                        cert.device_generation.as_str(),
                        cert.firmware_generation.as_str(),
                        obs.device_generation.as_str(),
                        obs.firmware_generation.as_str()
                    ),
                });
            }
            if cert.intrinsics.width_px != obs.width_px
                || cert.intrinsics.height_px != obs.height_px
            {
                return Err(CalibrationLifecycleError::RollbackIncompatible {
                    detail: format!(
                        "certificate dimensions {}x{} disagree with observed {}x{}",
                        cert.intrinsics.width_px,
                        cert.intrinsics.height_px,
                        obs.width_px,
                        obs.height_px
                    ),
                });
            }
        }
        Ok(())
    }

    fn verify_extrinsics_endpoints(
        &self,
        cert: &ExtrinsicsCertificate,
        now: TimestampNs,
    ) -> Result<(), CalibrationLifecycleError> {
        let src = self.require_valid_intrinsics(&cert.source_camera, now)?;
        let dst = self.require_valid_intrinsics(&cert.target_camera, now)?;
        cert.validate_intrinsics(src, dst)?;
        Ok(())
    }

    fn select_intrinsics_rollback_target(
        &self,
        device_id: &DeviceId,
        explicit_gen: Option<&CalibrationGeneration>,
        now: TimestampNs,
    ) -> Result<IntrinsicsCertificate, CalibrationLifecycleError> {
        let Some(rec) = self.cameras.get(device_id) else {
            return Err(CalibrationLifecycleError::RollbackIncompatible {
                detail: format!("camera '{}' has no calibration history", device_id.as_str()),
            });
        };
        if let Some(wanted) = explicit_gen {
            let Some(cand) = rec
                .history
                .iter()
                .rev()
                .find(|c| &c.calibration_generation == wanted)
            else {
                return Err(CalibrationLifecycleError::RollbackIncompatible {
                    detail: format!(
                        "requested rollback generation '{}' not found in history for '{}'",
                        wanted.as_str(),
                        device_id.as_str()
                    ),
                });
            };
            if self
                .tombstoned_certificates
                .contains(&cand.certificate_digest)
            {
                return Err(CalibrationLifecycleError::RollbackTombstoned {
                    certificate_digest: cand.certificate_digest,
                    detail: "historical generation was permanently tombstoned".to_string(),
                });
            }
            cand.validate_at_time(now).map_err(|e| {
                CalibrationLifecycleError::RollbackIncompatible {
                    detail: format!("rollback target outside validity window: {e}"),
                }
            })?;
            self.check_observed_compatibility(cand)?;
            return Ok(cand.clone());
        }

        // Select newest non-tombstoned, valid, hardware-compatible historical certificate.
        let mut saw_tombstoned = None;
        for cand in rec.history.iter().rev() {
            if self
                .tombstoned_certificates
                .contains(&cand.certificate_digest)
            {
                if saw_tombstoned.is_none() {
                    saw_tombstoned = Some(cand.certificate_digest);
                }
                continue;
            }
            if cand.validate_at_time(now).is_ok() && self.check_observed_compatibility(cand).is_ok()
            {
                return Ok(cand.clone());
            }
        }
        if let Some(tomb) = saw_tombstoned {
            return Err(CalibrationLifecycleError::RollbackTombstoned {
                certificate_digest: tomb,
                detail: "only tombstoned historical generations exist".to_string(),
            });
        }
        Err(CalibrationLifecycleError::RollbackIncompatible {
            detail: format!(
                "no valid, compatible historical intrinsics generation available for '{}'",
                device_id.as_str()
            ),
        })
    }

    fn select_extrinsics_rollback_target(
        &self,
        pair: &CameraPairKey,
        explicit_gen: Option<&CalibrationGeneration>,
        now: TimestampNs,
    ) -> Result<ExtrinsicsCertificate, CalibrationLifecycleError> {
        let Some(rec) = self.pairs.get(pair) else {
            return Err(CalibrationLifecycleError::RollbackIncompatible {
                detail: format!("pair '{}' has no extrinsics history", pair.resource_name()),
            });
        };
        if let Some(wanted) = explicit_gen {
            let Some(cand) = rec
                .history
                .iter()
                .rev()
                .find(|c| &c.calibration_generation == wanted)
            else {
                return Err(CalibrationLifecycleError::RollbackIncompatible {
                    detail: format!(
                        "requested rollback generation '{}' not found in history for '{}'",
                        wanted.as_str(),
                        pair.resource_name()
                    ),
                });
            };
            if self
                .tombstoned_certificates
                .contains(&cand.certificate_digest)
            {
                return Err(CalibrationLifecycleError::RollbackTombstoned {
                    certificate_digest: cand.certificate_digest,
                    detail: "historical extrinsics generation was permanently tombstoned"
                        .to_string(),
                });
            }
            cand.validate_at_time(now).map_err(|e| {
                CalibrationLifecycleError::RollbackIncompatible {
                    detail: format!("rollback extrinsics target expired: {e}"),
                }
            })?;
            self.verify_extrinsics_endpoints(cand, now).map_err(|e| {
                CalibrationLifecycleError::RollbackIncompatible {
                    detail: format!("rollback extrinsics endpoints incompatible: {e}"),
                }
            })?;
            return Ok(cand.clone());
        }

        let mut saw_tombstoned = None;
        for cand in rec.history.iter().rev() {
            if self
                .tombstoned_certificates
                .contains(&cand.certificate_digest)
            {
                if saw_tombstoned.is_none() {
                    saw_tombstoned = Some(cand.certificate_digest);
                }
                continue;
            }
            if cand.validate_at_time(now).is_ok()
                && self.verify_extrinsics_endpoints(cand, now).is_ok()
            {
                return Ok(cand.clone());
            }
        }
        if let Some(tomb) = saw_tombstoned {
            return Err(CalibrationLifecycleError::RollbackTombstoned {
                certificate_digest: tomb,
                detail: "only tombstoned historical extrinsics generations exist".to_string(),
            });
        }
        Err(CalibrationLifecycleError::RollbackIncompatible {
            detail: format!(
                "no valid, compatible historical extrinsics generation available for '{}'",
                pair.resource_name()
            ),
        })
    }

    fn ensure_tombstone_capacity(
        &self,
        digests: &[ContentDigest],
    ) -> Result<(), CalibrationLifecycleError> {
        let mut new_unique = BTreeSet::new();
        for d in digests {
            if !self.tombstoned_certificates.contains(d) {
                new_unique.insert(*d);
            }
        }
        if self.tombstoned_certificates.len() + new_unique.len() > MAX_TOMBSTONED_CERTIFICATES {
            return Err(CalibrationLifecycleError::CapacityExceeded {
                table: "tombstoned_certificates",
                limit: MAX_TOMBSTONED_CERTIFICATES,
            });
        }
        Ok(())
    }

    fn ensure_seen_generation_capacity(
        &self,
        generation: &str,
    ) -> Result<(), CalibrationLifecycleError> {
        if !self.seen_generations.contains(generation)
            && self.seen_generations.len() >= MAX_SEEN_CALIBRATION_GENERATIONS
        {
            return Err(CalibrationLifecycleError::CapacityExceeded {
                table: "seen_generations",
                limit: MAX_SEEN_CALIBRATION_GENERATIONS,
            });
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn invalidate_camera_internal(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        device_id: &DeviceId,
        reason: InvalidationReason,
        tombstone: bool,
        correlation: CorrelationContext,
        recorded_at: TimestampNs,
        note: String,
    ) -> Result<CalibrationLifecycleReceipt, CalibrationLifecycleError> {
        let active_cert = self.require_active_intrinsics_ref(device_id)?.clone();

        // Physical camera movement or optics change permanently invalidates ALL prior historical
        // intrinsics for this camera and ALL historical extrinsics referencing this camera, so
        // rollback can NEVER resurrect a pre-movement/pre-lens-swap calibration!
        let invalidate_physical_history = tombstone
            && matches!(
                reason,
                InvalidationReason::CameraMoved | InvalidationReason::OpticsChanged
            );
        let mut digests_to_tombstone = Vec::new();
        if tombstone {
            digests_to_tombstone.push(active_cert.certificate_digest);
            if invalidate_physical_history && let Some(rec) = self.cameras.get(device_id) {
                for hist in &rec.history {
                    digests_to_tombstone.push(hist.certificate_digest);
                }
            }
            for (pair, pair_rec) in &self.pairs {
                if &pair.source_camera != device_id && &pair.target_camera != device_id {
                    continue;
                }
                if let PairExtrinsicsState::Active { certificate, .. } = &pair_rec.state {
                    digests_to_tombstone.push(certificate.certificate_digest);
                }
                if invalidate_physical_history {
                    for hist in &pair_rec.history {
                        digests_to_tombstone.push(hist.certificate_digest);
                    }
                }
            }
            self.ensure_tombstone_capacity(&digests_to_tombstone)?;
        }

        self.audit
            .preflight_consequential(authority, tree, &correlation, recorded_at)?;

        let resource = intrinsics_resource(device_id);
        let (audit_seq, audit_digest) = self.commit_audit(
            authority,
            tree,
            correlation,
            AuditActionKind::AuthorityCapabilityCheck {
                required_grant: RuntimeGrant::Calibrate,
                resource: resource.clone(),
                granted: true,
            },
            recorded_at,
            note,
        )?;

        for digest in digests_to_tombstone {
            self.tombstoned_certificates.insert(digest);
        }

        // Cascade invalidation to all active cross-camera extrinsics referencing this camera!
        let cascaded_pairs = self.cascade_extrinsics_for_camera(
            device_id,
            reason,
            tombstone,
            true,
            recorded_at,
            audit_digest,
        );

        let receipt = CalibrationLifecycleReceipt::build(
            CalibrationLifecycleOp::InvalidateIntrinsics,
            resource,
            active_cert.certificate_digest,
            None,
            active_cert.calibration_generation.clone(),
            Some(reason),
            tombstone,
            cascaded_pairs,
            None,
            audit_seq,
            audit_digest,
            KnowledgeState::Conflicted,
            false,
        );

        if let Some(rec) = self.cameras.get_mut(device_id) {
            rec.state = CameraCalibrationState::Invalidated {
                certificate_digest: active_cert.certificate_digest,
                calibration_generation: active_cert.calibration_generation,
                reason,
                invalidated_at: recorded_at,
                tombstoned: tombstone,
                invalidation_receipt_digest: receipt.receipt_digest,
            };
            rec.last_updated_at = recorded_at;
        }
        Ok(receipt)
    }

    #[allow(clippy::too_many_arguments)]
    fn invalidate_pair_internal(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        pair: &CameraPairKey,
        reason: InvalidationReason,
        tombstone: bool,
        cascade_source: Option<DeviceId>,
        correlation: CorrelationContext,
        recorded_at: TimestampNs,
        note: String,
    ) -> Result<CalibrationLifecycleReceipt, CalibrationLifecycleError> {
        let active_ext = self.require_active_extrinsics_ref(pair)?.clone();
        if tombstone {
            self.ensure_tombstone_capacity(&[active_ext.certificate_digest])?;
        }
        self.audit
            .preflight_consequential(authority, tree, &correlation, recorded_at)?;

        let resource = pair.resource_name();
        let (audit_seq, audit_digest) = self.commit_audit(
            authority,
            tree,
            correlation,
            AuditActionKind::AuthorityCapabilityCheck {
                required_grant: RuntimeGrant::Calibrate,
                resource: resource.clone(),
                granted: true,
            },
            recorded_at,
            note,
        )?;

        if tombstone {
            self.tombstoned_certificates
                .insert(active_ext.certificate_digest);
        }

        let receipt = CalibrationLifecycleReceipt::build(
            CalibrationLifecycleOp::InvalidateExtrinsics,
            resource,
            active_ext.certificate_digest,
            None,
            active_ext.calibration_generation.clone(),
            Some(reason),
            tombstone,
            Vec::new(),
            None,
            audit_seq,
            audit_digest,
            KnowledgeState::Conflicted,
            false,
        );

        if let Some(rec) = self.pairs.get_mut(pair) {
            rec.state = PairExtrinsicsState::Invalidated {
                certificate_digest: active_ext.certificate_digest,
                calibration_generation: active_ext.calibration_generation,
                reason,
                invalidated_at: recorded_at,
                tombstoned: tombstone,
                cascade_source,
                invalidation_receipt_digest: receipt.receipt_digest,
            };
            rec.last_updated_at = recorded_at;
        }
        Ok(receipt)
    }

    fn cascade_extrinsics_for_camera(
        &mut self,
        camera: &DeviceId,
        reason: InvalidationReason,
        tombstone: bool,
        force_invalidate_all: bool,
        recorded_at: TimestampNs,
        invalidation_receipt_digest: ContentDigest,
    ) -> Vec<CameraPairKey> {
        let mut cascaded = Vec::new();
        let active_cam_digest = match self.cameras.get(camera).map(|r| &r.state) {
            Some(CameraCalibrationState::Active { certificate, .. }) => {
                Some(certificate.certificate_digest)
            }
            _ => None,
        };
        for (pair, rec) in &mut self.pairs {
            if &pair.source_camera != camera && &pair.target_camera != camera {
                continue;
            }
            let should_invalidate = match &rec.state {
                PairExtrinsicsState::Active { certificate, .. } => {
                    let bound_digest = if &pair.source_camera == camera {
                        certificate.source_intrinsics_digest
                    } else {
                        certificate.target_intrinsics_digest
                    };
                    force_invalidate_all || active_cam_digest != Some(bound_digest)
                }
                _ => false,
            };
            if should_invalidate && let PairExtrinsicsState::Active { certificate, .. } = &rec.state
            {
                let cert_digest = certificate.certificate_digest;
                let cal_gen = certificate.calibration_generation.clone();
                if tombstone && self.tombstoned_certificates.len() < MAX_TOMBSTONED_CERTIFICATES {
                    self.tombstoned_certificates.insert(cert_digest);
                } else {
                    // Retain non-tombstoned invalidated extrinsics in history so rolling back the
                    // parent intrinsics allows safe extrinsics rollback too!
                    push_bounded_history(
                        &mut rec.history,
                        (**certificate).clone(),
                        MAX_CALIBRATION_HISTORY_PER_PAIR,
                    );
                }
                rec.state = PairExtrinsicsState::Invalidated {
                    certificate_digest: cert_digest,
                    calibration_generation: cal_gen,
                    reason,
                    invalidated_at: recorded_at,
                    tombstoned: tombstone,
                    cascade_source: Some(camera.clone()),
                    invalidation_receipt_digest,
                };
                rec.last_updated_at = recorded_at;
                cascaded.push(pair.clone());
            }
        }
        cascaded
    }

    fn current_camera_digest(&self, device_id: &DeviceId) -> Option<ContentDigest> {
        match self.cameras.get(device_id).map(|r| &r.state) {
            Some(CameraCalibrationState::Active { certificate, .. }) => {
                Some(certificate.certificate_digest)
            }
            Some(CameraCalibrationState::Invalidated {
                certificate_digest, ..
            }) => Some(*certificate_digest),
            _ => None,
        }
    }

    fn current_pair_digest(&self, pair: &CameraPairKey) -> Option<ContentDigest> {
        match self.pairs.get(pair).map(|r| &r.state) {
            Some(PairExtrinsicsState::Active { certificate, .. }) => {
                Some(certificate.certificate_digest)
            }
            Some(PairExtrinsicsState::Invalidated {
                certificate_digest, ..
            }) => Some(*certificate_digest),
            _ => None,
        }
    }

    fn commit_audit(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        correlation: CorrelationContext,
        action: AuditActionKind,
        recorded_at: TimestampNs,
        raw_note: String,
    ) -> Result<(u64, ContentDigest), CalibrationLifecycleError> {
        let outcome = self.audit.append(
            authority,
            tree,
            &mut self.gate,
            AuditAppendRequest {
                correlation,
                action,
                consequence: AuditConsequence::Consequential,
                retention: RetentionClass::AuditImmutable,
                recorded_at,
                raw_note,
            },
        )?;
        match outcome {
            AuditAppendOutcome::Committed(entry) => Ok((entry.sequence, entry.entry_digest)),
            AuditAppendOutcome::DegradedReadOnly { fault, .. } => {
                Err(CalibrationLifecycleError::AuditFailClosed {
                    detail: format!("consequential calibration transition degraded on {fault}"),
                })
            }
        }
    }

    fn check_idempotency(
        &self,
        key: Option<&IdempotencyKey>,
        fingerprint: ContentDigest,
    ) -> Result<Option<CalibrationLifecycleReceipt>, CalibrationLifecycleError> {
        let Some(k) = key else {
            return Ok(None);
        };
        if let Some(retained) = self.idempotency.get(k.as_str()) {
            if retained.fingerprint != fingerprint {
                return Err(CalibrationLifecycleError::IdempotencyConflict {
                    key: k.as_str().to_string(),
                });
            }
            let mut dedup = retained.receipt.clone();
            dedup.deduplicated = true;
            return Ok(Some(dedup));
        }
        Ok(None)
    }

    fn record_idempotency(
        &mut self,
        key: Option<&IdempotencyKey>,
        fingerprint: ContentDigest,
        receipt: CalibrationLifecycleReceipt,
    ) {
        let Some(k) = key else {
            return;
        };
        let key_str = k.as_str().to_string();
        if !self.idempotency.contains_key(&key_str) {
            if self.idempotency_order.len() >= MAX_RETAINED_CAL_IDEMPOTENCY
                && let Some(oldest) = self.idempotency_order.pop_front()
            {
                self.idempotency.remove(&oldest);
            }
            self.idempotency_order.push_back(key_str.clone());
        }
        self.idempotency.insert(
            key_str,
            RetainedCalReceipt {
                fingerprint,
                receipt,
            },
        );
    }
}

/// Canonical resource identifier for camera intrinsics leases and two-phase effects.
#[must_use]
pub fn intrinsics_resource(device_id: &DeviceId) -> String {
    format!("calibration:intrinsics:{}", device_id.as_str())
}

fn push_bounded_history<T>(history: &mut VecDeque<T>, item: T, limit: usize) {
    if history.len() >= limit {
        let _ = history.pop_front();
    }
    history.push_back(item);
}

fn validate_not_latest(generation: &str) -> Result<(), CalibrationLifecycleError> {
    let lower = generation.to_ascii_lowercase();
    if lower
        .split(|c: char| !c.is_alphanumeric())
        .any(|tok| tok == "latest")
    {
        return Err(CalibrationLifecycleError::StaleGeneration {
            expected: "immutable_pinned_calibration_generation".to_string(),
            observed: generation.to_string(),
        });
    }
    Ok(())
}

fn compute_cal_request_digest(
    op: CalibrationLifecycleOp,
    resource: &str,
    cert_digest: ContentDigest,
    cal_gen: &str,
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(CAL_RECEIPT_TAG);
    enc.text("request");
    enc.text(op.as_str());
    enc.text(resource);
    enc.digest(cert_digest);
    enc.text(cal_gen);
    ContentDigest::sha256(&enc.finish())
}

fn compute_invalidator_fingerprint(
    actor_region: &str,
    inv: &CalibrationInvalidator,
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(CAL_IDEM_TAG);
    enc.text(actor_region);
    match inv {
        CalibrationInvalidator::PhysicalMovement {
            device_id,
            shift_magnitude_milli,
            reason_note,
            evidence_digest,
        } => {
            enc.tag(1);
            enc.text(device_id.as_str());
            enc.u64(*shift_magnitude_milli);
            enc.text(reason_note);
            encode_opt_digest(&mut enc, *evidence_digest);
        }
        CalibrationInvalidator::OpticsChange {
            device_id,
            optics_note,
            evidence_digest,
        } => {
            enc.tag(2);
            enc.text(device_id.as_str());
            enc.text(optics_note);
            encode_opt_digest(&mut enc, *evidence_digest);
        }
        CalibrationInvalidator::CropOrResolutionDrift {
            device_id,
            observed_width_px,
            observed_height_px,
            evidence_digest,
        } => {
            enc.tag(3);
            enc.text(device_id.as_str());
            enc.u64(u64::from(*observed_width_px));
            enc.u64(u64::from(*observed_height_px));
            encode_opt_digest(&mut enc, *evidence_digest);
        }
        CalibrationInvalidator::FirmwareOrDeviceDrift {
            device_id,
            observed_device_generation,
            observed_firmware_generation,
            evidence_digest,
        } => {
            enc.tag(4);
            enc.text(device_id.as_str());
            enc.text(observed_device_generation.as_str());
            enc.text(observed_firmware_generation.as_str());
            encode_opt_digest(&mut enc, *evidence_digest);
        }
        CalibrationInvalidator::IntrinsicsContradiction {
            device_id,
            sample,
            tolerance_upx,
        } => {
            enc.tag(5);
            enc.text(device_id.as_str());
            enc.digest(sample.digest);
            enc.u64(*tolerance_upx);
        }
        CalibrationInvalidator::ExtrinsicsContradiction {
            source_camera,
            target_camera,
            correspondence,
            tolerance_upx,
        } => {
            enc.tag(6);
            enc.text(source_camera.as_str());
            enc.text(target_camera.as_str());
            enc.digest(correspondence.digest);
            enc.u64(*tolerance_upx);
        }
        CalibrationInvalidator::ValidityWindowCheck { device_id, now } => {
            enc.tag(7);
            enc.text(device_id.as_str());
            enc.i128(now.0);
        }
        CalibrationInvalidator::ClockSyncDrift {
            device_id,
            estimate,
            sample,
            max_deviation_ns,
        } => {
            enc.tag(8);
            enc.text(device_id.as_str());
            enc.digest(estimate.evidence_root);
            enc.i128(sample.reference_time.0);
            enc.i128(sample.sensor_time.0);
            enc.u64(*max_deviation_ns);
        }
        CalibrationInvalidator::OwnerRevocation {
            device_id,
            reason_note,
            evidence_digest,
            tombstone_permanently,
        } => {
            enc.tag(9);
            enc.text(device_id.as_str());
            enc.text(reason_note);
            encode_opt_digest(&mut enc, *evidence_digest);
            enc.bool(*tombstone_permanently);
        }
    }
    ContentDigest::sha256(&enc.finish())
}

fn encode_opt_digest(enc: &mut CanonicalEncoder, d: Option<ContentDigest>) {
    match d {
        Some(v) => {
            enc.bool(true);
            enc.digest(v);
        }
        None => enc.bool(false),
    }
}

fn decode_opt_digest(
    dec: &mut CanonicalDecoder<'_>,
) -> Result<Option<ContentDigest>, CalibrationLifecycleError> {
    if dec.bool()? {
        Ok(Some(dec.digest()?))
    } else {
        Ok(None)
    }
}

fn encode_camera_snapshot_entry(enc: &mut CanonicalEncoder, c: &CameraCalibrationSnapshotEntry) {
    enc.text(c.device_id.as_str());
    enc.tag(c.state_tag);
    encode_opt_digest(enc, c.certificate_digest);
    match &c.calibration_generation {
        Some(g) => {
            enc.bool(true);
            enc.text(g.as_str());
        }
        None => enc.bool(false),
    }
    match c.invalidation_reason {
        Some(r) => {
            enc.bool(true);
            enc.text(r.as_str());
        }
        None => enc.bool(false),
    }
    enc.bool(c.tombstoned);
    encode_opt_digest(enc, c.invalidation_receipt_digest);
    enc.i128(c.updated_at.0);
}

fn decode_camera_snapshot_entry(
    dec: &mut CanonicalDecoder<'_>,
) -> Result<CameraCalibrationSnapshotEntry, CalibrationLifecycleError> {
    let device_id = DeviceId::parse(dec.text()?.to_string())?;
    let state_tag = dec.tag()?;
    let certificate_digest = decode_opt_digest(dec)?;
    let calibration_generation = if dec.bool()? {
        Some(CalibrationGeneration::parse(dec.text()?.to_string())?)
    } else {
        None
    };
    let invalidation_reason = if dec.bool()? {
        Some(InvalidationReason::parse(dec.text()?).map_err(|_| {
            CalibrationLifecycleError::StateTampered {
                detail: "invalid invalidation reason in camera snapshot".to_string(),
            }
        })?)
    } else {
        None
    };
    let tombstoned = dec.bool()?;
    let invalidation_receipt_digest = decode_opt_digest(dec)?;
    let updated_at = TimestampNs(dec.i128()?);
    Ok(CameraCalibrationSnapshotEntry {
        device_id,
        state_tag,
        certificate_digest,
        calibration_generation,
        invalidation_reason,
        tombstoned,
        invalidation_receipt_digest,
        updated_at,
    })
}

fn encode_pair_snapshot_entry(enc: &mut CanonicalEncoder, p: &PairExtrinsicsSnapshotEntry) {
    p.pair.encode_canonical(enc);
    enc.tag(p.state_tag);
    encode_opt_digest(enc, p.certificate_digest);
    match &p.calibration_generation {
        Some(g) => {
            enc.bool(true);
            enc.text(g.as_str());
        }
        None => enc.bool(false),
    }
    match p.invalidation_reason {
        Some(r) => {
            enc.bool(true);
            enc.text(r.as_str());
        }
        None => enc.bool(false),
    }
    enc.bool(p.tombstoned);
    match &p.cascade_source {
        Some(d) => {
            enc.bool(true);
            enc.text(d.as_str());
        }
        None => enc.bool(false),
    }
    encode_opt_digest(enc, p.invalidation_receipt_digest);
    enc.i128(p.updated_at.0);
}

fn decode_pair_snapshot_entry(
    dec: &mut CanonicalDecoder<'_>,
) -> Result<PairExtrinsicsSnapshotEntry, CalibrationLifecycleError> {
    let pair = CameraPairKey::decode_canonical(dec)?;
    let state_tag = dec.tag()?;
    let certificate_digest = decode_opt_digest(dec)?;
    let calibration_generation = if dec.bool()? {
        Some(CalibrationGeneration::parse(dec.text()?.to_string())?)
    } else {
        None
    };
    let invalidation_reason = if dec.bool()? {
        Some(InvalidationReason::parse(dec.text()?).map_err(|_| {
            CalibrationLifecycleError::StateTampered {
                detail: "invalid invalidation reason in pair snapshot".to_string(),
            }
        })?)
    } else {
        None
    };
    let tombstoned = dec.bool()?;
    let cascade_source = if dec.bool()? {
        Some(DeviceId::parse(dec.text()?.to_string())?)
    } else {
        None
    };
    let invalidation_receipt_digest = decode_opt_digest(dec)?;
    let updated_at = TimestampNs(dec.i128()?);
    Ok(PairExtrinsicsSnapshotEntry {
        pair,
        state_tag,
        certificate_digest,
        calibration_generation,
        invalidation_reason,
        tombstoned,
        cascade_source,
        invalidation_receipt_digest,
        updated_at,
    })
}

fn compute_authority_snapshot_digest(
    site_id: &str,
    cameras: &[CameraCalibrationSnapshotEntry],
    pairs: &[PairExtrinsicsSnapshotEntry],
    observed_baselines: &[ObservedCameraState],
    tombstoned_certificates: &BTreeSet<ContentDigest>,
    seen_generations: &BTreeSet<String>,
    captured_at: TimestampNs,
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(CAL_SNAP_TAG);
    enc.text(site_id);
    enc.u64(cameras.len() as u64);
    for c in cameras {
        encode_camera_snapshot_entry(&mut enc, c);
    }
    enc.u64(pairs.len() as u64);
    for p in pairs {
        encode_pair_snapshot_entry(&mut enc, p);
    }
    enc.u64(observed_baselines.len() as u64);
    for obs in observed_baselines {
        obs.encode_canonical(&mut enc);
    }
    enc.u64(tombstoned_certificates.len() as u64);
    for d in tombstoned_certificates {
        enc.digest(*d);
    }
    enc.u64(seen_generations.len() as u64);
    for generation in seen_generations {
        enc.text(generation);
    }
    enc.i128(captured_at.0);
    ContentDigest::sha256(&enc.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_canonical_roundtrip_and_tamper_refusal() -> Result<(), Box<dyn std::error::Error>> {
        let auth = CalibrationAuthority::open("site:cal-unit", "audit:cal-unit", 64)?;
        let snap = auth.snapshot(TimestampNs(42_000));
        let wire = snap.to_canonical_bytes()?;
        let decoded = CalibrationAuthoritySnapshot::from_canonical_bytes(&wire)?;
        assert_eq!(decoded, snap);

        let mut tampered = wire;
        let idx = tampered.len() / 2;
        tampered[idx] ^= 0x01;
        let err = CalibrationAuthoritySnapshot::from_canonical_bytes(&tampered)
            .err()
            .ok_or("expected tamper refusal")?;
        assert_eq!(err.error_id(), ERR_CAL_STATE_TAMPERED_001);
        Ok(())
    }

    #[test]
    fn rejects_latest_generation_and_same_camera_pair() -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            validate_not_latest("cal:cam1:latest")
                .err()
                .map(|e| e.error_id()),
            Some(ERR_CAL_STALE_GENERATION_001)
        );
        let cam = DeviceId::parse("device:cam-1")?;
        assert_eq!(
            CameraPairKey::new(cam.clone(), cam)
                .err()
                .map(|e| e.error_id()),
            Some(ERR_CAL_INVALID_INPUT_001)
        );
        Ok(())
    }
}
