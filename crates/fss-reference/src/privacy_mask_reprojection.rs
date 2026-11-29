#![forbid(unsafe_code)]
//! Privacy-mask reprojection with provably conservative uncertainty margins and fail-closed
//! drift/invalidation full-frame redaction (`FSS-092`, `fss-x4a.17.5`, `WP-110`, `RISK-015`).
//!
//! # Architecture & Plane Discipline
//!
//! - **Authority plane** (`PrivacyMaskReprojectionAuthority`): owns bounded per-camera 3D
//!   exclusion-zone bindings, two-phase [`EffectCoordinator`] (`FSS-027`) mask activations &
//!   rollbacks, fail-closed full-frame redaction escalations on calibration drift/invalidation,
//!   immutable `PrivacyMaskPolicy` outputs (`ingest::privacy_mask` — zero parallel privacy
//!   vocabulary), tamper-evident canonical `FSSPMR01` snapshots, and fail-closed
//!   [`AppendOnlyAuditLog`] commitments scrubbed through [`PrivacyRedactionGate`].
//! - **Cognition plane consumption** (read-only): reads certified [`IntrinsicsCertificate`]
//!   (`FSS-089`), [`ExtrinsicsCertificate`] (`FSS-090`), and live validity from
//!   [`CalibrationAuthority`] (`FSS-091`). Never accepts uncertified or invalidated parameters.
//! - **Conservative margin law (`INV-004`, `INV-016`, `INV-054`, `INV-063`, `RISK-015`)**:
//!   - Every 3D polygon edge is subdivided prior to nonlinear distortion projection
//!     (`DistortionModel::None`, `BrownConrady`, `KannalaBrandt`) so lens curvature cannot
//!     bow outside the covering mask.
//!   - Pixel uncertainty margins propagate intrinsics fit residuals (`max(rmse, max_err)`),
//!     intrinsics parameter covariance (`fx`, `fy`, `cx`, `cy`, `skew`) amplified by local
//!     distortion Jacobian slope, cross-camera 6-DOF extrinsics rotation/translation covariance
//!     and 3D alignment residual, world-anchor survey uncertainty, float-vs-fixed projection
//!     discrepancy, explicit policy floor margin, and curvature slack.
//!   - When calibration is uncalibrated, staged, expired, invalidated, crop/firmware-drifted,
//!     non-finite, depth-collapsed within `k * sigma_z` of the near plane, or exceeds
//!     `max_acceptable_margin_px`, enforcement **fails closed to full-frame redaction**
//!     (`[0, 0, width, height]`) — never unmasking pixels or upgrading uncertain state to `Known`.
//!   - Escalating to fail-closed full-frame redaction and rolling back to a certified valid prior
//!     mask are ALWAYS permitted under [`ResourcePressure::Critical`]; relaxing a mask or routine
//!     re-projection is shed under [`ResourcePressure::Critical`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use fss_core::{
    CalibrationGeneration, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    ContractError, DeviceId, IdempotencyKey, KnowledgeState, OperationId, ProvenanceClass,
    RecoveryClass, RegionTree, ResourcePressure, RuntimeGrant, SensorId, TimestampNs,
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
    PrivacyRedactionGate, RetentionClass,
};

use crate::calibration::{DistortionModel, Fixed64, IntrinsicsCertificate};
use crate::calibration_lifecycle::{
    CalibrationAuthority, CalibrationLifecycleError, CameraPairKey,
};
use crate::extrinsics::{ExtrinsicsCertificate, RigidTransform3D};
use crate::ingest::privacy_mask::{
    MAX_MASK_DIMENSION, MAX_MASK_REGIONS, PrivacyMaskError, PrivacyMaskPolicy, enforce::ZoneMasking,
};

/// Maximum 3D privacy exclusion zones per camera (aligned with `ingest::privacy_mask::MAX_MASK_REGIONS`).
pub const MAX_EXCLUSION_ZONES: usize = MAX_MASK_REGIONS;
/// Maximum 3D vertices per exclusion zone polygon.
pub const MAX_VERTICES_PER_ZONE: usize = 16;
/// Maximum subdivisions per 3D polygon edge for nonlinear distortion conservatism.
pub const MAX_EDGE_SUBDIVISIONS: u32 = 8;
/// Minimum near-plane clip distance in millimeters (`Z >= 50 mm`).
pub const MIN_Z_NEAR_CLIP_MM: i32 = 50;
/// Maximum tracked cameras in one [`PrivacyMaskReprojectionAuthority`].
pub const MAX_TRACKED_MASK_CAMERAS: usize = 256;
/// Maximum retained mask generations per camera for safe rollback.
pub const MAX_MASK_HISTORY_PER_CAMERA: usize = 32;
/// Maximum retained idempotency receipts.
pub const MAX_RETAINED_MASK_IDEMPOTENCY: usize = 256;
/// Maximum policy margin floor or curvature slack in pixels.
pub const MAX_MARGIN_POLICY_PX: u32 = 512;
/// Minimum sigma multiplier in milli-sigmas (`1.0 sigma`).
pub const MIN_SIGMA_MULTIPLIER_MILLI: u32 = 1_000;
/// Maximum sigma multiplier in milli-sigmas (`10.0 sigma`).
pub const MAX_SIGMA_MULTIPLIER_MILLI: u32 = 10_000;
/// Maximum canonical snapshot wire size (2 MiB).
pub const MAX_PMR_SNAPSHOT_BYTES: usize = 2 * 1024 * 1024;
/// Canonical snapshot magic (`FSSPMR01`).
pub const PMR_SNAP_MAGIC: &[u8; 8] = b"FSSPMR01";
/// Canonical snapshot version.
pub const PMR_SNAP_VERSION: u32 = 1;

const PMR_RECEIPT_TAG: &str = "fss-internal-privacy-mask-reprojection-receipt-v1";
const PMR_PLAN_TAG: &str = "fss-internal-privacy-mask-reprojection-plan-v1";
const PMR_PRECOND_TAG: &str = "fss-internal-privacy-mask-reprojection-precondition-v1";
const PMR_IDEM_TAG: &str = "fss-internal-privacy-mask-reprojection-idempotency-v1";
const PMR_SNAP_TAG: &str = "fss-internal-privacy-mask-reprojection-snapshot-v1";

/// Stable error ID: caller lacked required capability grant.
pub const ERR_PMR_UNAUTHORIZED_001: &str = "ERR-PMR-UNAUTHORIZED-001";
/// Stable error ID: region cancellation requested.
pub const ERR_PMR_CANCELLED_001: &str = "ERR-PMR-CANCELLED-001";
/// Stable error ID: non-safety reprojection/relaxation shed under `ResourcePressure::Critical`.
pub const ERR_PMR_PRESSURE_SHED_001: &str = "ERR-PMR-PRESSURE-SHED-001";
/// Stable error ID: malformed exclusion zone, margin budget, or input parameter.
pub const ERR_PMR_INVALID_INPUT_001: &str = "ERR-PMR-INVALID-INPUT-001";
/// Stable error ID: hard bounded capacity table exceeded.
pub const ERR_PMR_CAPACITY_001: &str = "ERR-PMR-CAPACITY-001";
/// Stable error ID: stale or duplicate mask/calibration generation.
pub const ERR_PMR_STALE_GENERATION_001: &str = "ERR-PMR-STALE-GENERATION-001";
/// Stable error ID: calibration invalid, uncalibrated, expired, or drifted.
pub const ERR_PMR_CALIBRATION_INVALID_001: &str = "ERR-PMR-CALIBRATION-INVALID-001";
/// Stable error ID: requested rollback target is absent or bound to invalid/tombstoned calibration.
pub const ERR_PMR_ROLLBACK_UNSAFE_001: &str = "ERR-PMR-ROLLBACK-UNSAFE-001";
/// Stable error ID: two-phase `EffectCoordinator` precondition, lease, or transition conflict.
pub const ERR_PMR_EFFECT_CONFLICT_001: &str = "ERR-PMR-EFFECT-CONFLICT-001";
/// Stable error ID: idempotency key reused with conflicting payload fingerprint.
pub const ERR_PMR_IDEMPOTENCY_CONFLICT_001: &str = "ERR-PMR-IDEMPOTENCY-CONFLICT-001";
/// Stable error ID: append-only audit sink failed closed.
pub const ERR_PMR_AUDIT_FAIL_CLOSED_001: &str = "ERR-PMR-AUDIT-FAIL-CLOSED-001";
/// Stable error ID: canonical snapshot bytes failed integrity/tamper checks.
pub const ERR_PMR_STATE_TAMPERED_001: &str = "ERR-PMR-STATE-TAMPERED-001";

/// Structured error taxonomy for privacy-mask reprojection (`FSS-092`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PrivacyMaskReprojectionError {
    /// Missing explicit authority grant.
    Unauthorized {
        /// Diagnostic detail.
        detail: String,
    },
    /// Cooperative region cancellation requested.
    Cancelled {
        /// Diagnostic detail.
        reason: String,
    },
    /// Routine mask relaxation/reprojection shed under critical resource pressure.
    PressureShed {
        /// Active pressure tier.
        pressure: ResourcePressure,
        /// Operation name.
        operation: &'static str,
    },
    /// Invalid zone, margin budget, timestamp, or resolution input.
    InvalidInput {
        /// Diagnostic detail.
        detail: String,
    },
    /// Hard bounded table reached capacity.
    CapacityExceeded {
        /// Bounded table name.
        table: &'static str,
        /// Hard limit.
        limit: usize,
    },
    /// Stale calibration or duplicate mask generation.
    StaleGeneration {
        /// Expected invariant.
        expected: String,
        /// Observed value.
        observed: String,
    },
    /// Calibration certificate absent, expired, invalidated, or drifted.
    CalibrationInvalid {
        /// Diagnostic detail.
        detail: String,
    },
    /// Rollback target missing or bound to invalidated/tombstoned calibration.
    RollbackUnsafe {
        /// Diagnostic detail.
        detail: String,
    },
    /// Two-phase `EffectCoordinator` conflict.
    EffectCoordinator {
        /// Diagnostic detail.
        detail: String,
    },
    /// Conflicting idempotency key reuse.
    IdempotencyConflict {
        /// Conflicting key.
        key: String,
    },
    /// Append-only audit sink failed closed.
    AuditFailClosed {
        /// Diagnostic detail.
        detail: String,
    },
    /// Snapshot tampered or cryptographically inconsistent.
    StateTampered {
        /// Diagnostic detail.
        detail: String,
    },
}

impl PrivacyMaskReprojectionError {
    /// Stable machine-readable error identity.
    #[must_use]
    pub const fn error_id(&self) -> &'static str {
        match self {
            Self::Unauthorized { .. } => ERR_PMR_UNAUTHORIZED_001,
            Self::Cancelled { .. } => ERR_PMR_CANCELLED_001,
            Self::PressureShed { .. } => ERR_PMR_PRESSURE_SHED_001,
            Self::InvalidInput { .. } => ERR_PMR_INVALID_INPUT_001,
            Self::CapacityExceeded { .. } => ERR_PMR_CAPACITY_001,
            Self::StaleGeneration { .. } => ERR_PMR_STALE_GENERATION_001,
            Self::CalibrationInvalid { .. } => ERR_PMR_CALIBRATION_INVALID_001,
            Self::RollbackUnsafe { .. } => ERR_PMR_ROLLBACK_UNSAFE_001,
            Self::EffectCoordinator { .. } => ERR_PMR_EFFECT_CONFLICT_001,
            Self::IdempotencyConflict { .. } => ERR_PMR_IDEMPOTENCY_CONFLICT_001,
            Self::AuditFailClosed { .. } => ERR_PMR_AUDIT_FAIL_CLOSED_001,
            Self::StateTampered { .. } => ERR_PMR_STATE_TAMPERED_001,
        }
    }

    /// Safe retry/reconcile/repair recovery class.
    #[must_use]
    pub const fn recovery_class(&self) -> RecoveryClass {
        match self {
            Self::Unauthorized { .. }
            | Self::CapacityExceeded { .. }
            | Self::CalibrationInvalid { .. }
            | Self::AuditFailClosed { .. }
            | Self::StateTampered { .. } => RecoveryClass::OperatorActionRequired,
            Self::Cancelled { .. }
            | Self::StaleGeneration { .. }
            | Self::EffectCoordinator { .. } => RecoveryClass::RefreshAndRetry,
            Self::PressureShed { .. } => RecoveryClass::Backoff,
            Self::InvalidInput { .. }
            | Self::RollbackUnsafe { .. }
            | Self::IdempotencyConflict { .. } => RecoveryClass::NeverUnchanged,
        }
    }
}

impl fmt::Display for PrivacyMaskReprojectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized { detail } => {
                write!(f, "[{}] unauthorized: {detail}", self.error_id())
            }
            Self::Cancelled { reason } => write!(f, "[{}] cancelled: {reason}", self.error_id()),
            Self::PressureShed {
                pressure,
                operation,
            } => write!(
                f,
                "[{}] operation '{operation}' shed under {pressure:?}",
                self.error_id()
            ),
            Self::InvalidInput { detail } => {
                write!(f, "[{}] invalid input: {detail}", self.error_id())
            }
            Self::CapacityExceeded { table, limit } => write!(
                f,
                "[{}] capacity exceeded for {table} (limit {limit})",
                self.error_id()
            ),
            Self::StaleGeneration { expected, observed } => write!(
                f,
                "[{}] stale generation: expected {expected}, observed {observed}",
                self.error_id()
            ),
            Self::CalibrationInvalid { detail } => {
                write!(f, "[{}] calibration invalid: {detail}", self.error_id())
            }
            Self::RollbackUnsafe { detail } => {
                write!(f, "[{}] rollback unsafe: {detail}", self.error_id())
            }
            Self::EffectCoordinator { detail } => {
                write!(f, "[{}] effect coordinator: {detail}", self.error_id())
            }
            Self::IdempotencyConflict { key } => {
                write!(f, "[{}] idempotency conflict for '{key}'", self.error_id())
            }
            Self::AuditFailClosed { detail } => {
                write!(f, "[{}] audit fail-closed: {detail}", self.error_id())
            }
            Self::StateTampered { detail } => {
                write!(f, "[{}] state tampered: {detail}", self.error_id())
            }
        }
    }
}

impl std::error::Error for PrivacyMaskReprojectionError {}

impl From<AuthorityError> for PrivacyMaskReprojectionError {
    fn from(err: AuthorityError) -> Self {
        Self::Unauthorized {
            detail: err.to_string(),
        }
    }
}

impl From<GrantError> for PrivacyMaskReprojectionError {
    fn from(err: GrantError) -> Self {
        Self::Unauthorized {
            detail: err.to_string(),
        }
    }
}

impl From<EffectCoordError> for PrivacyMaskReprojectionError {
    fn from(err: EffectCoordError) -> Self {
        Self::EffectCoordinator {
            detail: err.to_string(),
        }
    }
}

impl From<ObservabilityError> for PrivacyMaskReprojectionError {
    fn from(err: ObservabilityError) -> Self {
        Self::AuditFailClosed {
            detail: err.to_string(),
        }
    }
}

impl From<ContractError> for PrivacyMaskReprojectionError {
    fn from(err: ContractError) -> Self {
        Self::InvalidInput {
            detail: err.to_string(),
        }
    }
}

impl From<PrivacyMaskError> for PrivacyMaskReprojectionError {
    fn from(err: PrivacyMaskError) -> Self {
        Self::InvalidInput {
            detail: err.to_string(),
        }
    }
}

impl From<CalibrationLifecycleError> for PrivacyMaskReprojectionError {
    fn from(err: CalibrationLifecycleError) -> Self {
        Self::CalibrationInvalid {
            detail: err.to_string(),
        }
    }
}

/// Coordinate frame in which a 3D privacy exclusion polygon is declared.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExclusionZoneFrame {
    /// 3D vertices `[X, Y, Z]` (millimeters) directly in the target camera's local frame.
    CameraLocal {
        /// Target camera device identifier.
        device_id: DeviceId,
    },
    /// 3D vertices `[X, Y, Z]` (millimeters) declared in `source_camera`'s 3D frame and
    /// reprojected into the target camera via a certified [`ExtrinsicsCertificate`] (`FSS-090`).
    CrossCameraSource {
        /// Source camera in whose 3D frame the polygon is declared.
        source_camera: DeviceId,
    },
    /// 3D vertices `[X, Y, Z]` (millimeters) declared in a site/world coordinate frame and
    /// transformed into the target camera frame via an explicit certified rigid transform.
    WorldAnchored {
        /// Certified rigid transform `P_cam = R * P_world + T` (mm).
        world_to_camera: RigidTransform3D,
        /// Digest of the site/twin/localization anchor certifying `world_to_camera`.
        anchor_digest: ContentDigest,
        /// Conservative 3D localization/survey standard deviation in micro-millimeters (`u64`).
        world_pose_uncertainty_umm: u64,
    },
}

/// One 3D privacy exclusion polygon declared for reprojection into a camera's pixel space.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrivacyExclusionZone3D {
    /// Stable bounded zone identifier (`1..=64` printable ASCII bytes).
    pub zone_id: String,
    /// Coordinate frame of `vertices_mm`.
    pub frame: ExclusionZoneFrame,
    /// Ordered polygon vertices `[X_mm, Y_mm, Z_mm]` (`3..=MAX_VERTICES_PER_ZONE`).
    pub vertices_mm: Vec<[i32; 3]>,
    /// Minimum positive depth in millimeters (`>= MIN_Z_NEAR_CLIP_MM`).
    pub z_near_clip_mm: i32,
}

impl PrivacyExclusionZone3D {
    /// Validates structural bounds and non-degeneracy of the 3D exclusion polygon.
    pub fn validate(&self, target_camera: &DeviceId) -> Result<(), PrivacyMaskReprojectionError> {
        if self.zone_id.is_empty()
            || self.zone_id.len() > 64
            || !self
                .zone_id
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
        {
            return Err(PrivacyMaskReprojectionError::InvalidInput {
                detail: "zone_id must be 1..=64 printable ASCII characters without quotes"
                    .to_string(),
            });
        }
        if self.vertices_mm.len() < 3 || self.vertices_mm.len() > MAX_VERTICES_PER_ZONE {
            return Err(PrivacyMaskReprojectionError::InvalidInput {
                detail: format!(
                    "zone '{}' must have 3..={} vertices",
                    self.zone_id, MAX_VERTICES_PER_ZONE
                ),
            });
        }
        if self.z_near_clip_mm < MIN_Z_NEAR_CLIP_MM {
            return Err(PrivacyMaskReprojectionError::InvalidInput {
                detail: format!(
                    "zone '{}' z_near_clip_mm must be >= {MIN_Z_NEAR_CLIP_MM}",
                    self.zone_id
                ),
            });
        }
        // Reject completely collapsed (zero-span) point clouds.
        let first = self.vertices_mm[0];
        if self.vertices_mm.iter().all(|v| *v == first) {
            return Err(PrivacyMaskReprojectionError::InvalidInput {
                detail: format!(
                    "zone '{}' vertices are degenerate (all identical)",
                    self.zone_id
                ),
            });
        }
        match &self.frame {
            ExclusionZoneFrame::CameraLocal { device_id } => {
                if device_id != target_camera {
                    return Err(PrivacyMaskReprojectionError::InvalidInput {
                        detail: format!(
                            "CameraLocal zone '{}' targets '{}' but request targets '{}'",
                            self.zone_id,
                            device_id.as_str(),
                            target_camera.as_str()
                        ),
                    });
                }
            }
            ExclusionZoneFrame::CrossCameraSource { source_camera } => {
                if source_camera == target_camera {
                    return Err(PrivacyMaskReprojectionError::InvalidInput {
                        detail: format!(
                            "CrossCameraSource zone '{}' source_camera equals target_camera '{}'",
                            self.zone_id,
                            target_camera.as_str()
                        ),
                    });
                }
            }
            ExclusionZoneFrame::WorldAnchored {
                world_to_camera, ..
            } => {
                world_to_camera.validate_orthogonality().map_err(|e| {
                    PrivacyMaskReprojectionError::InvalidInput {
                        detail: format!(
                            "WorldAnchored zone '{}' transform invalid: {e}",
                            self.zone_id
                        ),
                    }
                })?;
            }
        }
        Ok(())
    }

    fn encode_canonical_body(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.zone_id);
        match &self.frame {
            ExclusionZoneFrame::CameraLocal { device_id } => {
                enc.tag(1);
                enc.text(device_id.as_str());
            }
            ExclusionZoneFrame::CrossCameraSource { source_camera } => {
                enc.tag(2);
                enc.text(source_camera.as_str());
            }
            ExclusionZoneFrame::WorldAnchored {
                world_to_camera,
                anchor_digest,
                world_pose_uncertainty_umm,
            } => {
                enc.tag(3);
                world_to_camera.encode_canonical(enc);
                enc.digest(*anchor_digest);
                enc.u64(*world_pose_uncertainty_umm);
            }
        }
        enc.u64(self.vertices_mm.len() as u64);
        for v in &self.vertices_mm {
            enc.i128(i128::from(v[0]));
            enc.i128(i128::from(v[1]));
            enc.i128(i128::from(v[2]));
        }
        enc.i128(i128::from(self.z_near_clip_mm));
    }
}

/// Policy controlling how conservative uncertainty margins are derived and when uncertainty
/// escalates to fail-closed full-frame redaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MarginBudgetPolicy {
    /// Coverage multiplier in milli-sigmas (e.g., `3_000` = `3.0 * sigma`).
    pub sigma_multiplier_milli: u32,
    /// Minimum floor safety margin in pixels (`0..=MAX_MARGIN_POLICY_PX`).
    pub min_policy_margin_px: u32,
    /// Extra curvature slack in pixels for lens distortion bowing between edge samples.
    pub extra_curvature_margin_px: u32,
    /// Number of subdivisions per 3D polygon edge (`1..=MAX_EDGE_SUBDIVISIONS`).
    pub edge_subdivisions: u32,
    /// Maximum acceptable per-axis derived uncertainty margin in pixels before escalating to
    /// fail-closed full-frame redaction (guards against dangerously noisy calibrations).
    pub max_acceptable_margin_px: u32,
    /// Operator overcollection warning threshold in parts-per-million (`0..=1_000_000`).
    /// NEVER shrinks a mask; only surfaces an explicit warning for coverage/cost accountability.
    pub max_acceptable_masked_area_ppm: u32,
}

impl MarginBudgetPolicy {
    /// Conservative reference default (`3.0 sigma`, 4px floor, 2px curvature slack, 8 subdivisions,
    /// 256px max margin ceiling, 40% masked-area overcollection alarm).
    #[must_use]
    pub const fn conservative_default() -> Self {
        Self {
            sigma_multiplier_milli: 3_000,
            min_policy_margin_px: 4,
            extra_curvature_margin_px: 2,
            edge_subdivisions: MAX_EDGE_SUBDIVISIONS,
            max_acceptable_margin_px: 256,
            max_acceptable_masked_area_ppm: 400_000,
        }
    }

    /// Validates all hard bounds on the margin policy.
    pub fn validate(&self) -> Result<(), PrivacyMaskReprojectionError> {
        if self.sigma_multiplier_milli < MIN_SIGMA_MULTIPLIER_MILLI
            || self.sigma_multiplier_milli > MAX_SIGMA_MULTIPLIER_MILLI
        {
            return Err(PrivacyMaskReprojectionError::InvalidInput {
                detail: format!(
                    "sigma_multiplier_milli must be in {MIN_SIGMA_MULTIPLIER_MILLI}..={MAX_SIGMA_MULTIPLIER_MILLI}"
                ),
            });
        }
        if self.min_policy_margin_px > MAX_MARGIN_POLICY_PX
            || self.extra_curvature_margin_px > MAX_MARGIN_POLICY_PX
        {
            return Err(PrivacyMaskReprojectionError::InvalidInput {
                detail: format!("policy/curvature margin must be <= {MAX_MARGIN_POLICY_PX} px"),
            });
        }
        if self.edge_subdivisions == 0 || self.edge_subdivisions > MAX_EDGE_SUBDIVISIONS {
            return Err(PrivacyMaskReprojectionError::InvalidInput {
                detail: format!("edge_subdivisions must be in 1..={MAX_EDGE_SUBDIVISIONS}"),
            });
        }
        if self.max_acceptable_margin_px == 0 || self.max_acceptable_margin_px > MAX_MASK_DIMENSION
        {
            return Err(PrivacyMaskReprojectionError::InvalidInput {
                detail: format!("max_acceptable_margin_px must be in 1..={MAX_MASK_DIMENSION}"),
            });
        }
        if self.max_acceptable_masked_area_ppm > 1_000_000 {
            return Err(PrivacyMaskReprojectionError::InvalidInput {
                detail: "max_acceptable_masked_area_ppm must be <= 1_000_000".to_string(),
            });
        }
        Ok(())
    }

    fn encode_canonical_body(&self, enc: &mut CanonicalEncoder) {
        enc.u32(self.sigma_multiplier_milli);
        enc.u32(self.min_policy_margin_px);
        enc.u32(self.extra_curvature_margin_px);
        enc.u32(self.edge_subdivisions);
        enc.u32(self.max_acceptable_margin_px);
        enc.u32(self.max_acceptable_masked_area_ppm);
    }
}

/// Optional named image-space monitored zone checked for mask overlap (effective coverage honesty).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MonitoredImageZone {
    /// Monitored zone identifier (`1..=64` ASCII bytes).
    pub zone_id: String,
    /// Image-space rectangle `[x, y, width, height]`.
    pub rect: [u32; 4],
}

/// Request to reproject 3D privacy exclusion zones into a camera's pixel space.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReprojectionRequest {
    /// Target camera device identifier (used for `CalibrationAuthority` lookup).
    pub device_id: DeviceId,
    /// Target sensor identifier (used to construct the canonical `PrivacyMaskPolicy`).
    pub sensor_id: SensorId,
    /// Immutable target mask generation identifier (must never contain `latest`).
    pub mask_generation: String,
    /// Declared 3D exclusion zones (`1..=MAX_EXCLUSION_ZONES`).
    pub zones: Vec<PrivacyExclusionZone3D>,
    /// Conservative margin derivation policy.
    pub margin_policy: MarginBudgetPolicy,
    /// Optional monitored image-space zones for coverage-impact reporting.
    pub monitored_zones: Vec<MonitoredImageZone>,
    /// Fallback resolution `[width, height]` used ONLY if calibration is unavailable and
    /// fail-closed full-frame redaction must be constructed without an active intrinsics cert.
    pub fallback_resolution: [u32; 2],
}

impl ReprojectionRequest {
    /// Validates request structural bounds and rejects mutable `"latest"` generation names.
    pub fn validate(&self) -> Result<(), PrivacyMaskReprojectionError> {
        validate_mask_generation(&self.mask_generation)?;
        self.margin_policy.validate()?;
        if self.zones.is_empty() || self.zones.len() > MAX_EXCLUSION_ZONES {
            return Err(PrivacyMaskReprojectionError::InvalidInput {
                detail: format!("request must carry 1..={MAX_EXCLUSION_ZONES} 3D exclusion zones"),
            });
        }
        let [fw, fh] = self.fallback_resolution;
        if fw == 0 || fh == 0 || fw > MAX_MASK_DIMENSION || fh > MAX_MASK_DIMENSION {
            return Err(PrivacyMaskReprojectionError::InvalidInput {
                detail: format!(
                    "fallback_resolution must be within 1..={MAX_MASK_DIMENSION} per axis"
                ),
            });
        }
        let mut seen_ids = BTreeSet::new();
        for z in &self.zones {
            z.validate(&self.device_id)?;
            if !seen_ids.insert(z.zone_id.as_str()) {
                return Err(PrivacyMaskReprojectionError::InvalidInput {
                    detail: format!("duplicate exclusion zone_id '{}'", z.zone_id),
                });
            }
        }
        if self.monitored_zones.len() > MAX_EXCLUSION_ZONES {
            return Err(PrivacyMaskReprojectionError::InvalidInput {
                detail: format!("monitored_zones exceeds limit {MAX_EXCLUSION_ZONES}"),
            });
        }
        for mz in &self.monitored_zones {
            if mz.zone_id.is_empty() || mz.zone_id.len() > 64 {
                return Err(PrivacyMaskReprojectionError::InvalidInput {
                    detail: "monitored zone_id must be 1..=64 bytes".to_string(),
                });
            }
        }
        Ok(())
    }
}

/// Auditable per-axis conservative pixel margin breakdown (all values in micro-pixels `upx`,
/// where `1_000_000 upx == 1.0 px`, plus final integer `ceil` pixel margins).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MarginBreakdown {
    /// Policy floor margin in micro-pixels.
    pub policy_floor_upx: u64,
    /// Lens curvature slack in micro-pixels.
    pub curvature_slack_upx: u64,
    /// Intrinsics reprojection residual contribution in micro-pixels.
    pub intrinsics_residual_upx: u64,
    /// Intrinsics covariance (`k * sigma`) horizontal contribution in micro-pixels.
    pub intrinsics_cov_u_upx: u64,
    /// Intrinsics covariance (`k * sigma`) vertical contribution in micro-pixels.
    pub intrinsics_cov_v_upx: u64,
    /// Cross-camera extrinsics residual + 6-DOF covariance horizontal contribution in micro-pixels.
    pub extrinsics_u_upx: u64,
    /// Cross-camera extrinsics residual + 6-DOF covariance vertical contribution in micro-pixels.
    pub extrinsics_v_upx: u64,
    /// World-anchor localization uncertainty horizontal contribution in micro-pixels.
    pub world_anchor_u_upx: u64,
    /// World-anchor localization uncertainty vertical contribution in micro-pixels.
    pub world_anchor_v_upx: u64,
    /// Maximum float-vs-fixed projection discrepancy added conservatively in micro-pixels.
    pub float_fixed_discrepancy_upx: u64,
    /// Final outward ceiling horizontal margin in whole pixels.
    pub total_margin_u_px: u32,
    /// Final outward ceiling vertical margin in whole pixels.
    pub total_margin_v_px: u32,
}

/// Per-zone reprojection outcome.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ZoneReprojectionOutcome {
    /// Zone projected inside the frame with conservative margins.
    Projected {
        /// Zone identifier.
        zone_id: String,
        /// Nominal bounding box `[x, y, w, h]` before margin expansion (`None` if nominal box fell
        /// strictly outside the frame and only the margin entered the frame!).
        nominal_rect: Option<[u32; 4]>,
        /// Enforced conservative bounding box `[x, y, w, h]` after margin expansion & outward clamp.
        enforced_rect: [u32; 4],
        /// Auditable uncertainty margin breakdown.
        margin: MarginBreakdown,
        /// Number of 3D boundary points evaluated (including edge subdivisions).
        evaluated_samples: u32,
    },
    /// Zone (including its full `k * sigma` uncertainty envelope) lies strictly outside the
    /// camera's image bounds or strictly behind the camera plane (`Z <= 0`).
    OutsideFrustum {
        /// Zone identifier.
        zone_id: String,
        /// Maximum margin computed (zero if strictly behind camera).
        margin: MarginBreakdown,
    },
    /// Zone triggered fail-closed full-frame redaction (depth collapse within `k * sigma_z`,
    /// non-finite distortion projection, or uncertainty exceeding `max_acceptable_margin_px`).
    EscalatedFullFrame {
        /// Zone identifier.
        zone_id: String,
        /// Trigger reason.
        trigger: FailClosedTrigger,
        /// Computed margin breakdown if finite.
        margin: Option<MarginBreakdown>,
    },
}

/// Explicit cause of a fail-closed full-frame privacy redaction escalation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum FailClosedTrigger {
    /// Target camera has no active certified intrinsics (uncalibrated or staged only).
    CameraUncalibrated,
    /// Target camera intrinsics certificate was invalidated or drifted in `CalibrationAuthority`.
    IntrinsicsInvalidatedOrDrifted,
    /// Target camera intrinsics certificate expired past its validity interval.
    IntrinsicsExpired,
    /// Required cross-camera `ExtrinsicsCertificate` is absent, invalidated, or expired.
    ExtrinsicsInvalidatedOrDrifted,
    /// Derived uncertainty margin exceeded `MarginBudgetPolicy::max_acceptable_margin_px`.
    ExcessiveCalibrationUncertainty,
    /// 3D exclusion zone depth collapsed within `k * sigma_z` of the near clip plane or yielded
    /// non-finite distorted coordinates.
    DegenerateOrNearPlaneCollapse,
    /// Camera frame resolution exceeds `MAX_MASK_DIMENSION` or disagrees with policy grid.
    ResolutionOutOfBounds,
}

impl FailClosedTrigger {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CameraUncalibrated => "camera_uncalibrated",
            Self::IntrinsicsInvalidatedOrDrifted => "intrinsics_invalidated_or_drifted",
            Self::IntrinsicsExpired => "intrinsics_expired",
            Self::ExtrinsicsInvalidatedOrDrifted => "extrinsics_invalidated_or_drifted",
            Self::ExcessiveCalibrationUncertainty => "excessive_calibration_uncertainty",
            Self::DegenerateOrNearPlaneCollapse => "degenerate_or_near_plane_collapse",
            Self::ResolutionOutOfBounds => "resolution_out_of_bounds",
        }
    }

    fn tag(self) -> u8 {
        match self {
            Self::CameraUncalibrated => 1,
            Self::IntrinsicsInvalidatedOrDrifted => 2,
            Self::IntrinsicsExpired => 3,
            Self::ExtrinsicsInvalidatedOrDrifted => 4,
            Self::ExcessiveCalibrationUncertainty => 5,
            Self::DegenerateOrNearPlaneCollapse => 6,
            Self::ResolutionOutOfBounds => 7,
        }
    }

    fn from_tag(tag: u8) -> Result<Self, PrivacyMaskReprojectionError> {
        match tag {
            1 => Ok(Self::CameraUncalibrated),
            2 => Ok(Self::IntrinsicsInvalidatedOrDrifted),
            3 => Ok(Self::IntrinsicsExpired),
            4 => Ok(Self::ExtrinsicsInvalidatedOrDrifted),
            5 => Ok(Self::ExcessiveCalibrationUncertainty),
            6 => Ok(Self::DegenerateOrNearPlaneCollapse),
            7 => Ok(Self::ResolutionOutOfBounds),
            _ => Err(PrivacyMaskReprojectionError::StateTampered {
                detail: format!("unknown FailClosedTrigger tag {tag}"),
            }),
        }
    }
}

/// Effective coverage & overcollection accounting produced for every mask projection (`DOC-009`,
/// `fss-x4a.26.22`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MaskCoverageImpact {
    /// Frame dimensions `[width, height]`.
    pub resolution: [u32; 2],
    /// Total pixels in the frame (`width * height`).
    pub frame_pixels: u64,
    /// Exact union area of nominal rectangles before adding uncertainty margins.
    pub nominal_masked_pixels: u64,
    /// Exact union area of enforced rectangles after adding uncertainty margins (or full frame
    /// when fail-closed).
    pub enforced_masked_pixels: u64,
    /// Exact pixel cost of conservative margins (`enforced_masked_pixels - nominal_masked_pixels`).
    pub margin_overcollection_pixels: u64,
    /// Masked share of frame in parts-per-million (`0..=1_000_000`).
    pub enforced_masked_fraction_ppm: u32,
    /// Observable (unmasked) share of frame in parts-per-million (`1_000_000 - masked`).
    pub effective_observable_fraction_ppm: u32,
    /// True if `enforced_masked_fraction_ppm > max_acceptable_masked_area_ppm` (advisory only;
    /// NEVER shrinks a safety mask!).
    pub overcollection_warning: bool,
    /// Monitored image-space zone masking impact (`(zone_id, ZoneMasking)`).
    pub monitored_zone_impacts: Vec<(String, ZoneMasking)>,
}

/// Calibration dependency binding captured when a reprojected mask is computed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundCalibrationDependencies {
    /// Target camera active intrinsics certificate digest (absent if uncalibrated fail-closed).
    pub intrinsics_digest: Option<ContentDigest>,
    /// Target camera intrinsics generation string.
    pub intrinsics_generation: Option<CalibrationGeneration>,
    /// Ordered cross-camera extrinsics dependencies `(CameraPairKey, cert_digest, cal_gen)`.
    pub extrinsics_bindings: Vec<(CameraPairKey, ContentDigest, CalibrationGeneration)>,
}

impl BoundCalibrationDependencies {
    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        encode_opt_digest(enc, self.intrinsics_digest);
        match &self.intrinsics_generation {
            Some(g) => {
                enc.bool(true);
                enc.text(g.as_str());
            }
            None => enc.bool(false),
        }
        enc.u64(self.extrinsics_bindings.len() as u64);
        for (pair, digest, cal_gen) in &self.extrinsics_bindings {
            enc.text(pair.source_camera.as_str());
            enc.text(pair.target_camera.as_str());
            enc.digest(*digest);
            enc.text(cal_gen.as_str());
        }
    }

    fn decode_canonical(
        dec: &mut CanonicalDecoder<'_>,
    ) -> Result<Self, PrivacyMaskReprojectionError> {
        let intrinsics_digest = decode_opt_digest(dec)?;
        let has_intr_gen = dec
            .bool()
            .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
                detail: "truncated intrinsics_generation flag in snapshot".to_string(),
            })?;
        let intrinsics_generation = if has_intr_gen {
            let text = dec
                .text()
                .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
                    detail: "truncated intrinsics_generation text in snapshot".to_string(),
                })?
                .to_string();
            Some(CalibrationGeneration::parse(text).map_err(|_| {
                PrivacyMaskReprojectionError::StateTampered {
                    detail: "invalid intrinsics_generation in snapshot".to_string(),
                }
            })?)
        } else {
            None
        };
        let len_u64 = dec
            .u64()
            .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
                detail: "truncated extrinsics_bindings count in snapshot".to_string(),
            })?;
        let len =
            usize::try_from(len_u64).map_err(|_| PrivacyMaskReprojectionError::StateTampered {
                detail: "extrinsics_bindings length overflow".to_string(),
            })?;
        if len > MAX_EXCLUSION_ZONES {
            return Err(PrivacyMaskReprojectionError::StateTampered {
                detail: "extrinsics_bindings exceeds MAX_EXCLUSION_ZONES".to_string(),
            });
        }
        let mut extrinsics_bindings = Vec::with_capacity(len);
        for _ in 0..len {
            let src_text = dec
                .text()
                .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
                    detail: "truncated source_camera in snapshot".to_string(),
                })?
                .to_string();
            let src = DeviceId::parse(src_text).map_err(|_| {
                PrivacyMaskReprojectionError::StateTampered {
                    detail: "invalid source_camera in snapshot".to_string(),
                }
            })?;
            let dst_text = dec
                .text()
                .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
                    detail: "truncated target_camera in snapshot".to_string(),
                })?
                .to_string();
            let dst = DeviceId::parse(dst_text).map_err(|_| {
                PrivacyMaskReprojectionError::StateTampered {
                    detail: "invalid target_camera in snapshot".to_string(),
                }
            })?;
            let pair = CameraPairKey::new(src, dst).map_err(|e| {
                PrivacyMaskReprojectionError::StateTampered {
                    detail: format!("invalid pair in snapshot: {e}"),
                }
            })?;
            let digest = dec
                .digest()
                .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
                    detail: "truncated extrinsics digest in snapshot".to_string(),
                })?;
            let cal_gen_text = dec
                .text()
                .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
                    detail: "truncated extrinsics calibration_generation in snapshot".to_string(),
                })?
                .to_string();
            let cal_gen = CalibrationGeneration::parse(cal_gen_text).map_err(|_| {
                PrivacyMaskReprojectionError::StateTampered {
                    detail: "invalid extrinsics calibration_generation in snapshot".to_string(),
                }
            })?;
            extrinsics_bindings.push((pair, digest, cal_gen));
        }
        Ok(Self {
            intrinsics_digest,
            intrinsics_generation,
            extrinsics_bindings,
        })
    }
}

/// Complete deterministic preview of a 3D-to-2D privacy-mask reprojection (writes nothing).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReprojectionPreview {
    /// Target camera device ID.
    pub device_id: DeviceId,
    /// Target sensor ID.
    pub sensor_id: SensorId,
    /// Proposed immutable mask generation identifier.
    pub mask_generation: String,
    /// Exact calibration certificates bound into this projection.
    pub dependencies: BoundCalibrationDependencies,
    /// Per-zone reprojection outcomes.
    pub zone_outcomes: Vec<ZoneReprojectionOutcome>,
    /// True if calibration failure, excessive uncertainty, or near-plane collapse forced
    /// fail-closed full-frame redaction.
    pub fail_closed_full_frame: bool,
    /// Explicit fail-closed trigger if `fail_closed_full_frame` is true.
    pub fail_closed_trigger: Option<FailClosedTrigger>,
    /// Resulting canonical [`PrivacyMaskPolicy`] (`None` ONLY when calibration is valid and ALL
    /// declared zones lie strictly outside the camera frustum!).
    pub policy: Option<PrivacyMaskPolicy>,
    /// Canonical digest of `policy` (if `Some`).
    pub policy_digest: Option<ContentDigest>,
    /// Effective coverage & overcollection accounting.
    pub coverage_impact: MaskCoverageImpact,
    /// Epistemic state of this preview (`Known`, `Conflicted`, `Stale`, or `Unknown`).
    pub knowledge_state: KnowledgeState,
    /// Canonical digest over the entire preview plan.
    pub plan_digest: ContentDigest,
}

/// Type-distinct operational enforcement state for one camera's reprojected privacy mask.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MaskEnforcementState {
    /// No 3D privacy mask has been bound to this camera yet (`KnowledgeState::Unknown`).
    Unbound,
    /// Reprojection prepared in `EffectCoordinator` (`KnowledgeState::Estimated`); NOT yet enforced.
    Staged {
        /// Staged mask generation.
        mask_generation: String,
        /// Digest of staged plan.
        plan_digest: ContentDigest,
        /// Timestamp of staging.
        staged_at: TimestampNs,
    },
    /// Certified active privacy mask with conservative uncertainty margins (`KnowledgeState::Known`
    /// ONLY while all bound calibration dependencies remain valid!).
    EnforcedWithMargin {
        /// Active immutable mask generation.
        mask_generation: String,
        /// Certified [`PrivacyMaskPolicy`] enforced on decoded planes.
        policy: PrivacyMaskPolicy,
        /// Digest of `policy`.
        policy_digest: ContentDigest,
        /// Exact calibration dependencies bound to this mask.
        dependencies: BoundCalibrationDependencies,
        /// Effective coverage impact snapshot.
        coverage_impact: MaskCoverageImpact,
        /// Activation timestamp.
        activated_at: TimestampNs,
        /// Digest of superseded mask plan if installed via rollback.
        rolled_back_from: Option<ContentDigest>,
    },
    /// Calibration is valid and all declared 3D zones project strictly outside this camera's frustum.
    /// Still binds `dependencies` so any later calibration drift escalates to full-frame redaction!
    ActiveNoVisibleZones {
        /// Active immutable mask generation.
        mask_generation: String,
        /// Frame resolution.
        resolution: [u32; 2],
        /// Sensor ID (needed to build full-frame fallback policy if calibration later drifts!).
        sensor_id: SensorId,
        /// Exact calibration dependencies bound to this state.
        dependencies: BoundCalibrationDependencies,
        /// Activation timestamp.
        activated_at: TimestampNs,
    },
    /// **FAIL-CLOSED FULL-FRAME REDACTION**: calibration drifted, expired, was invalidated,
    /// collapsed, or exceeded margin limits. Masks 100% of frame `[0, 0, width, height]`!
    FailClosedFullFrameRedaction {
        /// Generation identifier active or escalated.
        mask_generation: String,
        /// Full-frame redaction [`PrivacyMaskPolicy`] covering `[0, 0, width, height]`.
        fallback_policy: PrivacyMaskPolicy,
        /// Digest of `fallback_policy`.
        fallback_policy_digest: ContentDigest,
        /// Explicit cause of fail-closed escalation.
        trigger: FailClosedTrigger,
        /// Previous dependencies that failed or drifted.
        dependencies: BoundCalibrationDependencies,
        /// Escalation timestamp.
        escalated_at: TimestampNs,
        /// Canonical receipt digest for the escalation.
        escalation_receipt_digest: ContentDigest,
    },
}

/// Lifecycle operation recorded on a [`PrivacyMaskReprojectionReceipt`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum PrivacyMaskReprojectionOp {
    /// Two-phase commit of a reprojected privacy mask (with conservative margins).
    CommitReprojection,
    /// Immediate fail-closed escalation to full-frame redaction on calibration drift/invalidation.
    EscalateFailClosedFullFrame,
    /// Two-phase safe rollback to a certified prior mask generation.
    RollbackMask,
}

impl PrivacyMaskReprojectionOp {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CommitReprojection => "commit_reprojection",
            Self::EscalateFailClosedFullFrame => "escalate_fail_closed_full_frame",
            Self::RollbackMask => "rollback_mask",
        }
    }
}

/// Canonical non-secret receipt for every consequential privacy-mask reprojection, fail-closed
/// escalation, or rollback (`FSS-092`, registered in `architecture/semantic_plane_registry.json`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrivacyMaskReprojectionReceipt {
    /// Operation performed.
    pub operation: PrivacyMaskReprojectionOp,
    /// Target camera device ID.
    pub device_id: DeviceId,
    /// Target sensor ID.
    pub sensor_id: SensorId,
    /// Canonical resource name (`privacy_mask:reprojection:<device_id>`).
    pub resource: String,
    /// Mask generation installed or escalated.
    pub mask_generation: String,
    /// Resulting `PrivacyMaskPolicy` digest (`None` only for `ActiveNoVisibleZones`).
    pub policy_digest: Option<ContentDigest>,
    /// Previous policy digest (if replacing an active mask).
    pub previous_policy_digest: Option<ContentDigest>,
    /// True if the camera is currently under fail-closed full-frame redaction.
    pub fail_closed_full_frame: bool,
    /// Explicit fail-closed trigger if escalated.
    pub fail_closed_trigger: Option<FailClosedTrigger>,
    /// Masked share of the frame in parts-per-million (`0..=1_000_000`).
    pub enforced_masked_fraction_ppm: u32,
    /// Observable share of the frame in parts-per-million (`0..=1_000_000`).
    pub effective_observable_fraction_ppm: u32,
    /// Overcollection warning flag (advisory; never shrinks masks).
    pub overcollection_warning: bool,
    /// EffectCoordinator operation ID (for two-phase operations).
    pub operation_id: Option<OperationId>,
    /// Append-only audit sequence number.
    pub audit_sequence: u64,
    /// Append-only audit entry digest.
    pub audit_digest: ContentDigest,
    /// Resulting epistemic state.
    pub knowledge_state: KnowledgeState,
    /// True if served from idempotency cache.
    pub deduplicated: bool,
    /// Guarantees zero raw secrets or raw private media bytes in this receipt.
    pub contains_secret_bytes: bool,
    /// Guarantees receipts never grant ambient authority.
    pub grants_ambient_authority: bool,
    /// Cryptographic SHA-256 commitment over all canonical fields.
    pub receipt_digest: ContentDigest,
}

impl PrivacyMaskReprojectionReceipt {
    #[allow(clippy::too_many_arguments)]
    fn build(
        operation: PrivacyMaskReprojectionOp,
        device_id: DeviceId,
        sensor_id: SensorId,
        resource: String,
        mask_generation: String,
        policy_digest: Option<ContentDigest>,
        previous_policy_digest: Option<ContentDigest>,
        fail_closed_full_frame: bool,
        fail_closed_trigger: Option<FailClosedTrigger>,
        enforced_masked_fraction_ppm: u32,
        effective_observable_fraction_ppm: u32,
        overcollection_warning: bool,
        operation_id: Option<OperationId>,
        audit_sequence: u64,
        audit_digest: ContentDigest,
        knowledge_state: KnowledgeState,
        deduplicated: bool,
    ) -> Self {
        let mut enc = CanonicalEncoder::new();
        enc.text(PMR_RECEIPT_TAG);
        enc.text(operation.as_str());
        enc.text(device_id.as_str());
        enc.text(sensor_id.as_str());
        enc.text(&resource);
        enc.text(&mask_generation);
        encode_opt_digest(&mut enc, policy_digest);
        encode_opt_digest(&mut enc, previous_policy_digest);
        enc.bool(fail_closed_full_frame);
        match fail_closed_trigger {
            Some(t) => {
                enc.bool(true);
                enc.text(t.as_str());
            }
            None => enc.bool(false),
        }
        enc.u32(enforced_masked_fraction_ppm);
        enc.u32(effective_observable_fraction_ppm);
        enc.bool(overcollection_warning);
        match &operation_id {
            Some(op) => {
                enc.bool(true);
                enc.text(op.as_str());
            }
            None => enc.bool(false),
        }
        enc.u64(audit_sequence);
        enc.digest(audit_digest);
        enc.text(knowledge_state.as_str());
        let receipt_digest = ContentDigest::sha256(&enc.finish());
        Self {
            operation,
            device_id,
            sensor_id,
            resource,
            mask_generation,
            policy_digest,
            previous_policy_digest,
            fail_closed_full_frame,
            fail_closed_trigger,
            enforced_masked_fraction_ppm,
            effective_observable_fraction_ppm,
            overcollection_warning,
            operation_id,
            audit_sequence,
            audit_digest,
            knowledge_state,
            deduplicated,
            contains_secret_bytes: false,
            grants_ambient_authority: false,
            receipt_digest,
        }
    }
}

/// Outcome of checking an active camera privacy mask against live `CalibrationAuthority`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DriftCheckOutcome {
    /// All bound intrinsics & extrinsics certificates remain active, valid, and compatible.
    Valid {
        /// Active mask generation.
        mask_generation: String,
        /// Active policy digest (`None` for `ActiveNoVisibleZones`).
        policy_digest: Option<ContentDigest>,
        /// Epistemic state (`KnowledgeState::Known`).
        knowledge_state: KnowledgeState,
    },
    /// Calibration drifted, expired, or was invalidated — camera escalated fail-closed to
    /// 100% full-frame redaction!
    EscalatedFailClosed(Box<PrivacyMaskReprojectionReceipt>),
}

/// Read-only live mask status projection (`RuntimeGrant::ObserveStatus`).
///
/// Even BEFORE `enforce_calibration_drift_fail_closed` mutates authority state, if the live
/// [`CalibrationAuthority`] reports drift/invalidation/expiry, this view immediately projects
/// `fail_closed_full_frame: true` and a full-frame `effective_policy` with
/// `KnowledgeState::Conflicted` so NO reader can ever read unmasked pixels!
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CameraMaskStatusView {
    /// Canonical resource name.
    pub resource: String,
    /// Epistemic state (`Known`, `Estimated`, `Conflicted`, `Stale`, or `Unknown`).
    pub knowledge_state: KnowledgeState,
    /// Provenance class (`ProvenanceClass::Policy`).
    pub provenance: ProvenanceClass,
    /// Active or staged mask generation.
    pub mask_generation: Option<String>,
    /// Effective [`PrivacyMaskPolicy`] to apply to decoded pixels (automatically full-frame when
    /// fail-closed or live-drifted!).
    pub effective_policy: Option<PrivacyMaskPolicy>,
    /// True if full-frame fail-closed redaction is active or immediately required by live drift.
    pub fail_closed_full_frame: bool,
    /// Explicit fail-closed trigger if applicable.
    pub fail_closed_trigger: Option<FailClosedTrigger>,
    /// Masked share of frame in parts-per-million.
    pub enforced_masked_fraction_ppm: u32,
    /// Observable share of frame in parts-per-million.
    pub effective_observable_fraction_ppm: u32,
    /// Whether a safe calibration-compatible historical rollback target exists.
    pub rollback_available: bool,
    /// Suggested recovery guidance.
    pub recovery_class: RecoveryClass,
}

/// Phase-1 prepared mask reprojection token bound to [`EffectCoordinator`].
#[derive(Clone, Debug)]
pub struct PreparedMaskReprojection {
    /// Underlying prepared effect token.
    pub effect: PreparedEffect,
    /// Precondition digest captured at prepare time.
    pub precondition_digest: ContentDigest,
    /// Reprojection preview plan to commit.
    pub preview: Box<ReprojectionPreview>,
    /// True if committing this plan narrows/relaxes an active fail-closed or wider mask.
    pub relaxes_existing_mask: bool,
    /// True if committing this plan escalates to full-frame redaction or strictly widens an
    /// existing active mask (safety-increasing transitions remain allowed under `Critical` pressure).
    pub safety_widening_or_escalation: bool,
}

/// Phase-1 prepared safe rollback token bound to [`EffectCoordinator`].
#[derive(Clone, Debug)]
pub struct PreparedMaskRollback {
    /// Underlying prepared effect token.
    pub effect: PreparedEffect,
    /// Precondition digest captured at prepare time.
    pub precondition_digest: ContentDigest,
    /// Target camera device ID.
    pub device_id: DeviceId,
    /// Superseded policy digest (if any).
    pub from_policy_digest: Option<ContentDigest>,
    /// Target historical mask generation.
    pub target_mask_generation: String,
    /// Target historical policy digest.
    pub target_policy_digest: ContentDigest,
}

/// One retained historical enforced mask generation for safe rollback.
#[derive(Clone, Debug, Eq, PartialEq)]
struct HistoricalMaskRecord {
    mask_generation: String,
    policy: PrivacyMaskPolicy,
    policy_digest: ContentDigest,
    dependencies: BoundCalibrationDependencies,
    coverage_impact: MaskCoverageImpact,
    activated_at: TimestampNs,
}

#[derive(Clone, Debug)]
struct CameraMaskRecord {
    state: MaskEnforcementState,
    history: VecDeque<HistoricalMaskRecord>,
    last_updated_at: TimestampNs,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RetainedPmrReceipt {
    fingerprint: ContentDigest,
    receipt: PrivacyMaskReprojectionReceipt,
}

/// Serialized camera mask entry inside [`PrivacyMaskReprojectionSnapshot`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CameraMaskSnapshotEntry {
    /// Camera device ID.
    pub device_id: DeviceId,
    /// State discriminant (`1=Unbound`, `2=Staged`, `3=EnforcedWithMargin`,
    /// `4=ActiveNoVisibleZones`, `5=FailClosedFullFrameRedaction`).
    pub state_tag: u8,
    /// Mask generation string (present for tags 2..=5).
    pub mask_generation: Option<String>,
    /// Canonical `PrivacyMaskPolicy` wire bytes (present for tags 3 and 5).
    pub policy_bytes: Option<Vec<u8>>,
    /// Policy digest (present for tags 3 and 5).
    pub policy_digest: Option<ContentDigest>,
    /// Plan or escalation receipt digest (present for tags 2 and 5).
    pub aux_digest: Option<ContentDigest>,
    /// Sensor ID (present for tag 4).
    pub sensor_id: Option<SensorId>,
    /// Frame resolution (present for tag 4).
    pub resolution: Option<[u32; 2]>,
    /// Fail-closed trigger (present for tag 5).
    pub fail_closed_trigger: Option<FailClosedTrigger>,
    /// Bound calibration dependencies (present for tags 3, 4, 5).
    pub dependencies: Option<BoundCalibrationDependencies>,
    /// Enforced masked pixels (present for tag 3).
    pub enforced_masked_pixels: u64,
    /// Nominal masked pixels (present for tag 3).
    pub nominal_masked_pixels: u64,
    /// Overcollection warning flag (present for tag 3).
    pub overcollection_warning: bool,
    /// Last update timestamp.
    pub updated_at: TimestampNs,
}

/// Durable, tamper-evident canonical snapshot of [`PrivacyMaskReprojectionAuthority`] (`FSSPMR01`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrivacyMaskReprojectionSnapshot {
    /// Owning site identifier.
    pub site_id: String,
    /// Per-camera enforcement entries (sorted by `DeviceId`).
    pub cameras: Vec<CameraMaskSnapshotEntry>,
    /// Seen mask generations (prevents replay of retired/duplicate generations).
    pub seen_mask_generations: BTreeSet<String>,
    /// Capture timestamp.
    pub captured_at: TimestampNs,
    /// SHA-256 commitment over all canonical fields (verified BEFORE semantic validation!).
    pub snapshot_digest: ContentDigest,
}

impl PrivacyMaskReprojectionSnapshot {
    /// Encodes this snapshot to canonical `FSSPMR01` wire bytes.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, PrivacyMaskReprojectionError> {
        let mut enc = CanonicalEncoder::new();
        enc.bytes(PMR_SNAP_MAGIC);
        enc.u64(u64::from(PMR_SNAP_VERSION));
        enc.text(&self.site_id);
        enc.u64(self.cameras.len() as u64);
        for c in &self.cameras {
            encode_camera_mask_snapshot_entry(&mut enc, c);
        }
        enc.u64(self.seen_mask_generations.len() as u64);
        for g in &self.seen_mask_generations {
            enc.text(g);
        }
        enc.i128(self.captured_at.0);
        enc.digest(self.snapshot_digest);
        let bytes = enc.finish();
        if bytes.len() > MAX_PMR_SNAPSHOT_BYTES {
            return Err(PrivacyMaskReprojectionError::CapacityExceeded {
                table: "snapshot_bytes",
                limit: MAX_PMR_SNAPSHOT_BYTES,
            });
        }
        Ok(bytes)
    }

    /// Decodes and cryptographically verifies canonical `FSSPMR01` snapshot bytes.
    ///
    /// Commitment digest verification executes BEFORE semantic validation so any 1-byte tamper
    /// deterministically returns `ERR-PMR-STATE-TAMPERED-001`.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, PrivacyMaskReprojectionError> {
        if bytes.len() > MAX_PMR_SNAPSHOT_BYTES {
            return Err(PrivacyMaskReprojectionError::StateTampered {
                detail: "snapshot exceeds MAX_PMR_SNAPSHOT_BYTES".to_string(),
            });
        }
        let mut dec = CanonicalDecoder::new(bytes);
        let magic = dec
            .bytes()
            .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
                detail: "truncated snapshot magic".to_string(),
            })?;
        if magic != PMR_SNAP_MAGIC {
            return Err(PrivacyMaskReprojectionError::StateTampered {
                detail: "invalid privacy mask reprojection snapshot magic".to_string(),
            });
        }
        let ver = dec
            .u64()
            .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
                detail: "truncated snapshot version".to_string(),
            })?;
        if ver != u64::from(PMR_SNAP_VERSION) {
            return Err(PrivacyMaskReprojectionError::StateTampered {
                detail: format!("unsupported snapshot version {ver}"),
            });
        }
        let site_id = dec
            .text()
            .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
                detail: "truncated site_id".to_string(),
            })?
            .to_string();
        let cam_len = usize::try_from(dec.u64().map_err(|_| {
            PrivacyMaskReprojectionError::StateTampered {
                detail: "truncated camera count".to_string(),
            }
        })?)
        .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
            detail: "camera count overflow".to_string(),
        })?;
        if cam_len > MAX_TRACKED_MASK_CAMERAS {
            return Err(PrivacyMaskReprojectionError::StateTampered {
                detail: "camera count exceeds MAX_TRACKED_MASK_CAMERAS".to_string(),
            });
        }
        let mut cameras = Vec::with_capacity(cam_len);
        for _ in 0..cam_len {
            cameras.push(decode_camera_mask_snapshot_entry(&mut dec)?);
        }
        let seen_len = usize::try_from(dec.u64().map_err(|_| {
            PrivacyMaskReprojectionError::StateTampered {
                detail: "truncated seen_mask_generations count".to_string(),
            }
        })?)
        .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
            detail: "seen_mask_generations overflow".to_string(),
        })?;
        if seen_len > MAX_TRACKED_MASK_CAMERAS * MAX_MASK_HISTORY_PER_CAMERA {
            return Err(PrivacyMaskReprojectionError::StateTampered {
                detail: "seen_mask_generations exceeds bound".to_string(),
            });
        }
        let mut seen_mask_generations = BTreeSet::new();
        for _ in 0..seen_len {
            let g = dec
                .text()
                .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
                    detail: "truncated seen mask generation".to_string(),
                })?
                .to_string();
            if !seen_mask_generations.insert(g) {
                return Err(PrivacyMaskReprojectionError::StateTampered {
                    detail: "duplicate seen mask generation in snapshot".to_string(),
                });
            }
        }
        let captured_at =
            TimestampNs(
                dec.i128()
                    .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
                        detail: "truncated captured_at".to_string(),
                    })?,
            );
        let stored_digest =
            dec.digest()
                .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
                    detail: "truncated snapshot digest".to_string(),
                })?;
        dec.ensure_finished()
            .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
                detail: "trailing bytes after snapshot".to_string(),
            })?;

        let expected =
            compute_pmr_snapshot_digest(&site_id, &cameras, &seen_mask_generations, captured_at);
        if expected != stored_digest {
            return Err(PrivacyMaskReprojectionError::StateTampered {
                detail: "privacy mask reprojection snapshot digest mismatch".to_string(),
            });
        }
        let mut seen_devices = BTreeSet::new();
        for c in &cameras {
            if !seen_devices.insert(&c.device_id) {
                return Err(PrivacyMaskReprojectionError::StateTampered {
                    detail: "duplicate camera entry in snapshot".to_string(),
                });
            }
        }
        Ok(Self {
            site_id,
            cameras,
            seen_mask_generations,
            captured_at,
            snapshot_digest: stored_digest,
        })
    }
}

/// Site-wide privacy-mask reprojection & fail-closed drift authority (`FSS-092`).
pub struct PrivacyMaskReprojectionAuthority {
    site_id: String,
    cameras: BTreeMap<DeviceId, CameraMaskRecord>,
    seen_mask_generations: BTreeSet<String>,
    audit: AppendOnlyAuditLog,
    gate: PrivacyRedactionGate,
    idempotency: BTreeMap<String, RetainedPmrReceipt>,
    idempotency_order: VecDeque<String>,
}

impl PrivacyMaskReprojectionAuthority {
    /// Opens a fresh privacy-mask reprojection authority with a bounded append-only audit log.
    pub fn open(
        site_id: impl Into<String>,
        audit_log_id: impl Into<String>,
        max_audit_entries: usize,
    ) -> Result<Self, PrivacyMaskReprojectionError> {
        let site_id = site_id.into();
        if site_id.trim().is_empty() || site_id.len() > 256 {
            return Err(PrivacyMaskReprojectionError::InvalidInput {
                detail: "site_id must be non-empty (<= 256 bytes)".to_string(),
            });
        }
        let audit = AppendOnlyAuditLog::open(audit_log_id, max_audit_entries)?;
        Ok(Self {
            site_id,
            cameras: BTreeMap::new(),
            seen_mask_generations: BTreeSet::new(),
            audit,
            gate: PrivacyRedactionGate::new(),
            idempotency: BTreeMap::new(),
            idempotency_order: VecDeque::new(),
        })
    }

    /// Captures a canonical tamper-evident `FSSPMR01` snapshot of all camera mask states.
    #[must_use]
    pub fn snapshot(&self, captured_at: TimestampNs) -> PrivacyMaskReprojectionSnapshot {
        let mut cameras = Vec::with_capacity(self.cameras.len());
        for (device_id, rec) in &self.cameras {
            let entry = match &rec.state {
                MaskEnforcementState::Unbound => CameraMaskSnapshotEntry {
                    device_id: device_id.clone(),
                    state_tag: 1,
                    mask_generation: None,
                    policy_bytes: None,
                    policy_digest: None,
                    aux_digest: None,
                    sensor_id: None,
                    resolution: None,
                    fail_closed_trigger: None,
                    dependencies: None,
                    enforced_masked_pixels: 0,
                    nominal_masked_pixels: 0,
                    overcollection_warning: false,
                    updated_at: rec.last_updated_at,
                },
                MaskEnforcementState::Staged {
                    mask_generation,
                    plan_digest,
                    staged_at,
                } => CameraMaskSnapshotEntry {
                    device_id: device_id.clone(),
                    state_tag: 2,
                    mask_generation: Some(mask_generation.clone()),
                    policy_bytes: None,
                    policy_digest: None,
                    aux_digest: Some(*plan_digest),
                    sensor_id: None,
                    resolution: None,
                    fail_closed_trigger: None,
                    dependencies: None,
                    enforced_masked_pixels: 0,
                    nominal_masked_pixels: 0,
                    overcollection_warning: false,
                    updated_at: *staged_at,
                },
                MaskEnforcementState::EnforcedWithMargin {
                    mask_generation,
                    policy,
                    policy_digest,
                    dependencies,
                    coverage_impact,
                    activated_at,
                    ..
                } => CameraMaskSnapshotEntry {
                    device_id: device_id.clone(),
                    state_tag: 3,
                    mask_generation: Some(mask_generation.clone()),
                    policy_bytes: Some(policy.to_bytes()),
                    policy_digest: Some(*policy_digest),
                    aux_digest: None,
                    sensor_id: None,
                    resolution: None,
                    fail_closed_trigger: None,
                    dependencies: Some(dependencies.clone()),
                    enforced_masked_pixels: coverage_impact.enforced_masked_pixels,
                    nominal_masked_pixels: coverage_impact.nominal_masked_pixels,
                    overcollection_warning: coverage_impact.overcollection_warning,
                    updated_at: *activated_at,
                },
                MaskEnforcementState::ActiveNoVisibleZones {
                    mask_generation,
                    resolution,
                    sensor_id,
                    dependencies,
                    activated_at,
                } => CameraMaskSnapshotEntry {
                    device_id: device_id.clone(),
                    state_tag: 4,
                    mask_generation: Some(mask_generation.clone()),
                    policy_bytes: None,
                    policy_digest: None,
                    aux_digest: None,
                    sensor_id: Some(sensor_id.clone()),
                    resolution: Some(*resolution),
                    fail_closed_trigger: None,
                    dependencies: Some(dependencies.clone()),
                    enforced_masked_pixels: 0,
                    nominal_masked_pixels: 0,
                    overcollection_warning: false,
                    updated_at: *activated_at,
                },
                MaskEnforcementState::FailClosedFullFrameRedaction {
                    mask_generation,
                    fallback_policy,
                    fallback_policy_digest,
                    trigger,
                    dependencies,
                    escalated_at,
                    escalation_receipt_digest,
                } => CameraMaskSnapshotEntry {
                    device_id: device_id.clone(),
                    state_tag: 5,
                    mask_generation: Some(mask_generation.clone()),
                    policy_bytes: Some(fallback_policy.to_bytes()),
                    policy_digest: Some(*fallback_policy_digest),
                    aux_digest: Some(*escalation_receipt_digest),
                    sensor_id: None,
                    resolution: None,
                    fail_closed_trigger: Some(*trigger),
                    dependencies: Some(dependencies.clone()),
                    enforced_masked_pixels: u64::from(fallback_policy.resolution()[0])
                        * u64::from(fallback_policy.resolution()[1]),
                    nominal_masked_pixels: 0,
                    overcollection_warning: true,
                    updated_at: *escalated_at,
                },
            };
            cameras.push(entry);
        }
        let snapshot_digest = compute_pmr_snapshot_digest(
            &self.site_id,
            &cameras,
            &self.seen_mask_generations,
            captured_at,
        );
        PrivacyMaskReprojectionSnapshot {
            site_id: self.site_id.clone(),
            cameras,
            seen_mask_generations: self.seen_mask_generations.clone(),
            captured_at,
            snapshot_digest,
        }
    }

    /// Reconstructs cold authority state from verified `FSSPMR01` snapshot bytes.
    ///
    /// Every fail-closed full-frame redaction state, active policy, bound calibration digest,
    /// and seen mask generation survives crash/restart with cryptographic verification!
    pub fn restore_from_snapshot_bytes(
        snapshot_bytes: &[u8],
        audit_log_id: impl Into<String>,
        max_audit_entries: usize,
    ) -> Result<Self, PrivacyMaskReprojectionError> {
        let snap = PrivacyMaskReprojectionSnapshot::from_canonical_bytes(snapshot_bytes)?;
        let mut mgr = Self::open(snap.site_id, audit_log_id, max_audit_entries)?;
        mgr.seen_mask_generations = snap.seen_mask_generations;
        for entry in snap.cameras {
            let state = match entry.state_tag {
                1 => MaskEnforcementState::Unbound,
                2 => {
                    let Some(mask_generation) = entry.mask_generation else {
                        return Err(PrivacyMaskReprojectionError::StateTampered {
                            detail: "staged snapshot missing mask_generation".to_string(),
                        });
                    };
                    let Some(plan_digest) = entry.aux_digest else {
                        return Err(PrivacyMaskReprojectionError::StateTampered {
                            detail: "staged snapshot missing plan_digest".to_string(),
                        });
                    };
                    MaskEnforcementState::Staged {
                        mask_generation,
                        plan_digest,
                        staged_at: entry.updated_at,
                    }
                }
                3 => {
                    let Some(mask_generation) = entry.mask_generation else {
                        return Err(PrivacyMaskReprojectionError::StateTampered {
                            detail: "enforced snapshot missing mask_generation".to_string(),
                        });
                    };
                    validate_mask_generation(&mask_generation).map_err(|_| {
                        PrivacyMaskReprojectionError::StateTampered {
                            detail: "enforced snapshot invalid mask_generation".to_string(),
                        }
                    })?;
                    let (Some(pbytes), Some(pdigest)) = (entry.policy_bytes, entry.policy_digest)
                    else {
                        return Err(PrivacyMaskReprojectionError::StateTampered {
                            detail: "enforced snapshot missing policy bytes/digest".to_string(),
                        });
                    };
                    let policy = PrivacyMaskPolicy::from_bytes(&pbytes, pdigest).map_err(|_| {
                        PrivacyMaskReprojectionError::StateTampered {
                            detail: "enforced snapshot policy failed canonical verification"
                                .to_string(),
                        }
                    })?;
                    let Some(dependencies) = entry.dependencies else {
                        return Err(PrivacyMaskReprojectionError::StateTampered {
                            detail: "enforced snapshot missing dependencies".to_string(),
                        });
                    };
                    let res = policy.resolution();
                    let frame_pixels = u64::from(res[0]) * u64::from(res[1]);
                    let policy_rects: Vec<[u32; 4]> = policy
                        .regions()
                        .iter()
                        .map(|r| [r.x(), r.y(), r.width(), r.height()])
                        .collect();
                    let actual_enforced = union_rect_area(&policy_rects);
                    if actual_enforced != entry.enforced_masked_pixels
                        || entry.nominal_masked_pixels > actual_enforced
                    {
                        return Err(PrivacyMaskReprojectionError::StateTampered {
                            detail:
                                "enforced snapshot masked pixel accounting disagrees with policy"
                                    .to_string(),
                        });
                    }
                    let enforced_ppm = compute_ppm(actual_enforced, frame_pixels);
                    MaskEnforcementState::EnforcedWithMargin {
                        mask_generation,
                        policy,
                        policy_digest: pdigest,
                        dependencies,
                        coverage_impact: MaskCoverageImpact {
                            resolution: res,
                            frame_pixels,
                            nominal_masked_pixels: entry.nominal_masked_pixels,
                            enforced_masked_pixels: actual_enforced,
                            margin_overcollection_pixels: actual_enforced
                                .saturating_sub(entry.nominal_masked_pixels),
                            enforced_masked_fraction_ppm: enforced_ppm,
                            effective_observable_fraction_ppm: 1_000_000 - enforced_ppm,
                            overcollection_warning: entry.overcollection_warning,
                            monitored_zone_impacts: Vec::new(),
                        },
                        activated_at: entry.updated_at,
                        rolled_back_from: None,
                    }
                }
                4 => {
                    let Some(mask_generation) = entry.mask_generation else {
                        return Err(PrivacyMaskReprojectionError::StateTampered {
                            detail: "no-visible-zones snapshot missing mask_generation".to_string(),
                        });
                    };
                    validate_mask_generation(&mask_generation).map_err(|_| {
                        PrivacyMaskReprojectionError::StateTampered {
                            detail: "no-visible-zones snapshot invalid mask_generation".to_string(),
                        }
                    })?;
                    let Some(sensor_id) = entry.sensor_id else {
                        return Err(PrivacyMaskReprojectionError::StateTampered {
                            detail: "no-visible-zones snapshot missing sensor_id".to_string(),
                        });
                    };
                    let Some(resolution) = entry.resolution else {
                        return Err(PrivacyMaskReprojectionError::StateTampered {
                            detail: "no-visible-zones snapshot missing resolution".to_string(),
                        });
                    };
                    if resolution[0] == 0
                        || resolution[1] == 0
                        || resolution[0] > MAX_MASK_DIMENSION
                        || resolution[1] > MAX_MASK_DIMENSION
                    {
                        return Err(PrivacyMaskReprojectionError::StateTampered {
                            detail: "no-visible-zones snapshot resolution out of bounds"
                                .to_string(),
                        });
                    }
                    let Some(dependencies) = entry.dependencies else {
                        return Err(PrivacyMaskReprojectionError::StateTampered {
                            detail: "no-visible-zones snapshot missing dependencies".to_string(),
                        });
                    };
                    MaskEnforcementState::ActiveNoVisibleZones {
                        mask_generation,
                        resolution,
                        sensor_id,
                        dependencies,
                        activated_at: entry.updated_at,
                    }
                }
                5 => {
                    let Some(mask_generation) = entry.mask_generation else {
                        return Err(PrivacyMaskReprojectionError::StateTampered {
                            detail: "fail-closed snapshot missing mask_generation".to_string(),
                        });
                    };
                    validate_mask_generation(&mask_generation).map_err(|_| {
                        PrivacyMaskReprojectionError::StateTampered {
                            detail: "fail-closed snapshot invalid mask_generation".to_string(),
                        }
                    })?;
                    let (Some(pbytes), Some(pdigest)) = (entry.policy_bytes, entry.policy_digest)
                    else {
                        return Err(PrivacyMaskReprojectionError::StateTampered {
                            detail: "fail-closed snapshot missing fallback policy".to_string(),
                        });
                    };
                    let fallback_policy =
                        PrivacyMaskPolicy::from_bytes(&pbytes, pdigest).map_err(|_| {
                            PrivacyMaskReprojectionError::StateTampered {
                                detail: "fail-closed snapshot fallback policy corrupted"
                                    .to_string(),
                            }
                        })?;
                    let fb_res = fallback_policy.resolution();
                    let fb_frame = u64::from(fb_res[0]) * u64::from(fb_res[1]);
                    let fb_rects: Vec<[u32; 4]> = fallback_policy
                        .regions()
                        .iter()
                        .map(|r| [r.x(), r.y(), r.width(), r.height()])
                        .collect();
                    if union_rect_area(&fb_rects) != fb_frame {
                        return Err(PrivacyMaskReprojectionError::StateTampered {
                            detail:
                                "fail-closed snapshot fallback policy does not mask 100% of frame"
                                    .to_string(),
                        });
                    }
                    let Some(trigger) = entry.fail_closed_trigger else {
                        return Err(PrivacyMaskReprojectionError::StateTampered {
                            detail: "fail-closed snapshot missing trigger".to_string(),
                        });
                    };
                    let Some(dependencies) = entry.dependencies else {
                        return Err(PrivacyMaskReprojectionError::StateTampered {
                            detail: "fail-closed snapshot missing dependencies".to_string(),
                        });
                    };
                    let Some(escalation_receipt_digest) = entry.aux_digest else {
                        return Err(PrivacyMaskReprojectionError::StateTampered {
                            detail: "fail-closed snapshot missing escalation_receipt_digest"
                                .to_string(),
                        });
                    };
                    MaskEnforcementState::FailClosedFullFrameRedaction {
                        mask_generation,
                        fallback_policy,
                        fallback_policy_digest: pdigest,
                        trigger,
                        dependencies,
                        escalated_at: entry.updated_at,
                        escalation_receipt_digest,
                    }
                }
                other => {
                    return Err(PrivacyMaskReprojectionError::StateTampered {
                        detail: format!("unknown camera mask snapshot state tag {other}"),
                    });
                }
            };
            mgr.cameras.insert(
                entry.device_id,
                CameraMaskRecord {
                    state,
                    history: VecDeque::new(),
                    last_updated_at: entry.updated_at,
                },
            );
        }
        Ok(mgr)
    }

    /// Borrows the append-only audit log.
    #[must_use]
    pub const fn audit_log(&self) -> &AppendOnlyAuditLog {
        &self.audit
    }

    /// Borrows the privacy redaction gate mutably (e.g. to register canary secrets).
    pub fn redaction_gate_mut(&mut self) -> &mut PrivacyRedactionGate {
        &mut self.gate
    }

    /// Injects or clears an audit sink fault for fail-closed testing.
    pub fn set_audit_sink_fault(&mut self, fault: Option<AuditSinkFault>) {
        self.audit.set_sink_fault(fault);
    }

    /// Verifies the full cryptographic audit chain.
    pub fn verify_audit_chain(&self) -> Result<AuditChainReceipt, PrivacyMaskReprojectionError> {
        Ok(self.audit.verify_chain()?)
    }

    /// Computes the live precondition digest for a camera's privacy-mask state.
    #[must_use]
    pub fn camera_precondition_digest(&self, device_id: &DeviceId) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(PMR_PRECOND_TAG);
        enc.text(&self.site_id);
        enc.text(device_id.as_str());
        match self.cameras.get(device_id).map(|r| &r.state) {
            None | Some(MaskEnforcementState::Unbound | MaskEnforcementState::Staged { .. }) => {
                enc.tag(1);
            }
            Some(MaskEnforcementState::EnforcedWithMargin {
                mask_generation,
                policy_digest,
                ..
            }) => {
                enc.tag(3);
                enc.text(mask_generation);
                enc.digest(*policy_digest);
            }
            Some(MaskEnforcementState::ActiveNoVisibleZones {
                mask_generation,
                dependencies,
                ..
            }) => {
                enc.tag(4);
                enc.text(mask_generation);
                dependencies.encode_canonical(&mut enc);
            }
            Some(MaskEnforcementState::FailClosedFullFrameRedaction {
                mask_generation,
                fallback_policy_digest,
                trigger,
                escalation_receipt_digest,
                ..
            }) => {
                enc.tag(5);
                enc.text(mask_generation);
                enc.digest(*fallback_policy_digest);
                enc.tag(trigger.tag());
                enc.digest(*escalation_receipt_digest);
            }
        }
        ContentDigest::sha256(&enc.finish())
    }

    /// Read-only deterministic preview of reprojecting `request` against live `cal_authority` at
    /// `now` (writes nothing; allowed with `RuntimeGrant::ObserveStatus` or `Calibrate`).
    ///
    /// If the camera's calibration is missing, expired, invalidated, drifted, or produces an
    /// uncertainty margin exceeding `max_acceptable_margin_px`, this deterministically emits a
    /// **fail-closed full-frame redaction preview** (`fail_closed_full_frame == true`,
    /// `KnowledgeState::Conflicted`/`Unknown`/`Stale`) — NEVER an unmasked preview!
    pub fn preview_reprojection(
        &self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        cal_authority: &CalibrationAuthority,
        request: &ReprojectionRequest,
        now: TimestampNs,
    ) -> Result<ReprojectionPreview, PrivacyMaskReprojectionError> {
        let _ = authority.is_cancel_requested(tree)?;
        if authority.require_grant(RuntimeGrant::Calibrate).is_err() {
            authority.require_grant(RuntimeGrant::ObserveStatus)?;
        }
        request.validate()?;
        compute_reprojection_preview(cal_authority, request, now)
    }

    /// Phase 1: Prepares a two-phase [`EffectCoordinator`] (`FSS-027`) privacy-mask reprojection.
    ///
    /// Under `ResourcePressure::Critical`:
    /// - Escalating to `fail_closed_full_frame` or widening an existing mask is **ALWAYS ALLOWED**.
    /// - Relaxing a fail-closed mask or narrowing masked pixel area is **SHED**
    ///   (`ERR-PMR-PRESSURE-SHED-001`).
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_reprojection(
        &mut self,
        authority: &AuthorityCx,
        tree: &mut RegionTree,
        leases: &mut LeaseRegistry,
        coordinator: &mut EffectCoordinator,
        cal_authority: &CalibrationAuthority,
        request: &ReprojectionRequest,
        operation_id: &OperationId,
        idempotency_key: IdempotencyKey,
        fence: u64,
        pressure: ResourcePressure,
        now: TimestampNs,
    ) -> Result<PreparedMaskReprojection, PrivacyMaskReprojectionError> {
        if authority.is_cancel_requested(tree)? {
            return Err(PrivacyMaskReprojectionError::Cancelled {
                reason: "cannot prepare mask reprojection during region cancellation".to_string(),
            });
        }
        authority.require_grant(RuntimeGrant::Calibrate)?;
        request.validate()?;

        if !self.cameras.contains_key(&request.device_id)
            && self.cameras.len() >= MAX_TRACKED_MASK_CAMERAS
        {
            return Err(PrivacyMaskReprojectionError::CapacityExceeded {
                table: "mask_cameras",
                limit: MAX_TRACKED_MASK_CAMERAS,
            });
        }
        if self
            .seen_mask_generations
            .contains(&request.mask_generation)
        {
            return Err(PrivacyMaskReprojectionError::StaleGeneration {
                expected: "strictly_new_unseen_mask_generation".to_string(),
                observed: request.mask_generation.clone(),
            });
        }
        if self.seen_mask_generations.len()
            >= MAX_TRACKED_MASK_CAMERAS * MAX_MASK_HISTORY_PER_CAMERA
        {
            return Err(PrivacyMaskReprojectionError::CapacityExceeded {
                table: "seen_mask_generations",
                limit: MAX_TRACKED_MASK_CAMERAS * MAX_MASK_HISTORY_PER_CAMERA,
            });
        }

        let preview = compute_reprojection_preview(cal_authority, request, now)?;
        let relaxes = self.would_relax_existing_mask(&request.device_id, &preview);
        let safety_widening_or_escalation =
            self.is_safety_widening_or_escalation(&request.device_id, &preview);
        if pressure == ResourcePressure::Critical && !safety_widening_or_escalation {
            return Err(PrivacyMaskReprojectionError::PressureShed {
                pressure,
                operation: PrivacyMaskReprojectionOp::CommitReprojection.as_str(),
            });
        }

        let resource = mask_reprojection_resource(&request.device_id);
        let precondition_digest = self.camera_precondition_digest(&request.device_id);
        let request_digest = compute_pmr_request_digest(
            PrivacyMaskReprojectionOp::CommitReprojection,
            &resource,
            preview.plan_digest,
            &preview.mask_generation,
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
                terminal_predicate: "privacy_mask.reprojection.committed_or_cancelled",
            },
            now,
        )?;

        let staged_state = MaskEnforcementState::Staged {
            mask_generation: preview.mask_generation.clone(),
            plan_digest: preview.plan_digest,
            staged_at: now,
        };
        match self.cameras.get_mut(&request.device_id) {
            None => {
                self.cameras.insert(
                    request.device_id.clone(),
                    CameraMaskRecord {
                        state: staged_state,
                        history: VecDeque::new(),
                        last_updated_at: now,
                    },
                );
            }
            Some(rec) if matches!(rec.state, MaskEnforcementState::Unbound) => {
                rec.state = staged_state;
                rec.last_updated_at = now;
            }
            Some(_) => {}
        }

        Ok(PreparedMaskReprojection {
            effect: prepared,
            precondition_digest,
            preview: Box::new(preview),
            relaxes_existing_mask: relaxes,
            safety_widening_or_escalation,
        })
    }

    /// Phase 2: Revalidates calibration dependencies, precondition digest, lease fence, and audit
    /// readiness, commits through [`EffectCoordinator`] (`Prepared -> Committed -> AdapterAccepted
    /// -> Observed -> Verified`), and atomically activates the reprojected privacy mask!
    ///
    /// If calibration drifted between `prepare` and `commit` on a non-fail-closed plan, this
    /// REFUSES the commit with `ERR-PMR-CALIBRATION-INVALID-001` so a stale mask can NEVER be
    /// activated!
    #[allow(clippy::too_many_arguments)]
    pub fn commit_reprojection(
        &mut self,
        authority: &AuthorityCx,
        tree: &mut RegionTree,
        leases: &mut LeaseRegistry,
        coordinator: &mut EffectCoordinator,
        cal_authority: &CalibrationAuthority,
        prepared: PreparedMaskReprojection,
        prepared_digest: ContentDigest,
        correlation: CorrelationContext,
        pressure: ResourcePressure,
        now: TimestampNs,
    ) -> Result<PrivacyMaskReprojectionReceipt, PrivacyMaskReprojectionError> {
        if authority.is_cancel_requested(tree)? {
            return Err(PrivacyMaskReprojectionError::Cancelled {
                reason: "cannot commit mask reprojection during region cancellation".to_string(),
            });
        }
        authority.require_grant(RuntimeGrant::Calibrate)?;
        if now.0.checked_add(3).is_none() {
            return Err(PrivacyMaskReprojectionError::InvalidInput {
                detail: "commit timestamp too close to i128::MAX for strictly monotone lifecycle"
                    .to_string(),
            });
        }
        if pressure == ResourcePressure::Critical && !prepared.safety_widening_or_escalation {
            return Err(PrivacyMaskReprojectionError::PressureShed {
                pressure,
                operation: PrivacyMaskReprojectionOp::CommitReprojection.as_str(),
            });
        }
        if self
            .seen_mask_generations
            .contains(&prepared.preview.mask_generation)
        {
            return Err(PrivacyMaskReprojectionError::StaleGeneration {
                expected: "strictly_new_unseen_mask_generation".to_string(),
                observed: prepared.preview.mask_generation.clone(),
            });
        }
        if self.seen_mask_generations.len()
            >= MAX_TRACKED_MASK_CAMERAS * MAX_MASK_HISTORY_PER_CAMERA
        {
            return Err(PrivacyMaskReprojectionError::CapacityExceeded {
                table: "seen_mask_generations",
                limit: MAX_TRACKED_MASK_CAMERAS * MAX_MASK_HISTORY_PER_CAMERA,
            });
        }
        // Pre-validate fallback policy BEFORE committing inside EffectCoordinator so no fallible
        // construction can occur after commit!
        let prebuilt_fail_closed_policy = if prepared.preview.fail_closed_full_frame {
            Some(match &prepared.preview.policy {
                Some(p) => p.clone(),
                None => build_full_frame_policy(
                    prepared.preview.sensor_id.clone(),
                    prepared.preview.coverage_impact.resolution,
                )?,
            })
        } else {
            None
        };
        // Re-verify live calibration dependencies for any non-fail-closed plan right before commit!
        if !prepared.preview.fail_closed_full_frame
            && let Err(trigger) = verify_camera_dependencies_live(
                cal_authority,
                &prepared.preview.device_id,
                &prepared.preview.dependencies,
                now,
            )
        {
            return Err(PrivacyMaskReprojectionError::CalibrationInvalid {
                detail: format!(
                    "calibration drifted between prepare and commit ({}); refusing to activate stale mask",
                    trigger.as_str()
                ),
            });
        }
        self.audit
            .preflight_consequential(authority, tree, &correlation, now)?;

        let current_precondition = self.camera_precondition_digest(&prepared.preview.device_id);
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
            .map_err(|e| PrivacyMaskReprojectionError::EffectCoordinator {
                detail: e.error().to_string(),
            })?;

        let preview = *prepared.preview;
        let resource = mask_reprojection_resource(&preview.device_id);
        let prev_policy_digest = self.current_policy_digest(&preview.device_id);
        let prev_gen_str = self.current_mask_generation(&preview.device_id);
        let artifact_digest = preview.policy_digest.unwrap_or(preview.plan_digest);

        let (audit_seq, audit_digest) = match self.commit_audit(
            authority,
            tree,
            correlation,
            AuditActionKind::GenerationActivation {
                kind: GenerationKind::Policy,
                previous_generation: prev_gen_str,
                activated_generation: preview.mask_generation.clone(),
                artifact_digest,
            },
            now,
            format!(
                "committed_privacy_mask_reprojection {} gen={} fail_closed={} masked_ppm={}",
                preview.device_id.as_str(),
                preview.mask_generation,
                preview.fail_closed_full_frame,
                preview.coverage_impact.enforced_masked_fraction_ppm
            ),
        ) {
            Ok(a) => a,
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

        let receipt = PrivacyMaskReprojectionReceipt::build(
            if preview.fail_closed_full_frame {
                PrivacyMaskReprojectionOp::EscalateFailClosedFullFrame
            } else {
                PrivacyMaskReprojectionOp::CommitReprojection
            },
            preview.device_id.clone(),
            preview.sensor_id.clone(),
            resource,
            preview.mask_generation.clone(),
            preview.policy_digest,
            prev_policy_digest,
            preview.fail_closed_full_frame,
            preview.fail_closed_trigger,
            preview.coverage_impact.enforced_masked_fraction_ppm,
            preview.coverage_impact.effective_observable_fraction_ppm,
            preview.coverage_impact.overcollection_warning,
            Some(operation_id),
            audit_seq,
            audit_digest,
            preview.knowledge_state,
            false,
        );

        let rec = self
            .cameras
            .entry(preview.device_id.clone())
            .or_insert_with(|| CameraMaskRecord {
                state: MaskEnforcementState::Unbound,
                history: VecDeque::new(),
                last_updated_at: now,
            });
        // Archive previous enforced policy into bounded rollback history before switching!
        if let MaskEnforcementState::EnforcedWithMargin {
            mask_generation,
            policy,
            policy_digest,
            dependencies,
            coverage_impact,
            activated_at,
            ..
        } = &rec.state
        {
            push_bounded_history(
                &mut rec.history,
                HistoricalMaskRecord {
                    mask_generation: mask_generation.clone(),
                    policy: policy.clone(),
                    policy_digest: *policy_digest,
                    dependencies: dependencies.clone(),
                    coverage_impact: coverage_impact.clone(),
                    activated_at: *activated_at,
                },
                MAX_MASK_HISTORY_PER_CAMERA,
            );
        }

        rec.state = if let Some(fallback_policy) = prebuilt_fail_closed_policy {
            let fallback_digest = fallback_policy.digest();
            MaskEnforcementState::FailClosedFullFrameRedaction {
                mask_generation: preview.mask_generation.clone(),
                fallback_policy,
                fallback_policy_digest: fallback_digest,
                trigger: preview
                    .fail_closed_trigger
                    .unwrap_or(FailClosedTrigger::IntrinsicsInvalidatedOrDrifted),
                dependencies: preview.dependencies,
                escalated_at: now,
                escalation_receipt_digest: receipt.receipt_digest,
            }
        } else if let Some(policy) = preview.policy {
            let policy_digest = policy.digest();
            MaskEnforcementState::EnforcedWithMargin {
                mask_generation: preview.mask_generation.clone(),
                policy,
                policy_digest,
                dependencies: preview.dependencies,
                coverage_impact: preview.coverage_impact,
                activated_at: now,
                rolled_back_from: None,
            }
        } else {
            MaskEnforcementState::ActiveNoVisibleZones {
                mask_generation: preview.mask_generation.clone(),
                resolution: preview.coverage_impact.resolution,
                sensor_id: preview.sensor_id,
                dependencies: preview.dependencies,
                activated_at: now,
            }
        };
        rec.last_updated_at = now;
        self.seen_mask_generations.insert(preview.mask_generation);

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
            .map_err(|e| PrivacyMaskReprojectionError::EffectCoordinator {
                detail: e.error().to_string(),
            })?;

        Ok(receipt)
    }

    /// Cancels a prepared mask reprojection cleanly inside [`EffectCoordinator`], resetting a
    /// matching `Staged` camera back to `Unbound`.
    pub fn cancel_prepared_reprojection(
        &mut self,
        authority: &AuthorityCx,
        tree: &mut RegionTree,
        coordinator: &mut EffectCoordinator,
        prepared: PreparedMaskReprojection,
        evidence_digest: ContentDigest,
        now: TimestampNs,
    ) -> Result<(), PrivacyMaskReprojectionError> {
        let device_id = prepared.preview.device_id.clone();
        let staged_digest = prepared.preview.plan_digest;
        coordinator
            .cancel_prepared(tree, authority, prepared.effect, evidence_digest, now)
            .map_err(|e| PrivacyMaskReprojectionError::EffectCoordinator {
                detail: e.error().to_string(),
            })?;
        if let Some(rec) = self.cameras.get_mut(&device_id)
            && matches!(
                rec.state,
                MaskEnforcementState::Staged { plan_digest, .. } if plan_digest == staged_digest
            )
        {
            rec.state = MaskEnforcementState::Unbound;
            rec.last_updated_at = now;
        }
        Ok(())
    }

    /// Online drift monitor & fail-closed escalation gate (`RISK-015`).
    ///
    /// **ALWAYS permitted even under `ResourcePressure::Critical` and during cooperative
    /// cancellation drain** (safety privacy escalation must never be shed!).
    ///
    /// Checks every bound calibration dependency of `device_id` against live `cal_authority` at
    /// `recorded_at`. If ANY intrinsics or cross-camera extrinsics dependency drifted, expired,
    /// or was invalidated, atomically escalates the camera to `FailClosedFullFrameRedaction`
    /// (`[0, 0, width, height]`) and records a fail-closed audit commitment!
    #[allow(clippy::too_many_arguments)]
    pub fn enforce_calibration_drift_fail_closed(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        cal_authority: &CalibrationAuthority,
        device_id: &DeviceId,
        fallback_sensor_id: &SensorId,
        fallback_resolution: [u32; 2],
        correlation: CorrelationContext,
        idempotency_key: Option<&IdempotencyKey>,
        recorded_at: TimestampNs,
    ) -> Result<DriftCheckOutcome, PrivacyMaskReprojectionError> {
        let _ = authority.is_cancel_requested(tree)?;
        authority.require_grant(RuntimeGrant::Calibrate)?;
        let [fw, fh] = fallback_resolution;
        if fw == 0 || fh == 0 || fw > MAX_MASK_DIMENSION || fh > MAX_MASK_DIMENSION {
            return Err(PrivacyMaskReprojectionError::InvalidInput {
                detail: format!("fallback_resolution must be 1..={MAX_MASK_DIMENSION}"),
            });
        }

        let fingerprint = compute_drift_check_fingerprint(
            authority.region().as_str(),
            device_id,
            fallback_sensor_id,
            fallback_resolution,
        );
        if let Some(existing) = self.check_idempotency(idempotency_key, fingerprint)? {
            return Ok(DriftCheckOutcome::EscalatedFailClosed(Box::new(existing)));
        }

        let (mask_gen, sensor_id, resolution, prev_policy_digest, deps, prior_fail_closed_trigger) =
            match self.cameras.get(device_id).map(|r| &r.state) {
                Some(MaskEnforcementState::EnforcedWithMargin {
                    mask_generation,
                    policy,
                    policy_digest,
                    dependencies,
                    ..
                }) => (
                    mask_generation.clone(),
                    policy.sensor_id().clone(),
                    policy.resolution(),
                    Some(*policy_digest),
                    dependencies.clone(),
                    None,
                ),
                Some(MaskEnforcementState::ActiveNoVisibleZones {
                    mask_generation,
                    resolution,
                    sensor_id,
                    dependencies,
                    ..
                }) => (
                    mask_generation.clone(),
                    sensor_id.clone(),
                    *resolution,
                    None,
                    dependencies.clone(),
                    None,
                ),
                Some(MaskEnforcementState::FailClosedFullFrameRedaction {
                    mask_generation,
                    fallback_policy,
                    fallback_policy_digest,
                    trigger,
                    dependencies,
                    ..
                }) => (
                    mask_generation.clone(),
                    fallback_policy.sensor_id().clone(),
                    fallback_policy.resolution(),
                    Some(*fallback_policy_digest),
                    dependencies.clone(),
                    Some(*trigger),
                ),
                None
                | Some(MaskEnforcementState::Unbound)
                | Some(MaskEnforcementState::Staged { .. }) => (
                    "mask:unbound:fail_closed".to_string(),
                    fallback_sensor_id.clone(),
                    fallback_resolution,
                    None,
                    BoundCalibrationDependencies {
                        intrinsics_digest: None,
                        intrinsics_generation: None,
                        extrinsics_bindings: Vec::new(),
                    },
                    None,
                ),
            };

        let trigger = if let Some(prev_trigger) = prior_fail_closed_trigger {
            // Already fail-closed: verify whether live drift introduced a new failure, or preserve
            // the original fail-closed trigger; NEVER auto-relax without explicit two-phase commit!
            match verify_camera_dependencies_live(cal_authority, device_id, &deps, recorded_at) {
                Err(t) => t,
                Ok(()) => prev_trigger,
            }
        } else {
            match verify_camera_dependencies_live(cal_authority, device_id, &deps, recorded_at) {
                Ok(()) => {
                    return Ok(DriftCheckOutcome::Valid {
                        mask_generation: mask_gen,
                        policy_digest: prev_policy_digest,
                        knowledge_state: KnowledgeState::Known,
                    });
                }
                Err(t) => t,
            }
        };

        if !self.cameras.contains_key(device_id) && self.cameras.len() >= MAX_TRACKED_MASK_CAMERAS {
            return Err(PrivacyMaskReprojectionError::CapacityExceeded {
                table: "mask_cameras",
                limit: MAX_TRACKED_MASK_CAMERAS,
            });
        }

        let fallback_policy = build_full_frame_policy(sensor_id.clone(), resolution)?;
        let fallback_digest = fallback_policy.digest();
        let resource = mask_reprojection_resource(device_id);

        self.audit
            .preflight_consequential(authority, tree, &correlation, recorded_at)?;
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
            format!(
                "escalate_fail_closed_full_frame {} trigger={} res={}x{}",
                device_id.as_str(),
                trigger.as_str(),
                resolution[0],
                resolution[1]
            ),
        )?;

        let receipt = PrivacyMaskReprojectionReceipt::build(
            PrivacyMaskReprojectionOp::EscalateFailClosedFullFrame,
            device_id.clone(),
            sensor_id,
            resource,
            mask_gen.clone(),
            Some(fallback_digest),
            prev_policy_digest,
            true,
            Some(trigger),
            1_000_000,
            0,
            true,
            None,
            audit_seq,
            audit_digest,
            KnowledgeState::Conflicted,
            false,
        );

        let rec = self
            .cameras
            .entry(device_id.clone())
            .or_insert_with(|| CameraMaskRecord {
                state: MaskEnforcementState::Unbound,
                history: VecDeque::new(),
                last_updated_at: recorded_at,
            });
        // Preserve prior enforced policy in bounded history (so if operator safely rolls back
        // calibration in FSS-091 to the matching prior cert, safe mask rollback can also recover!).
        if let MaskEnforcementState::EnforcedWithMargin {
            mask_generation,
            policy,
            policy_digest,
            dependencies,
            coverage_impact,
            activated_at,
            ..
        } = &rec.state
            && !rec
                .history
                .iter()
                .any(|h| h.mask_generation == *mask_generation)
        {
            push_bounded_history(
                &mut rec.history,
                HistoricalMaskRecord {
                    mask_generation: mask_generation.clone(),
                    policy: policy.clone(),
                    policy_digest: *policy_digest,
                    dependencies: dependencies.clone(),
                    coverage_impact: coverage_impact.clone(),
                    activated_at: *activated_at,
                },
                MAX_MASK_HISTORY_PER_CAMERA,
            );
        }
        rec.state = MaskEnforcementState::FailClosedFullFrameRedaction {
            mask_generation: mask_gen,
            fallback_policy,
            fallback_policy_digest: fallback_digest,
            trigger,
            dependencies: deps,
            escalated_at: recorded_at,
            escalation_receipt_digest: receipt.receipt_digest,
        };
        rec.last_updated_at = recorded_at;

        self.record_idempotency(idempotency_key, fingerprint, receipt.clone());
        Ok(DriftCheckOutcome::EscalatedFailClosed(Box::new(receipt)))
    }

    /// Phase 1: Prepares a safe two-phase rollback to a prior mask generation whose bound
    /// calibration certificates are STILL active, valid, and non-tombstoned in `cal_authority`!
    ///
    /// **Always permitted under `ResourcePressure::Critical`!**
    /// Refuses (`ERR-PMR-ROLLBACK-UNSAFE-001`) if the target mask's calibration dependencies were
    /// invalidated, tombstoned, or expired!
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_rollback(
        &mut self,
        authority: &AuthorityCx,
        tree: &mut RegionTree,
        leases: &mut LeaseRegistry,
        coordinator: &mut EffectCoordinator,
        cal_authority: &CalibrationAuthority,
        device_id: &DeviceId,
        target_mask_generation: Option<&str>,
        operation_id: &OperationId,
        idempotency_key: IdempotencyKey,
        fence: u64,
        now: TimestampNs,
    ) -> Result<PreparedMaskRollback, PrivacyMaskReprojectionError> {
        if authority.is_cancel_requested(tree)? {
            return Err(PrivacyMaskReprojectionError::Cancelled {
                reason: "cannot prepare mask rollback during region cancellation".to_string(),
            });
        }
        authority.require_grant(RuntimeGrant::Calibrate)?;

        let target = self.select_safe_rollback_target(
            cal_authority,
            device_id,
            target_mask_generation,
            now,
        )?;
        let from_digest = self.current_policy_digest(device_id);
        let resource = mask_reprojection_resource(device_id);
        let precondition_digest = self.camera_precondition_digest(device_id);
        let request_digest = compute_pmr_request_digest(
            PrivacyMaskReprojectionOp::RollbackMask,
            &resource,
            target.policy_digest,
            &target.mask_generation,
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
                terminal_predicate: "privacy_mask.rollback.committed_or_cancelled",
            },
            now,
        )?;

        Ok(PreparedMaskRollback {
            effect: prepared,
            precondition_digest,
            device_id: device_id.clone(),
            from_policy_digest: from_digest,
            target_mask_generation: target.mask_generation,
            target_policy_digest: target.policy_digest,
        })
    }

    /// Phase 2: Commits a prepared safe mask rollback after re-verifying live calibration
    /// compatibility, precondition digest, lease fence, and fail-closed audit readiness.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_rollback(
        &mut self,
        authority: &AuthorityCx,
        tree: &mut RegionTree,
        leases: &mut LeaseRegistry,
        coordinator: &mut EffectCoordinator,
        cal_authority: &CalibrationAuthority,
        prepared: PreparedMaskRollback,
        prepared_digest: ContentDigest,
        correlation: CorrelationContext,
        now: TimestampNs,
    ) -> Result<PrivacyMaskReprojectionReceipt, PrivacyMaskReprojectionError> {
        if authority.is_cancel_requested(tree)? {
            return Err(PrivacyMaskReprojectionError::Cancelled {
                reason: "cannot commit mask rollback during region cancellation".to_string(),
            });
        }
        authority.require_grant(RuntimeGrant::Calibrate)?;
        if now.0.checked_add(3).is_none() {
            return Err(PrivacyMaskReprojectionError::InvalidInput {
                detail: "commit timestamp too close to i128::MAX for strictly monotone lifecycle"
                    .to_string(),
            });
        }

        let target = self.select_safe_rollback_target(
            cal_authority,
            &prepared.device_id,
            Some(&prepared.target_mask_generation),
            now,
        )?;
        if target.policy_digest != prepared.target_policy_digest {
            return Err(PrivacyMaskReprojectionError::RollbackUnsafe {
                detail: "target rollback policy digest drifted since prepare".to_string(),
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
            .map_err(|e| PrivacyMaskReprojectionError::EffectCoordinator {
                detail: e.error().to_string(),
            })?;

        let resource = mask_reprojection_resource(&prepared.device_id);
        let from_gen_str = self.current_mask_generation(&prepared.device_id);
        let (audit_seq, audit_digest) = match self.commit_audit(
            authority,
            tree,
            correlation,
            AuditActionKind::GenerationActivation {
                kind: GenerationKind::Policy,
                previous_generation: from_gen_str,
                activated_generation: target.mask_generation.clone(),
                artifact_digest: target.policy_digest,
            },
            now,
            format!(
                "rolled_back_privacy_mask {} -> {}",
                prepared.device_id.as_str(),
                target.mask_generation
            ),
        ) {
            Ok(a) => a,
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

        let sensor_id = target.policy.sensor_id().clone();
        let enforced_ppm = target.coverage_impact.enforced_masked_fraction_ppm;
        let obs_ppm = target.coverage_impact.effective_observable_fraction_ppm;
        let warn = target.coverage_impact.overcollection_warning;

        if let Some(rec) = self.cameras.get_mut(&prepared.device_id) {
            if let MaskEnforcementState::EnforcedWithMargin {
                mask_generation,
                policy,
                policy_digest,
                dependencies,
                coverage_impact,
                activated_at,
                ..
            } = &rec.state
                && *mask_generation != target.mask_generation
                && !rec
                    .history
                    .iter()
                    .any(|h| h.mask_generation == *mask_generation)
            {
                push_bounded_history(
                    &mut rec.history,
                    HistoricalMaskRecord {
                        mask_generation: mask_generation.clone(),
                        policy: policy.clone(),
                        policy_digest: *policy_digest,
                        dependencies: dependencies.clone(),
                        coverage_impact: coverage_impact.clone(),
                        activated_at: *activated_at,
                    },
                    MAX_MASK_HISTORY_PER_CAMERA,
                );
            }
            rec.history
                .retain(|h| h.mask_generation != target.mask_generation);
            rec.state = MaskEnforcementState::EnforcedWithMargin {
                mask_generation: target.mask_generation.clone(),
                policy: target.policy,
                policy_digest: target.policy_digest,
                dependencies: target.dependencies,
                coverage_impact: target.coverage_impact,
                activated_at: now,
                rolled_back_from: prepared.from_policy_digest,
            };
            rec.last_updated_at = now;
        }

        let receipt = PrivacyMaskReprojectionReceipt::build(
            PrivacyMaskReprojectionOp::RollbackMask,
            prepared.device_id,
            sensor_id,
            resource,
            target.mask_generation,
            Some(target.policy_digest),
            prepared.from_policy_digest,
            false,
            None,
            enforced_ppm,
            obs_ppm,
            warn,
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
            .map_err(|e| PrivacyMaskReprojectionError::EffectCoordinator {
                detail: e.error().to_string(),
            })?;

        Ok(receipt)
    }

    /// Cancels a prepared safe mask rollback cleanly inside [`EffectCoordinator`].
    pub fn cancel_prepared_rollback(
        &mut self,
        authority: &AuthorityCx,
        tree: &mut RegionTree,
        coordinator: &mut EffectCoordinator,
        prepared: PreparedMaskRollback,
        evidence_digest: ContentDigest,
        now: TimestampNs,
    ) -> Result<(), PrivacyMaskReprojectionError> {
        coordinator
            .cancel_prepared(tree, authority, prepared.effect, evidence_digest, now)
            .map_err(|e| PrivacyMaskReprojectionError::EffectCoordinator {
                detail: e.error().to_string(),
            })?;
        Ok(())
    }

    /// Read-only live mask status query (`RuntimeGrant::ObserveStatus`, allowed under
    /// `ResourcePressure::Critical` and during cooperative cancellation drain).
    ///
    /// **FAIL-CLOSED GUARANTEE**: If the camera holds an active mask whose bound calibration
    /// drifted or expired in `cal_authority`, this immediately projects a full-frame redaction
    /// `effective_policy` with `KnowledgeState::Conflicted` — NEVER serving unmasked pixels!
    pub fn query_camera_mask(
        &self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        cal_authority: &CalibrationAuthority,
        device_id: &DeviceId,
        query_time: TimestampNs,
    ) -> Result<CameraMaskStatusView, PrivacyMaskReprojectionError> {
        let _ = authority.is_cancel_requested(tree)?;
        authority.require_grant(RuntimeGrant::ObserveStatus)?;

        let resource = mask_reprojection_resource(device_id);
        let rollback_available = self
            .select_safe_rollback_target(cal_authority, device_id, None, query_time)
            .is_ok();

        match self.cameras.get(device_id).map(|r| &r.state) {
            None | Some(MaskEnforcementState::Unbound) => Ok(CameraMaskStatusView {
                resource,
                knowledge_state: KnowledgeState::Unknown,
                provenance: ProvenanceClass::Policy,
                mask_generation: None,
                effective_policy: None,
                fail_closed_full_frame: false,
                fail_closed_trigger: None,
                enforced_masked_fraction_ppm: 0,
                effective_observable_fraction_ppm: 1_000_000,
                rollback_available: false,
                recovery_class: RecoveryClass::OperatorActionRequired,
            }),
            Some(MaskEnforcementState::Staged {
                mask_generation, ..
            }) => Ok(CameraMaskStatusView {
                resource,
                knowledge_state: KnowledgeState::Estimated,
                provenance: ProvenanceClass::Policy,
                mask_generation: Some(mask_generation.clone()),
                effective_policy: None,
                fail_closed_full_frame: false,
                fail_closed_trigger: None,
                enforced_masked_fraction_ppm: 0,
                effective_observable_fraction_ppm: 1_000_000,
                rollback_available: false,
                recovery_class: RecoveryClass::RefreshAndRetry,
            }),
            Some(MaskEnforcementState::EnforcedWithMargin {
                mask_generation,
                policy,
                dependencies,
                coverage_impact,
                ..
            }) => match verify_camera_dependencies_live(
                cal_authority,
                device_id,
                dependencies,
                query_time,
            ) {
                Ok(()) => Ok(CameraMaskStatusView {
                    resource,
                    knowledge_state: KnowledgeState::Known,
                    provenance: ProvenanceClass::Policy,
                    mask_generation: Some(mask_generation.clone()),
                    effective_policy: Some(policy.clone()),
                    fail_closed_full_frame: false,
                    fail_closed_trigger: None,
                    enforced_masked_fraction_ppm: coverage_impact.enforced_masked_fraction_ppm,
                    effective_observable_fraction_ppm: coverage_impact
                        .effective_observable_fraction_ppm,
                    rollback_available,
                    recovery_class: RecoveryClass::NeverUnchanged,
                }),
                Err(trigger) => {
                    let full =
                        build_full_frame_policy(policy.sensor_id().clone(), policy.resolution())?;
                    Ok(CameraMaskStatusView {
                        resource,
                        knowledge_state: KnowledgeState::Conflicted,
                        provenance: ProvenanceClass::Policy,
                        mask_generation: Some(mask_generation.clone()),
                        effective_policy: Some(full),
                        fail_closed_full_frame: true,
                        fail_closed_trigger: Some(trigger),
                        enforced_masked_fraction_ppm: 1_000_000,
                        effective_observable_fraction_ppm: 0,
                        rollback_available,
                        recovery_class: RecoveryClass::OperatorActionRequired,
                    })
                }
            },
            Some(MaskEnforcementState::ActiveNoVisibleZones {
                mask_generation,
                resolution,
                sensor_id,
                dependencies,
                ..
            }) => match verify_camera_dependencies_live(
                cal_authority,
                device_id,
                dependencies,
                query_time,
            ) {
                Ok(()) => Ok(CameraMaskStatusView {
                    resource,
                    knowledge_state: KnowledgeState::Known,
                    provenance: ProvenanceClass::Policy,
                    mask_generation: Some(mask_generation.clone()),
                    effective_policy: None,
                    fail_closed_full_frame: false,
                    fail_closed_trigger: None,
                    enforced_masked_fraction_ppm: 0,
                    effective_observable_fraction_ppm: 1_000_000,
                    rollback_available,
                    recovery_class: RecoveryClass::NeverUnchanged,
                }),
                Err(trigger) => {
                    let full = build_full_frame_policy(sensor_id.clone(), *resolution)?;
                    Ok(CameraMaskStatusView {
                        resource,
                        knowledge_state: KnowledgeState::Conflicted,
                        provenance: ProvenanceClass::Policy,
                        mask_generation: Some(mask_generation.clone()),
                        effective_policy: Some(full),
                        fail_closed_full_frame: true,
                        fail_closed_trigger: Some(trigger),
                        enforced_masked_fraction_ppm: 1_000_000,
                        effective_observable_fraction_ppm: 0,
                        rollback_available,
                        recovery_class: RecoveryClass::OperatorActionRequired,
                    })
                }
            },
            Some(MaskEnforcementState::FailClosedFullFrameRedaction {
                mask_generation,
                fallback_policy,
                trigger,
                ..
            }) => Ok(CameraMaskStatusView {
                resource,
                knowledge_state: KnowledgeState::Conflicted,
                provenance: ProvenanceClass::Policy,
                mask_generation: Some(mask_generation.clone()),
                effective_policy: Some(fallback_policy.clone()),
                fail_closed_full_frame: true,
                fail_closed_trigger: Some(*trigger),
                enforced_masked_fraction_ppm: 1_000_000,
                effective_observable_fraction_ppm: 0,
                rollback_available,
                recovery_class: RecoveryClass::OperatorActionRequired,
            }),
        }
    }

    fn would_relax_existing_mask(
        &self,
        device_id: &DeviceId,
        preview: &ReprojectionPreview,
    ) -> bool {
        match self.cameras.get(device_id).map(|r| &r.state) {
            Some(MaskEnforcementState::FailClosedFullFrameRedaction { .. }) => {
                !preview.fail_closed_full_frame
            }
            Some(MaskEnforcementState::EnforcedWithMargin {
                policy: old_policy,
                coverage_impact,
                ..
            }) => {
                if preview.fail_closed_full_frame {
                    return false;
                }
                match &preview.policy {
                    None => true,
                    Some(new_policy) => {
                        preview.coverage_impact.enforced_masked_pixels
                            < coverage_impact.enforced_masked_pixels
                            || !policy_covers_policy(new_policy, old_policy)
                    }
                }
            }
            _ => false,
        }
    }

    fn is_safety_widening_or_escalation(
        &self,
        device_id: &DeviceId,
        preview: &ReprojectionPreview,
    ) -> bool {
        if preview.fail_closed_full_frame {
            return true;
        }
        match self.cameras.get(device_id).map(|r| &r.state) {
            Some(MaskEnforcementState::ActiveNoVisibleZones { .. }) => preview.policy.is_some(),
            Some(MaskEnforcementState::EnforcedWithMargin {
                policy: old_policy,
                coverage_impact,
                ..
            }) => {
                if let Some(new_policy) = &preview.policy {
                    preview.coverage_impact.enforced_masked_pixels
                        > coverage_impact.enforced_masked_pixels
                        && policy_covers_policy(new_policy, old_policy)
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    fn current_policy_digest(&self, device_id: &DeviceId) -> Option<ContentDigest> {
        match self.cameras.get(device_id).map(|r| &r.state) {
            Some(MaskEnforcementState::EnforcedWithMargin { policy_digest, .. }) => {
                Some(*policy_digest)
            }
            Some(MaskEnforcementState::FailClosedFullFrameRedaction {
                fallback_policy_digest,
                ..
            }) => Some(*fallback_policy_digest),
            _ => None,
        }
    }

    fn current_mask_generation(&self, device_id: &DeviceId) -> Option<String> {
        match self.cameras.get(device_id).map(|r| &r.state) {
            Some(
                MaskEnforcementState::EnforcedWithMargin {
                    mask_generation, ..
                }
                | MaskEnforcementState::ActiveNoVisibleZones {
                    mask_generation, ..
                }
                | MaskEnforcementState::FailClosedFullFrameRedaction {
                    mask_generation, ..
                },
            ) => Some(mask_generation.clone()),
            _ => None,
        }
    }

    fn select_safe_rollback_target(
        &self,
        cal_authority: &CalibrationAuthority,
        device_id: &DeviceId,
        explicit_gen: Option<&str>,
        now: TimestampNs,
    ) -> Result<HistoricalMaskRecord, PrivacyMaskReprojectionError> {
        let Some(rec) = self.cameras.get(device_id) else {
            return Err(PrivacyMaskReprojectionError::RollbackUnsafe {
                detail: format!("camera '{}' has no mask history", device_id.as_str()),
            });
        };
        if let Some(wanted) = explicit_gen {
            let Some(cand) = rec
                .history
                .iter()
                .rev()
                .find(|h| h.mask_generation == wanted)
            else {
                return Err(PrivacyMaskReprojectionError::RollbackUnsafe {
                    detail: format!(
                        "mask generation '{}' not found in history for '{}'",
                        wanted,
                        device_id.as_str()
                    ),
                });
            };
            verify_camera_dependencies_live(cal_authority, device_id, &cand.dependencies, now)
                .map_err(|trigger| PrivacyMaskReprojectionError::RollbackUnsafe {
                    detail: format!(
                        "historical mask '{}' depends on invalid/drifted calibration ({})",
                        wanted,
                        trigger.as_str()
                    ),
                })?;
            return Ok(cand.clone());
        }
        for cand in rec.history.iter().rev() {
            if verify_camera_dependencies_live(cal_authority, device_id, &cand.dependencies, now)
                .is_ok()
            {
                return Ok(cand.clone());
            }
        }
        Err(PrivacyMaskReprojectionError::RollbackUnsafe {
            detail: format!(
                "no calibration-compatible historical mask available for '{}'",
                device_id.as_str()
            ),
        })
    }

    fn commit_audit(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        correlation: CorrelationContext,
        action: AuditActionKind,
        recorded_at: TimestampNs,
        raw_note: String,
    ) -> Result<(u64, ContentDigest), PrivacyMaskReprojectionError> {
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
                Err(PrivacyMaskReprojectionError::AuditFailClosed {
                    detail: format!("consequential privacy mask transition degraded on {fault}"),
                })
            }
        }
    }

    fn check_idempotency(
        &self,
        key: Option<&IdempotencyKey>,
        fingerprint: ContentDigest,
    ) -> Result<Option<PrivacyMaskReprojectionReceipt>, PrivacyMaskReprojectionError> {
        let Some(k) = key else {
            return Ok(None);
        };
        if let Some(retained) = self.idempotency.get(k.as_str()) {
            if retained.fingerprint != fingerprint {
                return Err(PrivacyMaskReprojectionError::IdempotencyConflict {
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
        receipt: PrivacyMaskReprojectionReceipt,
    ) {
        let Some(k) = key else {
            return;
        };
        let key_str = k.as_str().to_string();
        if !self.idempotency.contains_key(&key_str) {
            if self.idempotency_order.len() >= MAX_RETAINED_MASK_IDEMPOTENCY
                && let Some(oldest) = self.idempotency_order.pop_front()
            {
                self.idempotency.remove(&oldest);
            }
            self.idempotency_order.push_back(key_str.clone());
        }
        self.idempotency.insert(
            key_str,
            RetainedPmrReceipt {
                fingerprint,
                receipt,
            },
        );
    }
}

/// Canonical resource identifier for camera privacy-mask reprojection leases and effects.
#[must_use]
pub fn mask_reprojection_resource(device_id: &DeviceId) -> String {
    format!("privacy_mask:reprojection:{}", device_id.as_str())
}

/// Builds a canonical full-frame fail-closed [`PrivacyMaskPolicy`] masking `[0, 0, w, h]`.
pub fn build_full_frame_policy(
    sensor_id: SensorId,
    resolution: [u32; 2],
) -> Result<PrivacyMaskPolicy, PrivacyMaskReprojectionError> {
    let [w, h] = resolution;
    Ok(PrivacyMaskPolicy::new(sensor_id, [w, h], &[[0, 0, w, h]])?)
}

/// Pure deterministic 3D-to-2D reprojection engine with provably conservative margins.
fn compute_reprojection_preview(
    cal_authority: &CalibrationAuthority,
    request: &ReprojectionRequest,
    now: TimestampNs,
) -> Result<ReprojectionPreview, PrivacyMaskReprojectionError> {
    // 1. Resolve live target intrinsics from CalibrationAuthority (FSS-091).
    let target_cert = match cal_authority.require_valid_intrinsics(&request.device_id, now) {
        Ok(c) => c,
        Err(err) => {
            let trigger = classify_intrinsics_error(&err);
            let knowledge = if matches!(trigger, FailClosedTrigger::CameraUncalibrated) {
                KnowledgeState::Unknown
            } else if matches!(trigger, FailClosedTrigger::IntrinsicsExpired) {
                KnowledgeState::Stale
            } else {
                KnowledgeState::Conflicted
            };
            return build_fail_closed_preview(
                request,
                BoundCalibrationDependencies {
                    intrinsics_digest: None,
                    intrinsics_generation: None,
                    extrinsics_bindings: Vec::new(),
                },
                request.fallback_resolution,
                trigger,
                knowledge,
                Vec::new(),
            );
        }
    };

    let width = target_cert.intrinsics.width_px;
    let height = target_cert.intrinsics.height_px;
    if width == 0 || height == 0 || width > MAX_MASK_DIMENSION || height > MAX_MASK_DIMENSION {
        return build_fail_closed_preview(
            request,
            BoundCalibrationDependencies {
                intrinsics_digest: Some(target_cert.certificate_digest),
                intrinsics_generation: Some(target_cert.calibration_generation.clone()),
                extrinsics_bindings: Vec::new(),
            },
            request.fallback_resolution,
            FailClosedTrigger::ResolutionOutOfBounds,
            KnowledgeState::Conflicted,
            Vec::new(),
        );
    }

    // 2. Resolve any required cross-camera ExtrinsicsCertificates up front (canonical order).
    let mut extrinsics_map: BTreeMap<CameraPairKey, &ExtrinsicsCertificate> = BTreeMap::new();
    let mut extrinsics_bindings = Vec::new();
    for zone in &request.zones {
        if let ExclusionZoneFrame::CrossCameraSource { source_camera } = &zone.frame {
            let pair = CameraPairKey::new(source_camera.clone(), request.device_id.clone())?;
            if extrinsics_map.contains_key(&pair) {
                continue;
            }
            match cal_authority.require_valid_extrinsics(&pair, now) {
                Ok(ext_cert) => {
                    extrinsics_bindings.push((
                        pair.clone(),
                        ext_cert.certificate_digest,
                        ext_cert.calibration_generation.clone(),
                    ));
                    extrinsics_map.insert(pair, ext_cert);
                }
                Err(_) => {
                    return build_fail_closed_preview(
                        request,
                        BoundCalibrationDependencies {
                            intrinsics_digest: Some(target_cert.certificate_digest),
                            intrinsics_generation: Some(target_cert.calibration_generation.clone()),
                            extrinsics_bindings,
                        },
                        [width, height],
                        FailClosedTrigger::ExtrinsicsInvalidatedOrDrifted,
                        KnowledgeState::Conflicted,
                        Vec::new(),
                    );
                }
            }
        }
    }
    extrinsics_bindings.sort_by(|a, b| a.0.cmp(&b.0));

    let dependencies = BoundCalibrationDependencies {
        intrinsics_digest: Some(target_cert.certificate_digest),
        intrinsics_generation: Some(target_cert.calibration_generation.clone()),
        extrinsics_bindings,
    };

    // 3. Reproject each 3D exclusion zone with edge subdivisions & conservative uncertainty margins!
    let mut zone_outcomes = Vec::with_capacity(request.zones.len());
    let mut nominal_rects: Vec<[u32; 4]> = Vec::new();
    let mut enforced_rects: Vec<[u32; 4]> = Vec::new();
    let mut escalated_trigger: Option<FailClosedTrigger> = None;

    for zone in &request.zones {
        let ext_cert = match &zone.frame {
            ExclusionZoneFrame::CrossCameraSource { source_camera } => {
                let pair = CameraPairKey::new(source_camera.clone(), request.device_id.clone())?;
                extrinsics_map.get(&pair).copied()
            }
            _ => None,
        };
        let outcome = project_single_zone(zone, target_cert, ext_cert, &request.margin_policy);
        match &outcome {
            ZoneReprojectionOutcome::Projected {
                nominal_rect,
                enforced_rect,
                ..
            } => {
                if let Some(nr) = nominal_rect {
                    nominal_rects.push(*nr);
                }
                enforced_rects.push(*enforced_rect);
            }
            ZoneReprojectionOutcome::OutsideFrustum { .. } => {}
            ZoneReprojectionOutcome::EscalatedFullFrame { trigger, .. } => {
                if escalated_trigger.is_none() {
                    escalated_trigger = Some(*trigger);
                }
            }
        }
        zone_outcomes.push(outcome);
    }

    if let Some(trigger) = escalated_trigger {
        return build_fail_closed_preview(
            request,
            dependencies,
            [width, height],
            trigger,
            KnowledgeState::Conflicted,
            zone_outcomes,
        );
    }

    // 4. Construct canonical PrivacyMaskPolicy & compute exact effective coverage impact!
    enforced_rects.sort_unstable();
    enforced_rects.dedup();
    nominal_rects.sort_unstable();
    nominal_rects.dedup();

    let frame_pixels = u64::from(width) * u64::from(height);
    let nominal_masked_pixels = union_rect_area(&nominal_rects);

    let (policy, policy_digest, enforced_masked_pixels, monitored_zone_impacts) = if enforced_rects
        .is_empty()
    {
        let impacts = request
            .monitored_zones
            .iter()
            .map(|mz| (mz.zone_id.clone(), ZoneMasking::Unmasked))
            .collect();
        (None, None, 0_u64, impacts)
    } else {
        let policy =
            PrivacyMaskPolicy::new(request.sensor_id.clone(), [width, height], &enforced_rects)?;
        let digest = policy.digest();
        let area = union_rect_area(&enforced_rects);
        let impacts = request
            .monitored_zones
            .iter()
            .map(|mz| (mz.zone_id.clone(), policy.zone_masking(mz.rect)))
            .collect();
        (Some(policy), Some(digest), area, impacts)
    };

    let enforced_ppm = compute_ppm(enforced_masked_pixels, frame_pixels);
    let coverage_impact = MaskCoverageImpact {
        resolution: [width, height],
        frame_pixels,
        nominal_masked_pixels,
        enforced_masked_pixels,
        margin_overcollection_pixels: enforced_masked_pixels.saturating_sub(nominal_masked_pixels),
        enforced_masked_fraction_ppm: enforced_ppm,
        effective_observable_fraction_ppm: 1_000_000 - enforced_ppm,
        overcollection_warning: enforced_ppm > request.margin_policy.max_acceptable_masked_area_ppm,
        monitored_zone_impacts,
    };
    let plan_digest = compute_plan_digest(
        request,
        &dependencies,
        policy_digest,
        false,
        None,
        &coverage_impact,
    );

    Ok(ReprojectionPreview {
        device_id: request.device_id.clone(),
        sensor_id: request.sensor_id.clone(),
        mask_generation: request.mask_generation.clone(),
        dependencies,
        zone_outcomes,
        fail_closed_full_frame: false,
        fail_closed_trigger: None,
        policy,
        policy_digest,
        coverage_impact,
        knowledge_state: KnowledgeState::Known,
        plan_digest,
    })
}

fn build_fail_closed_preview(
    request: &ReprojectionRequest,
    dependencies: BoundCalibrationDependencies,
    resolution: [u32; 2],
    trigger: FailClosedTrigger,
    knowledge_state: KnowledgeState,
    zone_outcomes: Vec<ZoneReprojectionOutcome>,
) -> Result<ReprojectionPreview, PrivacyMaskReprojectionError> {
    let policy = build_full_frame_policy(request.sensor_id.clone(), resolution)?;
    let policy_digest = policy.digest();
    let frame_pixels = u64::from(resolution[0]) * u64::from(resolution[1]);
    let monitored_zone_impacts = request
        .monitored_zones
        .iter()
        .map(|mz| (mz.zone_id.clone(), policy.zone_masking(mz.rect)))
        .collect();
    let coverage_impact = MaskCoverageImpact {
        resolution,
        frame_pixels,
        nominal_masked_pixels: 0,
        enforced_masked_pixels: frame_pixels,
        margin_overcollection_pixels: frame_pixels,
        enforced_masked_fraction_ppm: 1_000_000,
        effective_observable_fraction_ppm: 0,
        overcollection_warning: true,
        monitored_zone_impacts,
    };
    let plan_digest = compute_plan_digest(
        request,
        &dependencies,
        Some(policy_digest),
        true,
        Some(trigger),
        &coverage_impact,
    );
    Ok(ReprojectionPreview {
        device_id: request.device_id.clone(),
        sensor_id: request.sensor_id.clone(),
        mask_generation: request.mask_generation.clone(),
        dependencies,
        zone_outcomes,
        fail_closed_full_frame: true,
        fail_closed_trigger: Some(trigger),
        policy: Some(policy),
        policy_digest: Some(policy_digest),
        coverage_impact,
        knowledge_state,
        plan_digest,
    })
}

/// Projects one 3D exclusion zone into target camera pixel space with edge subdivisions,
/// near-plane clipping, distortion Jacobian margin amplification, and full uncertainty propagation!
#[allow(clippy::too_many_lines)]
fn project_single_zone(
    zone: &PrivacyExclusionZone3D,
    target_cert: &IntrinsicsCertificate,
    ext_cert: Option<&ExtrinsicsCertificate>,
    policy: &MarginBudgetPolicy,
) -> ZoneReprojectionOutcome {
    let intr = &target_cert.intrinsics;
    let width_f = f64::from(intr.width_px);
    let height_f = f64::from(intr.height_px);
    let z_near = f64::from(zone.z_near_clip_mm);
    let k_sigma = f64::from(policy.sigma_multiplier_milli) / 1_000.0;

    // Transform vertices into target camera 3D frame (millimeters).
    let mut cam_verts: Vec<[f64; 3]> = Vec::with_capacity(zone.vertices_mm.len());
    let mut world_sigma_mm = 0.0_f64;
    for v in &zone.vertices_mm {
        let p = [f64::from(v[0]), f64::from(v[1]), f64::from(v[2])];
        let p_cam = match &zone.frame {
            ExclusionZoneFrame::CameraLocal { .. } => p,
            ExclusionZoneFrame::CrossCameraSource { .. } => {
                let Some(ext) = ext_cert else {
                    return ZoneReprojectionOutcome::EscalatedFullFrame {
                        zone_id: zone.zone_id.clone(),
                        trigger: FailClosedTrigger::ExtrinsicsInvalidatedOrDrifted,
                        margin: None,
                    };
                };
                ext.transform.transform_point_f64(p)
            }
            ExclusionZoneFrame::WorldAnchored {
                world_to_camera,
                world_pose_uncertainty_umm,
                ..
            } => {
                world_sigma_mm = (*world_pose_uncertainty_umm as f64) / 1_000_000.0;
                world_to_camera.transform_point_f64(p)
            }
        };
        if !p_cam[0].is_finite() || !p_cam[1].is_finite() || !p_cam[2].is_finite() {
            return ZoneReprojectionOutcome::EscalatedFullFrame {
                zone_id: zone.zone_id.clone(),
                trigger: FailClosedTrigger::DegenerateOrNearPlaneCollapse,
                margin: None,
            };
        }
        cam_verts.push(p_cam);
    }

    // Estimate worst-case depth uncertainty sigma_z (mm) for near-plane safety check.
    let mut max_sigma_z_mm = world_sigma_mm;
    if let Some(ext) = ext_cert {
        let align_mm = (ext.residual.alignment_3d_rmse_umm as f64) / 1_000_000.0;
        let sigma_tz = (ext.residual.covariance.translation_variance_umm2[2] as f64).sqrt() / 1e6;
        let sigma_rx = (ext.residual.covariance.rotation_variance_urad2[0] as f64).sqrt() / 1e6;
        let sigma_ry = (ext.residual.covariance.rotation_variance_urad2[1] as f64).sqrt() / 1e6;
        let max_xy = cam_verts
            .iter()
            .map(|p| p[0].abs().max(p[1].abs()))
            .fold(0.0_f64, f64::max);
        let rot_z = max_xy * (sigma_rx + sigma_ry);
        max_sigma_z_mm = max_sigma_z_mm.max(align_mm + sigma_tz + rot_z);
    }

    // If EVERY vertex (even after +k*sigma_z) is strictly behind Z <= 0, zone is behind camera.
    if cam_verts
        .iter()
        .all(|p| p[2] + k_sigma * max_sigma_z_mm <= 0.0)
    {
        return ZoneReprojectionOutcome::OutsideFrustum {
            zone_id: zone.zone_id.clone(),
            margin: zero_margin_breakdown(policy),
        };
    }

    // If the polygon straddles the pinhole singularity Z = 0 (within k*sigma_z), its perspective
    // image extends to infinity along the clipped edge ray -> FAIL CLOSED to full-frame redaction!
    if cam_verts
        .iter()
        .any(|p| p[2] - k_sigma * max_sigma_z_mm <= 0.0)
    {
        return ZoneReprojectionOutcome::EscalatedFullFrame {
            zone_id: zone.zone_id.clone(),
            trigger: FailClosedTrigger::DegenerateOrNearPlaneCollapse,
            margin: None,
        };
    }

    // Clip polygon against near plane Z = z_near using Sutherland-Hodgman 3D plane clipping!
    let clipped = clip_polygon_to_near_plane(&cam_verts, z_near);
    if clipped.is_empty() {
        // Vertices were in (0, z_near): straddling the near clip plane! Fail closed!
        return ZoneReprojectionOutcome::EscalatedFullFrame {
            zone_id: zone.zone_id.clone(),
            trigger: FailClosedTrigger::DegenerateOrNearPlaneCollapse,
            margin: None,
        };
    }
    let crossed_near_plane = cam_verts.iter().any(|p| p[2] < z_near);

    // Subdivide every edge in 3D so curved lens distortion cannot bulge outside the bounding box!
    let subdivs = policy.edge_subdivisions.max(1);
    let mut sample_points: Vec<[f64; 3]> = Vec::with_capacity(clipped.len() * (subdivs as usize));
    for i in 0..clipped.len() {
        let a = clipped[i];
        let b = clipped[(i + 1) % clipped.len()];
        for s in 0..subdivs {
            let t = f64::from(s) / f64::from(subdivs);
            sample_points.push([
                a[0] + (b[0] - a[0]) * t,
                a[1] + (b[1] - a[1]) * t,
                a[2] + (b[2] - a[2]) * t,
            ]);
        }
    }

    // Project every sample point and compute the worst-case conservative margin breakdown!
    let mut min_u = f64::INFINITY;
    let mut min_v = f64::INFINITY;
    let mut max_u = f64::NEG_INFINITY;
    let mut max_v = f64::NEG_INFINITY;

    let policy_floor_upx = u64::from(policy.min_policy_margin_px) * 1_000_000;
    let curvature_slack_upx = u64::from(policy.extra_curvature_margin_px) * 1_000_000;
    let intr_residual_upx = target_cert
        .residual
        .rmse_upx
        .max(target_cert.residual.max_reprojection_error_upx);

    let mut worst_intr_cov_u_upx = 0_u64;
    let mut worst_intr_cov_v_upx = 0_u64;
    let mut worst_ext_u_upx = 0_u64;
    let mut worst_ext_v_upx = 0_u64;
    let mut worst_world_u_upx = 0_u64;
    let mut worst_world_v_upx = 0_u64;
    let mut worst_float_fixed_upx = 0_u64;

    let fx_px = intr.fx.to_f64().abs();
    let fy_px = intr.fy.to_f64().abs();
    let cx_px = intr.cx.to_f64();
    let cy_px = intr.cy.to_f64();
    let skew_signed = intr.skew.to_f64();
    let skew_px = skew_signed.abs();
    let sigma_fx = (target_cert.residual.covariance.fx_variance_upx2 as f64).sqrt() / 1e6;
    let sigma_fy = (target_cert.residual.covariance.fy_variance_upx2 as f64).sqrt() / 1e6;
    let sigma_cx = (target_cert.residual.covariance.cx_variance_upx2 as f64).sqrt() / 1e6;
    let sigma_cy = (target_cert.residual.covariance.cy_variance_upx2 as f64).sqrt() / 1e6;
    let sigma_skew = (target_cert.residual.covariance.skew_variance_u2 as f64).sqrt() / 1e6;

    for &pt in &sample_points {
        // Depth-collapse safety check (unconditional, even after near-plane clip!):
        if pt[2] - k_sigma * max_sigma_z_mm <= 0.5 * z_near {
            return ZoneReprojectionOutcome::EscalatedFullFrame {
                zone_id: zone.zone_id.clone(),
                trigger: FailClosedTrigger::DegenerateOrNearPlaneCollapse,
                margin: None,
            };
        }

        let x_norm = pt[0] / pt[2];
        let y_norm = pt[1] / pt[2];
        // Radial distortion fold-back guard: if negative barrel distortion becomes non-monotonic
        // at extreme angle r, fail closed to full-frame redaction instead of trusting folded pixels!
        if !distortion_is_monotone(&intr.distortion, x_norm, y_norm) {
            return ZoneReprojectionOutcome::EscalatedFullFrame {
                zone_id: zone.zone_id.clone(),
                trigger: FailClosedTrigger::DegenerateOrNearPlaneCollapse,
                margin: None,
            };
        }

        let Ok([u, v]) = intr.project_point_f64(pt) else {
            return ZoneReprojectionOutcome::EscalatedFullFrame {
                zone_id: zone.zone_id.clone(),
                trigger: FailClosedTrigger::DegenerateOrNearPlaneCollapse,
                margin: None,
            };
        };
        if !u.is_finite() || !v.is_finite() {
            return ZoneReprojectionOutcome::EscalatedFullFrame {
                zone_id: zone.zone_id.clone(),
                trigger: FailClosedTrigger::DegenerateOrNearPlaneCollapse,
                margin: None,
            };
        }

        // Differential float-vs-fixed projection cross-check (adds any discrepancy to margin!).
        if let (Ok(fx0), Ok(fx1), Ok(fx2)) = (
            Fixed64::try_from_f64(pt[0]),
            Fixed64::try_from_f64(pt[1]),
            Fixed64::try_from_f64(pt[2]),
        ) && let Ok([uf, vf]) = intr.project_point_fixed([fx0, fx1, fx2])
        {
            let du_ff = (u - uf.to_f64()).abs();
            let dv_ff = (v - vf.to_f64()).abs();
            let disc_upx = px_to_upx_ceil(du_ff.max(dv_ff));
            worst_float_fixed_upx = worst_float_fixed_upx.max(disc_upx);
        }

        min_u = min_u.min(u);
        min_v = min_v.min(v);
        max_u = max_u.max(u);
        max_v = max_v.max(v);

        let dist_amp = distortion_jacobian_bound(&intr.distortion, x_norm, y_norm);
        if !dist_amp.is_finite() {
            return ZoneReprojectionOutcome::EscalatedFullFrame {
                zone_id: zone.zone_id.clone(),
                trigger: FailClosedTrigger::DegenerateOrNearPlaneCollapse,
                margin: None,
            };
        }

        // Exact distorted coordinates (u = fx*x_d + skew*y_d + cx, v = fy*y_d + cy) for
        // conservative parameter-covariance bounds even at wide-angle r > 1!
        let y_dist = if fy_px > 1e-9 {
            (v - cy_px) / intr.fy.to_f64()
        } else {
            y_norm
        };
        let x_dist = if fx_px > 1e-9 {
            (u - cx_px - skew_signed * y_dist) / intr.fx.to_f64()
        } else {
            x_norm
        };
        let x_scale = x_dist.abs().max(x_norm.abs() * dist_amp);
        let y_scale = y_dist.abs().max(y_norm.abs() * dist_amp);

        // Intrinsics covariance propagation (k * sigma).
        let std_u_intr =
            ((x_scale * sigma_fx).powi(2) + (y_scale * sigma_skew).powi(2) + sigma_cx.powi(2))
                .sqrt();
        let std_v_intr = ((y_scale * sigma_fy).powi(2) + sigma_cy.powi(2)).sqrt();
        worst_intr_cov_u_upx = worst_intr_cov_u_upx.max(px_to_upx_ceil(k_sigma * std_u_intr));
        worst_intr_cov_v_upx = worst_intr_cov_v_upx.max(px_to_upx_ceil(k_sigma * std_v_intr));

        // Cross-camera extrinsics residual + 6-DOF covariance propagation (including skew coupling)!
        if let Some(ext) = ext_cert {
            let ext_res_px = (ext
                .residual
                .rmse_upx
                .max(ext.residual.max_reprojection_error_upx) as f64)
                / 1e6;
            let align_mm = (ext.residual.alignment_3d_rmse_umm as f64) / 1e6;
            let sigma_rx = (ext.residual.covariance.rotation_variance_urad2[0] as f64).sqrt() / 1e6;
            let sigma_ry = (ext.residual.covariance.rotation_variance_urad2[1] as f64).sqrt() / 1e6;
            let sigma_rz = (ext.residual.covariance.rotation_variance_urad2[2] as f64).sqrt() / 1e6;
            let sigma_tx =
                (ext.residual.covariance.translation_variance_umm2[0] as f64).sqrt() / 1e6;
            let sigma_ty =
                (ext.residual.covariance.translation_variance_umm2[1] as f64).sqrt() / 1e6;
            let sigma_tz =
                (ext.residual.covariance.translation_variance_umm2[2] as f64).sqrt() / 1e6;

            // Conservative 1st-order pinhole Jacobian upper bound for rotation + translation:
            // delta_p = delta_r x pt + delta_t
            let dx_mm = pt[2].abs() * sigma_ry + pt[1].abs() * sigma_rz + sigma_tx;
            let dy_mm = pt[2].abs() * sigma_rx + pt[0].abs() * sigma_rz + sigma_ty;
            let dz_mm = pt[1].abs() * sigma_rx + pt[0].abs() * sigma_ry + sigma_tz;
            let du_ext_cov = ((fx_px / pt[2]) * (dx_mm + x_norm.abs() * dz_mm)
                + (skew_px / pt[2]) * (dy_mm + y_norm.abs() * dz_mm))
                * dist_amp;
            let dv_ext_cov = (fy_px / pt[2]) * (dy_mm + y_norm.abs() * dz_mm) * dist_amp;
            let du_align = ((fx_px / pt[2]) * align_mm * (1.0 + x_norm.abs())
                + (skew_px / pt[2]) * align_mm * (1.0 + y_norm.abs()))
                * dist_amp;
            let dv_align = (fy_px / pt[2]) * align_mm * (1.0 + y_norm.abs()) * dist_amp;

            let total_ext_u = ext_res_px + du_align + k_sigma * du_ext_cov;
            let total_ext_v = ext_res_px + dv_align + k_sigma * dv_ext_cov;
            worst_ext_u_upx = worst_ext_u_upx.max(px_to_upx_ceil(total_ext_u));
            worst_ext_v_upx = worst_ext_v_upx.max(px_to_upx_ceil(total_ext_v));
        }

        // World-anchor localization uncertainty propagation (including skew coupling)!
        if world_sigma_mm > 0.0 {
            let du_w = k_sigma
                * ((fx_px / pt[2]) * world_sigma_mm * (1.0 + x_norm.abs())
                    + (skew_px / pt[2]) * world_sigma_mm * (1.0 + y_norm.abs()))
                * dist_amp;
            let dv_w = k_sigma * (fy_px / pt[2]) * world_sigma_mm * (1.0 + y_norm.abs()) * dist_amp;
            worst_world_u_upx = worst_world_u_upx.max(px_to_upx_ceil(du_w));
            worst_world_v_upx = worst_world_v_upx.max(px_to_upx_ceil(dv_w));
        }
    }

    // Sum components conservatively (L1 upper bound is strictly >= RSS and monotone in every input!).
    let total_u_upx = policy_floor_upx
        .saturating_add(curvature_slack_upx)
        .saturating_add(intr_residual_upx)
        .saturating_add(worst_intr_cov_u_upx)
        .saturating_add(worst_ext_u_upx)
        .saturating_add(worst_world_u_upx)
        .saturating_add(worst_float_fixed_upx);
    let total_v_upx = policy_floor_upx
        .saturating_add(curvature_slack_upx)
        .saturating_add(intr_residual_upx)
        .saturating_add(worst_intr_cov_v_upx)
        .saturating_add(worst_ext_v_upx)
        .saturating_add(worst_world_v_upx)
        .saturating_add(worst_float_fixed_upx);

    let total_margin_u_px = u32::try_from(total_u_upx.div_ceil(1_000_000)).unwrap_or(u32::MAX);
    let total_margin_v_px = u32::try_from(total_v_upx.div_ceil(1_000_000)).unwrap_or(u32::MAX);

    let breakdown = MarginBreakdown {
        policy_floor_upx,
        curvature_slack_upx,
        intrinsics_residual_upx: intr_residual_upx,
        intrinsics_cov_u_upx: worst_intr_cov_u_upx,
        intrinsics_cov_v_upx: worst_intr_cov_v_upx,
        extrinsics_u_upx: worst_ext_u_upx,
        extrinsics_v_upx: worst_ext_v_upx,
        world_anchor_u_upx: worst_world_u_upx,
        world_anchor_v_upx: worst_world_v_upx,
        float_fixed_discrepancy_upx: worst_float_fixed_upx,
        total_margin_u_px,
        total_margin_v_px,
    };

    // If calibration uncertainty exceeds policy ceiling, fail closed to full-frame redaction!
    if total_margin_u_px > policy.max_acceptable_margin_px
        || total_margin_v_px > policy.max_acceptable_margin_px
    {
        return ZoneReprojectionOutcome::EscalatedFullFrame {
            zone_id: zone.zone_id.clone(),
            trigger: FailClosedTrigger::ExcessiveCalibrationUncertainty,
            margin: Some(breakdown),
        };
    }

    // If the polygon crossed the near clip plane, conservatively expand the clipped box to the
    // nearest frame edges in the direction of the clipped vertices so no near-camera region escapes!
    let (exp_min_u, exp_min_v, exp_max_u, exp_max_v) = if crossed_near_plane {
        (
            if min_u < width_f * 0.5 { 0.0 } else { min_u },
            if min_v < height_f * 0.5 { 0.0 } else { min_v },
            if max_u > width_f * 0.5 {
                width_f
            } else {
                max_u
            },
            if max_v > height_f * 0.5 {
                height_f
            } else {
                max_v
            },
        )
    } else {
        (min_u, min_v, max_u, max_v)
    };

    let nominal_rect = clamp_rect_to_frame(
        exp_min_u,
        exp_min_v,
        exp_max_u,
        exp_max_v,
        intr.width_px,
        intr.height_px,
    );
    let enforced_rect = clamp_rect_to_frame(
        exp_min_u - f64::from(total_margin_u_px),
        exp_min_v - f64::from(total_margin_v_px),
        exp_max_u + f64::from(total_margin_u_px),
        exp_max_v + f64::from(total_margin_v_px),
        intr.width_px,
        intr.height_px,
    );

    match enforced_rect {
        Some(rect) => ZoneReprojectionOutcome::Projected {
            zone_id: zone.zone_id.clone(),
            nominal_rect,
            enforced_rect: rect,
            margin: breakdown,
            evaluated_samples: u32::try_from(sample_points.len()).unwrap_or(u32::MAX),
        },
        None => ZoneReprojectionOutcome::OutsideFrustum {
            zone_id: zone.zone_id.clone(),
            margin: breakdown,
        },
    }
}

/// Returns true iff the lens radial distortion polynomial remains strictly positive and locally
/// monotone (`d(r_d)/dr > 0.05`) at normalized coordinates `(x, y)` (guards against barrel
/// distortion fold-back at extreme incidence angles!).
fn distortion_is_monotone(model: &DistortionModel, x: f64, y: f64) -> bool {
    match model {
        DistortionModel::None => x.is_finite() && y.is_finite(),
        DistortionModel::BrownConrady { k1, k2, k3, .. } => {
            let r2 = x * x + y * y;
            if !r2.is_finite() {
                return false;
            }
            let r4 = r2 * r2;
            let r6 = r4 * r2;
            let radial = 1.0 + k1.to_f64() * r2 + k2.to_f64() * r4 + k3.to_f64() * r6;
            let deriv =
                1.0 + 3.0 * k1.to_f64() * r2 + 5.0 * k2.to_f64() * r4 + 7.0 * k3.to_f64() * r6;
            radial.is_finite() && deriv.is_finite() && radial > 0.05 && deriv > 0.05
        }
        DistortionModel::KannalaBrandt { k1, k2, k3, k4 } => {
            let r = (x * x + y * y).sqrt();
            if !r.is_finite() {
                return false;
            }
            let theta = r.atan();
            let t2 = theta * theta;
            let t4 = t2 * t2;
            let t6 = t4 * t2;
            let t8 = t4 * t4;
            let poly =
                1.0 + k1.to_f64() * t2 + k2.to_f64() * t4 + k3.to_f64() * t6 + k4.to_f64() * t8;
            let deriv = 1.0
                + 3.0 * k1.to_f64() * t2
                + 5.0 * k2.to_f64() * t4
                + 7.0 * k3.to_f64() * t6
                + 9.0 * k4.to_f64() * t8;
            poly.is_finite() && deriv.is_finite() && poly > 0.05 && deriv > 0.05
        }
    }
}

/// Returns true iff every pixel masked by `old_policy` is also masked by `new_policy` (same grid).
fn policy_covers_policy(new_policy: &PrivacyMaskPolicy, old_policy: &PrivacyMaskPolicy) -> bool {
    if new_policy.resolution() != old_policy.resolution() {
        return false;
    }
    old_policy.regions().iter().all(|r| {
        new_policy.zone_masking([r.x(), r.y(), r.width(), r.height()]) == ZoneMasking::Full
    })
}

/// Conservative upper bound (>= 1.0) on the local distortion Jacobian operator norm `||d(x_d)/dx||`.
fn distortion_jacobian_bound(model: &DistortionModel, x: f64, y: f64) -> f64 {
    match model {
        DistortionModel::None => 1.0,
        DistortionModel::BrownConrady { k1, k2, p1, p2, k3 } => {
            let r2 = x * x + y * y;
            let r = r2.sqrt();
            let k1_a = k1.to_f64().abs();
            let k2_a = k2.to_f64().abs();
            let k3_a = k3.to_f64().abs();
            let p1_a = p1.to_f64().abs();
            let p2_a = p2.to_f64().abs();
            // Radial derivative bound: 1 + 3|k1|r^2 + 5|k2|r^4 + 7|k3|r^6 + tangential bound 6(|p1|+|p2|)r
            let r4 = r2 * r2;
            let r6 = r4 * r2;
            (1.0 + 3.0 * k1_a * r2 + 5.0 * k2_a * r4 + 7.0 * k3_a * r6 + 6.0 * (p1_a + p2_a) * r)
                .max(1.0)
        }
        DistortionModel::KannalaBrandt { k1, k2, k3, k4 } => {
            let r = (x * x + y * y).sqrt();
            let theta = r.atan();
            let t2 = theta * theta;
            let t4 = t2 * t2;
            let t6 = t4 * t2;
            let t8 = t4 * t4;
            (1.0 + 3.0 * k1.to_f64().abs() * t2
                + 5.0 * k2.to_f64().abs() * t4
                + 7.0 * k3.to_f64().abs() * t6
                + 9.0 * k4.to_f64().abs() * t8)
                .max(1.0)
        }
    }
}

/// Sutherland-Hodgman 3D polygon clip against half-space `Z >= z_near`.
fn clip_polygon_to_near_plane(verts: &[[f64; 3]], z_near: f64) -> Vec<[f64; 3]> {
    let mut out = Vec::with_capacity(verts.len() + 2);
    if verts.is_empty() {
        return out;
    }
    let n = verts.len();
    for i in 0..n {
        let a = verts[i];
        let b = verts[(i + 1) % n];
        let a_in = a[2] >= z_near;
        let b_in = b[2] >= z_near;
        if a_in && b_in {
            out.push(b);
        } else if a_in && !b_in {
            let denom = b[2] - a[2];
            if denom.abs() > 1e-12 {
                let t = (z_near - a[2]) / denom;
                out.push([a[0] + t * (b[0] - a[0]), a[1] + t * (b[1] - a[1]), z_near]);
            }
        } else if !a_in && b_in {
            let denom = b[2] - a[2];
            if denom.abs() > 1e-12 {
                let t = (z_near - a[2]) / denom;
                out.push([a[0] + t * (b[0] - a[0]), a[1] + t * (b[1] - a[1]), z_near]);
            }
            out.push(b);
        }
    }
    out
}

/// Outward integer clamping of `[min_u, min_v, max_u, max_v]` onto `[0..width, 0..height]`.
/// Returns `None` if the expanded box lies completely outside `[0, width) x [0, height)`.
fn clamp_rect_to_frame(
    min_u: f64,
    min_v: f64,
    max_u: f64,
    max_v: f64,
    width: u32,
    height: u32,
) -> Option<[u32; 4]> {
    let wf = f64::from(width);
    let hf = f64::from(height);
    if max_u <= 0.0 || max_v <= 0.0 || min_u >= wf || min_v >= hf {
        return None;
    }
    let left = min_u.floor().clamp(0.0, wf) as u32;
    let top = min_v.floor().clamp(0.0, hf) as u32;
    // Outward ceiling on right/bottom; ensure at least 1 pixel width/height if point fell on integer.
    let right_raw = max_u.ceil().clamp(0.0, wf) as u32;
    let bottom_raw = max_v.ceil().clamp(0.0, hf) as u32;
    let right = right_raw.max(left.saturating_add(1)).min(width);
    let bottom = bottom_raw.max(top.saturating_add(1)).min(height);
    if right <= left || bottom <= top {
        return None;
    }
    Some([left, top, right - left, bottom - top])
}

/// Exact union pixel area of axis-aligned rectangles via sweep-line (zero overlap double-counting).
fn union_rect_area(rects: &[[u32; 4]]) -> u64 {
    if rects.is_empty() {
        return 0;
    }
    let mut xs: Vec<u64> = Vec::with_capacity(rects.len() * 2);
    for &[x, _, w, _] in rects {
        xs.push(u64::from(x));
        xs.push(u64::from(x) + u64::from(w));
    }
    xs.sort_unstable();
    xs.dedup();
    let mut ys: Vec<(u64, u64)> = Vec::with_capacity(rects.len());
    let mut area = 0_u64;
    for strip in xs.windows(2) {
        let x0 = strip[0];
        let x1 = strip[1];
        ys.clear();
        for &[x, y, w, h] in rects {
            let rx0 = u64::from(x);
            let rx1 = rx0 + u64::from(w);
            if rx0 <= x0 && x0 < rx1 {
                ys.push((u64::from(y), u64::from(y) + u64::from(h)));
            }
        }
        ys.sort_unstable();
        let mut cur_end = 0_u64;
        let mut covered_h = 0_u64;
        for &(top, bot) in &ys {
            covered_h += bot.saturating_sub(top.max(cur_end));
            cur_end = cur_end.max(bot);
        }
        area += (x1 - x0) * covered_h;
    }
    area
}

fn compute_ppm(masked: u64, total: u64) -> u32 {
    if total == 0 {
        return 1_000_000;
    }
    if masked >= total {
        return 1_000_000;
    }
    let scaled = (u128::from(masked) * 1_000_000_u128) / u128::from(total);
    u32::try_from(scaled).unwrap_or(1_000_000)
}

fn px_to_upx_ceil(px: f64) -> u64 {
    if !px.is_finite() || px <= 0.0 {
        return 0;
    }
    let scaled = (px * 1_000_000.0).ceil();
    if scaled >= (u64::MAX as f64) {
        u64::MAX
    } else {
        scaled as u64
    }
}

fn zero_margin_breakdown(policy: &MarginBudgetPolicy) -> MarginBreakdown {
    let floor_upx = u64::from(policy.min_policy_margin_px) * 1_000_000;
    let curv_upx = u64::from(policy.extra_curvature_margin_px) * 1_000_000;
    let total_px = policy
        .min_policy_margin_px
        .saturating_add(policy.extra_curvature_margin_px);
    MarginBreakdown {
        policy_floor_upx: floor_upx,
        curvature_slack_upx: curv_upx,
        intrinsics_residual_upx: 0,
        intrinsics_cov_u_upx: 0,
        intrinsics_cov_v_upx: 0,
        extrinsics_u_upx: 0,
        extrinsics_v_upx: 0,
        world_anchor_u_upx: 0,
        world_anchor_v_upx: 0,
        float_fixed_discrepancy_upx: 0,
        total_margin_u_px: total_px,
        total_margin_v_px: total_px,
    }
}

fn classify_intrinsics_error(err: &CalibrationLifecycleError) -> FailClosedTrigger {
    let msg = err.to_string().to_ascii_lowercase();
    if msg.contains("uncalibrated") || msg.contains("staged only") {
        FailClosedTrigger::CameraUncalibrated
    } else if msg.contains("expired") || msg.contains("validity") {
        FailClosedTrigger::IntrinsicsExpired
    } else {
        FailClosedTrigger::IntrinsicsInvalidatedOrDrifted
    }
}

/// Verifies every bound intrinsics and cross-camera extrinsics certificate for `device_id` is
/// STILL active, valid at `now`, non-tombstoned, and digest-identical in `cal_authority`!
fn verify_camera_dependencies_live(
    cal_authority: &CalibrationAuthority,
    device_id: &DeviceId,
    deps: &BoundCalibrationDependencies,
    now: TimestampNs,
) -> Result<(), FailClosedTrigger> {
    let Some(expected_intr_digest) = deps.intrinsics_digest else {
        return Err(FailClosedTrigger::CameraUncalibrated);
    };
    if cal_authority.is_tombstoned(expected_intr_digest) {
        return Err(FailClosedTrigger::IntrinsicsInvalidatedOrDrifted);
    }
    let live_intr = cal_authority
        .require_valid_intrinsics(device_id, now)
        .map_err(|e| classify_intrinsics_error(&e))?;
    if live_intr.certificate_digest != expected_intr_digest {
        return Err(FailClosedTrigger::IntrinsicsInvalidatedOrDrifted);
    }
    for (pair, expected_ext_digest, _) in &deps.extrinsics_bindings {
        if cal_authority.is_tombstoned(*expected_ext_digest) {
            return Err(FailClosedTrigger::ExtrinsicsInvalidatedOrDrifted);
        }
        let live_ext = cal_authority
            .require_valid_extrinsics(pair, now)
            .map_err(|_| FailClosedTrigger::ExtrinsicsInvalidatedOrDrifted)?;
        if live_ext.certificate_digest != *expected_ext_digest {
            return Err(FailClosedTrigger::ExtrinsicsInvalidatedOrDrifted);
        }
    }
    Ok(())
}

fn validate_mask_generation(generation: &str) -> Result<(), PrivacyMaskReprojectionError> {
    if generation.is_empty()
        || generation.len() > 128
        || !generation
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
    {
        return Err(PrivacyMaskReprojectionError::InvalidInput {
            detail: "mask_generation must be 1..=128 printable ASCII bytes".to_string(),
        });
    }
    let lower = generation.to_ascii_lowercase();
    if lower
        .split(|c: char| !c.is_alphanumeric())
        .any(|tok| tok == "latest")
    {
        return Err(PrivacyMaskReprojectionError::StaleGeneration {
            expected: "immutable_pinned_mask_generation".to_string(),
            observed: generation.to_string(),
        });
    }
    Ok(())
}

fn push_bounded_history<T>(history: &mut VecDeque<T>, item: T, limit: usize) {
    if history.len() >= limit {
        let _ = history.pop_front();
    }
    history.push_back(item);
}

fn compute_plan_digest(
    request: &ReprojectionRequest,
    dependencies: &BoundCalibrationDependencies,
    policy_digest: Option<ContentDigest>,
    fail_closed_full_frame: bool,
    fail_closed_trigger: Option<FailClosedTrigger>,
    impact: &MaskCoverageImpact,
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(PMR_PLAN_TAG);
    enc.text(request.device_id.as_str());
    enc.text(request.sensor_id.as_str());
    enc.text(&request.mask_generation);
    request.margin_policy.encode_canonical_body(&mut enc);
    enc.u64(request.zones.len() as u64);
    for z in &request.zones {
        z.encode_canonical_body(&mut enc);
    }
    dependencies.encode_canonical(&mut enc);
    encode_opt_digest(&mut enc, policy_digest);
    enc.bool(fail_closed_full_frame);
    match fail_closed_trigger {
        Some(t) => {
            enc.bool(true);
            enc.tag(t.tag());
        }
        None => enc.bool(false),
    }
    enc.u32(impact.resolution[0]);
    enc.u32(impact.resolution[1]);
    enc.u64(impact.nominal_masked_pixels);
    enc.u64(impact.enforced_masked_pixels);
    enc.bool(impact.overcollection_warning);
    enc.u64(impact.monitored_zone_impacts.len() as u64);
    for (zone_id, masking) in &impact.monitored_zone_impacts {
        enc.text(zone_id);
        let tag = match masking {
            ZoneMasking::Unmasked => 0_u8,
            ZoneMasking::Partial => 1_u8,
            ZoneMasking::Full => 2_u8,
        };
        enc.tag(tag);
    }
    ContentDigest::sha256(&enc.finish())
}

fn compute_pmr_request_digest(
    op: PrivacyMaskReprojectionOp,
    resource: &str,
    target_digest: ContentDigest,
    mask_gen: &str,
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(PMR_RECEIPT_TAG);
    enc.text("request");
    enc.text(op.as_str());
    enc.text(resource);
    enc.digest(target_digest);
    enc.text(mask_gen);
    ContentDigest::sha256(&enc.finish())
}

fn compute_drift_check_fingerprint(
    actor_region: &str,
    device_id: &DeviceId,
    fallback_sensor: &SensorId,
    fallback_res: [u32; 2],
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(PMR_IDEM_TAG);
    enc.text(actor_region);
    enc.text(device_id.as_str());
    enc.text(fallback_sensor.as_str());
    enc.u32(fallback_res[0]);
    enc.u32(fallback_res[1]);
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
) -> Result<Option<ContentDigest>, PrivacyMaskReprojectionError> {
    let present = dec
        .bool()
        .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
            detail: "truncated optional digest flag".to_string(),
        })?;
    if present {
        Ok(Some(dec.digest().map_err(|_| {
            PrivacyMaskReprojectionError::StateTampered {
                detail: "truncated optional digest".to_string(),
            }
        })?))
    } else {
        Ok(None)
    }
}

fn encode_camera_mask_snapshot_entry(enc: &mut CanonicalEncoder, c: &CameraMaskSnapshotEntry) {
    enc.text(c.device_id.as_str());
    enc.tag(c.state_tag);
    match &c.mask_generation {
        Some(g) => {
            enc.bool(true);
            enc.text(g);
        }
        None => enc.bool(false),
    }
    match &c.policy_bytes {
        Some(b) => {
            enc.bool(true);
            enc.bytes(b);
        }
        None => enc.bool(false),
    }
    encode_opt_digest(enc, c.policy_digest);
    encode_opt_digest(enc, c.aux_digest);
    match &c.sensor_id {
        Some(s) => {
            enc.bool(true);
            enc.text(s.as_str());
        }
        None => enc.bool(false),
    }
    match c.resolution {
        Some([w, h]) => {
            enc.bool(true);
            enc.u32(w);
            enc.u32(h);
        }
        None => enc.bool(false),
    }
    match c.fail_closed_trigger {
        Some(t) => {
            enc.bool(true);
            enc.tag(t.tag());
        }
        None => enc.bool(false),
    }
    match &c.dependencies {
        Some(d) => {
            enc.bool(true);
            d.encode_canonical(enc);
        }
        None => enc.bool(false),
    }
    enc.u64(c.enforced_masked_pixels);
    enc.u64(c.nominal_masked_pixels);
    enc.bool(c.overcollection_warning);
    enc.i128(c.updated_at.0);
}

fn decode_camera_mask_snapshot_entry(
    dec: &mut CanonicalDecoder<'_>,
) -> Result<CameraMaskSnapshotEntry, PrivacyMaskReprojectionError> {
    let device_id = DeviceId::parse(
        dec.text()
            .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
                detail: "truncated camera device_id".to_string(),
            })?
            .to_string(),
    )
    .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
        detail: "invalid camera device_id in snapshot".to_string(),
    })?;
    let state_tag = dec
        .tag()
        .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
            detail: "truncated state_tag".to_string(),
        })?;
    let mask_generation =
        if dec
            .bool()
            .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
                detail: "truncated mask_generation flag".to_string(),
            })?
        {
            Some(
                dec.text()
                    .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
                        detail: "truncated mask_generation".to_string(),
                    })?
                    .to_string(),
            )
        } else {
            None
        };
    let policy_bytes = if dec
        .bool()
        .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
            detail: "truncated policy_bytes flag".to_string(),
        })? {
        Some(
            dec.bytes()
                .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
                    detail: "truncated policy_bytes".to_string(),
                })?
                .to_vec(),
        )
    } else {
        None
    };
    let policy_digest = decode_opt_digest(dec)?;
    let aux_digest = decode_opt_digest(dec)?;
    let sensor_id = if dec
        .bool()
        .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
            detail: "truncated sensor_id flag".to_string(),
        })? {
        Some(
            SensorId::parse(
                dec.text()
                    .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
                        detail: "truncated sensor_id".to_string(),
                    })?
                    .to_string(),
            )
            .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
                detail: "invalid sensor_id in snapshot".to_string(),
            })?,
        )
    } else {
        None
    };
    let resolution = if dec
        .bool()
        .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
            detail: "truncated resolution flag".to_string(),
        })? {
        let w = dec
            .u32()
            .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
                detail: "truncated resolution width".to_string(),
            })?;
        let h = dec
            .u32()
            .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
                detail: "truncated resolution height".to_string(),
            })?;
        Some([w, h])
    } else {
        None
    };
    let fail_closed_trigger =
        if dec
            .bool()
            .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
                detail: "truncated trigger flag".to_string(),
            })?
        {
            let tag = dec
                .tag()
                .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
                    detail: "truncated trigger tag".to_string(),
                })?;
            Some(FailClosedTrigger::from_tag(tag)?)
        } else {
            None
        };
    let dependencies = if dec
        .bool()
        .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
            detail: "truncated dependencies flag".to_string(),
        })? {
        Some(BoundCalibrationDependencies::decode_canonical(dec)?)
    } else {
        None
    };
    let enforced_masked_pixels =
        dec.u64()
            .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
                detail: "truncated enforced_masked_pixels".to_string(),
            })?;
    let nominal_masked_pixels =
        dec.u64()
            .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
                detail: "truncated nominal_masked_pixels".to_string(),
            })?;
    let overcollection_warning =
        dec.bool()
            .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
                detail: "truncated overcollection_warning".to_string(),
            })?;
    let updated_at =
        TimestampNs(
            dec.i128()
                .map_err(|_| PrivacyMaskReprojectionError::StateTampered {
                    detail: "truncated updated_at".to_string(),
                })?,
        );
    Ok(CameraMaskSnapshotEntry {
        device_id,
        state_tag,
        mask_generation,
        policy_bytes,
        policy_digest,
        aux_digest,
        sensor_id,
        resolution,
        fail_closed_trigger,
        dependencies,
        enforced_masked_pixels,
        nominal_masked_pixels,
        overcollection_warning,
        updated_at,
    })
}

fn compute_pmr_snapshot_digest(
    site_id: &str,
    cameras: &[CameraMaskSnapshotEntry],
    seen_mask_generations: &BTreeSet<String>,
    captured_at: TimestampNs,
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(PMR_SNAP_TAG);
    enc.text(site_id);
    enc.u64(cameras.len() as u64);
    for c in cameras {
        encode_camera_mask_snapshot_entry(&mut enc, c);
    }
    enc.u64(seen_mask_generations.len() as u64);
    for g in seen_mask_generations {
        enc.text(g);
    }
    enc.i128(captured_at.0);
    ContentDigest::sha256(&enc.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_canonical_roundtrip_and_tamper_refusal() -> Result<(), Box<dyn std::error::Error>> {
        let auth = PrivacyMaskReprojectionAuthority::open("site:pmr-unit", "audit:pmr-unit", 64)?;
        let snap = auth.snapshot(TimestampNs(10_000));
        let wire = snap.to_canonical_bytes()?;
        let decoded = PrivacyMaskReprojectionSnapshot::from_canonical_bytes(&wire)?;
        assert_eq!(decoded, snap);

        let mut tampered = wire;
        let idx = tampered.len() / 2;
        tampered[idx] ^= 0x01;
        let err = PrivacyMaskReprojectionSnapshot::from_canonical_bytes(&tampered)
            .err()
            .ok_or("expected tamper refusal")?;
        assert_eq!(err.error_id(), ERR_PMR_STATE_TAMPERED_001);
        Ok(())
    }

    #[test]
    fn union_rect_area_and_latest_generation_refusal() -> Result<(), Box<dyn std::error::Error>> {
        // Two overlapping 100x100 squares sharing a 50x100 overlap -> union is 150x100 = 15_000!
        let area = union_rect_area(&[[0, 0, 100, 100], [50, 0, 100, 100]]);
        assert_eq!(area, 15_000);
        assert_eq!(
            validate_mask_generation("mask:cam1:latest")
                .err()
                .map(|e| e.error_id()),
            Some(ERR_PMR_STALE_GENERATION_001)
        );
        Ok(())
    }
}
