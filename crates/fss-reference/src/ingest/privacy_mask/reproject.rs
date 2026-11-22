#![forbid(unsafe_code)]
//! Uncertainty-aware privacy-mask reprojection with conservative safety margins
//! (FSS-092 / `fss-x4a.17.5`, WP-110).
//!
//! Composes directly with:
//! - FSS-089 [`IntrinsicsCertificate`] and [`CameraIntrinsics`] (`Fixed64` + `f64` oracle),
//! - FSS-090 [`ExtrinsicsCertificate`] and [`RigidTransform3D`],
//! - FSS-091 [`CalibrationRollbackManager`] and [`ActiveCalibrationSnapshot`],
//! - GOAL-009 [`PrivacyMaskPolicy`], [`MaskBinding`], and [`crate::ingest::privacy_mask::enforce`].
//!
//! Core guarantees (`INV-004`, `INV-016`, `INV-054`, `INV-063`, `RISK-015`):
//! - **Fail-closed on calibration drift or withdrawal:** when the active calibration
//!   is absent, invalidated, expired, contradicted, or mismatched with the supplied
//!   intrinsics/extrinsics certificates, reprojection refuses to emit an unmasked fallback
//!   and instead returns [`ReprojectionState::BlockedFailClosed`] with a full-frame
//!   fail-closed [`PrivacyMaskPolicy`] covering `[0, 0, width, height]`.
//! - **Conservative outward safety margins:** every projected zone is expanded outward
//!   by a decomposed micro-pixel uncertainty margin combining intrinsics max residual,
//!   $k\sigma$ intrinsics covariance propagation, optional extrinsics residual and 6-DOF
//!   pose uncertainty at the zone's minimum depth, the exact `Fixed64`-vs-`f64` oracle
//!   discrepancy, and the operator minimum safety floor, rounded strictly upward (`ceil`).
//!   Increasing uncertainty monotonically widens masks and never shrinks them.
//! - **Curved distortion edge sampling:** straight 3D edges bow under radial lens
//!   distortion (Brown-Conrady / Kannala-Brandt); every polygon edge is subdivided
//!   before bounding so barrel distortion never causes boundary under-masking.
//! - **Distinct lifecycle states & deterministic crash recovery:** staged, previewed
//!   (provisional), committed, blocked-fail-closed, cancelled, indeterminate, and failed
//!   outcomes remain type-distinct, gated by explicit [`EffectAuthority`] and monotonic
//!   lease fencing, and persisted in a canonical hash-chained journal replayable
//!   byte-identically via [`PrivacyMaskReprojector::replay_journal`].

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use fss_core::effect::EffectAuthority;
use fss_core::{
    CalibrationGeneration, CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder,
    ContentDigest, ContractError, DigestAlgorithm, OperationId, ResourcePressure, SensorId,
    TimestampNs,
};

use crate::calibration::rollback::{
    ActiveCalibrationSnapshot, CalibrationRollbackManager, SensorCropRect,
};
use crate::calibration::{
    CameraIntrinsics, DistortionModel, Fixed64, IntrinsicsCertificate, MICRO_UNIT_SCALE,
};
use crate::extrinsics::ExtrinsicsCertificate;
use crate::ingest::privacy_mask::enforce::ZoneMasking;
use crate::ingest::privacy_mask::{MAX_MASK_DIMENSION, MAX_MASK_REGIONS, PrivacyMaskPolicy};

/// Maximum number of 3D privacy zones per reprojection request (matches `MAX_MASK_REGIONS`).
pub const MAX_REPROJECTION_ZONES: usize = MAX_MASK_REGIONS;
/// Maximum number of 3D vertices per privacy zone.
pub const MAX_VERTICES_PER_ZONE: usize = 16;
/// Minimum number of 3D vertices defining a valid privacy zone.
pub const MIN_VERTICES_PER_ZONE: usize = 3;
/// Maximum edge subdivisions per edge for curved-lens distortion sampling.
pub const MAX_EDGE_SUBDIVISIONS: u32 = 16;
/// Maximum allowed uncertainty margin expansion in pixels.
pub const MAX_MARGIN_PX: u32 = 512;
/// Maximum UTF-8 byte length for zone, receipt, and reason labels.
pub const MAX_REPROJECT_LABEL_BYTES: usize = 128;
/// Maximum retained journal entries in one reprojector instance.
pub const MAX_REPROJECT_JOURNAL_ENTRIES: usize = 8_192;
/// Maximum work units per single reprojection operation.
pub const MAX_REPROJECTION_WORK_BUDGET: u64 = 100_000;
/// Required capability label for authorizing privacy-mask reprojection commits.
pub const CAP_PRIVACY_MASK_REPROJECT: &str = "privacy:mask:reproject";
/// Required capability label for previewing privacy-mask reprojection.
pub const CAP_PRIVACY_MASK_PREVIEW: &str = "privacy:mask:preview";

/// Minimum coordinate magnitude in millimeters (1000 km bound prevents overflow).
pub const MAX_WORLD_COORD_MM: i32 = 1_000_000_000;

/// One named 3D privacy volume defined by 3..=[`MAX_VERTICES_PER_ZONE`] vertices
/// in millimeters (`[X, Y, Z]`), either in the target camera frame or in the
/// source/world frame mapped by an [`ExtrinsicsCertificate`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrivacyZone3D {
    /// Stable operator-assigned identifier for this privacy zone.
    pub zone_id: String,
    /// Ordered 3D vertices in millimeters (`[X, Y, Z]`).
    pub vertices_mm: Vec<[i32; 3]>,
}

impl PrivacyZone3D {
    /// Validates and constructs a 3D privacy zone.
    pub fn new(
        zone_id: impl Into<String>,
        vertices_mm: Vec<[i32; 3]>,
    ) -> Result<Self, MaskReprojectionError> {
        let zone_id = zone_id.into();
        let zone = Self {
            zone_id,
            vertices_mm,
        };
        zone.validate()?;
        Ok(zone)
    }

    /// Validates identifier, vertex count bounds, coordinate bounds, and non-degeneracy.
    pub fn validate(&self) -> Result<(), MaskReprojectionError> {
        validate_label("zone_id", &self.zone_id)?;
        if self.vertices_mm.len() < MIN_VERTICES_PER_ZONE {
            return Err(MaskReprojectionError::InvalidInput {
                field: "vertices_mm",
                detail: format!(
                    "zone '{}' requires at least {MIN_VERTICES_PER_ZONE} vertices",
                    self.zone_id
                ),
            });
        }
        if self.vertices_mm.len() > MAX_VERTICES_PER_ZONE {
            return Err(MaskReprojectionError::CapacityExceeded {
                bound: "MAX_VERTICES_PER_ZONE",
                limit: MAX_VERTICES_PER_ZONE,
            });
        }
        let mut min_pt = [i32::MAX; 3];
        let mut max_pt = [i32::MIN; 3];
        for v in &self.vertices_mm {
            for axis in 0..3 {
                if v[axis].saturating_abs() > MAX_WORLD_COORD_MM {
                    return Err(MaskReprojectionError::InvalidInput {
                        field: "vertices_mm",
                        detail: format!(
                            "vertex coordinate {} exceeds MAX_WORLD_COORD_MM ({MAX_WORLD_COORD_MM})",
                            v[axis]
                        ),
                    });
                }
                min_pt[axis] = min_pt[axis].min(v[axis]);
                max_pt[axis] = max_pt[axis].max(v[axis]);
            }
        }
        if min_pt == max_pt {
            return Err(MaskReprojectionError::InvalidInput {
                field: "vertices_mm",
                detail: format!(
                    "zone '{}' is degenerate (all vertices identical)",
                    self.zone_id
                ),
            });
        }
        Ok(())
    }

    /// Returns a canonical SHA-256 digest of this 3D zone.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.privacy_zone_3d.v1");
        self.encode_canonical(&mut enc);
        ContentDigest::sha256(&enc.finish())
    }
}

impl CanonicalEncode for PrivacyZone3D {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.zone_id);
        encoder.u64(self.vertices_mm.len() as u64);
        for v in &self.vertices_mm {
            encoder.i128(i128::from(v[0]));
            encoder.i128(i128::from(v[1]));
            encoder.i128(i128::from(v[2]));
        }
    }
}

impl CanonicalDecode for PrivacyZone3D {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let zone_id = decoder.text()?.to_owned();
        let count =
            usize::try_from(decoder.u64()?).map_err(|_| ContractError::InvalidIdentifier)?;
        if count > MAX_VERTICES_PER_ZONE {
            return Err(ContractError::InvalidIdentifier);
        }
        let mut vertices_mm = Vec::with_capacity(count);
        for _ in 0..count {
            let x = i32::try_from(decoder.i128()?).map_err(|_| ContractError::InvalidIdentifier)?;
            let y = i32::try_from(decoder.i128()?).map_err(|_| ContractError::InvalidIdentifier)?;
            let z = i32::try_from(decoder.i128()?).map_err(|_| ContractError::InvalidIdentifier)?;
            vertices_mm.push([x, y, z]);
        }
        Ok(Self {
            zone_id,
            vertices_mm,
        })
    }
}

/// Configuration governing conservative safety-margin calculation and resource bounds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReprojectionMarginConfig {
    /// Standard-deviation multiplier `k` applied to covariance propagation (`1..=6`, default `3`).
    pub sigma_multiplier: u32,
    /// Operator-enforced minimum outward margin floor in micro-pixels (default `2_000_000` = 2 px).
    pub operator_min_margin_upx: u64,
    /// Number of equal intervals sampled along each polygon edge (`1..=16`, default `8`).
    pub edge_subdivisions: u32,
    /// Minimum positive camera-frame depth in millimeters for near-plane clipping (`10..=100_000`).
    pub min_depth_mm: i32,
    /// Upper bound on total outward pixel expansion (`1..=512`, default `128`).
    pub max_margin_px: u32,
    /// Deterministic work-unit budget ceiling for one reprojection call.
    pub work_budget: u64,
    /// Whether blocked/invalidated calibration should produce an explicit full-frame fail-closed mask.
    pub fail_closed_full_frame_on_invalidation: bool,
    /// Whether speculative preview/reprojection refuses execution under `ResourcePressure::Critical`
    /// (fail-closed full-frame safety fallback remains permitted).
    pub refuse_speculative_under_critical_pressure: bool,
}

impl Default for ReprojectionMarginConfig {
    fn default() -> Self {
        Self {
            sigma_multiplier: 3,
            operator_min_margin_upx: 2_000_000,
            edge_subdivisions: 8,
            min_depth_mm: 100,
            max_margin_px: 128,
            work_budget: 16_384,
            fail_closed_full_frame_on_invalidation: true,
            refuse_speculative_under_critical_pressure: true,
        }
    }
}

impl ReprojectionMarginConfig {
    /// Validates all configuration bounds.
    pub fn validate(&self) -> Result<(), MaskReprojectionError> {
        if self.sigma_multiplier == 0 || self.sigma_multiplier > 6 {
            return Err(MaskReprojectionError::InvalidInput {
                field: "sigma_multiplier",
                detail: "must be in 1..=6".to_owned(),
            });
        }
        if self.edge_subdivisions == 0 || self.edge_subdivisions > MAX_EDGE_SUBDIVISIONS {
            return Err(MaskReprojectionError::InvalidInput {
                field: "edge_subdivisions",
                detail: format!("must be in 1..={MAX_EDGE_SUBDIVISIONS}"),
            });
        }
        if self.min_depth_mm < 10 || self.min_depth_mm > 100_000 {
            return Err(MaskReprojectionError::InvalidInput {
                field: "min_depth_mm",
                detail: "must be in 10..=100000 mm".to_owned(),
            });
        }
        if self.max_margin_px == 0 || self.max_margin_px > MAX_MARGIN_PX {
            return Err(MaskReprojectionError::InvalidInput {
                field: "max_margin_px",
                detail: format!("must be in 1..={MAX_MARGIN_PX}"),
            });
        }
        if self.work_budget == 0 || self.work_budget > MAX_REPROJECTION_WORK_BUDGET {
            return Err(MaskReprojectionError::InvalidInput {
                field: "work_budget",
                detail: format!("must be in 1..={MAX_REPROJECTION_WORK_BUDGET}"),
            });
        }
        Ok(())
    }
}

/// Decomposed, auditable uncertainty margin breakdown in micro-pixels (`1 px = 1_000_000 upx`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MarginBreakdown {
    /// Worst-case certified intrinsics reprojection residual (`max_reprojection_error_upx`).
    pub intrinsics_residual_upx: u64,
    /// Conservative $k\sigma$ pixel uncertainty propagated from intrinsics covariance.
    pub intrinsics_covariance_upx: u64,
    /// Worst-case certified extrinsics reprojection residual (0 if single-camera).
    pub extrinsics_residual_upx: u64,
    /// Conservative $k\sigma$ pixel uncertainty propagated from 6-DOF extrinsics pose covariance + 3D alignment RMSE.
    pub extrinsics_pose_upx: u64,
    /// Worst-case observed discrepancy between `Fixed64` and `f64` oracle projections.
    pub fixed_vs_oracle_upx: u64,
    /// Operator-configured minimum outward safety floor.
    pub operator_floor_upx: u64,
    /// Total uncertainty margin before integer ceiling: `max(operator_floor_upx, sum of uncertainty terms)`.
    pub total_margin_upx: u64,
    /// Final integer outward expansion in whole pixels (`ceil(total_margin_upx / 1_000_000)`).
    pub applied_margin_px: u32,
}

impl MarginBreakdown {
    /// Computes `total_margin_upx` and `applied_margin_px` conservatively, failing if the
    /// required safety margin exceeds `max_margin_px` (refusing to silently under-mask).
    #[allow(clippy::too_many_arguments)]
    pub fn finalize(
        intrinsics_residual_upx: u64,
        intrinsics_covariance_upx: u64,
        extrinsics_residual_upx: u64,
        extrinsics_pose_upx: u64,
        fixed_vs_oracle_upx: u64,
        operator_floor_upx: u64,
        max_margin_px: u32,
    ) -> Result<Self, MaskReprojectionError> {
        let uncertainty_sum = intrinsics_residual_upx
            .saturating_add(intrinsics_covariance_upx)
            .saturating_add(extrinsics_residual_upx)
            .saturating_add(extrinsics_pose_upx)
            .saturating_add(fixed_vs_oracle_upx);
        // Never fall below the operator floor, and never ignore uncertainty above it:
        // adding the floor to uncertainty ensures increasing either term strictly preserves monotonicity.
        let total_margin_upx = uncertainty_sum.saturating_add(operator_floor_upx);
        let scale = MICRO_UNIT_SCALE as u64;
        let ceil_px_u64 = total_margin_upx.div_ceil(scale);
        let applied_margin_px = u32::try_from(ceil_px_u64).map_err(|_| {
            MaskReprojectionError::MarginExceedsSafetyCeiling {
                required_px: u32::MAX,
                max_margin_px,
            }
        })?;
        if applied_margin_px > max_margin_px {
            return Err(MaskReprojectionError::MarginExceedsSafetyCeiling {
                required_px: applied_margin_px,
                max_margin_px,
            });
        }
        Ok(Self {
            intrinsics_residual_upx,
            intrinsics_covariance_upx,
            extrinsics_residual_upx,
            extrinsics_pose_upx,
            fixed_vs_oracle_upx,
            operator_floor_upx,
            total_margin_upx,
            applied_margin_px,
        })
    }
}

impl CanonicalEncode for MarginBreakdown {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u64(self.intrinsics_residual_upx);
        encoder.u64(self.intrinsics_covariance_upx);
        encoder.u64(self.extrinsics_residual_upx);
        encoder.u64(self.extrinsics_pose_upx);
        encoder.u64(self.fixed_vs_oracle_upx);
        encoder.u64(self.operator_floor_upx);
        encoder.u64(self.total_margin_upx);
        encoder.u32(self.applied_margin_px);
    }
}

impl CanonicalDecode for MarginBreakdown {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Ok(Self {
            intrinsics_residual_upx: decoder.u64()?,
            intrinsics_covariance_upx: decoder.u64()?,
            extrinsics_residual_upx: decoder.u64()?,
            extrinsics_pose_upx: decoder.u64()?,
            fixed_vs_oracle_upx: decoder.u64()?,
            operator_floor_upx: decoder.u64()?,
            total_margin_upx: decoder.u64()?,
            applied_margin_px: decoder.u32()?,
        })
    }
}

/// Geometric disposition of one reprojected privacy zone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ZoneProjectionDisposition {
    /// All sampled vertices/edges lay strictly in front of the near plane and intersected the frame.
    Projected,
    /// Zone straddled the near camera plane and was conservatively clipped and expanded to frame edges.
    ClippedToNearPlane,
    /// Every vertex of the zone lay strictly behind the camera optical plane (`Z <= 0`).
    BehindCamera,
    /// Zone projected cleanly in front of the camera, and even after conservative margin expansion
    /// fell completely outside `[0, width) x [0, height)`.
    OutsideFrame,
}

impl ZoneProjectionDisposition {
    /// Stable snake_case spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Projected => "projected",
            Self::ClippedToNearPlane => "clipped_to_near_plane",
            Self::BehindCamera => "behind_camera",
            Self::OutsideFrame => "outside_frame",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Projected => 1,
            Self::ClippedToNearPlane => 2,
            Self::BehindCamera => 3,
            Self::OutsideFrame => 4,
        }
    }

    const fn from_tag(tag: u8) -> Result<Self, ContractError> {
        match tag {
            1 => Ok(Self::Projected),
            2 => Ok(Self::ClippedToNearPlane),
            3 => Ok(Self::BehindCamera),
            4 => Ok(Self::OutsideFrame),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

/// Per-zone reprojection report detailing nominal bounds, conservative expanded bounds,
/// uncertainty breakdown, and oracle cross-check discrepancy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ZoneReprojectionReport {
    /// Stable privacy zone identifier.
    pub zone_id: String,
    /// Geometric projection disposition.
    pub disposition: ZoneProjectionDisposition,
    /// Clamped nominal bounding box `[x, y, width, height]` prior to margin expansion, if visible.
    pub nominal_rect: Option<[u32; 4]>,
    /// Clamped conservative bounding box `[x, y, width, height]` after outward margin expansion, if visible.
    pub expanded_rect: Option<[u32; 4]>,
    /// Uncertainty margin breakdown applied to this zone.
    pub margin: MarginBreakdown,
    /// Minimum camera-frame depth encountered among visible samples in millimeters (0 if behind camera).
    pub min_depth_mm: u64,
    /// Maximum normalized image-plane radius `r = sqrt(x^2 + y^2)` in micro-units (`10^-6`).
    pub max_normalized_radius_u: u64,
    /// Number of vertex and edge-subdivision samples evaluated for this zone.
    pub samples_evaluated: u32,
    /// Worst-case `Fixed64` vs `f64` discrepancy observed across all evaluated samples in micro-pixels.
    pub max_fixed_vs_oracle_upx: u64,
}

impl CanonicalEncode for ZoneReprojectionReport {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.zone_id);
        encoder.u8(self.disposition.tag());
        encode_opt_rect(encoder, self.nominal_rect);
        encode_opt_rect(encoder, self.expanded_rect);
        self.margin.encode_canonical(encoder);
        encoder.u64(self.min_depth_mm);
        encoder.u64(self.max_normalized_radius_u);
        encoder.u32(self.samples_evaluated);
        encoder.u64(self.max_fixed_vs_oracle_upx);
    }
}

impl CanonicalDecode for ZoneReprojectionReport {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Ok(Self {
            zone_id: decoder.text()?.to_owned(),
            disposition: ZoneProjectionDisposition::from_tag(decoder.u8()?)?,
            nominal_rect: decode_opt_rect(decoder)?,
            expanded_rect: decode_opt_rect(decoder)?,
            margin: MarginBreakdown::decode_canonical(decoder)?,
            min_depth_mm: decoder.u64()?,
            max_normalized_radius_u: decoder.u64()?,
            samples_evaluated: decoder.u32()?,
            max_fixed_vs_oracle_upx: decoder.u64()?,
        })
    }
}

/// Distinct lifecycle state of a privacy-mask reprojection operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReprojectionState {
    /// Request staged for two-phase commit; authority not yet finalized.
    Staged,
    /// Provisional read-only preview computed; no committed mask mutated.
    Previewed,
    /// Reprojected mask committed and bound to exact calibration generation.
    Committed,
    /// Fail-closed refusal triggered by invalid/stale/mismatched calibration; no unmasked fallback.
    BlockedFailClosed,
    /// Operation stopped at a cancellation checkpoint with zero committed state change.
    Cancelled,
    /// Commit outcome uncertain (e.g. lost ACK); blocks new commits until reconciled.
    Indeterminate,
    /// Terminal typed error.
    Failed,
}

impl ReprojectionState {
    /// Stable snake_case label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Staged => "staged",
            Self::Previewed => "previewed",
            Self::Committed => "committed",
            Self::BlockedFailClosed => "blocked_fail_closed",
            Self::Cancelled => "cancelled",
            Self::Indeterminate => "indeterminate",
            Self::Failed => "failed",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Staged => 1,
            Self::Previewed => 2,
            Self::Committed => 3,
            Self::BlockedFailClosed => 4,
            Self::Cancelled => 5,
            Self::Indeterminate => 6,
            Self::Failed => 7,
        }
    }

    const fn from_tag(tag: u8) -> Result<Self, ContractError> {
        match tag {
            1 => Ok(Self::Staged),
            2 => Ok(Self::Previewed),
            3 => Ok(Self::Committed),
            4 => Ok(Self::BlockedFailClosed),
            5 => Ok(Self::Cancelled),
            6 => Ok(Self::Indeterminate),
            7 => Ok(Self::Failed),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

/// Exact fail-closed reason explaining why reprojection could not proceed with calibrated bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FailClosedBlockReason {
    /// Active calibration was invalidated or withdrawn (RISK-015).
    CalibrationInvalidated,
    /// No calibration generation is active for this camera.
    NoActiveCalibration,
    /// Query timestamp falls outside the certificate's certified validity interval.
    CalibrationExpired,
    /// Supplied intrinsics certificate digest/generation disagrees with active snapshot.
    CertificateSnapshotMismatch,
    /// Supplied extrinsics certificate is not bound to the active calibration snapshot or mismatches.
    ExtrinsicsNotBoundOrMismatched,
    /// Physical device ID, device generation, or firmware generation mismatch.
    DeviceOrFirmwareMismatch,
    /// Stream resolution or crop disagrees with certified intrinsics/snapshot.
    ResolutionOrCropMismatch,
    /// A floating `"latest"` alias was encountered in a calibration identifier.
    LatestAliasProhibited,
    /// Explicit authority check failed (missing capability or stale lease fence).
    AuthorityDenied,
    /// Deterministic work budget was exhausted before completion.
    BudgetExhausted,
    /// Non-emergency speculative reprojection refused under critical resource pressure.
    ResourcePressureRefused,
}

impl FailClosedBlockReason {
    /// Stable snake_case label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CalibrationInvalidated => "calibration_invalidated",
            Self::NoActiveCalibration => "no_active_calibration",
            Self::CalibrationExpired => "calibration_expired",
            Self::CertificateSnapshotMismatch => "certificate_snapshot_mismatch",
            Self::ExtrinsicsNotBoundOrMismatched => "extrinsics_not_bound_or_mismatched",
            Self::DeviceOrFirmwareMismatch => "device_or_firmware_mismatch",
            Self::ResolutionOrCropMismatch => "resolution_or_crop_mismatch",
            Self::LatestAliasProhibited => "latest_alias_prohibited",
            Self::AuthorityDenied => "authority_denied",
            Self::BudgetExhausted => "budget_exhausted",
            Self::ResourcePressureRefused => "resource_pressure_refused",
        }
    }

    /// Actionable recovery guidance for operators and automated agents.
    #[must_use]
    pub const fn recovery_guidance(self) -> &'static str {
        match self {
            Self::CalibrationInvalidated => {
                "keep fail-closed full-frame privacy mask active; recalibrate or execute authorized hardware-compatible calibration rollback before resuming calibrated mask reprojection"
            }
            Self::NoActiveCalibration => {
                "keep fail-closed full-frame privacy mask active; activate a certified intrinsics generation before reprojecting masks"
            }
            Self::CalibrationExpired => {
                "keep fail-closed full-frame privacy mask active; renew calibration validity via fresh observation fitting"
            }
            Self::CertificateSnapshotMismatch => {
                "rebase onto the current ActiveCalibrationSnapshot and supply the exact matching IntrinsicsCertificate"
            }
            Self::ExtrinsicsNotBoundOrMismatched => {
                "supply an ExtrinsicsCertificate explicitly bound to the active calibration snapshot or recalibrate cross-camera pose"
            }
            Self::DeviceOrFirmwareMismatch => {
                "verify physical camera hardware/firmware generation and re-certify intrinsics before reprojection"
            }
            Self::ResolutionOrCropMismatch => {
                "align stream resolution/crop with certified intrinsics or declare a matching calibration generation"
            }
            Self::LatestAliasProhibited => {
                "pin an explicit immutable CalibrationGeneration identifier rather than 'latest'"
            }
            Self::AuthorityDenied => {
                "obtain explicit EffectAuthority with required capability and fresh monotonic lease_fence"
            }
            Self::BudgetExhausted => {
                "reduce zone/subdivision count or raise work_budget within MAX_REPROJECTION_WORK_BUDGET"
            }
            Self::ResourcePressureRefused => {
                "retain current or fail-closed full-frame privacy mask until resource pressure drops below Critical"
            }
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::CalibrationInvalidated => 1,
            Self::NoActiveCalibration => 2,
            Self::CalibrationExpired => 3,
            Self::CertificateSnapshotMismatch => 4,
            Self::ExtrinsicsNotBoundOrMismatched => 5,
            Self::DeviceOrFirmwareMismatch => 6,
            Self::ResolutionOrCropMismatch => 7,
            Self::LatestAliasProhibited => 8,
            Self::AuthorityDenied => 9,
            Self::BudgetExhausted => 10,
            Self::ResourcePressureRefused => 11,
        }
    }

    const fn from_tag(tag: u8) -> Result<Self, ContractError> {
        match tag {
            1 => Ok(Self::CalibrationInvalidated),
            2 => Ok(Self::NoActiveCalibration),
            3 => Ok(Self::CalibrationExpired),
            4 => Ok(Self::CertificateSnapshotMismatch),
            5 => Ok(Self::ExtrinsicsNotBoundOrMismatched),
            6 => Ok(Self::DeviceOrFirmwareMismatch),
            7 => Ok(Self::ResolutionOrCropMismatch),
            8 => Ok(Self::LatestAliasProhibited),
            9 => Ok(Self::AuthorityDenied),
            10 => Ok(Self::BudgetExhausted),
            11 => Ok(Self::ResourcePressureRefused),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

/// Typed errors for privacy-mask reprojection validation, authority, and state transitions.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MaskReprojectionError {
    /// Invalid or malformed input parameter.
    InvalidInput {
        /// Field name.
        field: &'static str,
        /// Human-readable reason.
        detail: String,
    },
    /// Hard architectural bound exceeded.
    CapacityExceeded {
        /// Bound name.
        bound: &'static str,
        /// Maximum permitted count.
        limit: usize,
    },
    /// Required uncertainty safety margin exceeded `max_margin_px`; refuses to silently under-mask.
    MarginExceedsSafetyCeiling {
        /// Margin pixels required by certified uncertainty.
        required_px: u32,
        /// Configured ceiling.
        max_margin_px: u32,
    },
    /// Operation blocked fail-closed by calibration, authority, or pressure guard.
    BlockedFailClosed {
        /// Exact typed refusal reason.
        reason: FailClosedBlockReason,
        /// Additional diagnostic context.
        detail: String,
    },
    /// Operation cancelled before state mutation.
    Cancelled {
        /// Checkpoint label where cancellation was observed.
        checkpoint: &'static str,
    },
    /// Duplicate `OperationId` presented with a different canonical payload digest.
    OperationIdConflict {
        /// Conflicting operation identifier.
        operation_id: OperationId,
    },
    /// An unresolved indeterminate commit blocks new commits until reconciled.
    IndeterminatePending {
        /// Pending uncertain operation identifier.
        operation_id: OperationId,
    },
    /// Invalid transition in two-phase prepare/commit/reconcile workflow.
    InvalidTransition {
        /// Transition error detail.
        detail: String,
    },
    /// Underlying privacy-mask policy validation failure.
    Policy(String),
    /// Canonical codec or contract error.
    Contract(ContractError),
    /// Journal hash chain or replay verification failure.
    JournalCorrupted {
        /// Entry index where corruption was detected.
        entry_index: usize,
        /// Corruption detail.
        detail: String,
    },
}

impl MaskReprojectionError {
    /// Stable error identity aligned with `registries/ERRORS.md`.
    #[must_use]
    pub const fn stable_id(&self) -> &'static str {
        match self {
            Self::InvalidInput { .. } | Self::Policy(_) => "ERR-PRIVACY-MASK-POLICY-001",
            Self::CapacityExceeded { .. } => "ERR-PRIVACY-MASK-BOUND-001",
            Self::MarginExceedsSafetyCeiling { .. } => "ERR-PRIVACY-MASK-MARGIN-001",
            Self::BlockedFailClosed { reason, .. } => match reason {
                FailClosedBlockReason::ResolutionOrCropMismatch => {
                    "ERR-PRIVACY-MASK-RESOLUTION-001"
                }
                FailClosedBlockReason::AuthorityDenied => "ERR-PRIVACY-MASK-AUTHORITY-001",
                _ => "ERR-PRIVACY-MASK-REPROJECTION-BLOCKED-001",
            },
            Self::Cancelled { .. } => "ERR-PRIVACY-MASK-CANCELLED-001",
            Self::OperationIdConflict { .. } => "ERR-PRIVACY-MASK-IDEMPOTENCY-001",
            Self::IndeterminatePending { .. } => "ERR-PRIVACY-MASK-INDETERMINATE-001",
            Self::InvalidTransition { .. } => "ERR-PRIVACY-MASK-STATE-001",
            Self::Contract(_) | Self::JournalCorrupted { .. } => "ERR-PRIVACY-MASK-001",
        }
    }
}

impl fmt::Display for MaskReprojectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput { field, detail } => write!(f, "invalid input '{field}': {detail}"),
            Self::CapacityExceeded { bound, limit } => {
                write!(f, "capacity exceeded for {bound} (limit={limit})")
            }
            Self::MarginExceedsSafetyCeiling {
                required_px,
                max_margin_px,
            } => write!(
                f,
                "required conservative safety margin ({required_px} px) exceeds safety ceiling ({max_margin_px} px); refusing to under-mask"
            ),
            Self::BlockedFailClosed { reason, detail } => {
                write!(f, "fail-closed block ({}): {detail}", reason.as_str())
            }
            Self::Cancelled { checkpoint } => {
                write!(f, "reprojection cancelled at checkpoint '{checkpoint}'")
            }
            Self::OperationIdConflict { operation_id } => write!(
                f,
                "operation_id '{}' reused with conflicting payload",
                operation_id.as_str()
            ),
            Self::IndeterminatePending { operation_id } => write!(
                f,
                "indeterminate commit '{}' must be reconciled before new commits",
                operation_id.as_str()
            ),
            Self::InvalidTransition { detail } => write!(f, "invalid state transition: {detail}"),
            Self::Policy(detail) => write!(f, "privacy mask policy error: {detail}"),
            Self::Contract(err) => write!(f, "contract error: {err}"),
            Self::JournalCorrupted {
                entry_index,
                detail,
            } => write!(
                f,
                "reprojection journal corrupted at #{entry_index}: {detail}"
            ),
        }
    }
}

impl Error for MaskReprojectionError {}

impl From<ContractError> for MaskReprojectionError {
    fn from(value: ContractError) -> Self {
        Self::Contract(value)
    }
}

/// Canonical receipt emitted by every privacy-mask reprojection preview, block, or commit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrivacyMaskReprojectionReceipt {
    /// Stable receipt identifier.
    pub receipt_id: String,
    /// Target sensor identity.
    pub sensor_id: SensorId,
    /// Distinct lifecycle state.
    pub state: ReprojectionState,
    /// Fail-closed block reason, if `state == ReprojectionState::BlockedFailClosed`.
    pub block_reason: Option<FailClosedBlockReason>,
    /// Target calibration generation bound to this reprojection, if calibrated.
    pub calibration_generation: Option<CalibrationGeneration>,
    /// Monotonic calibration activation epoch from [`ActiveCalibrationSnapshot`], if calibrated.
    pub activation_epoch: Option<u64>,
    /// Cryptographic seal digest of the active [`IntrinsicsCertificate`], if calibrated.
    pub intrinsics_digest: Option<ContentDigest>,
    /// Optional bound cross-camera [`ExtrinsicsCertificate`] generation.
    pub extrinsics_generation: Option<CalibrationGeneration>,
    /// Optional bound cross-camera [`ExtrinsicsCertificate`] seal digest.
    pub extrinsics_digest: Option<ContentDigest>,
    /// Governing `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Principal that requested or authorized this operation.
    pub authority_principal: String,
    /// Evaluation timestamp.
    pub query_time: TimestampNs,
    /// Target frame resolution `[width, height]`.
    pub target_resolution: [u32; 2],
    /// Digest of source 3D zones or prior 2D policy.
    pub source_input_digest: ContentDigest,
    /// Digest of emitted [`PrivacyMaskPolicy`], if any rectangles were produced.
    pub reprojected_policy_digest: Option<ContentDigest>,
    /// Whether the emitted policy is an emergency full-frame fail-closed mask.
    pub fail_closed_full_frame: bool,
    /// Per-zone reprojection reports.
    pub zone_reports: Vec<ZoneReprojectionReport>,
    /// Exact count of masked pixels in the emitted policy (union across rectangles).
    pub masked_pixel_count: u64,
    /// Total pixels in target frame (`width * height`).
    pub frame_pixel_count: u64,
    /// Coverage cost of the privacy mask in parts-per-million (`0..=1_000_000`).
    pub masked_area_ppm: u32,
    /// Deterministic work units consumed.
    pub work_units_consumed: u64,
    /// Actionable operator/agent recovery or next-step guidance.
    pub recovery_guidance: String,
    /// Cryptographic seal digest over all canonical fields of this receipt.
    pub receipt_digest: ContentDigest,
}

impl PrivacyMaskReprojectionReceipt {
    #[allow(clippy::too_many_arguments)]
    fn build(
        receipt_id: String,
        sensor_id: SensorId,
        state: ReprojectionState,
        block_reason: Option<FailClosedBlockReason>,
        calibration_generation: Option<CalibrationGeneration>,
        activation_epoch: Option<u64>,
        intrinsics_digest: Option<ContentDigest>,
        extrinsics_generation: Option<CalibrationGeneration>,
        extrinsics_digest: Option<ContentDigest>,
        contract_basis_digest: ContentDigest,
        authority_principal: String,
        query_time: TimestampNs,
        target_resolution: [u32; 2],
        source_input_digest: ContentDigest,
        reprojected_policy_digest: Option<ContentDigest>,
        fail_closed_full_frame: bool,
        zone_reports: Vec<ZoneReprojectionReport>,
        masked_pixel_count: u64,
        frame_pixel_count: u64,
        work_units_consumed: u64,
        recovery_guidance: String,
    ) -> Self {
        let masked_area_ppm = if frame_pixel_count == 0 {
            0
        } else {
            let scaled = u128::from(masked_pixel_count).saturating_mul(1_000_000);
            let denom = u128::from(frame_pixel_count);
            // Round upward conservatively so masked coverage impact is never understated.
            let ppm = scaled.div_ceil(denom).min(1_000_000);
            ppm as u32
        };
        let mut receipt = Self {
            receipt_id,
            sensor_id,
            state,
            block_reason,
            calibration_generation,
            activation_epoch,
            intrinsics_digest,
            extrinsics_generation,
            extrinsics_digest,
            contract_basis_digest,
            authority_principal,
            query_time,
            target_resolution,
            source_input_digest,
            reprojected_policy_digest,
            fail_closed_full_frame,
            zone_reports,
            masked_pixel_count,
            frame_pixel_count,
            masked_area_ppm,
            work_units_consumed,
            recovery_guidance,
            receipt_digest: ContentDigest::sha256(b"pending"),
        };
        receipt.receipt_digest = receipt.compute_digest();
        receipt
    }

    /// Recomputes the canonical SHA-256 receipt seal over all non-digest fields.
    #[must_use]
    pub fn compute_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.privacy_mask_reprojection_receipt.v1");
        self.encode_body(&mut enc);
        ContentDigest::sha256(&enc.finish())
    }

    /// Verifies that [`Self::receipt_digest`] matches the canonical body.
    #[must_use]
    pub fn verify_digest(&self) -> bool {
        self.receipt_digest == self.compute_digest()
    }

    fn encode_body(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.receipt_id);
        self.sensor_id.encode_canonical(encoder);
        encoder.u8(self.state.tag());
        match self.block_reason {
            Some(reason) => {
                encoder.bool(true);
                encoder.u8(reason.tag());
            }
            None => encoder.bool(false),
        }
        encode_opt_cal_gen(encoder, self.calibration_generation.as_ref());
        encode_opt_u64(encoder, self.activation_epoch);
        encode_opt_digest(encoder, self.intrinsics_digest);
        encode_opt_cal_gen(encoder, self.extrinsics_generation.as_ref());
        encode_opt_digest(encoder, self.extrinsics_digest);
        encoder.digest(self.contract_basis_digest);
        encoder.text(&self.authority_principal);
        encoder.i128(self.query_time.0);
        encoder.u32(self.target_resolution[0]);
        encoder.u32(self.target_resolution[1]);
        encoder.digest(self.source_input_digest);
        encode_opt_digest(encoder, self.reprojected_policy_digest);
        encoder.bool(self.fail_closed_full_frame);
        encoder.u64(self.zone_reports.len() as u64);
        for report in &self.zone_reports {
            report.encode_canonical(encoder);
        }
        encoder.u64(self.masked_pixel_count);
        encoder.u64(self.frame_pixel_count);
        encoder.u32(self.masked_area_ppm);
        encoder.u64(self.work_units_consumed);
        encoder.text(&self.recovery_guidance);
    }
}

impl CanonicalEncode for PrivacyMaskReprojectionReceipt {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        self.encode_body(encoder);
        encoder.digest(self.receipt_digest);
    }
}

impl CanonicalDecode for PrivacyMaskReprojectionReceipt {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let receipt_id = decoder.text()?.to_owned();
        let sensor_id = SensorId::decode_canonical(decoder)?;
        let state = ReprojectionState::from_tag(decoder.u8()?)?;
        let block_reason = if decoder.bool()? {
            Some(FailClosedBlockReason::from_tag(decoder.u8()?)?)
        } else {
            None
        };
        let calibration_generation = decode_opt_cal_gen(decoder)?;
        let activation_epoch = decode_opt_u64(decoder)?;
        let intrinsics_digest = decode_opt_digest(decoder)?;
        let extrinsics_generation = decode_opt_cal_gen(decoder)?;
        let extrinsics_digest = decode_opt_digest(decoder)?;
        let contract_basis_digest = decoder.digest()?;
        let authority_principal = decoder.text()?.to_owned();
        let query_time = TimestampNs(decoder.i128()?);
        let target_resolution = [decoder.u32()?, decoder.u32()?];
        let source_input_digest = decoder.digest()?;
        let reprojected_policy_digest = decode_opt_digest(decoder)?;
        let fail_closed_full_frame = decoder.bool()?;
        let report_count =
            usize::try_from(decoder.u64()?).map_err(|_| ContractError::InvalidIdentifier)?;
        if report_count > MAX_REPROJECTION_ZONES {
            return Err(ContractError::InvalidIdentifier);
        }
        let mut zone_reports = Vec::with_capacity(report_count);
        for _ in 0..report_count {
            zone_reports.push(ZoneReprojectionReport::decode_canonical(decoder)?);
        }
        let masked_pixel_count = decoder.u64()?;
        let frame_pixel_count = decoder.u64()?;
        let masked_area_ppm = decoder.u32()?;
        let work_units_consumed = decoder.u64()?;
        let recovery_guidance = decoder.text()?.to_owned();
        let receipt_digest = decoder.digest()?;
        let receipt = Self {
            receipt_id,
            sensor_id,
            state,
            block_reason,
            calibration_generation,
            activation_epoch,
            intrinsics_digest,
            extrinsics_generation,
            extrinsics_digest,
            contract_basis_digest,
            authority_principal,
            query_time,
            target_resolution,
            source_input_digest,
            reprojected_policy_digest,
            fail_closed_full_frame,
            zone_reports,
            masked_pixel_count,
            frame_pixel_count,
            masked_area_ppm,
            work_units_consumed,
            recovery_guidance,
            receipt_digest,
        };
        if !receipt.verify_digest() {
            return Err(ContractError::InvalidIdentifier);
        }
        Ok(receipt)
    }
}

/// Result of a provisional privacy-mask reprojection preview.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReprojectionPreviewResult {
    /// Emitted conservative [`PrivacyMaskPolicy`], or `None` only when every zone is strictly
    /// behind the camera or outside the frame (never on calibration invalidation when
    /// `fail_closed_full_frame_on_invalidation` is enabled).
    pub policy: Option<PrivacyMaskPolicy>,
    /// Canonical receipt binding calibration generation, margins, coverage cost, and guidance.
    pub receipt: PrivacyMaskReprojectionReceipt,
}

/// Coverage impact summary for one named image-space scene zone against a reprojected policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SceneZoneMaskImpact {
    /// Scene zone identifier.
    pub scene_zone_id: String,
    /// Image-space zone rectangle `[x, y, width, height]`.
    pub zone_rect: [u32; 4],
    /// Resulting masking state (`Unmasked`, `Partial`, or `Full`).
    pub masking: ZoneMasking,
    /// True whenever any pixel is masked (meaning negative absence evidence is disallowed).
    pub absence_evidence_blocked: bool,
}

/// Parameters for a 2D-to-2D privacy-mask migration across calibration generations or crops.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyMigrationRequest<'a> {
    /// Prior policy declared under `source_intrinsics`.
    pub source_policy: &'a PrivacyMaskPolicy,
    /// Certified intrinsics under which `source_policy` was originally declared.
    pub source_intrinsics: &'a IntrinsicsCertificate,
    /// Optional crop active under `source_intrinsics`.
    pub source_crop: Option<SensorCropRect>,
    /// Nominal scene depth in millimeters used when an optional cross-camera extrinsics shift applies.
    pub nominal_depth_mm: i32,
    /// Margin configuration and resource budgets.
    pub config: ReprojectionMarginConfig,
}

/// Pending two-phase commit record held between `prepare_commit` and `commit_prepared` / `cancel_prepared`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedMaskCommit {
    /// Idempotency operation identity.
    pub operation_id: OperationId,
    /// Committed policy payload (present unless all zones are strictly non-visible).
    pub policy: Option<PrivacyMaskPolicy>,
    /// Canonical preview receipt that was validated for commit.
    pub receipt: PrivacyMaskReprojectionReceipt,
    /// Principal that prepared the commit.
    pub principal: String,
    /// Lease fence carried by the preparing authority.
    pub lease_fence: u64,
    /// Timestamp when prepared.
    pub prepared_at: TimestampNs,
    /// Whether the commit is currently in `Indeterminate` (lost ACK) state awaiting reconciliation.
    pub indeterminate: bool,
}

/// Canonical event recorded in the hash-chained reprojection journal for crash/restart replay.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReprojectionJournalEvent {
    /// Two-phase commit prepared.
    Prepared {
        /// Idempotency operation ID.
        operation_id: OperationId,
        /// Canonical bytes of policy (`None` if no visible mask regions).
        policy_bytes: Option<Vec<u8>>,
        /// Canonical receipt.
        receipt: PrivacyMaskReprojectionReceipt,
        /// Preparing principal.
        principal: String,
        /// Monotonic lease fence.
        lease_fence: u64,
    },
    /// Prepared commit cancelled cleanly before effect publication.
    Cancelled {
        /// Cancelled operation ID.
        operation_id: OperationId,
        /// Reason string.
        reason: String,
    },
    /// Prepared commit finalized atomically.
    Committed {
        /// Committed operation ID.
        operation_id: OperationId,
        /// Monotonic commit epoch (`>= 1`).
        commit_epoch: u64,
        /// Monotonic lease fence observed on commit.
        lease_fence: u64,
    },
    /// Commit acknowledgement lost; quarantined as indeterminate until reconciled.
    MarkedIndeterminate {
        /// Indeterminate operation ID.
        operation_id: OperationId,
        /// Diagnostic detail.
        detail: String,
    },
    /// Indeterminate commit reconciled to either `Committed` or `Cancelled`.
    Reconciled {
        /// Reconciled operation ID.
        operation_id: OperationId,
        /// True if external store observed the commit as published; false if rolled back / absent.
        observed_committed: bool,
        /// Monotonic commit epoch if committed.
        commit_epoch: Option<u64>,
        /// Monotonic lease fence observed on reconciliation.
        lease_fence: u64,
    },
    /// Active calibrated mask withdrawn fail-closed to a full-frame safety mask.
    FailClosedApplied {
        /// Reason for fail-closed transition.
        reason: FailClosedBlockReason,
        /// Full-frame policy bytes.
        policy_bytes: Vec<u8>,
        /// Canonical fail-closed receipt.
        receipt: PrivacyMaskReprojectionReceipt,
    },
}

impl CanonicalEncode for ReprojectionJournalEvent {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        match self {
            Self::Prepared {
                operation_id,
                policy_bytes,
                receipt,
                principal,
                lease_fence,
            } => {
                encoder.u8(1);
                operation_id.encode_canonical(encoder);
                match policy_bytes {
                    Some(bytes) => {
                        encoder.bool(true);
                        encoder.bytes(bytes);
                    }
                    None => encoder.bool(false),
                }
                receipt.encode_canonical(encoder);
                encoder.text(principal);
                encoder.u64(*lease_fence);
            }
            Self::Cancelled {
                operation_id,
                reason,
            } => {
                encoder.u8(2);
                operation_id.encode_canonical(encoder);
                encoder.text(reason);
            }
            Self::Committed {
                operation_id,
                commit_epoch,
                lease_fence,
            } => {
                encoder.u8(3);
                operation_id.encode_canonical(encoder);
                encoder.u64(*commit_epoch);
                encoder.u64(*lease_fence);
            }
            Self::MarkedIndeterminate {
                operation_id,
                detail,
            } => {
                encoder.u8(4);
                operation_id.encode_canonical(encoder);
                encoder.text(detail);
            }
            Self::Reconciled {
                operation_id,
                observed_committed,
                commit_epoch,
                lease_fence,
            } => {
                encoder.u8(5);
                operation_id.encode_canonical(encoder);
                encoder.bool(*observed_committed);
                encode_opt_u64(encoder, *commit_epoch);
                encoder.u64(*lease_fence);
            }
            Self::FailClosedApplied {
                reason,
                policy_bytes,
                receipt,
            } => {
                encoder.u8(6);
                encoder.u8(reason.tag());
                encoder.bytes(policy_bytes);
                receipt.encode_canonical(encoder);
            }
        }
    }
}

impl CanonicalDecode for ReprojectionJournalEvent {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        match decoder.u8()? {
            1 => {
                let operation_id = OperationId::decode_canonical(decoder)?;
                let policy_bytes = if decoder.bool()? {
                    Some(decoder.bytes()?.to_vec())
                } else {
                    None
                };
                let receipt = PrivacyMaskReprojectionReceipt::decode_canonical(decoder)?;
                let principal = decoder.text()?.to_owned();
                let lease_fence = decoder.u64()?;
                Ok(Self::Prepared {
                    operation_id,
                    policy_bytes,
                    receipt,
                    principal,
                    lease_fence,
                })
            }
            2 => Ok(Self::Cancelled {
                operation_id: OperationId::decode_canonical(decoder)?,
                reason: decoder.text()?.to_owned(),
            }),
            3 => Ok(Self::Committed {
                operation_id: OperationId::decode_canonical(decoder)?,
                commit_epoch: decoder.u64()?,
                lease_fence: decoder.u64()?,
            }),
            4 => Ok(Self::MarkedIndeterminate {
                operation_id: OperationId::decode_canonical(decoder)?,
                detail: decoder.text()?.to_owned(),
            }),
            5 => Ok(Self::Reconciled {
                operation_id: OperationId::decode_canonical(decoder)?,
                observed_committed: decoder.bool()?,
                commit_epoch: decode_opt_u64(decoder)?,
                lease_fence: decoder.u64()?,
            }),
            6 => Ok(Self::FailClosedApplied {
                reason: FailClosedBlockReason::from_tag(decoder.u8()?)?,
                policy_bytes: decoder.bytes()?.to_vec(),
                receipt: PrivacyMaskReprojectionReceipt::decode_canonical(decoder)?,
            }),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

/// One hash-chained entry in the reprojector's crash-recovery journal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReprojectionJournalEntry {
    /// Strictly sequential entry sequence number starting at 1.
    pub seq: u64,
    /// Timestamp when the event was appended.
    pub recorded_at: TimestampNs,
    /// Digest of the previous entry (or genesis digest for `seq == 1`).
    pub prev_digest: ContentDigest,
    /// Domain event payload.
    pub event: ReprojectionJournalEvent,
    /// Cryptographic SHA-256 chain digest over `(seq, recorded_at, prev_digest, event)`.
    pub entry_digest: ContentDigest,
}

impl ReprojectionJournalEntry {
    fn compute_digest(
        seq: u64,
        recorded_at: TimestampNs,
        prev_digest: ContentDigest,
        event: &ReprojectionJournalEvent,
    ) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.privacy_mask_reprojection_journal_entry.v1");
        enc.u64(seq);
        enc.i128(recorded_at.0);
        enc.digest(prev_digest);
        event.encode_canonical(&mut enc);
        ContentDigest::sha256(&enc.finish())
    }
}

impl CanonicalEncode for ReprojectionJournalEntry {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u64(self.seq);
        encoder.i128(self.recorded_at.0);
        encoder.digest(self.prev_digest);
        self.event.encode_canonical(encoder);
        encoder.digest(self.entry_digest);
    }
}

impl CanonicalDecode for ReprojectionJournalEntry {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let seq = decoder.u64()?;
        let recorded_at = TimestampNs(decoder.i128()?);
        let prev_digest = decoder.digest()?;
        let event = ReprojectionJournalEvent::decode_canonical(decoder)?;
        let entry_digest = decoder.digest()?;
        let expected = Self::compute_digest(seq, recorded_at, prev_digest, &event);
        if entry_digest != expected {
            return Err(ContractError::InvalidIdentifier);
        }
        Ok(Self {
            seq,
            recorded_at,
            prev_digest,
            event,
            entry_digest,
        })
    }
}

/// Stateful, deterministic privacy-mask reprojection controller for one sensor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrivacyMaskReprojector {
    sensor_id: SensorId,
    contract_basis_digest: ContentDigest,
    highest_lease_fence: u64,
    commit_epoch: u64,
    active_policy: Option<PrivacyMaskPolicy>,
    active_receipt: Option<PrivacyMaskReprojectionReceipt>,
    pending_commit: Option<PreparedMaskCommit>,
    completed_ops: BTreeMap<String, (ContentDigest, ReprojectionState)>,
    journal: Vec<ReprojectionJournalEntry>,
    head_digest: ContentDigest,
}

impl PrivacyMaskReprojector {
    /// Creates a new reprojector bound to one sensor and `ContractBasis` digest.
    pub fn new(
        sensor_id: SensorId,
        contract_basis_digest: ContentDigest,
    ) -> Result<Self, MaskReprojectionError> {
        validate_digest("contract_basis_digest", contract_basis_digest)?;
        let head_digest = genesis_journal_digest(&sensor_id, contract_basis_digest);
        Ok(Self {
            sensor_id,
            contract_basis_digest,
            highest_lease_fence: 0,
            commit_epoch: 0,
            active_policy: None,
            active_receipt: None,
            pending_commit: None,
            completed_ops: BTreeMap::new(),
            journal: Vec::new(),
            head_digest,
        })
    }

    /// Target sensor identity.
    #[must_use]
    pub fn sensor_id(&self) -> &SensorId {
        &self.sensor_id
    }

    /// Governing `ContractBasis` digest.
    #[must_use]
    pub const fn contract_basis_digest(&self) -> ContentDigest {
        self.contract_basis_digest
    }

    /// Current committed epoch (`0` before first commit).
    #[must_use]
    pub const fn commit_epoch(&self) -> u64 {
        self.commit_epoch
    }

    /// Currently active committed or fail-closed [`PrivacyMaskPolicy`], if any.
    #[must_use]
    pub fn active_policy(&self) -> Option<&PrivacyMaskPolicy> {
        self.active_policy.as_ref()
    }

    /// Receipt for the currently active policy, if any.
    #[must_use]
    pub fn active_receipt(&self) -> Option<&PrivacyMaskReprojectionReceipt> {
        self.active_receipt.as_ref()
    }

    /// Currently staged/indeterminate commit, if any.
    #[must_use]
    pub fn pending_commit(&self) -> Option<&PreparedMaskCommit> {
        self.pending_commit.as_ref()
    }

    /// Immutable slice of the hash-chained recovery journal.
    #[must_use]
    pub fn journal(&self) -> &[ReprojectionJournalEntry] {
        &self.journal
    }

    /// Current canonical journal head digest.
    #[must_use]
    pub const fn journal_head_digest(&self) -> ContentDigest {
        self.head_digest
    }

    /// Highest monotonic lease fence accepted so far.
    #[must_use]
    pub const fn highest_lease_fence(&self) -> u64 {
        self.highest_lease_fence
    }

    /// Constructs a conservative full-frame fail-closed [`PrivacyMaskPolicy`] masking every
    /// pixel `[0, 0, width, height]` when calibration is absent or invalidated (`RISK-015`).
    pub fn fail_closed_full_frame_policy(
        sensor_id: &SensorId,
        resolution: [u32; 2],
    ) -> Result<PrivacyMaskPolicy, MaskReprojectionError> {
        let [w, h] = resolution;
        if w == 0 || h == 0 || w > MAX_MASK_DIMENSION || h > MAX_MASK_DIMENSION {
            return Err(MaskReprojectionError::InvalidInput {
                field: "resolution",
                detail: format!("resolution must be in 1..={MAX_MASK_DIMENSION} per axis"),
            });
        }
        PrivacyMaskPolicy::new(sensor_id.clone(), resolution, &[[0, 0, w, h]])
            .map_err(|err| MaskReprojectionError::Policy(err.to_string()))
    }

    /// Computes coverage-honesty impact of `policy` across named image-space scene zones.
    #[must_use]
    pub fn evaluate_scene_zone_coverage_impact(
        policy: &PrivacyMaskPolicy,
        scene_zones: &[(&str, [u32; 4])],
    ) -> Vec<SceneZoneMaskImpact> {
        scene_zones
            .iter()
            .map(|(zone_id, rect)| {
                let masking = policy.zone_masking(*rect);
                SceneZoneMaskImpact {
                    scene_zone_id: (*zone_id).to_owned(),
                    zone_rect: *rect,
                    masking,
                    absence_evidence_blocked: masking.any(),
                }
            })
            .collect()
    }

    /// Computes a deterministic, read-only provisional reprojection preview for 3D privacy
    /// volumes under the camera's active calibration.
    ///
    /// Never mutates committed state. Fails closed whenever calibration is invalidated,
    /// expired, absent, or mismatched, returning [`ReprojectionState::BlockedFailClosed`]
    /// paired with a full-frame fail-closed policy when configured.
    #[allow(clippy::too_many_arguments)]
    pub fn preview_3d_zones(
        &self,
        calibration_manager: &CalibrationRollbackManager,
        intrinsics: &IntrinsicsCertificate,
        extrinsics: Option<&ExtrinsicsCertificate>,
        zones: &[PrivacyZone3D],
        observed_crop: Option<SensorCropRect>,
        query_time: TimestampNs,
        authority: &EffectAuthority,
        pressure: ResourcePressure,
        cancelled: bool,
        config: &ReprojectionMarginConfig,
    ) -> Result<ReprojectionPreviewResult, MaskReprojectionError> {
        config.validate()?;
        if cancelled {
            return Err(MaskReprojectionError::Cancelled {
                checkpoint: "reproject_3d:entry",
            });
        }
        if zones.is_empty() {
            return Err(MaskReprojectionError::InvalidInput {
                field: "zones",
                detail: "at least one 3D privacy zone is required".to_owned(),
            });
        }
        if zones.len() > MAX_REPROJECTION_ZONES {
            return Err(MaskReprojectionError::CapacityExceeded {
                bound: "MAX_REPROJECTION_ZONES",
                limit: MAX_REPROJECTION_ZONES,
            });
        }
        let mut seen_ids = std::collections::BTreeSet::new();
        for zone in zones {
            zone.validate()?;
            if !seen_ids.insert(zone.zone_id.as_str()) {
                return Err(MaskReprojectionError::InvalidInput {
                    field: "zones",
                    detail: format!("duplicate privacy zone_id '{}'", zone.zone_id),
                });
            }
        }
        let target_resolution = [
            intrinsics.intrinsics.width_px,
            intrinsics.intrinsics.height_px,
        ];
        if target_resolution[0] == 0
            || target_resolution[1] == 0
            || target_resolution[0] > MAX_MASK_DIMENSION
            || target_resolution[1] > MAX_MASK_DIMENSION
        {
            return Err(MaskReprojectionError::InvalidInput {
                field: "target_resolution",
                detail: format!(
                    "target resolution {}x{} outside privacy-mask bounds 1..={MAX_MASK_DIMENSION}",
                    target_resolution[0], target_resolution[1]
                ),
            });
        }
        let source_input_digest = zones_input_digest(zones);

        // Authority & pressure gates.
        if let Err(block_reason) = self.check_authority_and_pressure(
            authority,
            &[CAP_PRIVACY_MASK_PREVIEW, CAP_PRIVACY_MASK_REPROJECT],
            pressure,
            config.refuse_speculative_under_critical_pressure,
        ) {
            return self.build_fail_closed_preview(
                block_reason,
                target_resolution,
                source_input_digest,
                query_time,
                authority.principal.as_str(),
                config,
                1,
            );
        }

        // Calibration authority fail-closed gate (RISK-015).
        let snapshot = match validate_active_calibration(
            calibration_manager,
            intrinsics,
            extrinsics,
            observed_crop,
            query_time,
        ) {
            Ok(snap) => snap,
            Err(block_reason) => {
                return self.build_fail_closed_preview(
                    block_reason,
                    target_resolution,
                    source_input_digest,
                    query_time,
                    authority.principal.as_str(),
                    config,
                    2,
                );
            }
        };

        let mut work_units: u64 = 2;
        let mut reports = Vec::with_capacity(zones.len());
        let mut rects: Vec<[u32; 4]> = Vec::new();

        for zone in zones {
            if cancelled {
                return Err(MaskReprojectionError::Cancelled {
                    checkpoint: "reproject_3d:zone_loop",
                });
            }
            let report =
                project_single_3d_zone(zone, intrinsics, extrinsics, config, &mut work_units)?;
            if work_units > config.work_budget {
                return self.build_fail_closed_preview(
                    FailClosedBlockReason::BudgetExhausted,
                    target_resolution,
                    source_input_digest,
                    query_time,
                    authority.principal.as_str(),
                    config,
                    work_units,
                );
            }
            if let Some(rect) = report.expanded_rect {
                rects.push(rect);
            }
            reports.push(report);
        }

        let merged_rects = deduplicate_rects(rects);
        let policy = if merged_rects.is_empty() {
            None
        } else {
            Some(
                PrivacyMaskPolicy::new(self.sensor_id.clone(), target_resolution, &merged_rects)
                    .map_err(|err| MaskReprojectionError::Policy(err.to_string()))?,
            )
        };
        let masked_pixels = policy.as_ref().map_or(0, count_masked_pixels);
        let frame_pixels = u64::from(target_resolution[0]) * u64::from(target_resolution[1]);
        let receipt_id = make_receipt_id(
            "preview3d",
            &self.sensor_id,
            source_input_digest,
            Some(&snapshot.active.calibration_generation),
            query_time,
        );
        let receipt = PrivacyMaskReprojectionReceipt::build(
            receipt_id,
            self.sensor_id.clone(),
            ReprojectionState::Previewed,
            None,
            Some(snapshot.active.calibration_generation.clone()),
            Some(snapshot.activation_epoch),
            Some(intrinsics.certificate_digest),
            extrinsics.map(|e| e.calibration_generation.clone()),
            extrinsics.map(|e| e.certificate_digest),
            self.contract_basis_digest,
            authority.principal.as_str().to_owned(),
            query_time,
            target_resolution,
            source_input_digest,
            policy.as_ref().map(PrivacyMaskPolicy::digest),
            false,
            reports,
            masked_pixels,
            frame_pixels,
            work_units,
            "provisional preview verified against active calibration; present explicit commit authority to activate"
                .to_owned(),
        );
        Ok(ReprojectionPreviewResult { policy, receipt })
    }

    /// Reprojects an existing 2D [`PrivacyMaskPolicy`] declared under a prior calibration
    /// generation/crop onto the current active calibration generation/crop, expanding every
    /// boundary conservatively by the combined source + target uncertainty margins.
    #[allow(clippy::too_many_arguments)]
    pub fn preview_2d_policy_migration(
        &self,
        calibration_manager: &CalibrationRollbackManager,
        target_intrinsics: &IntrinsicsCertificate,
        extrinsics: Option<&ExtrinsicsCertificate>,
        observed_crop: Option<SensorCropRect>,
        request: &PolicyMigrationRequest<'_>,
        query_time: TimestampNs,
        authority: &EffectAuthority,
        pressure: ResourcePressure,
        cancelled: bool,
    ) -> Result<ReprojectionPreviewResult, MaskReprojectionError> {
        request.config.validate()?;
        if cancelled {
            return Err(MaskReprojectionError::Cancelled {
                checkpoint: "reproject_2d:entry",
            });
        }
        if request.source_policy.sensor_id() != &self.sensor_id {
            return Err(MaskReprojectionError::InvalidInput {
                field: "source_policy",
                detail: "source policy sensor_id does not match reprojector sensor_id".to_owned(),
            });
        }
        if request.nominal_depth_mm < request.config.min_depth_mm
            || request.nominal_depth_mm > MAX_WORLD_COORD_MM
        {
            return Err(MaskReprojectionError::InvalidInput {
                field: "nominal_depth_mm",
                detail: "nominal_depth_mm outside valid positive range".to_owned(),
            });
        }
        let src_res = request.source_policy.resolution();
        if src_res[0] != request.source_intrinsics.intrinsics.width_px
            || src_res[1] != request.source_intrinsics.intrinsics.height_px
        {
            return Err(MaskReprojectionError::InvalidInput {
                field: "source_intrinsics",
                detail: "source policy resolution does not match source_intrinsics".to_owned(),
            });
        }
        let target_resolution = [
            target_intrinsics.intrinsics.width_px,
            target_intrinsics.intrinsics.height_px,
        ];
        if target_resolution[0] == 0
            || target_resolution[1] == 0
            || target_resolution[0] > MAX_MASK_DIMENSION
            || target_resolution[1] > MAX_MASK_DIMENSION
        {
            return Err(MaskReprojectionError::InvalidInput {
                field: "target_resolution",
                detail: format!("target resolution outside 1..={MAX_MASK_DIMENSION}"),
            });
        }
        let source_input_digest = request.source_policy.digest();

        if let Err(block_reason) = self.check_authority_and_pressure(
            authority,
            &[CAP_PRIVACY_MASK_PREVIEW, CAP_PRIVACY_MASK_REPROJECT],
            pressure,
            request.config.refuse_speculative_under_critical_pressure,
        ) {
            return self.build_fail_closed_preview(
                block_reason,
                target_resolution,
                source_input_digest,
                query_time,
                authority.principal.as_str(),
                &request.config,
                1,
            );
        }

        let snapshot = match validate_active_calibration(
            calibration_manager,
            target_intrinsics,
            extrinsics,
            observed_crop,
            query_time,
        ) {
            Ok(snap) => snap,
            Err(block_reason) => {
                return self.build_fail_closed_preview(
                    block_reason,
                    target_resolution,
                    source_input_digest,
                    query_time,
                    authority.principal.as_str(),
                    &request.config,
                    2,
                );
            }
        };

        let mut work_units: u64 = 2;
        let mut reports = Vec::with_capacity(request.source_policy.regions().len());
        let mut rects = Vec::new();

        for (idx, region) in request.source_policy.regions().iter().enumerate() {
            let zone_id = format!("migrated_region_{idx:02}");
            let report = migrate_single_2d_region(
                &zone_id,
                [region.x(), region.y(), region.width(), region.height()],
                request.source_intrinsics,
                request.source_crop,
                target_intrinsics,
                observed_crop,
                extrinsics,
                request.nominal_depth_mm,
                &request.config,
                &mut work_units,
            )?;
            if work_units > request.config.work_budget {
                return self.build_fail_closed_preview(
                    FailClosedBlockReason::BudgetExhausted,
                    target_resolution,
                    source_input_digest,
                    query_time,
                    authority.principal.as_str(),
                    &request.config,
                    work_units,
                );
            }
            if let Some(rect) = report.expanded_rect {
                rects.push(rect);
            }
            reports.push(report);
        }

        let merged_rects = deduplicate_rects(rects);
        let policy = if merged_rects.is_empty() {
            None
        } else {
            Some(
                PrivacyMaskPolicy::new(self.sensor_id.clone(), target_resolution, &merged_rects)
                    .map_err(|err| MaskReprojectionError::Policy(err.to_string()))?,
            )
        };
        let masked_pixels = policy.as_ref().map_or(0, count_masked_pixels);
        let frame_pixels = u64::from(target_resolution[0]) * u64::from(target_resolution[1]);
        let receipt_id = make_receipt_id(
            "migrate2d",
            &self.sensor_id,
            source_input_digest,
            Some(&snapshot.active.calibration_generation),
            query_time,
        );
        let receipt = PrivacyMaskReprojectionReceipt::build(
            receipt_id,
            self.sensor_id.clone(),
            ReprojectionState::Previewed,
            None,
            Some(snapshot.active.calibration_generation.clone()),
            Some(snapshot.activation_epoch),
            Some(target_intrinsics.certificate_digest),
            extrinsics.map(|e| e.calibration_generation.clone()),
            extrinsics.map(|e| e.certificate_digest),
            self.contract_basis_digest,
            authority.principal.as_str().to_owned(),
            query_time,
            target_resolution,
            source_input_digest,
            policy.as_ref().map(PrivacyMaskPolicy::digest),
            false,
            reports,
            masked_pixels,
            frame_pixels,
            work_units,
            "provisional 2D calibration migration preview verified; present explicit commit authority to activate"
                .to_owned(),
        );
        Ok(ReprojectionPreviewResult { policy, receipt })
    }

    /// Enforces fail-closed full-frame privacy masking immediately when calibration is
    /// invalidated at runtime (always permitted even under `ResourcePressure::Critical`).
    pub fn apply_fail_closed_mask(
        &mut self,
        reason: FailClosedBlockReason,
        resolution: [u32; 2],
        query_time: TimestampNs,
        authority_principal: &str,
    ) -> Result<PrivacyMaskReprojectionReceipt, MaskReprojectionError> {
        validate_label("authority_principal", authority_principal)?;
        let policy = Self::fail_closed_full_frame_policy(&self.sensor_id, resolution)?;
        let policy_bytes = policy.to_bytes();
        let frame_pixels = u64::from(resolution[0]) * u64::from(resolution[1]);
        let source_input_digest = ContentDigest::sha256(reason.as_str().as_bytes());
        let receipt_id = make_receipt_id(
            "failclosed",
            &self.sensor_id,
            source_input_digest,
            None,
            query_time,
        );
        let receipt = PrivacyMaskReprojectionReceipt::build(
            receipt_id,
            self.sensor_id.clone(),
            ReprojectionState::BlockedFailClosed,
            Some(reason),
            None,
            None,
            None,
            None,
            None,
            self.contract_basis_digest,
            authority_principal.to_owned(),
            query_time,
            resolution,
            source_input_digest,
            Some(policy.digest()),
            true,
            Vec::new(),
            frame_pixels,
            frame_pixels,
            1,
            reason.recovery_guidance().to_owned(),
        );
        self.append_journal(
            query_time,
            ReprojectionJournalEvent::FailClosedApplied {
                reason,
                policy_bytes,
                receipt: receipt.clone(),
            },
        )?;
        self.active_policy = Some(policy);
        self.active_receipt = Some(receipt.clone());
        Ok(receipt)
    }

    /// Phase 1 of two-phase commit: validates authority, monotonic lease fence, idempotency,
    /// and preview provenance, then stages the reprojected mask without mutating active policy.
    pub fn prepare_commit(
        &mut self,
        operation_id: OperationId,
        preview: &ReprojectionPreviewResult,
        authority: &EffectAuthority,
        now: TimestampNs,
        cancelled: bool,
    ) -> Result<ReprojectionState, MaskReprojectionError> {
        if cancelled {
            return Err(MaskReprojectionError::Cancelled {
                checkpoint: "prepare_commit:entry",
            });
        }
        if preview.receipt.sensor_id != self.sensor_id {
            return Err(MaskReprojectionError::InvalidInput {
                field: "preview",
                detail: "preview sensor_id does not match reprojector".to_owned(),
            });
        }
        if !preview.receipt.verify_digest() {
            return Err(MaskReprojectionError::InvalidInput {
                field: "preview",
                detail: "preview receipt digest verification failed".to_owned(),
            });
        }
        if preview.receipt.state != ReprojectionState::Previewed {
            return Err(MaskReprojectionError::InvalidTransition {
                detail: format!(
                    "only Previewed results may be prepared for commit (got {})",
                    preview.receipt.state.as_str()
                ),
            });
        }
        let staged_receipt =
            rebuild_receipt_with_state(&preview.receipt, ReprojectionState::Staged);
        if let Some(pending) = &self.pending_commit {
            if pending.indeterminate {
                return Err(MaskReprojectionError::IndeterminatePending {
                    operation_id: pending.operation_id.clone(),
                });
            }
            if pending.operation_id == operation_id {
                if pending.receipt.receipt_digest == staged_receipt.receipt_digest {
                    return Ok(ReprojectionState::Staged);
                }
                return Err(MaskReprojectionError::OperationIdConflict { operation_id });
            }
            return Err(MaskReprojectionError::InvalidTransition {
                detail: format!(
                    "another commit '{}' is already staged",
                    pending.operation_id.as_str()
                ),
            });
        }
        if let Some((prior_digest, prior_state)) = self.completed_ops.get(operation_id.as_str()) {
            if *prior_digest == staged_receipt.receipt_digest {
                return Ok(*prior_state);
            }
            return Err(MaskReprojectionError::OperationIdConflict { operation_id });
        }
        self.check_commit_authority(authority)?;
        let lease_fence = authority.lease_fence.unwrap_or(0);

        let policy_bytes = preview.policy.as_ref().map(PrivacyMaskPolicy::to_bytes);
        self.append_journal(
            now,
            ReprojectionJournalEvent::Prepared {
                operation_id: operation_id.clone(),
                policy_bytes,
                receipt: staged_receipt.clone(),
                principal: authority.principal.clone(),
                lease_fence,
            },
        )?;
        self.highest_lease_fence = self.highest_lease_fence.max(lease_fence);
        self.pending_commit = Some(PreparedMaskCommit {
            operation_id,
            policy: preview.policy.clone(),
            receipt: staged_receipt,
            principal: authority.principal.clone(),
            lease_fence,
            prepared_at: now,
            indeterminate: false,
        });
        Ok(ReprojectionState::Staged)
    }

    /// Cancels a staged (non-indeterminate) commit cleanly before publication.
    pub fn cancel_prepared(
        &mut self,
        operation_id: &OperationId,
        reason: &str,
        now: TimestampNs,
    ) -> Result<ReprojectionState, MaskReprojectionError> {
        validate_label("reason", reason)?;
        let Some(pending) = &self.pending_commit else {
            if let Some((_, state)) = self.completed_ops.get(operation_id.as_str())
                && *state == ReprojectionState::Cancelled
            {
                return Ok(ReprojectionState::Cancelled);
            }
            return Err(MaskReprojectionError::InvalidTransition {
                detail: "no staged commit to cancel".to_owned(),
            });
        };
        if &pending.operation_id != operation_id {
            return Err(MaskReprojectionError::InvalidTransition {
                detail: format!(
                    "operation_id '{}' does not match staged '{}'",
                    operation_id.as_str(),
                    pending.operation_id.as_str()
                ),
            });
        }
        if pending.indeterminate {
            return Err(MaskReprojectionError::IndeterminatePending {
                operation_id: operation_id.clone(),
            });
        }
        let receipt_digest = pending.receipt.receipt_digest;
        self.append_journal(
            now,
            ReprojectionJournalEvent::Cancelled {
                operation_id: operation_id.clone(),
                reason: reason.to_owned(),
            },
        )?;
        self.pending_commit = None;
        self.completed_ops.insert(
            operation_id.as_str().to_owned(),
            (receipt_digest, ReprojectionState::Cancelled),
        );
        Ok(ReprojectionState::Cancelled)
    }

    /// Phase 2 of two-phase commit: revalidates the active calibration snapshot before
    /// publishing so a calibration invalidation occurring between prepare and commit
    /// fails closed instead of publishing stale masks.
    pub fn commit_prepared(
        &mut self,
        operation_id: &OperationId,
        calibration_manager: &CalibrationRollbackManager,
        authority: &EffectAuthority,
        now: TimestampNs,
        cancelled: bool,
    ) -> Result<PrivacyMaskReprojectionReceipt, MaskReprojectionError> {
        if cancelled {
            return Err(MaskReprojectionError::Cancelled {
                checkpoint: "commit_prepared:entry",
            });
        }
        if let Some((_, state)) = self.completed_ops.get(operation_id.as_str())
            && *state == ReprojectionState::Committed
            && let Some(active_receipt) = &self.active_receipt
        {
            return Ok(active_receipt.clone());
        }
        let pending = self
            .pending_commit
            .as_ref()
            .ok_or_else(|| MaskReprojectionError::InvalidTransition {
                detail: "no staged commit to commit".to_owned(),
            })?
            .clone();
        if &pending.operation_id != operation_id {
            return Err(MaskReprojectionError::InvalidTransition {
                detail: format!(
                    "operation_id '{}' does not match staged '{}'",
                    operation_id.as_str(),
                    pending.operation_id.as_str()
                ),
            });
        }
        if pending.indeterminate {
            return Err(MaskReprojectionError::IndeterminatePending {
                operation_id: operation_id.clone(),
            });
        }
        self.check_commit_authority(authority)?;

        // Revalidate live calibration snapshot at commit boundary (TOCTOU defense!).
        if calibration_manager.is_privacy_mask_reprojection_blocked() {
            return Err(MaskReprojectionError::BlockedFailClosed {
                reason: FailClosedBlockReason::CalibrationInvalidated,
                detail: "calibration invalidated between prepare and commit".to_owned(),
            });
        }
        let Some(snapshot) = calibration_manager.reader_snapshot() else {
            return Err(MaskReprojectionError::BlockedFailClosed {
                reason: FailClosedBlockReason::NoActiveCalibration,
                detail: "active calibration snapshot missing at commit boundary".to_owned(),
            });
        };
        if pending.receipt.activation_epoch != Some(snapshot.activation_epoch)
            || pending.receipt.intrinsics_digest != Some(snapshot.active.intrinsics_digest)
        {
            return Err(MaskReprojectionError::BlockedFailClosed {
                reason: FailClosedBlockReason::CertificateSnapshotMismatch,
                detail: "active calibration epoch changed between prepare and commit".to_owned(),
            });
        }

        let next_epoch = self.commit_epoch.saturating_add(1);
        let commit_fence = authority.lease_fence.unwrap_or(0);
        self.append_journal(
            now,
            ReprojectionJournalEvent::Committed {
                operation_id: operation_id.clone(),
                commit_epoch: next_epoch,
                lease_fence: commit_fence,
            },
        )?;
        let committed_receipt =
            rebuild_receipt_with_state(&pending.receipt, ReprojectionState::Committed);
        self.highest_lease_fence = self.highest_lease_fence.max(commit_fence);
        self.commit_epoch = next_epoch;
        self.active_policy = pending.policy;
        self.active_receipt = Some(committed_receipt.clone());
        self.pending_commit = None;
        self.completed_ops.insert(
            operation_id.as_str().to_owned(),
            (pending.receipt.receipt_digest, ReprojectionState::Committed),
        );
        Ok(committed_receipt)
    }

    /// Marks the currently staged commit as [`ReprojectionState::Indeterminate`] after an
    /// ambiguous write/lost-ACK, blocking all further commits until [`Self::reconcile_indeterminate`].
    pub fn mark_commit_indeterminate(
        &mut self,
        operation_id: &OperationId,
        detail: &str,
        now: TimestampNs,
    ) -> Result<ReprojectionState, MaskReprojectionError> {
        validate_label("detail", detail)?;
        let Some(pending) = &self.pending_commit else {
            return Err(MaskReprojectionError::InvalidTransition {
                detail: "no staged commit to mark indeterminate".to_owned(),
            });
        };
        if &pending.operation_id != operation_id {
            return Err(MaskReprojectionError::InvalidTransition {
                detail: "operation_id mismatch for indeterminate transition".to_owned(),
            });
        }
        if pending.indeterminate {
            return Ok(ReprojectionState::Indeterminate);
        }
        self.append_journal(
            now,
            ReprojectionJournalEvent::MarkedIndeterminate {
                operation_id: operation_id.clone(),
                detail: detail.to_owned(),
            },
        )?;
        if let Some(p) = &mut self.pending_commit {
            p.indeterminate = true;
            p.receipt = rebuild_receipt_with_state(&p.receipt, ReprojectionState::Indeterminate);
        }
        Ok(ReprojectionState::Indeterminate)
    }

    /// Reconciles an [`ReprojectionState::Indeterminate`] commit using ground-truth observation
    /// from the downstream authority ledger (`observed_committed = true` finishes commit;
    /// `observed_committed = false` closes as cancelled without altering active policy).
    pub fn reconcile_indeterminate(
        &mut self,
        operation_id: &OperationId,
        observed_committed: bool,
        authority: &EffectAuthority,
        now: TimestampNs,
    ) -> Result<ReprojectionState, MaskReprojectionError> {
        let pending = self
            .pending_commit
            .as_ref()
            .ok_or_else(|| MaskReprojectionError::InvalidTransition {
                detail: "no pending indeterminate commit to reconcile".to_owned(),
            })?
            .clone();
        if &pending.operation_id != operation_id || !pending.indeterminate {
            return Err(MaskReprojectionError::InvalidTransition {
                detail: "operation is not currently indeterminate".to_owned(),
            });
        }
        self.check_commit_authority(authority)?;
        let next_epoch = if observed_committed {
            Some(self.commit_epoch.saturating_add(1))
        } else {
            None
        };
        let reconcile_fence = authority.lease_fence.unwrap_or(0);
        self.append_journal(
            now,
            ReprojectionJournalEvent::Reconciled {
                operation_id: operation_id.clone(),
                observed_committed,
                commit_epoch: next_epoch,
                lease_fence: reconcile_fence,
            },
        )?;
        self.highest_lease_fence = self.highest_lease_fence.max(reconcile_fence);
        self.pending_commit = None;
        let staged_digest =
            rebuild_receipt_with_state(&pending.receipt, ReprojectionState::Staged).receipt_digest;
        if let Some(epoch) = next_epoch {
            let committed_receipt =
                rebuild_receipt_with_state(&pending.receipt, ReprojectionState::Committed);
            self.commit_epoch = epoch;
            self.active_policy = pending.policy;
            self.active_receipt = Some(committed_receipt);
            self.completed_ops.insert(
                operation_id.as_str().to_owned(),
                (staged_digest, ReprojectionState::Committed),
            );
            Ok(ReprojectionState::Committed)
        } else {
            self.completed_ops.insert(
                operation_id.as_str().to_owned(),
                (staged_digest, ReprojectionState::Cancelled),
            );
            Ok(ReprojectionState::Cancelled)
        }
    }

    /// Deterministic crash/restart recovery: validates the full hash chain and replays every
    /// event into an identical [`PrivacyMaskReprojector`] state.
    pub fn replay_journal(
        sensor_id: SensorId,
        contract_basis_digest: ContentDigest,
        entries: &[ReprojectionJournalEntry],
    ) -> Result<Self, MaskReprojectionError> {
        let mut mgr = Self::new(sensor_id, contract_basis_digest)?;
        let mut expected_prev = mgr.head_digest;
        for (idx, entry) in entries.iter().enumerate() {
            let expected_seq = (idx as u64).saturating_add(1);
            if entry.seq != expected_seq {
                return Err(MaskReprojectionError::JournalCorrupted {
                    entry_index: idx,
                    detail: format!("expected seq {expected_seq}, got {}", entry.seq),
                });
            }
            if entry.prev_digest != expected_prev {
                return Err(MaskReprojectionError::JournalCorrupted {
                    entry_index: idx,
                    detail: "prev_digest chain link mismatch".to_owned(),
                });
            }
            let recomputed = ReprojectionJournalEntry::compute_digest(
                entry.seq,
                entry.recorded_at,
                entry.prev_digest,
                &entry.event,
            );
            if entry.entry_digest != recomputed {
                return Err(MaskReprojectionError::JournalCorrupted {
                    entry_index: idx,
                    detail: "entry_digest verification failed".to_owned(),
                });
            }
            mgr.apply_replayed_event(idx, entry)?;
            expected_prev = entry.entry_digest;
            mgr.head_digest = entry.entry_digest;
            mgr.journal.push(entry.clone());
        }
        Ok(mgr)
    }

    fn apply_replayed_event(
        &mut self,
        idx: usize,
        entry: &ReprojectionJournalEntry,
    ) -> Result<(), MaskReprojectionError> {
        match &entry.event {
            ReprojectionJournalEvent::Prepared {
                operation_id,
                policy_bytes,
                receipt,
                principal,
                lease_fence,
            } => {
                let policy = decode_opt_policy(policy_bytes.as_deref(), idx)?;
                self.highest_lease_fence = self.highest_lease_fence.max(*lease_fence);
                self.pending_commit = Some(PreparedMaskCommit {
                    operation_id: operation_id.clone(),
                    policy,
                    receipt: receipt.clone(),
                    principal: principal.clone(),
                    lease_fence: *lease_fence,
                    prepared_at: entry.recorded_at,
                    indeterminate: false,
                });
            }
            ReprojectionJournalEvent::Cancelled { operation_id, .. } => {
                let pending = self.pending_commit.take().ok_or_else(|| {
                    MaskReprojectionError::JournalCorrupted {
                        entry_index: idx,
                        detail: "Cancelled without Prepared".to_owned(),
                    }
                })?;
                if &pending.operation_id != operation_id {
                    return Err(MaskReprojectionError::JournalCorrupted {
                        entry_index: idx,
                        detail: "Cancelled operation_id mismatch".to_owned(),
                    });
                }
                self.completed_ops.insert(
                    operation_id.as_str().to_owned(),
                    (pending.receipt.receipt_digest, ReprojectionState::Cancelled),
                );
            }
            ReprojectionJournalEvent::Committed {
                operation_id,
                commit_epoch,
                lease_fence,
            } => {
                let pending = self.pending_commit.take().ok_or_else(|| {
                    MaskReprojectionError::JournalCorrupted {
                        entry_index: idx,
                        detail: "Committed without Prepared".to_owned(),
                    }
                })?;
                if &pending.operation_id != operation_id {
                    return Err(MaskReprojectionError::JournalCorrupted {
                        entry_index: idx,
                        detail: "Committed operation_id mismatch".to_owned(),
                    });
                }
                self.highest_lease_fence = self.highest_lease_fence.max(*lease_fence);
                self.commit_epoch = *commit_epoch;
                self.active_policy = pending.policy;
                self.active_receipt = Some(rebuild_receipt_with_state(
                    &pending.receipt,
                    ReprojectionState::Committed,
                ));
                self.completed_ops.insert(
                    operation_id.as_str().to_owned(),
                    (pending.receipt.receipt_digest, ReprojectionState::Committed),
                );
            }
            ReprojectionJournalEvent::MarkedIndeterminate { operation_id, .. } => {
                let Some(pending) = &mut self.pending_commit else {
                    return Err(MaskReprojectionError::JournalCorrupted {
                        entry_index: idx,
                        detail: "MarkedIndeterminate without Prepared".to_owned(),
                    });
                };
                if &pending.operation_id != operation_id {
                    return Err(MaskReprojectionError::JournalCorrupted {
                        entry_index: idx,
                        detail: "MarkedIndeterminate operation_id mismatch".to_owned(),
                    });
                }
                pending.indeterminate = true;
                pending.receipt =
                    rebuild_receipt_with_state(&pending.receipt, ReprojectionState::Indeterminate);
            }
            ReprojectionJournalEvent::Reconciled {
                operation_id,
                observed_committed,
                commit_epoch,
                lease_fence,
            } => {
                let pending = self.pending_commit.take().ok_or_else(|| {
                    MaskReprojectionError::JournalCorrupted {
                        entry_index: idx,
                        detail: "Reconciled without Prepared".to_owned(),
                    }
                })?;
                if &pending.operation_id != operation_id {
                    return Err(MaskReprojectionError::JournalCorrupted {
                        entry_index: idx,
                        detail: "Reconciled operation_id mismatch".to_owned(),
                    });
                }
                self.highest_lease_fence = self.highest_lease_fence.max(*lease_fence);
                let staged_digest =
                    rebuild_receipt_with_state(&pending.receipt, ReprojectionState::Staged)
                        .receipt_digest;
                if *observed_committed {
                    let epoch =
                        commit_epoch.ok_or_else(|| MaskReprojectionError::JournalCorrupted {
                            entry_index: idx,
                            detail: "Reconciled(committed=true) missing commit_epoch".to_owned(),
                        })?;
                    self.commit_epoch = epoch;
                    self.active_policy = pending.policy;
                    self.active_receipt = Some(rebuild_receipt_with_state(
                        &pending.receipt,
                        ReprojectionState::Committed,
                    ));
                    self.completed_ops.insert(
                        operation_id.as_str().to_owned(),
                        (staged_digest, ReprojectionState::Committed),
                    );
                } else {
                    self.completed_ops.insert(
                        operation_id.as_str().to_owned(),
                        (staged_digest, ReprojectionState::Cancelled),
                    );
                }
            }
            ReprojectionJournalEvent::FailClosedApplied {
                policy_bytes,
                receipt,
                ..
            } => {
                let policy = decode_policy_bytes(policy_bytes, idx)?;
                self.active_policy = Some(policy);
                self.active_receipt = Some(receipt.clone());
            }
        }
        Ok(())
    }

    fn append_journal(
        &mut self,
        now: TimestampNs,
        event: ReprojectionJournalEvent,
    ) -> Result<(), MaskReprojectionError> {
        if self.journal.len() >= MAX_REPROJECT_JOURNAL_ENTRIES {
            return Err(MaskReprojectionError::CapacityExceeded {
                bound: "MAX_REPROJECT_JOURNAL_ENTRIES",
                limit: MAX_REPROJECT_JOURNAL_ENTRIES,
            });
        }
        let seq = (self.journal.len() as u64).saturating_add(1);
        let prev_digest = self.head_digest;
        let entry_digest = ReprojectionJournalEntry::compute_digest(seq, now, prev_digest, &event);
        self.journal.push(ReprojectionJournalEntry {
            seq,
            recorded_at: now,
            prev_digest,
            event,
            entry_digest,
        });
        self.head_digest = entry_digest;
        Ok(())
    }

    fn check_authority_and_pressure(
        &self,
        authority: &EffectAuthority,
        accepted_capabilities: &[&str],
        pressure: ResourcePressure,
        refuse_critical: bool,
    ) -> Result<(), FailClosedBlockReason> {
        let Some(fence) = authority.lease_fence else {
            return Err(FailClosedBlockReason::AuthorityDenied);
        };
        if authority.principal.trim().is_empty()
            || fence == 0
            || fence < self.highest_lease_fence
            || !accepted_capabilities.contains(&authority.capability.as_str())
        {
            return Err(FailClosedBlockReason::AuthorityDenied);
        }
        if refuse_critical && matches!(pressure, ResourcePressure::Critical) {
            return Err(FailClosedBlockReason::ResourcePressureRefused);
        }
        Ok(())
    }

    fn check_commit_authority(
        &self,
        authority: &EffectAuthority,
    ) -> Result<(), MaskReprojectionError> {
        let fence = authority.lease_fence.unwrap_or(0);
        if authority.principal.trim().is_empty()
            || fence == 0
            || fence < self.highest_lease_fence
            || authority.capability != CAP_PRIVACY_MASK_REPROJECT
        {
            return Err(MaskReprojectionError::BlockedFailClosed {
                reason: FailClosedBlockReason::AuthorityDenied,
                detail: format!(
                    "commit requires capability '{CAP_PRIVACY_MASK_REPROJECT}' and lease_fence >= {}",
                    self.highest_lease_fence.max(1)
                ),
            });
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn build_fail_closed_preview(
        &self,
        reason: FailClosedBlockReason,
        target_resolution: [u32; 2],
        source_input_digest: ContentDigest,
        query_time: TimestampNs,
        principal: &str,
        config: &ReprojectionMarginConfig,
        work_units: u64,
    ) -> Result<ReprojectionPreviewResult, MaskReprojectionError> {
        let policy = if config.fail_closed_full_frame_on_invalidation {
            Some(Self::fail_closed_full_frame_policy(
                &self.sensor_id,
                target_resolution,
            )?)
        } else {
            None
        };
        let frame_pixels = u64::from(target_resolution[0]) * u64::from(target_resolution[1]);
        let masked_pixels = if policy.is_some() { frame_pixels } else { 0 };
        let receipt_id = make_receipt_id(
            "blocked",
            &self.sensor_id,
            source_input_digest,
            None,
            query_time,
        );
        let receipt = PrivacyMaskReprojectionReceipt::build(
            receipt_id,
            self.sensor_id.clone(),
            ReprojectionState::BlockedFailClosed,
            Some(reason),
            None,
            None,
            None,
            None,
            None,
            self.contract_basis_digest,
            principal.to_owned(),
            query_time,
            target_resolution,
            source_input_digest,
            policy.as_ref().map(PrivacyMaskPolicy::digest),
            policy.is_some(),
            Vec::new(),
            masked_pixels,
            frame_pixels,
            work_units,
            reason.recovery_guidance().to_owned(),
        );
        Ok(ReprojectionPreviewResult { policy, receipt })
    }
}

/// Validates that the calibration manager has an active, unblocked snapshot matching the
/// supplied intrinsics certificate, optional extrinsics certificate, crop, and query time.
fn validate_active_calibration(
    manager: &CalibrationRollbackManager,
    intrinsics: &IntrinsicsCertificate,
    extrinsics: Option<&ExtrinsicsCertificate>,
    observed_crop: Option<SensorCropRect>,
    query_time: TimestampNs,
) -> Result<ActiveCalibrationSnapshot, FailClosedBlockReason> {
    if has_latest_token(intrinsics.calibration_generation.as_str()) {
        return Err(FailClosedBlockReason::LatestAliasProhibited);
    }
    if let Some(ext) = extrinsics
        && has_latest_token(ext.calibration_generation.as_str())
    {
        return Err(FailClosedBlockReason::LatestAliasProhibited);
    }
    if manager.is_privacy_mask_reprojection_blocked() {
        return Err(FailClosedBlockReason::CalibrationInvalidated);
    }
    let Some(snapshot) = manager.reader_snapshot() else {
        return Err(FailClosedBlockReason::NoActiveCalibration);
    };
    if snapshot.active.calibration_generation != intrinsics.calibration_generation
        || snapshot.active.intrinsics_digest != intrinsics.certificate_digest
    {
        return Err(FailClosedBlockReason::CertificateSnapshotMismatch);
    }
    if snapshot.active.device_id != intrinsics.device_id
        || snapshot.active.device_generation != intrinsics.device_generation
        || snapshot.active.firmware_generation != intrinsics.firmware_generation
    {
        return Err(FailClosedBlockReason::DeviceOrFirmwareMismatch);
    }
    if snapshot.active.width_px != intrinsics.intrinsics.width_px
        || snapshot.active.height_px != intrinsics.intrinsics.height_px
        || snapshot.active.expected_crop != observed_crop
    {
        return Err(FailClosedBlockReason::ResolutionOrCropMismatch);
    }
    if intrinsics.validate_at_time(query_time).is_err()
        || query_time.0 < snapshot.active.validity.earliest.0
        || query_time.0 > snapshot.active.validity.latest.0
    {
        return Err(FailClosedBlockReason::CalibrationExpired);
    }
    if let Some(ext) = extrinsics {
        if ext.validate_at_time(query_time).is_err() {
            return Err(FailClosedBlockReason::CalibrationExpired);
        }
        // Must explicitly target `intrinsics` and be bound in the active snapshot!
        if ext.target_camera != intrinsics.device_id
            || ext.target_intrinsics_digest != intrinsics.certificate_digest
            || ext.target_calibration_generation != intrinsics.calibration_generation
            || ext.target_device_generation != intrinsics.device_generation
            || ext.target_firmware_generation != intrinsics.firmware_generation
        {
            return Err(FailClosedBlockReason::ExtrinsicsNotBoundOrMismatched);
        }
        let is_bound = snapshot.active.bound_extrinsics.iter().any(|b| {
            b.extrinsics_generation == ext.calibration_generation
                && b.extrinsics_digest == ext.certificate_digest
        });
        if !is_bound {
            return Err(FailClosedBlockReason::ExtrinsicsNotBoundOrMismatched);
        }
    }
    Ok(snapshot)
}

/// Projects one 3D privacy volume using both `Fixed64` and `f64` oracles along every vertex
/// and subdivided edge, computing the conservative outer envelope and uncertainty margin.
fn project_single_3d_zone(
    zone: &PrivacyZone3D,
    intrinsics: &IntrinsicsCertificate,
    extrinsics: Option<&ExtrinsicsCertificate>,
    config: &ReprojectionMarginConfig,
    work_units: &mut u64,
) -> Result<ZoneReprojectionReport, MaskReprojectionError> {
    // Transform vertices into target camera frame (both f64 and Fixed64).
    let mut cam_pts_f64: Vec<[f64; 3]> = Vec::with_capacity(zone.vertices_mm.len());
    let mut cam_pts_fixed: Vec<[Fixed64; 3]> = Vec::with_capacity(zone.vertices_mm.len());

    for v in &zone.vertices_mm {
        let p_f64 = [f64::from(v[0]), f64::from(v[1]), f64::from(v[2])];
        let p_fixed = [
            Fixed64::try_from_integer(i64::from(v[0])).map_err(|_| {
                MaskReprojectionError::InvalidInput {
                    field: "vertices_mm",
                    detail: "fixed-point vertex overflow".to_owned(),
                }
            })?,
            Fixed64::try_from_integer(i64::from(v[1])).map_err(|_| {
                MaskReprojectionError::InvalidInput {
                    field: "vertices_mm",
                    detail: "fixed-point vertex overflow".to_owned(),
                }
            })?,
            Fixed64::try_from_integer(i64::from(v[2])).map_err(|_| {
                MaskReprojectionError::InvalidInput {
                    field: "vertices_mm",
                    detail: "fixed-point vertex overflow".to_owned(),
                }
            })?,
        ];
        if let Some(ext) = extrinsics {
            cam_pts_f64.push(ext.transform.transform_point_f64(p_f64));
            let tf = ext.transform.transform_point_fixed(p_fixed).map_err(|_| {
                MaskReprojectionError::InvalidInput {
                    field: "extrinsics",
                    detail: "fixed-point extrinsics transform overflow".to_owned(),
                }
            })?;
            cam_pts_fixed.push(tf);
        } else {
            cam_pts_f64.push(p_f64);
            cam_pts_fixed.push(p_fixed);
        }
        *work_units = work_units.saturating_add(1);
    }

    let min_z_f64 = f64::from(config.min_depth_mm);
    let any_in_front = cam_pts_f64.iter().any(|p| p[2] > 0.0);
    if !any_in_front {
        let margin = MarginBreakdown::finalize(
            intrinsics.residual.max_reprojection_error_upx,
            0,
            extrinsics.map_or(0, |e| e.residual.max_reprojection_error_upx),
            0,
            0,
            config.operator_min_margin_upx,
            config.max_margin_px,
        )?;
        return Ok(ZoneReprojectionReport {
            zone_id: zone.zone_id.clone(),
            disposition: ZoneProjectionDisposition::BehindCamera,
            nominal_rect: None,
            expanded_rect: None,
            margin,
            min_depth_mm: 0,
            max_normalized_radius_u: 0,
            samples_evaluated: cam_pts_f64.len() as u32,
            max_fixed_vs_oracle_upx: 0,
        });
    }

    let straddles_near = cam_pts_f64.iter().any(|p| p[2] < min_z_f64);
    let mut min_u = f64::INFINITY;
    let mut min_v = f64::INFINITY;
    let mut max_u = f64::NEG_INFINITY;
    let mut max_v = f64::NEG_INFINITY;
    let mut min_depth_mm = f64::INFINITY;
    let mut max_r = 0.0_f64;
    let mut samples_evaluated: u32 = 0;
    let mut max_fixed_vs_oracle_upx: u64 = 0;

    let mut observe_cam_point =
        |p_f64: [f64; 3], p_fixed_opt: Option<[Fixed64; 3]>| -> Result<(), MaskReprojectionError> {
            let z_clamped = p_f64[2].max(min_z_f64);
            let p_eval = [p_f64[0], p_f64[1], z_clamped];
            let uv_f64 = intrinsics
                .intrinsics
                .project_point_f64(p_eval)
                .map_err(|err| MaskReprojectionError::InvalidInput {
                    field: "intrinsics",
                    detail: format!("f64 projection failed: {err}"),
                })?;
            if !uv_f64[0].is_finite() || !uv_f64[1].is_finite() {
                return Err(MaskReprojectionError::InvalidInput {
                    field: "projection",
                    detail: "non-finite projected pixel coordinate".to_owned(),
                });
            }
            min_u = min_u.min(uv_f64[0]);
            min_v = min_v.min(uv_f64[1]);
            max_u = max_u.max(uv_f64[0]);
            max_v = max_v.max(uv_f64[1]);

            let p_fixed = match p_fixed_opt {
                Some(pf) if pf[2].to_f64() >= min_z_f64 => pf,
                _ => [
                    Fixed64::try_from_f64(p_eval[0]).unwrap_or(Fixed64::ZERO),
                    Fixed64::try_from_f64(p_eval[1]).unwrap_or(Fixed64::ZERO),
                    Fixed64::try_from_f64(p_eval[2])
                        .unwrap_or(Fixed64::from_integer(i64::from(config.min_depth_mm))),
                ],
            };
            if let Ok(uv_fixed) = intrinsics.intrinsics.project_point_fixed(p_fixed) {
                let uf = uv_fixed[0].to_f64();
                let vf = uv_fixed[1].to_f64();
                if uf.is_finite() && vf.is_finite() {
                    // Take the conservative outer envelope across BOTH Fixed64 and f64!
                    min_u = min_u.min(uf);
                    min_v = min_v.min(vf);
                    max_u = max_u.max(uf);
                    max_v = max_v.max(vf);
                    let du = (uv_f64[0] - uf).abs();
                    let dv = (uv_f64[1] - vf).abs();
                    let disc_upx = ((du.hypot(dv)) * (MICRO_UNIT_SCALE as f64)).ceil() as u64;
                    max_fixed_vs_oracle_upx = max_fixed_vs_oracle_upx.max(disc_upx);
                }
            }
            let r = (p_eval[0] / p_eval[2]).hypot(p_eval[1] / p_eval[2]);
            if r.is_finite() {
                max_r = max_r.max(r);
            }
            min_depth_mm = min_depth_mm.min(z_clamped);
            samples_evaluated = samples_evaluated.saturating_add(1);
            *work_units = work_units.saturating_add(1);
            Ok(())
        };

    let n = cam_pts_f64.len();
    // Sample every pairwise edge between vertices (captures full convex hull under curved lens distortion).
    for i in 0..n {
        if cam_pts_f64[i][2] >= min_z_f64 {
            observe_cam_point(cam_pts_f64[i], Some(cam_pts_fixed[i]))?;
        }
        for j in (i + 1)..n {
            let a = cam_pts_f64[i];
            let b = cam_pts_f64[j];
            if a[2] < min_z_f64 && b[2] < min_z_f64 {
                continue;
            }
            let (seg_a, seg_b) = clip_segment_to_near_plane(a, b, min_z_f64);
            let subs = config.edge_subdivisions;
            for step in 0..=subs {
                let t = f64::from(step) / f64::from(subs);
                let pt = [
                    seg_a[0] + (seg_b[0] - seg_a[0]) * t,
                    seg_a[1] + (seg_b[1] - seg_a[1]) * t,
                    seg_a[2] + (seg_b[2] - seg_a[2]) * t,
                ];
                observe_cam_point(pt, None)?;
            }
        }
    }

    let width = intrinsics.intrinsics.width_px;
    let height = intrinsics.intrinsics.height_px;
    if straddles_near {
        // Conservatively extend toward frame boundary whenever a zone straddles the near plane.
        for p in &cam_pts_f64 {
            if p[2] < min_z_f64 {
                if p[0] < 0.0 {
                    min_u = 0.0;
                } else if p[0] > 0.0 {
                    max_u = f64::from(width);
                }
                if p[1] < 0.0 {
                    min_v = 0.0;
                } else if p[1] > 0.0 {
                    max_v = f64::from(height);
                }
            }
        }
    }

    let min_depth_u64 = if min_depth_mm.is_finite() && min_depth_mm > 0.0 {
        min_depth_mm.floor().max(1.0) as u64
    } else {
        config.min_depth_mm as u64
    };
    let max_r_u = if max_r.is_finite() {
        (max_r * (MICRO_UNIT_SCALE as f64)).ceil() as u64
    } else {
        0
    };

    let intr_cov_upx =
        compute_intrinsics_covariance_margin_upx(intrinsics, max_r, config.sigma_multiplier);
    let (ext_res_upx, ext_pose_upx) = match extrinsics {
        Some(ext) => (
            ext.residual.max_reprojection_error_upx,
            compute_extrinsics_pose_margin_upx(
                ext,
                &intrinsics.intrinsics,
                min_depth_mm.max(min_z_f64),
                max_r,
                config.sigma_multiplier,
            ),
        ),
        None => (0, 0),
    };
    let margin = MarginBreakdown::finalize(
        intrinsics.residual.max_reprojection_error_upx,
        intr_cov_upx,
        ext_res_upx,
        ext_pose_upx,
        max_fixed_vs_oracle_upx,
        config.operator_min_margin_upx,
        config.max_margin_px,
    )?;

    let nominal_rect = clamp_bbox_to_frame(min_u, min_v, max_u, max_v, width, height);
    let m = f64::from(margin.applied_margin_px);
    let expanded_rect =
        clamp_bbox_to_frame(min_u - m, min_v - m, max_u + m, max_v + m, width, height);

    let disposition = if expanded_rect.is_none() {
        ZoneProjectionDisposition::OutsideFrame
    } else if straddles_near {
        ZoneProjectionDisposition::ClippedToNearPlane
    } else {
        ZoneProjectionDisposition::Projected
    };

    Ok(ZoneReprojectionReport {
        zone_id: zone.zone_id.clone(),
        disposition,
        nominal_rect,
        expanded_rect,
        margin,
        min_depth_mm: min_depth_u64,
        max_normalized_radius_u: max_r_u,
        samples_evaluated,
        max_fixed_vs_oracle_upx,
    })
}

/// Migrates one 2D image-space privacy rectangle from `source_intrinsics` (+ optional crop)
/// to `target_intrinsics` (+ optional crop and cross-camera extrinsics) by sampling every
/// rectangle perimeter edge, inverting distortion deterministically, and reprojecting with
/// combined source + target conservative uncertainty margins.
#[allow(clippy::too_many_arguments)]
fn migrate_single_2d_region(
    zone_id: &str,
    rect: [u32; 4],
    source_intrinsics: &IntrinsicsCertificate,
    source_crop: Option<SensorCropRect>,
    target_intrinsics: &IntrinsicsCertificate,
    target_crop: Option<SensorCropRect>,
    extrinsics: Option<&ExtrinsicsCertificate>,
    nominal_depth_mm: i32,
    config: &ReprojectionMarginConfig,
    work_units: &mut u64,
) -> Result<ZoneReprojectionReport, MaskReprojectionError> {
    let [rx, ry, rw, rh] = rect;
    let x0 = f64::from(rx);
    let y0 = f64::from(ry);
    let x1 = f64::from(rx + rw);
    let y1 = f64::from(ry + rh);

    let src_off_x = source_crop.map_or(0.0, |c| f64::from(c.x));
    let src_off_y = source_crop.map_or(0.0, |c| f64::from(c.y));
    let dst_off_x = target_crop.map_or(0.0, |c| f64::from(c.x));
    let dst_off_y = target_crop.map_or(0.0, |c| f64::from(c.y));
    let depth = f64::from(nominal_depth_mm);

    let mut min_u = f64::INFINITY;
    let mut min_v = f64::INFINITY;
    let mut max_u = f64::NEG_INFINITY;
    let mut max_v = f64::NEG_INFINITY;
    let mut max_r_src = 0.0_f64;
    let mut max_r_dst = 0.0_f64;
    let mut min_depth_mm = depth;
    let mut samples_evaluated: u32 = 0;
    let mut max_fixed_vs_oracle_upx: u64 = 0;

    let subs = config.edge_subdivisions;
    let corners = [(x0, y0), (x1, y0), (x1, y1), (x0, y1)];
    for edge in 0..4 {
        let (ax, ay) = corners[edge];
        let (bx, by) = corners[(edge + 1) % 4];
        for step in 0..=subs {
            let t = f64::from(step) / f64::from(subs);
            let su = ax + (bx - ax) * t + src_off_x;
            let sv = ay + (by - ay) * t + src_off_y;
            let (nx, ny) = unproject_pixel_to_normalized(&source_intrinsics.intrinsics, su, sv)?;
            max_r_src = max_r_src.max(nx.hypot(ny));
            let p_src = [nx * depth, ny * depth, depth];
            let p_dst = match extrinsics {
                Some(ext) => ext.transform.transform_point_f64(p_src),
                None => p_src,
            };
            let z_safe = p_dst[2].max(f64::from(config.min_depth_mm));
            let p_eval = [p_dst[0], p_dst[1], z_safe];
            min_depth_mm = min_depth_mm.min(z_safe);
            max_r_dst = max_r_dst.max((p_eval[0] / z_safe).hypot(p_eval[1] / z_safe));
            let uv = target_intrinsics
                .intrinsics
                .project_point_f64(p_eval)
                .map_err(|err| MaskReprojectionError::InvalidInput {
                    field: "target_intrinsics",
                    detail: format!("2D migration target projection failed: {err}"),
                })?;
            let du = uv[0] - dst_off_x;
            let dv = uv[1] - dst_off_y;
            min_u = min_u.min(du);
            min_v = min_v.min(dv);
            max_u = max_u.max(du);
            max_v = max_v.max(dv);
            if let (Ok(fx), Ok(fy), Ok(fz)) = (
                Fixed64::try_from_f64(p_eval[0]),
                Fixed64::try_from_f64(p_eval[1]),
                Fixed64::try_from_f64(p_eval[2]),
            ) && let Ok(uv_fixed) = target_intrinsics
                .intrinsics
                .project_point_fixed([fx, fy, fz])
            {
                let duf = uv_fixed[0].to_f64() - dst_off_x;
                let dvf = uv_fixed[1].to_f64() - dst_off_y;
                if duf.is_finite() && dvf.is_finite() {
                    min_u = min_u.min(duf);
                    min_v = min_v.min(dvf);
                    max_u = max_u.max(duf);
                    max_v = max_v.max(dvf);
                    let disc =
                        ((du - duf).hypot(dv - dvf) * (MICRO_UNIT_SCALE as f64)).ceil() as u64;
                    max_fixed_vs_oracle_upx = max_fixed_vs_oracle_upx.max(disc);
                }
            }
            samples_evaluated = samples_evaluated.saturating_add(1);
            *work_units = work_units.saturating_add(1);
        }
    }

    // Combine BOTH source and target intrinsics residuals + covariances so migrating
    // between calibrations never loses either certificate's uncertainty!
    let combined_intr_res = source_intrinsics
        .residual
        .max_reprojection_error_upx
        .saturating_add(target_intrinsics.residual.max_reprojection_error_upx);
    let combined_intr_cov = compute_intrinsics_covariance_margin_upx(
        source_intrinsics,
        max_r_src,
        config.sigma_multiplier,
    )
    .saturating_add(compute_intrinsics_covariance_margin_upx(
        target_intrinsics,
        max_r_dst,
        config.sigma_multiplier,
    ));
    let (ext_res_upx, ext_pose_upx) = match extrinsics {
        Some(ext) => (
            ext.residual.max_reprojection_error_upx,
            compute_extrinsics_pose_margin_upx(
                ext,
                &target_intrinsics.intrinsics,
                min_depth_mm,
                max_r_dst,
                config.sigma_multiplier,
            ),
        ),
        None => (0, 0),
    };
    let margin = MarginBreakdown::finalize(
        combined_intr_res,
        combined_intr_cov,
        ext_res_upx,
        ext_pose_upx,
        max_fixed_vs_oracle_upx,
        config.operator_min_margin_upx,
        config.max_margin_px,
    )?;

    let width = target_intrinsics.intrinsics.width_px;
    let height = target_intrinsics.intrinsics.height_px;
    let nominal_rect = clamp_bbox_to_frame(min_u, min_v, max_u, max_v, width, height);
    let m = f64::from(margin.applied_margin_px);
    let expanded_rect =
        clamp_bbox_to_frame(min_u - m, min_v - m, max_u + m, max_v + m, width, height);
    let disposition = if expanded_rect.is_some() {
        ZoneProjectionDisposition::Projected
    } else {
        ZoneProjectionDisposition::OutsideFrame
    };

    Ok(ZoneReprojectionReport {
        zone_id: zone_id.to_owned(),
        disposition,
        nominal_rect,
        expanded_rect,
        margin,
        min_depth_mm: min_depth_mm.floor().max(1.0) as u64,
        max_normalized_radius_u: (max_r_dst * (MICRO_UNIT_SCALE as f64)).ceil() as u64,
        samples_evaluated,
        max_fixed_vs_oracle_upx,
    })
}

/// Deterministic iterative undistortion mapping a pixel `(u, v)` back to normalized camera
/// plane coordinates `(x, y)` with fixed iteration budget.
fn unproject_pixel_to_normalized(
    intr: &CameraIntrinsics,
    u: f64,
    v: f64,
) -> Result<(f64, f64), MaskReprojectionError> {
    let fx = intr.fx.to_f64();
    let fy = intr.fy.to_f64();
    let cx = intr.cx.to_f64();
    let cy = intr.cy.to_f64();
    let skew = intr.skew.to_f64();
    if fx <= 0.0 || fy <= 0.0 {
        return Err(MaskReprojectionError::InvalidInput {
            field: "source_intrinsics",
            detail: "non-positive focal length".to_owned(),
        });
    }
    let yd = (v - cy) / fy;
    let xd = (u - cx - skew * yd) / fx;
    match &intr.distortion {
        DistortionModel::None => Ok((xd, yd)),
        DistortionModel::BrownConrady { k1, k2, p1, p2, k3 } => {
            let (k1f, k2f, p1f, p2f, k3f) = (
                k1.to_f64(),
                k2.to_f64(),
                p1.to_f64(),
                p2.to_f64(),
                k3.to_f64(),
            );
            let mut x = xd;
            let mut y = yd;
            for _ in 0..12 {
                let r2 = x * x + y * y;
                let r4 = r2 * r2;
                let r6 = r4 * r2;
                let radial = 1.0 + k1f * r2 + k2f * r4 + k3f * r6;
                if !radial.is_finite() || radial.abs() < 1e-6 {
                    break;
                }
                let dx = 2.0 * p1f * x * y + p2f * (r2 + 2.0 * x * x);
                let dy = p1f * (r2 + 2.0 * y * y) + 2.0 * p2f * x * y;
                x = (xd - dx) / radial;
                y = (yd - dy) / radial;
            }
            Ok((x, y))
        }
        DistortionModel::KannalaBrandt { k1, k2, k3, k4 } => {
            let rd = xd.hypot(yd);
            if rd < 1e-12 {
                return Ok((xd, yd));
            }
            let (k1f, k2f, k3f, k4f) = (k1.to_f64(), k2.to_f64(), k3.to_f64(), k4.to_f64());
            let mut theta = rd.min(1.5);
            for _ in 0..12 {
                let t2 = theta * theta;
                let t4 = t2 * t2;
                let t6 = t4 * t2;
                let t8 = t4 * t4;
                let f = theta * (1.0 + k1f * t2 + k2f * t4 + k3f * t6 + k4f * t8) - rd;
                let df = 1.0 + 3.0 * k1f * t2 + 5.0 * k2f * t4 + 7.0 * k3f * t6 + 9.0 * k4f * t8;
                if !df.is_finite() || df.abs() < 1e-6 {
                    break;
                }
                theta = (theta - f / df).clamp(0.0, 1.55);
            }
            let r = theta.tan();
            let scale = r / rd;
            Ok((xd * scale, yd * scale))
        }
    }
}

/// Propagates intrinsics parameter variances into a conservative pixel margin in micro-pixels.
///
/// For `u = fx * x + s * y + cx` and `v = fy * y + cy`, the worst-case axis displacement at
/// normalized radius `r` is bounded by:
/// `k * (sqrt(var_fx) * r + sqrt(var_fy) * r + sqrt(var_s) * r + sqrt(var_cx) + sqrt(var_cy))`.
fn compute_intrinsics_covariance_margin_upx(
    cert: &IntrinsicsCertificate,
    max_r: f64,
    sigma_multiplier: u32,
) -> u64 {
    let cov = &cert.residual.covariance;
    let r = if max_r.is_finite() && max_r >= 0.0 {
        max_r
    } else {
        1.0
    };
    let sigma_fx = (cov.fx_variance_upx2 as f64).sqrt();
    let sigma_fy = (cov.fy_variance_upx2 as f64).sqrt();
    let sigma_cx = (cov.cx_variance_upx2 as f64).sqrt();
    let sigma_cy = (cov.cy_variance_upx2 as f64).sqrt();
    let sigma_skew = (cov.skew_variance_u2 as f64).sqrt();
    let total_upx = f64::from(sigma_multiplier)
        * (sigma_fx.max(sigma_fy) * r + sigma_skew * r + sigma_cx.max(sigma_cy));
    if !total_upx.is_finite() || total_upx <= 0.0 {
        0
    } else {
        total_upx.ceil() as u64
    }
}

/// Propagates 6-DOF extrinsics pose covariance and 3D alignment RMSE into a conservative
/// pixel margin in micro-pixels evaluated at the zone's minimum depth `min_depth_mm`.
fn compute_extrinsics_pose_margin_upx(
    ext: &ExtrinsicsCertificate,
    intr: &CameraIntrinsics,
    min_depth_mm: f64,
    max_r: f64,
    sigma_multiplier: u32,
) -> u64 {
    let f_max = intr.fx.to_f64().max(intr.fy.to_f64()).max(1.0);
    let depth_mm = min_depth_mm.max(10.0);
    let r = if max_r.is_finite() && max_r >= 0.0 {
        max_r
    } else {
        1.0
    };

    // Translational uncertainty (mm): 3D alignment RMSE + k * max_axis_sigma_t.
    let align_mm = (ext.residual.alignment_3d_rmse_umm as f64) / (MICRO_UNIT_SCALE as f64);
    let max_t_var = ext
        .residual
        .covariance
        .translation_variance_umm2
        .iter()
        .copied()
        .max()
        .unwrap_or(0);
    let sigma_t_mm = (max_t_var as f64).sqrt() / (MICRO_UNIT_SCALE as f64);
    let trans_px = f_max * (align_mm + f64::from(sigma_multiplier) * sigma_t_mm) / depth_mm;

    // Rotational uncertainty (rad): delta_u <= f_max * (1 + r^2) * k * max_axis_sigma_rot.
    let max_r_var = ext
        .residual
        .covariance
        .rotation_variance_urad2
        .iter()
        .copied()
        .max()
        .unwrap_or(0);
    let sigma_rot_rad = (max_r_var as f64).sqrt() / (MICRO_UNIT_SCALE as f64);
    let rot_px = f_max * (1.0 + r * r) * f64::from(sigma_multiplier) * sigma_rot_rad;

    let total_upx = (trans_px + rot_px) * (MICRO_UNIT_SCALE as f64);
    if !total_upx.is_finite() || total_upx <= 0.0 {
        0
    } else {
        total_upx.ceil() as u64
    }
}

fn clip_segment_to_near_plane(a: [f64; 3], b: [f64; 3], min_z: f64) -> ([f64; 3], [f64; 3]) {
    if a[2] >= min_z && b[2] >= min_z {
        return (a, b);
    }
    let dz = b[2] - a[2];
    if dz.abs() < 1e-9 {
        return ([a[0], a[1], a[2].max(min_z)], [b[0], b[1], b[2].max(min_z)]);
    }
    let t = ((min_z - a[2]) / dz).clamp(0.0, 1.0);
    let mid = [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, min_z];
    if a[2] < min_z { (mid, b) } else { (a, mid) }
}

fn clamp_bbox_to_frame(
    min_u: f64,
    min_v: f64,
    max_u: f64,
    max_v: f64,
    width: u32,
    height: u32,
) -> Option<[u32; 4]> {
    if !min_u.is_finite() || !min_v.is_finite() || !max_u.is_finite() || !max_v.is_finite() {
        return None;
    }
    let w_f = f64::from(width);
    let h_f = f64::from(height);
    let left = min_u.floor().clamp(0.0, w_f) as u32;
    let top = min_v.floor().clamp(0.0, h_f) as u32;
    let right = max_u.ceil().clamp(0.0, w_f) as u32;
    let bottom = max_v.ceil().clamp(0.0, h_f) as u32;
    if left >= right || top >= bottom {
        return None;
    }
    Some([left, top, right - left, bottom - top])
}

fn deduplicate_rects(mut rects: Vec<[u32; 4]>) -> Vec<[u32; 4]> {
    rects.sort_unstable();
    rects.dedup();
    rects
}

/// Exact union area of all rectangles in `policy` via coordinate compression (<= 65 x 65 cells).
#[must_use]
pub fn count_masked_pixels(policy: &PrivacyMaskPolicy) -> u64 {
    let [width, height] = policy.resolution();
    let mut xs = Vec::with_capacity(policy.regions().len() * 2 + 2);
    let mut ys = Vec::with_capacity(policy.regions().len() * 2 + 2);
    for r in policy.regions() {
        xs.push(u64::from(r.x()));
        xs.push((u64::from(r.x()) + u64::from(r.width())).min(u64::from(width)));
        ys.push(u64::from(r.y()));
        ys.push((u64::from(r.y()) + u64::from(r.height())).min(u64::from(height)));
    }
    xs.sort_unstable();
    xs.dedup();
    ys.sort_unstable();
    ys.dedup();
    let mut total = 0_u64;
    for yw in ys.windows(2) {
        for xw in xs.windows(2) {
            if policy.masks(xw[0] as u32, yw[0] as u32) {
                total = total.saturating_add((xw[1] - xw[0]).saturating_mul(yw[1] - yw[0]));
            }
        }
    }
    total
}

fn zones_input_digest(zones: &[PrivacyZone3D]) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text("fss.privacy_zones_3d_batch.v1");
    enc.u64(zones.len() as u64);
    for z in zones {
        z.encode_canonical(&mut enc);
    }
    ContentDigest::sha256(&enc.finish())
}

fn genesis_journal_digest(
    sensor_id: &SensorId,
    contract_basis_digest: ContentDigest,
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text("fss.privacy_mask_reprojection_journal_genesis.v1");
    sensor_id.encode_canonical(&mut enc);
    enc.digest(contract_basis_digest);
    ContentDigest::sha256(&enc.finish())
}

fn make_receipt_id(
    prefix: &str,
    sensor_id: &SensorId,
    input_digest: ContentDigest,
    cal_gen: Option<&CalibrationGeneration>,
    query_time: TimestampNs,
) -> String {
    let mut enc = CanonicalEncoder::new();
    enc.text(prefix);
    sensor_id.encode_canonical(&mut enc);
    enc.digest(input_digest);
    encode_opt_cal_gen(&mut enc, cal_gen);
    enc.i128(query_time.0);
    let d = ContentDigest::sha256(&enc.finish());
    let hex_short: String = d.bytes()[..8].iter().map(|b| format!("{b:02x}")).collect();
    format!("reproj:{prefix}:{hex_short}")
}

fn rebuild_receipt_with_state(
    receipt: &PrivacyMaskReprojectionReceipt,
    new_state: ReprojectionState,
) -> PrivacyMaskReprojectionReceipt {
    let mut updated = receipt.clone();
    updated.state = new_state;
    updated.receipt_digest = updated.compute_digest();
    updated
}

fn decode_opt_policy(
    bytes: Option<&[u8]>,
    idx: usize,
) -> Result<Option<PrivacyMaskPolicy>, MaskReprojectionError> {
    match bytes {
        None => Ok(None),
        Some(raw) => Ok(Some(decode_policy_bytes(raw, idx)?)),
    }
}

fn decode_policy_bytes(raw: &[u8], idx: usize) -> Result<PrivacyMaskPolicy, MaskReprojectionError> {
    let digest = ContentDigest::sha256(raw);
    PrivacyMaskPolicy::from_bytes(raw, digest).map_err(|err| {
        MaskReprojectionError::JournalCorrupted {
            entry_index: idx,
            detail: format!("stored policy bytes failed canonical decode: {err}"),
        }
    })
}

fn validate_label(field: &'static str, value: &str) -> Result<(), MaskReprojectionError> {
    if value.trim().is_empty() || value.len() > MAX_REPROJECT_LABEL_BYTES {
        return Err(MaskReprojectionError::InvalidInput {
            field,
            detail: format!("must be 1..={MAX_REPROJECT_LABEL_BYTES} non-empty UTF-8 bytes"),
        });
    }
    Ok(())
}

fn validate_digest(
    field: &'static str,
    digest: ContentDigest,
) -> Result<(), MaskReprojectionError> {
    if digest.algorithm() != DigestAlgorithm::Sha256 {
        return Err(MaskReprojectionError::InvalidInput {
            field,
            detail: "expected SHA-256 ContentDigest".to_owned(),
        });
    }
    Ok(())
}

fn has_latest_token(raw: &str) -> bool {
    raw.to_ascii_lowercase()
        .split([':', '/', '-', '_', '.'])
        .any(|tok| tok == "latest")
}

fn encode_opt_rect(encoder: &mut CanonicalEncoder, rect: Option<[u32; 4]>) {
    match rect {
        Some([x, y, w, h]) => {
            encoder.bool(true);
            encoder.u32(x);
            encoder.u32(y);
            encoder.u32(w);
            encoder.u32(h);
        }
        None => encoder.bool(false),
    }
}

fn decode_opt_rect(decoder: &mut CanonicalDecoder<'_>) -> Result<Option<[u32; 4]>, ContractError> {
    if decoder.bool()? {
        Ok(Some([
            decoder.u32()?,
            decoder.u32()?,
            decoder.u32()?,
            decoder.u32()?,
        ]))
    } else {
        Ok(None)
    }
}

fn encode_opt_u64(encoder: &mut CanonicalEncoder, val: Option<u64>) {
    match val {
        Some(v) => {
            encoder.bool(true);
            encoder.u64(v);
        }
        None => encoder.bool(false),
    }
}

fn decode_opt_u64(decoder: &mut CanonicalDecoder<'_>) -> Result<Option<u64>, ContractError> {
    if decoder.bool()? {
        Ok(Some(decoder.u64()?))
    } else {
        Ok(None)
    }
}

fn encode_opt_digest(encoder: &mut CanonicalEncoder, val: Option<ContentDigest>) {
    match val {
        Some(d) => {
            encoder.bool(true);
            encoder.digest(d);
        }
        None => encoder.bool(false),
    }
}

fn decode_opt_digest(
    decoder: &mut CanonicalDecoder<'_>,
) -> Result<Option<ContentDigest>, ContractError> {
    if decoder.bool()? {
        Ok(Some(decoder.digest()?))
    } else {
        Ok(None)
    }
}

fn encode_opt_cal_gen(encoder: &mut CanonicalEncoder, val: Option<&CalibrationGeneration>) {
    match val {
        Some(g) => {
            encoder.bool(true);
            g.encode_canonical(encoder);
        }
        None => encoder.bool(false),
    }
}

fn decode_opt_cal_gen(
    decoder: &mut CanonicalDecoder<'_>,
) -> Result<Option<CalibrationGeneration>, ContractError> {
    if decoder.bool()? {
        Ok(Some(CalibrationGeneration::decode_canonical(decoder)?))
    } else {
        Ok(None)
    }
}
