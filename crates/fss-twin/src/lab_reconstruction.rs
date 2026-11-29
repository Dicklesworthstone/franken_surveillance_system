#![forbid(unsafe_code)]
//! First offline laboratory 3D reconstruction backend integration and fail-closed neutral
//! interchange verifier (`FSS-096` / `fss-x4a.18.2`; `INV-016`, `INV-019`, `INV-054`,
//! `INV-056`, `INV-064`, `RISK-006`).
//!
//! ## Architectural guarantees
//!
//! - **100% Pure Safe Rust & Zero Foreign Production Runtime:** Enforces `forbid(unsafe_code)`
//!   with zero FFI, zero subprocess execution, and zero foreign library linkage. Ingests the
//!   bounded, checksummed neutral COLMAP-style sparse SfM text interchange (`cameras.txt`,
//!   `images.txt`, `points3D.txt`) exported by an isolated offline laboratory backend.
//! - **Manifest custody binding (`FSS-093`):** Requires a verified
//!   [`CaptureMissionManifest`] in `CompletedWithEvidence` state with attested privacy masks.
//! - **`RISK-006` metric scale & consistency gate (`INV-019`):** Evaluates measured physical
//!   [`ScaleAnchorSpec`] correspondences against reconstructed 3D points; refuses multi-anchor
//!   scale contradictions that indicate visually plausible but metrically warped reconstructions,
//!   and refuses to promote unscaled relative geometry into metres.
//! - **`INV-054` privacy exclusion filtering:** Strips any 3D points landing inside declared
//!   metric privacy-exclusion volumes before sealing the unactivated landmark set.
//! - **Explicit unactivated receipt (`SCHEMA-DOMAIN-TWIN-LAB-RECON-001`):** Preserves exact
//!   offline backend tuple, input digests, quality metrics, and `activated = false`,
//!   `grants_world_publication_authority = false`, `certifies_coverage = false`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use fss_core::{CanonicalEncoder, ContentDigest, ProvenanceClass, ResourcePressure, TimestampNs};

use crate::ScaleEvidence;
use crate::capture_manifest::{CaptureMissionManifest, ManifestLifecycleState};

/// Registered digest domain for offline lab reconstruction backend receipts
/// (`SCHEMA-DOMAIN-TWIN-LAB-RECON-001`).
pub const LAB_RECONSTRUCTION_RECEIPT_DOMAIN: &str = "fss.twin.lab_reconstruction_receipt.v1";

/// Maximum input bytes for any single neutral SfM text file (`4 MiB`).
pub const MAX_RECON_TEXT_BYTES: usize = 4 * 1024 * 1024;

/// Maximum admitted camera intrinsic entries per sparse reconstruction.
pub const MAX_RECON_CAMERAS: usize = 256;

/// Maximum admitted registered image poses per sparse reconstruction.
pub const MAX_RECON_IMAGES: usize = 2048;

/// Maximum admitted 3D points per sparse reconstruction.
pub const MAX_RECON_POINTS3D: usize = 65_536;

/// Maximum scale-anchor point correspondences evaluated per run.
pub const MAX_SCALE_ANCHOR_OBS: usize = 32;

/// Maximum 3D privacy-exclusion volumes enforced per run.
pub const MAX_PRIVACY_VOLUMES: usize = 32;

/// Exact offline laboratory reconstruction toolchain tuple (never a production runtime!).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LabBackendTuple {
    /// Engine family label (e.g., `"colmap-sparse-sfm"` or `"glomap-sparse-sfm"`).
    pub engine: String,
    /// Exact pinned offline engine version string (never `"latest"`).
    pub version: String,
    /// Host OS/architecture tuple used for the offline run.
    pub platform: String,
    /// Deterministic solver seed recorded by the offline lab harness.
    pub deterministic_seed: u64,
}

impl LabBackendTuple {
    /// Validates non-empty bounded fields and forbids mutable `"latest"` version pins.
    pub fn validate(&self) -> Result<(), LabReconError> {
        for (field, val) in [
            ("engine", self.engine.as_str()),
            ("version", self.version.as_str()),
            ("platform", self.platform.as_str()),
        ] {
            if val.is_empty() || val.len() > 128 || val.chars().any(char::is_control) {
                return Err(LabReconError::InvalidInput(field));
            }
        }
        if self.version.eq_ignore_ascii_case("latest") {
            return Err(LabReconError::InvalidInput(
                "version must be pinned, never latest",
            ));
        }
        Ok(())
    }
}

/// Supported pinhole/radial COLMAP-compatible camera models.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum SparseCameraModel {
    /// `SIMPLE_PINHOLE` (f, cx, cy)
    SimplePinhole,
    /// `PINHOLE` (fx, fy, cx, cy)
    Pinhole,
    /// `SIMPLE_RADIAL` (f, cx, cy, k1)
    SimpleRadial,
    /// `RADIAL` (f, cx, cy, k1, k2)
    Radial,
    /// `OPENCV` (fx, fy, cx, cy, k1, k2, p1, p2)
    OpenCv,
}

impl SparseCameraModel {
    fn from_name(name: &str) -> Option<(Self, usize)> {
        match name {
            "SIMPLE_PINHOLE" => Some((Self::SimplePinhole, 3)),
            "PINHOLE" => Some((Self::Pinhole, 4)),
            "SIMPLE_RADIAL" => Some((Self::SimpleRadial, 4)),
            "RADIAL" => Some((Self::Radial, 5)),
            "OPENCV" => Some((Self::OpenCv, 8)),
            _ => None,
        }
    }

    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::SimplePinhole => 1,
            Self::Pinhole => 2,
            Self::SimpleRadial => 3,
            Self::Radial => 4,
            Self::OpenCv => 5,
        }
    }
}

/// One parsed camera intrinsics entry from neutral `cameras.txt`.
#[derive(Clone, Debug, PartialEq)]
pub struct SparseCamera {
    /// Positive camera ID.
    pub camera_id: u64,
    /// Camera distortion/projection model.
    pub model: SparseCameraModel,
    /// Image width in pixels (`16..=16384`).
    pub width: u32,
    /// Image height in pixels (`16..=16384`).
    pub height: u32,
    /// Finite model parameters.
    pub params: Vec<f64>,
}

/// One parsed registered camera pose from neutral `images.txt`.
#[derive(Clone, Debug, PartialEq)]
pub struct SparseImagePose {
    /// Positive image ID.
    pub image_id: u64,
    /// Unit quaternion `(qw, qx, qy, qz)` rotating world -> camera.
    pub quaternion_wxyz: [f64; 4],
    /// Camera translation vector `(tx, ty, tz)` in reconstruction source units.
    pub translation: [f64; 3],
    /// Referenced `camera_id` from `cameras.txt`.
    pub camera_id: u64,
    /// Bounded source frame filename label.
    pub name: String,
}

/// One parsed 3D landmark point from neutral `points3D.txt`.
#[derive(Clone, Debug, PartialEq)]
pub struct SparsePoint3D {
    /// Positive 3D point ID.
    pub point_id: u64,
    /// Position `(x, y, z)` in unscaled reconstruction source units.
    pub xyz: [f64; 3],
    /// RGB color sample.
    pub rgb: [u8; 3],
    /// Mean reprojection error in pixels (`>= 0.0`, finite).
    pub reproj_error_px: f64,
    /// Number of distinct image observations (`track_len >= 2` required for triangulation).
    pub track_observations: u32,
}

/// Parsed, cross-referenced neutral sparse SfM reconstruction bundle.
#[derive(Clone, Debug, PartialEq)]
pub struct SparseReconstructionModel {
    /// Parsed cameras keyed canonically by `camera_id`.
    pub cameras: BTreeMap<u64, SparseCamera>,
    /// Parsed registered images keyed canonically by `image_id`.
    pub images: BTreeMap<u64, SparseImagePose>,
    /// Parsed 3D points keyed canonically by `point_id`.
    pub points: BTreeMap<u64, SparsePoint3D>,
    /// SHA-256 of raw `cameras.txt` bytes.
    pub cameras_digest: ContentDigest,
    /// SHA-256 of raw `images.txt` bytes.
    pub images_digest: ContentDigest,
    /// SHA-256 of raw `points3D.txt` bytes.
    pub points_digest: ContentDigest,
}

/// Parses hostile neutral COLMAP-style `cameras.txt`, `images.txt`, and `points3D.txt`
/// purely in safe Rust with hard byte/count bounds, finite numeric checks, unit-quaternion
/// checks, and referential integrity (`image.camera_id` must exist in `cameras`).
pub fn parse_sparse_neutral_interchange(
    cameras_txt: &[u8],
    images_txt: &[u8],
    points3d_txt: &[u8],
) -> Result<SparseReconstructionModel, LabReconError> {
    if cameras_txt.len() > MAX_RECON_TEXT_BYTES
        || images_txt.len() > MAX_RECON_TEXT_BYTES
        || points3d_txt.len() > MAX_RECON_TEXT_BYTES
    {
        return Err(LabReconError::LimitExceeded("neutral text exceeds 4 MiB"));
    }

    let cameras_str = std::str::from_utf8(cameras_txt)
        .map_err(|_| LabReconError::MalformedInterchange("cameras.txt invalid UTF-8"))?;
    let images_str = std::str::from_utf8(images_txt)
        .map_err(|_| LabReconError::MalformedInterchange("images.txt invalid UTF-8"))?;
    let points_str = std::str::from_utf8(points3d_txt)
        .map_err(|_| LabReconError::MalformedInterchange("points3D.txt invalid UTF-8"))?;

    // 1. Parse cameras.txt: CAMERA_ID MODEL WIDTH HEIGHT PARAMS[]
    let mut cameras = BTreeMap::new();
    for line in cameras_str.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if cameras.len() >= MAX_RECON_CAMERAS {
            return Err(LabReconError::LimitExceeded("camera count exceeds ceiling"));
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() < 7 {
            return Err(LabReconError::MalformedInterchange("truncated camera line"));
        }
        let camera_id = parse_pos_u64(parts[0])?;
        let (model, expected_params) = SparseCameraModel::from_name(parts[1]).ok_or(
            LabReconError::MalformedInterchange("unsupported camera model"),
        )?;
        if parts.len() != 4 + expected_params {
            return Err(LabReconError::MalformedInterchange(
                "camera parameter count mismatch",
            ));
        }
        let width: u32 = parts[2]
            .parse()
            .map_err(|_| LabReconError::MalformedInterchange("invalid camera width"))?;
        let height: u32 = parts[3]
            .parse()
            .map_err(|_| LabReconError::MalformedInterchange("invalid camera height"))?;
        if !(16..=16_384).contains(&width) || !(16..=16_384).contains(&height) {
            return Err(LabReconError::MalformedInterchange(
                "camera dimensions out of 16..=16384 bounds",
            ));
        }
        let mut params = Vec::with_capacity(expected_params);
        for p in &parts[4..] {
            params.push(parse_finite_f64(p)?);
        }
        if params[0] <= 0.0 {
            return Err(LabReconError::MalformedInterchange(
                "focal length must be positive",
            ));
        }
        if cameras
            .insert(
                camera_id,
                SparseCamera {
                    camera_id,
                    model,
                    width,
                    height,
                    params,
                },
            )
            .is_some()
        {
            return Err(LabReconError::MalformedInterchange("duplicate camera_id"));
        }
    }
    if cameras.is_empty() {
        return Err(LabReconError::MalformedInterchange(
            "zero cameras in interchange",
        ));
    }

    // 2. Parse images.txt: paired lines (pose line + 2D observations line)
    let mut images = BTreeMap::new();
    let image_lines: Vec<&str> = images_str
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if image_lines.is_empty() || !image_lines.len().is_multiple_of(2) {
        return Err(LabReconError::MalformedInterchange(
            "images.txt must contain non-empty paired pose + observation lines",
        ));
    }
    for pair in image_lines.as_chunks::<2>().0 {
        if images.len() >= MAX_RECON_IMAGES {
            return Err(LabReconError::LimitExceeded("image count exceeds ceiling"));
        }
        let parts: Vec<&str> = pair[0].split_whitespace().collect();
        if parts.len() < 10 {
            return Err(LabReconError::MalformedInterchange(
                "truncated image pose line",
            ));
        }
        let image_id = parse_pos_u64(parts[0])?;
        let qw = parse_finite_f64(parts[1])?;
        let qx = parse_finite_f64(parts[2])?;
        let qy = parse_finite_f64(parts[3])?;
        let qz = parse_finite_f64(parts[4])?;
        let norm_sq = qw * qw + qx * qx + qy * qy + qz * qz;
        if !(0.98..=1.02).contains(&norm_sq) {
            return Err(LabReconError::MalformedInterchange(
                "image pose quaternion is not unit-normalized",
            ));
        }
        let tx = parse_finite_f64(parts[5])?;
        let ty = parse_finite_f64(parts[6])?;
        let tz = parse_finite_f64(parts[7])?;
        let camera_id = parse_pos_u64(parts[8])?;
        if !cameras.contains_key(&camera_id) {
            return Err(LabReconError::MalformedInterchange(
                "image references unknown camera_id",
            ));
        }
        let name = parts[9..].join(" ");
        if name.is_empty() || name.len() > 256 || name.chars().any(char::is_control) {
            return Err(LabReconError::MalformedInterchange("invalid image name"));
        }
        if images
            .insert(
                image_id,
                SparseImagePose {
                    image_id,
                    quaternion_wxyz: [qw, qx, qy, qz],
                    translation: [tx, ty, tz],
                    camera_id,
                    name,
                },
            )
            .is_some()
        {
            return Err(LabReconError::MalformedInterchange("duplicate image_id"));
        }
    }

    // 3. Parse points3D.txt: POINT3D_ID X Y Z R G B ERROR TRACK[] as (IMAGE_ID, POINT2D_IDX)
    let mut points = BTreeMap::new();
    for line in points_str.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if points.len() >= MAX_RECON_POINTS3D {
            return Err(LabReconError::LimitExceeded(
                "points3D count exceeds ceiling",
            ));
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() < 8 || !(parts.len() - 8).is_multiple_of(2) {
            return Err(LabReconError::MalformedInterchange(
                "malformed points3D line",
            ));
        }
        let point_id = parse_pos_u64(parts[0])?;
        let x = parse_finite_f64(parts[1])?;
        let y = parse_finite_f64(parts[2])?;
        let z = parse_finite_f64(parts[3])?;
        let r: u8 = parts[4]
            .parse()
            .map_err(|_| LabReconError::MalformedInterchange("invalid R channel"))?;
        let g: u8 = parts[5]
            .parse()
            .map_err(|_| LabReconError::MalformedInterchange("invalid G channel"))?;
        let b: u8 = parts[6]
            .parse()
            .map_err(|_| LabReconError::MalformedInterchange("invalid B channel"))?;
        let reproj_error_px = parse_finite_f64(parts[7])?;
        if reproj_error_px < 0.0 || reproj_error_px > 1_000.0 {
            return Err(LabReconError::MalformedInterchange(
                "reprojection error out of 0..=1000 px bounds",
            ));
        }
        let track_pairs = &parts[8..];
        let mut distinct_imgs = BTreeSet::new();
        for pair in track_pairs.as_chunks::<2>().0 {
            let img_id = parse_pos_u64(pair[0])?;
            let _pt2d_idx: u64 = pair[1]
                .parse()
                .map_err(|_| LabReconError::MalformedInterchange("invalid point2D index"))?;
            if !images.contains_key(&img_id) {
                return Err(LabReconError::MalformedInterchange(
                    "point track references unknown image_id",
                ));
            }
            distinct_imgs.insert(img_id);
        }
        let track_observations = u32::try_from(distinct_imgs.len())
            .map_err(|_| LabReconError::LimitExceeded("track"))?;
        if points
            .insert(
                point_id,
                SparsePoint3D {
                    point_id,
                    xyz: [x, y, z],
                    rgb: [r, g, b],
                    reproj_error_px,
                    track_observations,
                },
            )
            .is_some()
        {
            return Err(LabReconError::MalformedInterchange("duplicate point3D id"));
        }
    }
    if points.is_empty() {
        return Err(LabReconError::MalformedInterchange(
            "zero 3D points in interchange",
        ));
    }

    Ok(SparseReconstructionModel {
        cameras,
        images,
        points,
        cameras_digest: ContentDigest::sha256(cameras_txt),
        images_digest: ContentDigest::sha256(images_txt),
        points_digest: ContentDigest::sha256(points3d_txt),
    })
}

/// Binds one manifest [`ScaleAnchorSpec`] to two reconstructed 3D point IDs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScaleAnchorObservation {
    /// Exact `anchor_id` declared inside the bound [`CaptureMissionManifest`].
    pub anchor_id: String,
    /// First reconstructed 3D point ID at one endpoint of the measured physical baseline.
    pub point_a_id: u64,
    /// Second reconstructed 3D point ID at the opposite endpoint.
    pub point_b_id: u64,
}

/// 3D metric privacy-exclusion bounding box (`INV-054`) in millimeters after metric scaling.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PrivacyExclusionVolumeMm {
    /// Exact `zone_id` matching a declared [`PrivacyExclusionZone`] in the manifest.
    pub zone_id: String,
    /// Inclusive lower `(x, y, z)` corner in millimeters.
    pub min_xyz_mm: [i64; 3],
    /// Inclusive upper `(x, y, z)` corner in millimeters.
    pub max_xyz_mm: [i64; 3],
}

impl PrivacyExclusionVolumeMm {
    /// Validates bounding-box ordering.
    pub fn validate(&self) -> Result<(), LabReconError> {
        if self.zone_id.is_empty() || self.zone_id.len() > 128 {
            return Err(LabReconError::InvalidInput("privacy volume zone_id"));
        }
        for axis in 0..3 {
            if self.min_xyz_mm[axis] > self.max_xyz_mm[axis] {
                return Err(LabReconError::InvalidInput(
                    "privacy volume min_xyz_mm > max_xyz_mm",
                ));
            }
        }
        Ok(())
    }

    fn contains_metres(&self, xyz_m: [f64; 3]) -> bool {
        // 2^63 is the exact float value above i64::MAX; anything >= this or < i64::MIN as f64
        // lies strictly outside any i64 bounding box and must not saturate into extreme bounds.
        const I64_MIN_F64: f64 = -9_223_372_036_854_775_808.0;
        const I64_MAX_EXCLUSIVE_F64: f64 = 9_223_372_036_854_775_808.0;

        let mut rounded = [0.0_f64; 3];
        for axis in 0..3 {
            let scaled = xyz_m[axis] * 1000.0;
            // Fail closed on any non-finite or overflowing coordinate so NaN/Inf cannot bypass
            // an INV-054 privacy exclusion volume by saturating to 0 or an extreme endpoint.
            if !xyz_m[axis].is_finite() || !scaled.is_finite() {
                return true;
            }
            rounded[axis] = scaled.round();
        }
        (0..3).all(|axis| {
            let r = rounded[axis];
            if !(I64_MIN_F64..I64_MAX_EXCLUSIVE_F64).contains(&r) {
                return false;
            }
            let mm = r as i64;
            mm >= self.min_xyz_mm[axis] && mm <= self.max_xyz_mm[axis]
        })
    }
}

/// Quality and metric-consistency gate thresholds (`RISK-006`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LabReconstructionGatePolicy {
    /// Maximum allowed mean reprojection error in millipixels (e.g. `2_500` == `2.500 px`).
    pub max_mean_reproj_millipx: u32,
    /// Minimum distinct camera observations required per admitted 3D point (`>= 2`).
    pub min_track_observations: u32,
    /// Minimum number of admitted 3D landmarks required after quality & privacy filtering.
    pub min_admitted_points: usize,
    /// Maximum allowed relative disagreement between independent scale anchors in ppm
    /// (e.g. `50_000` == 5.0% beyond declared physical measurement uncertainty).
    pub max_scale_disagreement_ppm: u32,
}

impl LabReconstructionGatePolicy {
    /// Validates gate thresholds.
    pub fn validate(self) -> Result<(), LabReconError> {
        if self.max_mean_reproj_millipx == 0
            || self.max_mean_reproj_millipx > 50_000
            || self.min_track_observations < 2
            || self.min_admitted_points == 0
            || self.max_scale_disagreement_ppm > 250_000
        {
            return Err(LabReconError::InvalidInput("gate policy bounds"));
        }
        Ok(())
    }
}

/// Non-collapsed terminal outcome of offline lab reconstruction verification (`RISK-006`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LabReconstructionOutcome {
    /// Metric scale verified across manifest anchors, quality & privacy gates passed; unactivated!
    AdmittedUnactivatedMetric,
    /// Quality passed, but zero scale-anchor observations were supplied -> relative units ONLY!
    UnscaledRelativeOnly,
    /// `RISK-006`: two or more physical scale anchors disagreed past tolerance (warped metric scale!).
    RejectedMetricScaleInconsistent,
    /// Reprojection error or admitted landmark count failed quality floor.
    RejectedQualityFloor,
    /// Cooperatively cancelled prior to sealing.
    Cancelled,
}

impl LabReconstructionOutcome {
    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::AdmittedUnactivatedMetric => 1,
            Self::UnscaledRelativeOnly => 2,
            Self::RejectedMetricScaleInconsistent => 3,
            Self::RejectedQualityFloor => 4,
            Self::Cancelled => 5,
        }
    }
}

/// One admitted unactivated 3D landmark (privacy-filtered and metric-scaled if anchors verified).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AdmittedSparseLandmark {
    /// Original 3D point ID from neutral interchange.
    pub point_id: u64,
    /// Coordinates in metres (if `AdmittedUnactivatedMetric`) or source units (if relative).
    pub xyz: [f64; 3],
    /// Reprojection error in millipixels.
    pub reproj_millipx: u32,
    /// Number of distinct observing images.
    pub track_observations: u32,
}

/// Immutable, tamper-evident offline laboratory reconstruction receipt
/// (`SCHEMA-DOMAIN-TWIN-LAB-RECON-001`).
#[derive(Clone, Debug, PartialEq)]
pub struct LabReconstructionReceipt {
    /// Exact offline lab toolchain tuple.
    pub backend: LabBackendTuple,
    /// Digest of the bound completed [`CaptureMissionManifest`].
    pub manifest_digest: ContentDigest,
    /// Acting principal.
    pub principal: String,
    /// Evaluation timestamp.
    pub evaluated_at: TimestampNs,
    /// Input SHA-256 digests (`cameras.txt`, `images.txt`, `points3D.txt`).
    pub cameras_digest: ContentDigest,
    /// Input `images.txt` digest.
    pub images_digest: ContentDigest,
    /// Input `points3D.txt` digest.
    pub points_digest: ContentDigest,
    /// Explicit non-collapsed admission outcome.
    pub outcome: LabReconstructionOutcome,
    /// Resulting metric scale evidence (`Relative` or `MeasuredAnchor`).
    pub scale_evidence: ScaleEvidence,
    /// Observed max relative scale discrepancy across anchors in ppm (`None` if `< 2` anchors).
    pub observed_scale_discrepancy_ppm: Option<u32>,
    /// Mean reprojection error across evaluated points in millipixels.
    pub mean_reproj_millipx: u32,
    /// Registered camera count in neutral interchange.
    pub camera_count: usize,
    /// Registered image pose count in neutral interchange.
    pub image_count: usize,
    /// Total raw 3D points parsed from neutral interchange.
    pub raw_point_count: usize,
    /// Count of points dropped for insufficient track observations or high reprojection error.
    pub quality_filtered_points: usize,
    /// Count of points stripped by `INV-054` privacy-exclusion volumes.
    pub privacy_excluded_points: usize,
    /// Admitted unactivated landmarks (empty on rejection/cancellation).
    pub admitted_landmarks: Vec<AdmittedSparseLandmark>,
    /// Canonical provenance class (always `ProvenanceClass::Derived`, never raw source evidence).
    pub provenance: ProvenanceClass,
    /// Always `false`: offline lab admission NEVER auto-activates a digital twin!
    pub activated: bool,
    /// Always `false`: offline lab admission NEVER grants world publication or effect authority!
    pub grants_world_publication_authority: bool,
    /// Always `false`: sparse reconstruction NEVER certifies physical coverage!
    pub certifies_coverage: bool,
    /// Canonical SHA-256 receipt digest under [`LAB_RECONSTRUCTION_RECEIPT_DOMAIN`].
    pub receipt_digest: ContentDigest,
}

impl LabReconstructionReceipt {
    /// Independently verifies digest integrity and anti-laundering / unactivated invariants.
    pub fn verify(&self) -> Result<(), LabReconError> {
        if self.provenance != ProvenanceClass::Derived
            || self.activated
            || self.grants_world_publication_authority
            || self.certifies_coverage
        {
            return Err(LabReconError::ReceiptTampered);
        }
        if matches!(
            self.outcome,
            LabReconstructionOutcome::RejectedMetricScaleInconsistent
                | LabReconstructionOutcome::RejectedQualityFloor
                | LabReconstructionOutcome::Cancelled
        ) && !self.admitted_landmarks.is_empty()
        {
            return Err(LabReconError::ReceiptTampered);
        }
        if compute_lab_recon_receipt_digest(self) != self.receipt_digest {
            return Err(LabReconError::ReceiptTampered);
        }
        Ok(())
    }
}

/// Typed fail-closed errors for offline lab reconstruction integration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LabReconError {
    /// Invalid caller input, tuple, or policy.
    InvalidInput(&'static str),
    /// Manifest failed verification or is not in `CompletedWithEvidence` state.
    ManifestNotCompleted(&'static str),
    /// Hard byte or element ceiling exceeded.
    LimitExceeded(&'static str),
    /// Hostile or syntactically corrupt neutral interchange file.
    MalformedInterchange(&'static str),
    /// Scale anchor observation references an undeclared anchor or missing/coincident 3D points.
    InvalidScaleAnchorObservation(&'static str),
    /// Privacy exclusion volume references an undeclared manifest zone.
    UndeclaredPrivacyZone(String),
    /// Critical host resource pressure refused ingestion.
    ResourcePressureRefused,
    /// Receipt digest or anti-laundering check failed.
    ReceiptTampered,
}

impl LabReconError {
    /// Stable registered error ID.
    #[must_use]
    pub const fn stable_id(&self) -> &'static str {
        match self {
            Self::ManifestNotCompleted(_) => "ERR-PRECONDITION-STALE-001",
            Self::LimitExceeded(_) | Self::ResourcePressureRefused => "ERR-BUDGET-EXHAUSTED-001",
            _ => "ERR-OP-EXECUTION-FAILED-001",
        }
    }
}

impl fmt::Display for LabReconError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {:?}", self.stable_id(), self)
    }
}

impl std::error::Error for LabReconError {}

/// Verifies an offline lab sparse reconstruction interchange against a completed
/// [`CaptureMissionManifest`], enforces `RISK-006` multi-anchor metric scale consistency
/// and quality floors, strips `INV-054` privacy-exclusion volumes, and emits a tamper-evident
/// unactivated [`LabReconstructionReceipt`].
#[allow(clippy::too_many_arguments)]
pub fn verify_and_admit_lab_reconstruction(
    manifest: &CaptureMissionManifest,
    backend: LabBackendTuple,
    model: &SparseReconstructionModel,
    scale_observations: &[ScaleAnchorObservation],
    privacy_volumes: &[PrivacyExclusionVolumeMm],
    gate: LabReconstructionGatePolicy,
    principal: &str,
    now: TimestampNs,
    pressure: ResourcePressure,
    cancelled: bool,
) -> Result<LabReconstructionReceipt, LabReconError> {
    backend.validate()?;
    gate.validate()?;
    if principal.is_empty() || principal.len() > 128 {
        return Err(LabReconError::InvalidInput("principal"));
    }
    if pressure == ResourcePressure::Critical {
        return Err(LabReconError::ResourcePressureRefused);
    }
    manifest
        .verify()
        .map_err(|_| LabReconError::ManifestNotCompleted("manifest digest/invariant invalid"))?;
    if manifest.lifecycle != ManifestLifecycleState::CompletedWithEvidence {
        return Err(LabReconError::ManifestNotCompleted(
            "manifest must be CompletedWithEvidence before lab reconstruction admission",
        ));
    }
    if scale_observations.len() > MAX_SCALE_ANCHOR_OBS {
        return Err(LabReconError::LimitExceeded("scale observations"));
    }
    if privacy_volumes.len() > MAX_PRIVACY_VOLUMES {
        return Err(LabReconError::LimitExceeded("privacy volumes"));
    }
    for v in privacy_volumes {
        v.validate()?;
        if !manifest
            .privacy_exclusions
            .iter()
            .any(|z| z.zone_id == v.zone_id)
        {
            return Err(LabReconError::UndeclaredPrivacyZone(v.zone_id.clone()));
        }
    }

    if cancelled {
        return Ok(seal_lab_recon_receipt(
            backend,
            manifest.manifest_digest,
            principal.to_owned(),
            now,
            model,
            LabReconstructionOutcome::Cancelled,
            ScaleEvidence::Relative,
            None,
            0,
            0,
            0,
            Vec::new(),
        ));
    }

    // 1. Evaluate physical scale anchor correspondences (INV-019, RISK-006).
    let mut implied_scales: Vec<(f64, f64)> = Vec::new();
    let mut seen_anchors = BTreeSet::new();
    for obs in scale_observations {
        if !seen_anchors.insert(obs.anchor_id.as_str()) {
            return Err(LabReconError::InvalidScaleAnchorObservation(
                "duplicate scale anchor observation",
            ));
        }
        let anchor = manifest
            .scale_anchors
            .iter()
            .find(|a| a.anchor_id == obs.anchor_id)
            .ok_or(LabReconError::InvalidScaleAnchorObservation(
                "anchor_id not declared in manifest",
            ))?;
        let pa = model.points.get(&obs.point_a_id).ok_or(
            LabReconError::InvalidScaleAnchorObservation("point_a_id absent from reconstruction"),
        )?;
        let pb = model.points.get(&obs.point_b_id).ok_or(
            LabReconError::InvalidScaleAnchorObservation("point_b_id absent from reconstruction"),
        )?;
        let dx = pa.xyz[0] - pb.xyz[0];
        let dy = pa.xyz[1] - pb.xyz[1];
        let dz = pa.xyz[2] - pb.xyz[2];
        let recon_dist = (dx * dx + dy * dy + dz * dz).sqrt();
        if !recon_dist.is_finite() || recon_dist < 1e-6 {
            return Err(LabReconError::InvalidScaleAnchorObservation(
                "coincident or degenerate anchor points in reconstruction",
            ));
        }
        if anchor.distance_mm == 0 {
            return Err(LabReconError::InvalidScaleAnchorObservation(
                "scale anchor distance_mm must be non-zero",
            ));
        }
        let physical_m = f64::from(anchor.distance_mm) / 1000.0;
        let implied_scale = physical_m / recon_dist;
        let rel_unc = f64::from(anchor.uncertainty_mm) / f64::from(anchor.distance_mm);
        if !implied_scale.is_finite()
            || implied_scale <= 0.0
            || !rel_unc.is_finite()
            || rel_unc < 0.0
        {
            return Err(LabReconError::InvalidScaleAnchorObservation(
                "non-finite or non-positive implied scale from anchor observation",
            ));
        }
        implied_scales.push((implied_scale, rel_unc));
    }

    let (scale_evidence, observed_discrepancy_ppm, metres_per_unit) = if implied_scales.is_empty() {
        (ScaleEvidence::Relative, None, 1.0_f64)
    } else {
        let min_s = implied_scales
            .iter()
            .map(|(s, _)| *s)
            .fold(f64::INFINITY, f64::min);
        let max_s = implied_scales
            .iter()
            .map(|(s, _)| *s)
            .fold(0.0_f64, f64::max);
        let mean_s =
            implied_scales.iter().map(|(s, _)| *s).sum::<f64>() / (implied_scales.len() as f64);
        let max_rel_unc = implied_scales
            .iter()
            .map(|(_, u)| *u)
            .fold(0.0_f64, f64::max);

        let discrepancy_ppm = if implied_scales.len() >= 2 {
            let rel_spread = if mean_s.is_finite() && mean_s > 0.0 {
                (max_s - min_s) / mean_s
            } else {
                f64::INFINITY
            };
            let invalid_scale = !rel_spread.is_finite()
                || rel_spread < 0.0
                || !max_rel_unc.is_finite()
                || max_rel_unc < 0.0;
            let ppm = if invalid_scale {
                1_000_000
            } else {
                (rel_spread * 1_000_000.0).round().clamp(0.0, 1_000_000.0) as u32
            };
            let unc_margin = if max_rel_unc.is_finite() && max_rel_unc >= 0.0 {
                (max_rel_unc * 2.0 * 1_000_000.0)
                    .round()
                    .clamp(0.0, f64::from(u32::MAX)) as u32
            } else {
                0
            };
            let allowed_ppm = gate.max_scale_disagreement_ppm.saturating_add(unc_margin);
            if invalid_scale || ppm > allowed_ppm {
                return Ok(seal_lab_recon_receipt(
                    backend,
                    manifest.manifest_digest,
                    principal.to_owned(),
                    now,
                    model,
                    LabReconstructionOutcome::RejectedMetricScaleInconsistent,
                    ScaleEvidence::Relative,
                    Some(ppm),
                    compute_mean_reproj_millipx(&model.points),
                    0,
                    0,
                    Vec::new(),
                ));
            }
            Some(ppm)
        } else {
            None
        };

        (
            ScaleEvidence::MeasuredAnchor {
                metres_per_unit: mean_s,
                error: Some(max_rel_unc),
            },
            discrepancy_ppm,
            mean_s,
        )
    };

    // 2. Quality & INV-054 privacy-exclusion filtering
    let mean_reproj_millipx = compute_mean_reproj_millipx(&model.points);
    let mut quality_filtered = 0_usize;
    let mut privacy_excluded = 0_usize;
    let mut admitted = Vec::new();
    let is_metric = matches!(scale_evidence, ScaleEvidence::MeasuredAnchor { .. });

    for pt in model.points.values() {
        if !pt.reproj_error_px.is_finite()
            || pt.reproj_error_px < 0.0
            || !pt.xyz.iter().all(|c| c.is_finite())
        {
            quality_filtered += 1;
            continue;
        }
        let reproj_milli = (pt.reproj_error_px * 1000.0)
            .round()
            .clamp(0.0, f64::from(u32::MAX)) as u32;
        if pt.track_observations < gate.min_track_observations
            || reproj_milli > gate.max_mean_reproj_millipx.saturating_mul(2)
        {
            quality_filtered += 1;
            continue;
        }
        let scaled = [
            pt.xyz[0] * metres_per_unit,
            pt.xyz[1] * metres_per_unit,
            pt.xyz[2] * metres_per_unit,
        ];
        if !scaled.iter().all(|c| c.is_finite()) {
            quality_filtered += 1;
            continue;
        }
        if is_metric && privacy_volumes.iter().any(|v| v.contains_metres(scaled)) {
            privacy_excluded += 1;
            continue;
        }
        admitted.push(AdmittedSparseLandmark {
            point_id: pt.point_id,
            xyz: scaled,
            reproj_millipx: reproj_milli,
            track_observations: pt.track_observations,
        });
    }

    if mean_reproj_millipx > gate.max_mean_reproj_millipx
        || admitted.len() < gate.min_admitted_points
    {
        return Ok(seal_lab_recon_receipt(
            backend,
            manifest.manifest_digest,
            principal.to_owned(),
            now,
            model,
            LabReconstructionOutcome::RejectedQualityFloor,
            scale_evidence,
            observed_discrepancy_ppm,
            mean_reproj_millipx,
            quality_filtered,
            privacy_excluded,
            Vec::new(),
        ));
    }

    let outcome = if is_metric {
        LabReconstructionOutcome::AdmittedUnactivatedMetric
    } else {
        LabReconstructionOutcome::UnscaledRelativeOnly
    };

    Ok(seal_lab_recon_receipt(
        backend,
        manifest.manifest_digest,
        principal.to_owned(),
        now,
        model,
        outcome,
        scale_evidence,
        observed_discrepancy_ppm,
        mean_reproj_millipx,
        quality_filtered,
        privacy_excluded,
        admitted,
    ))
}

fn compute_mean_reproj_millipx(points: &BTreeMap<u64, SparsePoint3D>) -> u32 {
    if points.is_empty() {
        return 0;
    }
    let mut sum = 0.0_f64;
    for pt in points.values() {
        if !pt.reproj_error_px.is_finite() || pt.reproj_error_px < 0.0 {
            return u32::MAX;
        }
        sum += pt.reproj_error_px;
    }
    let mean = sum / (points.len() as f64);
    if !mean.is_finite() || mean < 0.0 {
        return u32::MAX;
    }
    (mean * 1000.0).round().clamp(0.0, f64::from(u32::MAX)) as u32
}

fn parse_pos_u64(s: &str) -> Result<u64, LabReconError> {
    let v: u64 = s
        .parse()
        .map_err(|_| LabReconError::MalformedInterchange("invalid u64 ID"))?;
    if v == 0 {
        return Err(LabReconError::MalformedInterchange("ID must be >= 1"));
    }
    Ok(v)
}

fn parse_finite_f64(s: &str) -> Result<f64, LabReconError> {
    let v: f64 = s
        .parse()
        .map_err(|_| LabReconError::MalformedInterchange("invalid float"))?;
    if !v.is_finite() || v.abs() > 1e9 {
        return Err(LabReconError::MalformedInterchange(
            "non-finite or out-of-range coordinate",
        ));
    }
    Ok(v)
}

#[allow(clippy::too_many_arguments)]
fn seal_lab_recon_receipt(
    backend: LabBackendTuple,
    manifest_digest: ContentDigest,
    principal: String,
    evaluated_at: TimestampNs,
    model: &SparseReconstructionModel,
    outcome: LabReconstructionOutcome,
    scale_evidence: ScaleEvidence,
    observed_scale_discrepancy_ppm: Option<u32>,
    mean_reproj_millipx: u32,
    quality_filtered_points: usize,
    privacy_excluded_points: usize,
    admitted_landmarks: Vec<AdmittedSparseLandmark>,
) -> LabReconstructionReceipt {
    let mut r = LabReconstructionReceipt {
        backend,
        manifest_digest,
        principal,
        evaluated_at,
        cameras_digest: model.cameras_digest,
        images_digest: model.images_digest,
        points_digest: model.points_digest,
        outcome,
        scale_evidence,
        observed_scale_discrepancy_ppm,
        mean_reproj_millipx,
        camera_count: model.cameras.len(),
        image_count: model.images.len(),
        raw_point_count: model.points.len(),
        quality_filtered_points,
        privacy_excluded_points,
        admitted_landmarks,
        provenance: ProvenanceClass::Derived,
        activated: false,
        grants_world_publication_authority: false,
        certifies_coverage: false,
        receipt_digest: ContentDigest::sha256(b""),
    };
    r.receipt_digest = compute_lab_recon_receipt_digest(&r);
    r
}

fn compute_lab_recon_receipt_digest(r: &LabReconstructionReceipt) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(LAB_RECONSTRUCTION_RECEIPT_DOMAIN);
    e.text(&r.backend.engine);
    e.text(&r.backend.version);
    e.text(&r.backend.platform);
    e.u64(r.backend.deterministic_seed);
    e.digest(r.manifest_digest);
    e.text(&r.principal);
    e.i128(r.evaluated_at.0);
    e.digest(r.cameras_digest);
    e.digest(r.images_digest);
    e.digest(r.points_digest);
    e.u8(r.outcome.tag());
    match r.scale_evidence {
        ScaleEvidence::Relative => e.u8(1),
        ScaleEvidence::Estimated {
            metres_per_unit,
            error,
        } => {
            e.u8(2);
            e.u64(metres_per_unit.to_bits());
            match error {
                Some(v) => {
                    e.bool(true);
                    e.u64(v.to_bits());
                }
                None => e.bool(false),
            }
        }
        ScaleEvidence::MeasuredAnchor {
            metres_per_unit,
            error,
        } => {
            e.u8(3);
            e.u64(metres_per_unit.to_bits());
            match error {
                Some(v) => {
                    e.bool(true);
                    e.u64(v.to_bits());
                }
                None => e.bool(false),
            }
        }
    }
    match r.observed_scale_discrepancy_ppm {
        Some(v) => {
            e.bool(true);
            e.u32(v);
        }
        None => e.bool(false),
    }
    e.u32(r.mean_reproj_millipx);
    e.u64(r.camera_count as u64);
    e.u64(r.image_count as u64);
    e.u64(r.raw_point_count as u64);
    e.u64(r.quality_filtered_points as u64);
    e.u64(r.privacy_excluded_points as u64);
    e.u64(r.admitted_landmarks.len() as u64);
    for lm in &r.admitted_landmarks {
        e.u64(lm.point_id);
        e.u64(lm.xyz[0].to_bits());
        e.u64(lm.xyz[1].to_bits());
        e.u64(lm.xyz[2].to_bits());
        e.u32(lm.reproj_millipx);
        e.u32(lm.track_observations);
    }
    e.text("derived");
    e.bool(r.activated);
    e.bool(r.grants_world_publication_authority);
    e.bool(r.certifies_coverage);
    ContentDigest::sha256(&e.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privacy_exclusion_contains_metres_fails_closed_on_non_finite_and_avoids_i64_saturation() {
        let origin_box = PrivacyExclusionVolumeMm {
            zone_id: "zone:neighbor-window".to_owned(),
            min_xyz_mm: [-1_000, -1_000, -1_000],
            max_xyz_mm: [1_000, 1_000, 1_000],
        };
        assert!(origin_box.contains_metres([0.5, -0.5, 1.0]));
        assert!(!origin_box.contains_metres([1.001, 0.0, 0.0]));

        // Non-finite or *1000.0 overflowing coordinates fail closed (excluded), even when other
        // axes lie outside the box or far beyond i64::MAX.
        assert!(origin_box.contains_metres([f64::NAN, 100.0, 100.0]));
        assert!(origin_box.contains_metres([1e20, f64::INFINITY, 0.0]));
        assert!(origin_box.contains_metres([0.0, f64::NEG_INFINITY, 0.0]));
        assert!(origin_box.contains_metres([f64::MAX, 0.0, 0.0]));

        // Extreme finite coordinates outside i64 range must not saturate onto i64::MAX / i64::MIN
        // and falsely collide with extreme bounding boxes.
        let extreme_max_box = PrivacyExclusionVolumeMm {
            zone_id: "zone:extreme-max".to_owned(),
            min_xyz_mm: [i64::MAX - 10, -10, -10],
            max_xyz_mm: [i64::MAX, 10, 10],
        };
        assert!(!extreme_max_box.contains_metres([1e18, 0.0, 0.0]));
        assert!(!extreme_max_box.contains_metres([9.223_372_036_854_776e15, 0.0, 0.0]));

        let extreme_min_box = PrivacyExclusionVolumeMm {
            zone_id: "zone:extreme-min".to_owned(),
            min_xyz_mm: [i64::MIN, -10, -10],
            max_xyz_mm: [i64::MIN + 10, 10, 10],
        };
        assert!(!extreme_min_box.contains_metres([-1e18, 0.0, 0.0]));
    }
}
