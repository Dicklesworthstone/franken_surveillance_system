#![forbid(unsafe_code)]
//! Multi-camera digital-twin visibility and coverage map with independent validation
//! (`FSS-098` / `fss-x4a.18.4`; `INV-005`, `INV-016`, `INV-019`, `INV-054`, `INV-056`, `INV-064`).
//!
//! ## Architectural guarantees
//!
//! - **Exact twin & calibration binding (`INV-016`, `INV-019`):** Every coverage map binds
//!   the exact `PropertyTwin` package digest, `GeometryBasis`, and `ScaleEvidence`. Relative-only
//!   twins never fabricate metric ground-sampling density (`pixels_per_metre`).
//! - **Calibration-gated observability (`INV-056`):** Sensors whose current `CalibrationDisposition`
//!   is `Invalidate` or `Indeterminate`, or whose health is offline/tampered, contribute ZERO
//!   visible cells; they are recorded as explicit degraded/invalidated exclusions.
//! - **Privacy-mask dominance (`INV-054`):** A sample projecting into any sensor privacy rectangle
//!   is classified as `PrivacyMasked` and NEVER counted as visible or checked for mesh pass-through.
//! - **Shared failure domain honesty (`INV-064`):** Multi-camera overlap over a cell distinguishes
//!   `IndependentMultiCamera` (distinct failure domains) from `SharedDomainMultiCamera` (same PoE
//!   switch / NVR / power rail) and `SinglePointOfFailure` (exactly 1 active sensor).
//! - **Independent walkthrough validation (`RISK-024`):** `validate_coverage_map` checks map
//!   predictions against held-out physical walkthrough probes and fails closed (`RejectedOverclaim`)
//!   if the map overclaims visibility above `max_overclaim_ppm`.
//! - **Derived structural prior, never live absence proof (`INV-005`):** Every receipt carries
//!   `ProvenanceClass::Derived`, `certifies_physical_absence = false`, and
//!   `grants_effect_authority = false`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use fss_core::{
    CanonicalEncoder, ContentDigest, DigestAlgorithm, KnowledgeState, ProvenanceClass, TimestampNs,
};
use fss_geometry::{GeometryBasis, GeometryError, PinholeIntrinsics, RigidPose, WorkBudget};

use crate::calibration_monitor::CalibrationDisposition;
use crate::{PropertyTwin, ScaleEvidence};

/// Registered digest domain for multi-camera twin coverage map receipts
/// (`SCHEMA-DOMAIN-TWIN-COVERAGE-MAP-001`).
pub const TWIN_COVERAGE_MAP_RECEIPT_DOMAIN: &str = "fss.twin.coverage_map_receipt.v1";

/// Maximum sensors evaluated in a single coverage map.
pub const MAX_COVERAGE_MAP_SENSORS: usize = 64;

/// Maximum semantic zones evaluated in a single coverage map.
pub const MAX_COVERAGE_MAP_ZONES: usize = 64;

/// Maximum privacy rectangles per sensor.
pub const MAX_SENSOR_PRIVACY_RECTS: usize = 32;

/// Maximum sample grid side per zone (`32 x 32 = 1024` cells per zone).
pub const MAX_COVERAGE_GRID_SIDE: u32 = 32;

/// Minimum sample grid side per zone (`2 x 2 = 4` cells per zone).
pub const MIN_COVERAGE_GRID_SIDE: u32 = 2;

/// Maximum walkthrough validation probes per validation run.
pub const MAX_VALIDATION_PROBES: usize = 4096;

/// Relative endpoint margin for occlusion rays so the ground sample itself is not hit.
const OCCLUSION_MARGIN_RATIO: f64 = 1e-6;

/// Axis-aligned half-open image pixel privacy rectangle `[min_x, max_x) x [min_y, max_y)`
/// (`INV-054`).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ImagePrivacyRect {
    /// Inclusive left pixel bound.
    pub min_x: u32,
    /// Exclusive right pixel bound.
    pub max_x: u32,
    /// Inclusive top pixel bound.
    pub min_y: u32,
    /// Exclusive bottom pixel bound.
    pub max_y: u32,
}

impl ImagePrivacyRect {
    /// Validate non-empty rectangle coordinates.
    pub fn validate(&self) -> Result<(), CoverageMapError> {
        if self.min_x >= self.max_x || self.min_y >= self.max_y {
            return Err(CoverageMapError::InvalidInput(
                "privacy rectangle must have min < max",
            ));
        }
        Ok(())
    }

    /// True if pixel `(px, py)` falls inside this half-open privacy rectangle.
    #[must_use]
    pub const fn contains_pixel(&self, px: u32, py: u32) -> bool {
        px >= self.min_x && px < self.max_x && py >= self.min_y && py < self.max_y
    }
}

/// Axis-aligned ground-plane semantic zone at elevation `z_m` in property twin coordinates.
#[derive(Clone, Debug, PartialEq)]
pub struct CoverageZoneSpec {
    /// Stable semantic zone identifier (e.g., `"zone:front_gate"`).
    pub zone_id: String,
    /// Minimum X coordinate in twin units.
    pub min_x: f64,
    /// Maximum X coordinate in twin units.
    pub max_x: f64,
    /// Minimum Y coordinate in twin units.
    pub min_y: f64,
    /// Maximum Y coordinate in twin units.
    pub max_y: f64,
    /// Sample plane elevation Z in twin units (typically `0.0` ground or `1.2` torso height).
    pub elevation_z: f64,
    /// Minimum required coverage ratio in ppm (1..=1_000_000) for zone observability.
    pub required_visible_ppm: u32,
}

impl CoverageZoneSpec {
    /// Validate zone geometry and thresholds.
    pub fn validate(&self) -> Result<(), CoverageMapError> {
        if self.zone_id.is_empty() || self.zone_id.len() > 128 {
            return Err(CoverageMapError::InvalidInput("invalid zone_id length"));
        }
        if !self.min_x.is_finite()
            || !self.max_x.is_finite()
            || !self.min_y.is_finite()
            || !self.max_y.is_finite()
            || !self.elevation_z.is_finite()
            || self.min_x >= self.max_x
            || self.min_y >= self.max_y
        {
            return Err(CoverageMapError::InvalidInput(
                "zone bounds must be finite with min < max",
            ));
        }
        if self.required_visible_ppm == 0 || self.required_visible_ppm > 1_000_000 {
            return Err(CoverageMapError::InvalidInput(
                "required_visible_ppm must be in 1..=1_000_000",
            ));
        }
        Ok(())
    }
}

/// Operational health state of a sensor for structural coverage projection.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum SensorOperationalState {
    /// Sensor is online and not under active tamper/fault.
    Online,
    /// Sensor is offline or disconnected (`INV-005`, `INV-056`).
    Offline,
    /// Sensor is under active tamper/cover/blinding condition (`TEST-TAMPER-001`).
    Tampered,
}

/// One sensor candidate participating in a multi-camera twin coverage map.
#[derive(Clone, Debug, PartialEq)]
pub struct CoverageSensorSpec {
    /// Stable sensor identifier (e.g., `"sensor:front_poe_01"`).
    pub sensor_id: String,
    /// Shared infrastructure failure domain (e.g., `"poe_switch_north"`, `"nvr_garage"`).
    pub shared_failure_domain: String,
    /// Immutable calibration generation identifier (nonzero).
    pub calibration_generation: u64,
    /// SHA-256 digest of the frozen calibration snapshot.
    pub calibration_digest: ContentDigest,
    /// Latest monitor verdict for this frozen calibration (`INV-056`).
    pub calibration_disposition: CalibrationDisposition,
    /// Current operational/tamper status.
    pub operational_state: SensorOperationalState,
    /// Geometry basis the pose was calibrated in (must match twin basis).
    pub geometry_basis: GeometryBasis,
    /// Calibrated pinhole intrinsics.
    pub intrinsics: PinholeIntrinsics,
    /// World-to-camera rigid pose in twin units.
    pub pose: RigidPose,
    /// Privacy-mask generation digest (or zero digest if no mask active).
    pub privacy_mask_generation: u64,
    /// Half-open image-plane privacy rectangles (`INV-054`).
    pub privacy_rects: Vec<ImagePrivacyRect>,
}

impl CoverageSensorSpec {
    /// Validate sensor structural constraints.
    pub fn validate(&self, expected_basis: GeometryBasis) -> Result<(), CoverageMapError> {
        if self.sensor_id.is_empty() || self.sensor_id.len() > 128 {
            return Err(CoverageMapError::InvalidInput("invalid sensor_id length"));
        }
        if self.shared_failure_domain.is_empty() || self.shared_failure_domain.len() > 128 {
            return Err(CoverageMapError::InvalidInput(
                "shared_failure_domain must be non-empty",
            ));
        }
        if self.calibration_generation == 0 {
            return Err(CoverageMapError::InvalidInput(
                "calibration_generation must be nonzero",
            ));
        }
        if self.geometry_basis != expected_basis {
            return Err(CoverageMapError::BasisMismatch);
        }
        if self.privacy_rects.len() > MAX_SENSOR_PRIVACY_RECTS {
            return Err(CoverageMapError::LimitExceeded);
        }
        for rect in &self.privacy_rects {
            rect.validate()?;
        }
        Ok(())
    }

    /// True only if the sensor is online AND holds `CalibrationDisposition::ValidUnderPolicy`.
    #[must_use]
    pub const fn is_admissible_observer(&self) -> bool {
        matches!(self.operational_state, SensorOperationalState::Online)
            && matches!(
                self.calibration_disposition,
                CalibrationDisposition::ValidUnderPolicy
            )
    }
}

/// Bounded policy controlling coverage-map grid resolution, minimum metric density, and validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CoverageMapPolicy {
    /// Immutable policy generation (nonzero).
    pub policy_generation: u64,
    /// Sample grid cells per zone axis (`MIN_COVERAGE_GRID_SIDE..=MAX_COVERAGE_GRID_SIDE`).
    pub grid_side: u32,
    /// Optional minimum metric pixel density (pixels per metre, fixed-point millipixels/m).
    /// Only enforced when `PropertyTwin::scale()` is metric (`MeasuredAnchor` or `Estimated`);
    /// when scale is `Relative`, metric density cannot be certified!
    pub min_pixels_per_metre_milli: Option<u32>,
    /// Maximum tolerated overclaim rate in ppm during independent walkthrough validation
    /// (`0` = strict zero-overclaim default).
    pub max_validation_overclaim_ppm: u32,
    /// Minimum number of held-out walkthrough probes required to validate a coverage map.
    pub min_validation_probes: u32,
}

impl Default for CoverageMapPolicy {
    fn default() -> Self {
        Self {
            policy_generation: 1,
            grid_side: 8,
            min_pixels_per_metre_milli: Some(25_000), // 25 px/m
            max_validation_overclaim_ppm: 0,
            min_validation_probes: 4,
        }
    }
}

impl CoverageMapPolicy {
    /// Validate policy bounds.
    pub fn validate(&self) -> Result<(), CoverageMapError> {
        if self.policy_generation == 0 {
            return Err(CoverageMapError::InvalidInput(
                "policy_generation must be nonzero",
            ));
        }
        if !(MIN_COVERAGE_GRID_SIDE..=MAX_COVERAGE_GRID_SIDE).contains(&self.grid_side) {
            return Err(CoverageMapError::InvalidInput(
                "grid_side out of registered bounds",
            ));
        }
        if self.max_validation_overclaim_ppm > 1_000_000 {
            return Err(CoverageMapError::InvalidInput(
                "max_validation_overclaim_ppm must be <= 1_000_000",
            ));
        }
        if self.min_validation_probes == 0
            || self.min_validation_probes as usize > MAX_VALIDATION_PROBES
        {
            return Err(CoverageMapError::InvalidInput(
                "min_validation_probes out of bounds",
            ));
        }
        Ok(())
    }
}

/// Per-sensor visibility verdict for a single 3D ground sample point.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum SampleSensorVisibility {
    /// Inside frustum, unmasked, unoccluded by twin mesh, and meeting resolution floor.
    Visible,
    /// Sample projects behind camera or outside half-open decoded image domain.
    OutsideFrustum,
    /// Sample projects into an active `INV-054` privacy mask rectangle.
    PrivacyMasked,
    /// Line of sight from optical center to sample hits an opaque twin mesh triangle.
    MeshOccluded,
    /// Visible geometrically, but below `min_pixels_per_metre_milli` floor.
    BelowResolutionFloor,
    /// Sensor calibration is invalidated (`CalibrationDisposition::Invalidate`).
    SensorCalibrationInvalidated,
    /// Sensor calibration is indeterminate (`CalibrationDisposition::Indeterminate`).
    SensorCalibrationIndeterminate,
    /// Sensor is offline or under active tamper (`INV-056`).
    SensorOfflineOrTampered,
}

impl SampleSensorVisibility {
    /// Canonical stable wire tag.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Visible => 1,
            Self::OutsideFrustum => 2,
            Self::PrivacyMasked => 3,
            Self::MeshOccluded => 4,
            Self::BelowResolutionFloor => 5,
            Self::SensorCalibrationInvalidated => 6,
            Self::SensorCalibrationIndeterminate => 7,
            Self::SensorOfflineOrTampered => 8,
        }
    }
}

/// Multi-camera redundancy classification of a single ground cell (`INV-005`, `INV-064`).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CellCoverageClass {
    /// Zero admissible sensors observe this cell — BLIND SPOT (`absence_certifiable = false`).
    Uncovered,
    /// Exactly one admissible sensor observes this cell — single point of failure.
    SinglePointOfFailure,
    /// Two or more admissible sensors observe this cell, but all share ONE failure domain!
    SharedDomainMultiCamera,
    /// Two or more admissible sensors in at least two distinct failure domains observe this cell.
    IndependentMultiCamera,
}

impl CellCoverageClass {
    /// Canonical wire tag.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Uncovered => 1,
            Self::SinglePointOfFailure => 2,
            Self::SharedDomainMultiCamera => 3,
            Self::IndependentMultiCamera => 4,
        }
    }
}

/// Whether metric pixel-density checks were certifiable under the twin's `ScaleEvidence`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum MetricScaleStatus {
    /// Twin carries `ScaleEvidence::MeasuredAnchor`; metric density is anchored.
    MeasuredAnchorMetric,
    /// Twin carries `ScaleEvidence::Estimated`; metric density is estimated only.
    EstimatedMetric,
    /// Twin carries `ScaleEvidence::Relative`; metric pixel density is NOT certifiable!
    RelativeUnscaled,
}

impl MetricScaleStatus {
    /// Canonical wire tag.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::MeasuredAnchorMetric => 1,
            Self::EstimatedMetric => 2,
            Self::RelativeUnscaled => 3,
        }
    }
}

/// Evaluated coverage summary for a single ground cell.
#[derive(Clone, Debug, PartialEq)]
pub struct CoverageCell {
    /// Grid column index (`0..grid_side`).
    pub col: u32,
    /// Grid row index (`0..grid_side`).
    pub row: u32,
    /// Sample point `[x, y, z]` in twin coordinates.
    pub point: [f64; 3],
    /// Multi-camera redundancy class.
    pub coverage_class: CellCoverageClass,
    /// Orthogonal knowledge state (`Known` if observed geometrically under metric scale;
    /// `Uncertain` if relative-unscaled or shared-domain; `NotObservable` if uncovered).
    pub knowledge_state: KnowledgeState,
    /// Sorted list of sensor IDs that validly observe this cell.
    pub observing_sensors: Vec<String>,
    /// Sorted list of distinct failure domains among `observing_sensors`.
    pub distinct_failure_domains: Vec<String>,
    /// Per-sensor visibility verdicts keyed by sorted `sensor_id`.
    pub sensor_verdicts: BTreeMap<String, SampleSensorVisibility>,
    /// Best metric pixel density (millipixels/m) among observing sensors, if twin has metric scale.
    pub best_pixels_per_metre_milli: Option<u32>,
}

/// Per-zone aggregated visibility, blind-spot, and redundancy summary.
#[derive(Clone, Debug, PartialEq)]
pub struct ZoneCoverageSummary {
    /// Stable semantic zone identifier.
    pub zone_id: String,
    /// Total sampled cells (`grid_side * grid_side`).
    pub total_cells: u32,
    /// Cells observed by >= 1 admissible sensor.
    pub covered_cells: u32,
    /// Cells observed by 0 admissible sensors (blind spots).
    pub uncovered_cells: u32,
    /// Cells covered by exactly 1 sensor (single points of failure).
    pub single_point_cells: u32,
    /// Cells covered by >= 2 sensors sharing 1 failure domain.
    pub shared_domain_cells: u32,
    /// Cells covered by >= 2 sensors across >= 2 distinct failure domains.
    pub independent_corroborated_cells: u32,
    /// Cells where at least one sensor saw privacy masking (`INV-054`).
    pub privacy_masked_cells: u32,
    /// Cells where at least one admissible sensor was occluded by static mesh geometry.
    pub mesh_occluded_cells: u32,
    /// Effective covered fraction in ppm (`0..=1_000_000`).
    pub visible_ppm: u32,
    /// Required policy threshold in ppm.
    pub required_visible_ppm: u32,
    /// True iff `visible_ppm >= required_visible_ppm` AND no scale/calibration refusal applies.
    pub meets_zone_threshold: bool,
    /// Always `false`: a static coverage map NEVER certifies live absence (`INV-005`).
    pub absence_certifiable_from_map_alone: bool,
    /// Per-cell deterministic evaluation records in canonical `(row, col)` order.
    pub cells: Vec<CoverageCell>,
}

/// One held-out physical walkthrough probe for independent coverage-map validation (`RISK-024`).
#[derive(Clone, Debug, PartialEq)]
pub struct CoverageValidationProbe {
    /// Stable probe identifier (e.g., `"probe:gate_center_01"`).
    pub probe_id: String,
    /// Target zone identifier containing the probe.
    pub zone_id: String,
    /// Target sensor identifier tested by this walkthrough probe.
    pub sensor_id: String,
    /// 3D probe point in twin coordinates.
    pub point: [f64; 3],
    /// Independently observed ground truth: true if target was actually visible in the sensor feed.
    pub actually_visible: bool,
}

/// Outcome of independent walkthrough validation against held-out probes.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CoverageValidationVerdict {
    /// Probe count met floor and map overclaim rate stayed within `max_validation_overclaim_ppm`.
    Validated,
    /// Map claimed visibility where physical walkthrough observed occlusion/blindness (`RISK-024`).
    RejectedOverclaim,
    /// Fewer than `min_validation_probes` probes supplied; validation cannot be claimed.
    InsufficientProbes,
}

impl CoverageValidationVerdict {
    /// Canonical wire tag.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Validated => 1,
            Self::RejectedOverclaim => 2,
            Self::InsufficientProbes => 3,
        }
    }
}

/// Detailed validation report comparing map predictions against held-out physical probes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoverageValidationReport {
    /// Bound twin digest checked against the map receipt.
    pub twin_digest: ContentDigest,
    /// Bound coverage map receipt digest.
    pub coverage_map_digest: ContentDigest,
    /// Total walkthrough probes evaluated.
    pub probes_evaluated: u32,
    /// Map predicted visible AND walkthrough confirmed visible.
    pub true_visible: u32,
    /// Map predicted NOT visible AND walkthrough confirmed NOT visible.
    pub true_not_visible: u32,
    /// CRITICAL DEFECT (`RISK-024`): map predicted visible, walkthrough observed NOT visible!
    pub false_visible_overclaims: u32,
    /// Conservative error: map predicted NOT visible, walkthrough observed visible.
    pub false_not_visible_conservative: u32,
    /// Overclaim rate in ppm among all probes (`false_visible_overclaims * 1_000_000 / probes_evaluated`).
    pub overclaim_rate_ppm: u32,
    /// Sorted probe IDs that triggered a false-visible overclaim.
    pub overclaimed_probe_ids: Vec<String>,
    /// Final validation verdict.
    pub verdict: CoverageValidationVerdict,
}

/// Content-addressed receipt sealing a multi-camera digital-twin coverage map (`FSS-098`).
#[derive(Clone, Debug, PartialEq)]
pub struct CoverageMapReceipt {
    /// Registered schema domain (`fss.twin.coverage_map_receipt.v1`).
    pub domain: String,
    /// Governing policy generation.
    pub policy_generation: u64,
    /// Exact `PropertyTwin` package SHA-256 digest.
    pub twin_digest: ContentDigest,
    /// Exact `GeometryBasis` revision.
    pub geometry_basis: GeometryBasis,
    /// Metric scale status derived from `PropertyTwin::scale()`.
    pub scale_status: MetricScaleStatus,
    /// Principal who requested the structural map evaluation.
    pub principal: String,
    /// Evaluation timestamp.
    pub evaluated_at: TimestampNs,
    /// Grid side per zone.
    pub grid_side: u32,
    /// Total sensors supplied (including invalidated/offline).
    pub total_sensors: u32,
    /// Sensors actively admitted (`Online` + `CalibrationDisposition::ValidUnderPolicy`).
    pub admissible_sensors: u32,
    /// Sorted sensor IDs excluded due to invalidation, indeterminacy, offline, or tamper.
    pub excluded_sensors: Vec<String>,
    /// Per-zone summaries in canonical `zone_id` order.
    pub zones: Vec<ZoneCoverageSummary>,
    /// Zones sorted by worst blind-spot ratio (placement/remediation priority list).
    pub blind_spot_priority_zones: Vec<String>,
    /// Always `ProvenanceClass::Derived`.
    pub provenance: ProvenanceClass,
    /// Always `false` (`INV-005`: static geometry map never certifies live physical absence).
    pub certifies_physical_absence: bool,
    /// Always `false` (cognition/twin plane never grants effect authority).
    pub grants_effect_authority: bool,
    /// Canonical SHA-256 receipt digest.
    pub receipt_digest: ContentDigest,
}

/// Errors returned by coverage map construction or validation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CoverageMapError {
    /// Caller supplied invalid bounds, empty ID, or duplicate sensor/zone ID.
    InvalidInput(&'static str),
    /// Configured sensor, zone, privacy, or probe limit exceeded.
    LimitExceeded,
    /// Sensor or validation request geometry basis / twin digest does not match.
    BasisMismatch,
    /// Underlying geometry operation or `WorkBudget` failed closed.
    Geometry(GeometryError),
}

impl From<GeometryError> for CoverageMapError {
    fn from(value: GeometryError) -> Self {
        Self::Geometry(value)
    }
}

impl fmt::Display for CoverageMapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg) => write!(f, "invalid coverage map input: {msg}"),
            Self::LimitExceeded => write!(f, "coverage map limit exceeded"),
            Self::BasisMismatch => write!(f, "coverage map geometry basis or twin digest mismatch"),
            Self::Geometry(e) => write!(f, "coverage map geometry error: {e:?}"),
        }
    }
}

impl std::error::Error for CoverageMapError {}

/// Compute a deterministic, calibration-gated, occlusion-aware, privacy-respecting multi-camera
/// coverage map over an imported [`PropertyTwin`].
///
/// Charges `budget` per sample-sensor evaluation and per mesh triangle occlusion test.
pub fn build_coverage_map(
    twin: &PropertyTwin,
    sensors: &[CoverageSensorSpec],
    zones: &[CoverageZoneSpec],
    policy: CoverageMapPolicy,
    principal: &str,
    evaluated_at: TimestampNs,
    budget: &mut WorkBudget<'_>,
) -> Result<CoverageMapReceipt, CoverageMapError> {
    policy.validate()?;
    if principal.is_empty() || principal.len() > 128 {
        return Err(CoverageMapError::InvalidInput("invalid principal"));
    }
    if sensors.is_empty() || zones.is_empty() {
        return Err(CoverageMapError::InvalidInput(
            "at least one sensor and one zone are required",
        ));
    }
    if sensors.len() > MAX_COVERAGE_MAP_SENSORS || zones.len() > MAX_COVERAGE_MAP_ZONES {
        return Err(CoverageMapError::LimitExceeded);
    }

    let basis = twin.basis();
    let mut sorted_sensors: Vec<&CoverageSensorSpec> = sensors.iter().collect();
    sorted_sensors.sort_by(|a, b| a.sensor_id.cmp(&b.sensor_id));
    let mut seen_sensors = BTreeSet::new();
    for s in &sorted_sensors {
        s.validate(basis)?;
        if !seen_sensors.insert(s.sensor_id.as_str()) {
            return Err(CoverageMapError::InvalidInput("duplicate sensor_id"));
        }
    }

    let mut sorted_zones: Vec<&CoverageZoneSpec> = zones.iter().collect();
    sorted_zones.sort_by(|a, b| a.zone_id.cmp(&b.zone_id));
    let mut seen_zones = BTreeSet::new();
    for z in &sorted_zones {
        z.validate()?;
        if !seen_zones.insert(z.zone_id.as_str()) {
            return Err(CoverageMapError::InvalidInput("duplicate zone_id"));
        }
    }

    let (scale_status, metres_per_unit) = match twin.scale() {
        ScaleEvidence::MeasuredAnchor {
            metres_per_unit, ..
        } if metres_per_unit.is_finite() && metres_per_unit > 0.0 => (
            MetricScaleStatus::MeasuredAnchorMetric,
            Some(metres_per_unit),
        ),
        ScaleEvidence::Estimated {
            metres_per_unit, ..
        } if metres_per_unit.is_finite() && metres_per_unit > 0.0 => {
            (MetricScaleStatus::EstimatedMetric, Some(metres_per_unit))
        }
        _ => (MetricScaleStatus::RelativeUnscaled, None),
    };

    let mut excluded_sensors = Vec::new();
    let mut admissible_sensors = 0_u32;
    for s in &sorted_sensors {
        if s.is_admissible_observer() {
            admissible_sensors += 1;
        } else {
            excluded_sensors.push(s.sensor_id.clone());
        }
    }

    let grid = policy.grid_side;
    let mut zone_summaries = Vec::with_capacity(sorted_zones.len());

    for zone in &sorted_zones {
        let step_x = (zone.max_x - zone.min_x) / f64::from(grid);
        let step_y = (zone.max_y - zone.min_y) / f64::from(grid);
        let mut cells = Vec::with_capacity((grid as usize) * (grid as usize));

        let mut covered_cells = 0_u32;
        let mut uncovered_cells = 0_u32;
        let mut single_point_cells = 0_u32;
        let mut shared_domain_cells = 0_u32;
        let mut independent_corroborated_cells = 0_u32;
        let mut privacy_masked_cells = 0_u32;
        let mut mesh_occluded_cells = 0_u32;

        for row in 0..grid {
            let y = zone.min_y + (f64::from(row) + 0.5) * step_y;
            for col in 0..grid {
                let x = zone.min_x + (f64::from(col) + 0.5) * step_x;
                let pt = [x, y, zone.elevation_z];

                let mut observing = Vec::new();
                let mut domains = BTreeSet::new();
                let mut sensor_verdicts = BTreeMap::new();
                let mut best_ppm_milli: Option<u32> = None;
                let mut any_masked = false;
                let mut any_occluded = false;

                for sensor in &sorted_sensors {
                    budget.charge(1)?;
                    let (verdict, density) = evaluate_point_for_sensor(
                        twin,
                        sensor,
                        pt,
                        metres_per_unit,
                        policy.min_pixels_per_metre_milli,
                        budget,
                    )?;
                    match verdict {
                        SampleSensorVisibility::Visible => {
                            observing.push(sensor.sensor_id.clone());
                            domains.insert(sensor.shared_failure_domain.clone());
                            if let Some(d) = density {
                                best_ppm_milli = Some(best_ppm_milli.map_or(d, |cur| cur.max(d)));
                            }
                        }
                        SampleSensorVisibility::PrivacyMasked => any_masked = true,
                        SampleSensorVisibility::MeshOccluded => any_occluded = true,
                        _ => {}
                    }
                    sensor_verdicts.insert(sensor.sensor_id.clone(), verdict);
                }

                let distinct_failure_domains: Vec<String> = domains.into_iter().collect();
                let coverage_class = match observing.len() {
                    0 => {
                        uncovered_cells += 1;
                        CellCoverageClass::Uncovered
                    }
                    1 => {
                        covered_cells += 1;
                        single_point_cells += 1;
                        CellCoverageClass::SinglePointOfFailure
                    }
                    _ => {
                        covered_cells += 1;
                        if distinct_failure_domains.len() >= 2 {
                            independent_corroborated_cells += 1;
                            CellCoverageClass::IndependentMultiCamera
                        } else {
                            shared_domain_cells += 1;
                            CellCoverageClass::SharedDomainMultiCamera
                        }
                    }
                };
                if any_masked {
                    privacy_masked_cells += 1;
                }
                if any_occluded {
                    mesh_occluded_cells += 1;
                }

                let knowledge_state = match coverage_class {
                    CellCoverageClass::Uncovered => KnowledgeState::NotObservable,
                    CellCoverageClass::SinglePointOfFailure
                    | CellCoverageClass::SharedDomainMultiCamera => KnowledgeState::Estimated,
                    CellCoverageClass::IndependentMultiCamera => match scale_status {
                        MetricScaleStatus::MeasuredAnchorMetric => KnowledgeState::Known,
                        MetricScaleStatus::EstimatedMetric
                        | MetricScaleStatus::RelativeUnscaled => KnowledgeState::Estimated,
                    },
                };

                cells.push(CoverageCell {
                    col,
                    row,
                    point: pt,
                    coverage_class,
                    knowledge_state,
                    observing_sensors: observing,
                    distinct_failure_domains,
                    sensor_verdicts,
                    best_pixels_per_metre_milli: best_ppm_milli,
                });
            }
        }

        let total_cells = grid * grid;
        let visible_ppm =
            u32::try_from((u64::from(covered_cells) * 1_000_000) / u64::from(total_cells.max(1)))
                .unwrap_or(0);
        let meets_zone_threshold = visible_ppm >= zone.required_visible_ppm
            && !(policy.min_pixels_per_metre_milli.is_some()
                && scale_status == MetricScaleStatus::RelativeUnscaled);

        zone_summaries.push(ZoneCoverageSummary {
            zone_id: zone.zone_id.clone(),
            total_cells,
            covered_cells,
            uncovered_cells,
            single_point_cells,
            shared_domain_cells,
            independent_corroborated_cells,
            privacy_masked_cells,
            mesh_occluded_cells,
            visible_ppm,
            required_visible_ppm: zone.required_visible_ppm,
            meets_zone_threshold,
            absence_certifiable_from_map_alone: false,
            cells,
        });
    }

    // Placement/remediation priority: sort zones with any blind spots by descending uncovered ratio,
    // tie-broken canonically by zone_id (CGSE deterministic tie-break).
    let mut blind_candidates: Vec<(&str, u32)> = zone_summaries
        .iter()
        .filter(|z| z.uncovered_cells > 0)
        .map(|z| (z.zone_id.as_str(), 1_000_000 - z.visible_ppm))
        .collect();
    blind_candidates.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    let blind_spot_priority_zones: Vec<String> = blind_candidates
        .into_iter()
        .map(|(id, _)| id.to_owned())
        .collect();

    let mut receipt = CoverageMapReceipt {
        domain: TWIN_COVERAGE_MAP_RECEIPT_DOMAIN.to_owned(),
        policy_generation: policy.policy_generation,
        twin_digest: ContentDigest::new(DigestAlgorithm::Sha256, twin.digest()),
        geometry_basis: basis,
        scale_status,
        principal: principal.to_owned(),
        evaluated_at,
        grid_side: grid,
        total_sensors: sorted_sensors.len() as u32,
        admissible_sensors,
        excluded_sensors,
        zones: zone_summaries,
        blind_spot_priority_zones,
        provenance: ProvenanceClass::Derived,
        certifies_physical_absence: false,
        grants_effect_authority: false,
        receipt_digest: ContentDigest::new(DigestAlgorithm::Sha256, [0u8; 32]),
    };
    receipt.receipt_digest = compute_coverage_map_digest(&receipt);
    Ok(receipt)
}

/// Evaluate exact visibility of one 3D twin point from one sensor, charging `budget`.
pub fn evaluate_point_for_sensor(
    twin: &PropertyTwin,
    sensor: &CoverageSensorSpec,
    point: [f64; 3],
    metres_per_unit: Option<f64>,
    min_pixels_per_metre_milli: Option<u32>,
    budget: &mut WorkBudget<'_>,
) -> Result<(SampleSensorVisibility, Option<u32>), CoverageMapError> {
    // 1. Operational / tamper gate first (INV-056)
    if sensor.operational_state != SensorOperationalState::Online {
        return Ok((SampleSensorVisibility::SensorOfflineOrTampered, None));
    }
    // 2. Calibration monitor gate (never admit drifted/invalidated or indeterminate sensor!)
    match sensor.calibration_disposition {
        CalibrationDisposition::ValidUnderPolicy => {}
        CalibrationDisposition::Invalidate => {
            return Ok((SampleSensorVisibility::SensorCalibrationInvalidated, None));
        }
        CalibrationDisposition::Indeterminate => {
            return Ok((SampleSensorVisibility::SensorCalibrationIndeterminate, None));
        }
    }

    // 3. Frustum projection check
    let Ok(pixel) = sensor.pose.project(sensor.intrinsics, point) else {
        return Ok((SampleSensorVisibility::OutsideFrustum, None));
    };
    if !sensor.intrinsics.contains(pixel) {
        return Ok((SampleSensorVisibility::OutsideFrustum, None));
    }

    // 4. Privacy mask dominance (INV-054): masked pixels are unobservable before mesh check!
    let px = pixel[0].floor() as u32;
    let py = pixel[1].floor() as u32;
    if sensor
        .privacy_rects
        .iter()
        .any(|r| r.contains_pixel(px, py))
    {
        return Ok((SampleSensorVisibility::PrivacyMasked, None));
    }

    // 5. Opaque 3D mesh occlusion check against PropertyTwin
    let cam_center = sensor.pose.center();
    let dx = point[0] - cam_center[0];
    let dy = point[1] - cam_center[1];
    let dz = point[2] - cam_center[2];
    let dist_units = (dx * dx + dy * dy + dz * dz).sqrt();
    if !dist_units.is_finite() || dist_units <= 1e-9 {
        return Ok((SampleSensorVisibility::OutsideFrustum, None));
    }
    let occluded = twin.mesh().segment_occluded(
        twin.basis(),
        cam_center,
        point,
        OCCLUSION_MARGIN_RATIO * dist_units,
        budget,
    )?;
    if occluded {
        return Ok((SampleSensorVisibility::MeshOccluded, None));
    }

    // 6. Metric pixel-density check (strictly conditional on ScaleEvidence!)
    let density_milli = metres_per_unit.and_then(|mpu| {
        let dist_m = dist_units * mpu;
        if dist_m <= 1e-6 {
            return None;
        }
        let [fx, fy] = sensor.intrinsics.focal_lengths();
        let f_min = fx.min(fy);
        let px_per_m = f_min / dist_m;
        if px_per_m.is_finite() && px_per_m >= 0.0 {
            let scaled = (px_per_m * 1000.0).round();
            if scaled >= 0.0 && scaled <= f64::from(u32::MAX) {
                Some(scaled as u32)
            } else {
                Some(u32::MAX)
            }
        } else {
            None
        }
    });

    if let (Some(floor), Some(obs)) = (min_pixels_per_metre_milli, density_milli)
        && obs < floor
    {
        return Ok((SampleSensorVisibility::BelowResolutionFloor, Some(obs)));
    }

    Ok((SampleSensorVisibility::Visible, density_milli))
}

/// Independently validate a [`CoverageMapReceipt`] against held-out physical walkthrough probes
/// (`RISK-024`: fail closed on visibility overclaims!).
pub fn validate_coverage_map(
    twin: &PropertyTwin,
    sensors: &[CoverageSensorSpec],
    receipt: &CoverageMapReceipt,
    policy: CoverageMapPolicy,
    probes: &[CoverageValidationProbe],
    budget: &mut WorkBudget<'_>,
) -> Result<CoverageValidationReport, CoverageMapError> {
    policy.validate()?;
    if ContentDigest::new(DigestAlgorithm::Sha256, twin.digest()) != receipt.twin_digest
        || twin.basis() != receipt.geometry_basis
    {
        return Err(CoverageMapError::BasisMismatch);
    }
    if probes.len() > MAX_VALIDATION_PROBES {
        return Err(CoverageMapError::LimitExceeded);
    }

    let sensor_map: BTreeMap<&str, &CoverageSensorSpec> =
        sensors.iter().map(|s| (s.sensor_id.as_str(), s)).collect();
    let zone_ids: BTreeSet<&str> = receipt.zones.iter().map(|z| z.zone_id.as_str()).collect();

    let metres_per_unit = match twin.scale() {
        ScaleEvidence::MeasuredAnchor {
            metres_per_unit, ..
        }
        | ScaleEvidence::Estimated {
            metres_per_unit, ..
        } if metres_per_unit.is_finite() && metres_per_unit > 0.0 => Some(metres_per_unit),
        _ => None,
    };

    let mut sorted_probes: Vec<&CoverageValidationProbe> = probes.iter().collect();
    sorted_probes.sort_by(|a, b| a.probe_id.cmp(&b.probe_id));
    let mut seen_probe_ids = BTreeSet::new();

    let mut true_visible = 0_u32;
    let mut true_not_visible = 0_u32;
    let mut false_visible_overclaims = 0_u32;
    let mut false_not_visible_conservative = 0_u32;
    let mut overclaimed_probe_ids = Vec::new();

    for probe in &sorted_probes {
        if probe.probe_id.is_empty() || !seen_probe_ids.insert(probe.probe_id.as_str()) {
            return Err(CoverageMapError::InvalidInput(
                "duplicate or empty probe_id",
            ));
        }
        if !zone_ids.contains(probe.zone_id.as_str()) {
            return Err(CoverageMapError::InvalidInput(
                "probe references unknown zone_id",
            ));
        }
        let Some(sensor) = sensor_map.get(probe.sensor_id.as_str()) else {
            return Err(CoverageMapError::InvalidInput(
                "probe references unknown sensor_id",
            ));
        };
        if !probe.point.iter().all(|v| v.is_finite()) {
            return Err(CoverageMapError::InvalidInput("non-finite probe point"));
        }
        budget.charge(1)?;
        let (verdict, _) = evaluate_point_for_sensor(
            twin,
            sensor,
            probe.point,
            metres_per_unit,
            policy.min_pixels_per_metre_milli,
            budget,
        )?;
        let predicted_visible = verdict == SampleSensorVisibility::Visible;
        match (predicted_visible, probe.actually_visible) {
            (true, true) => true_visible += 1,
            (false, false) => true_not_visible += 1,
            (true, false) => {
                false_visible_overclaims += 1;
                overclaimed_probe_ids.push(probe.probe_id.clone());
            }
            (false, true) => false_not_visible_conservative += 1,
        }
    }

    let probes_evaluated = sorted_probes.len() as u32;
    let overclaim_rate_ppm = if probes_evaluated == 0 {
        0
    } else {
        u32::try_from(
            (u64::from(false_visible_overclaims) * 1_000_000) / u64::from(probes_evaluated),
        )
        .unwrap_or(1_000_000)
    };

    let verdict = if probes_evaluated < policy.min_validation_probes {
        CoverageValidationVerdict::InsufficientProbes
    } else if overclaim_rate_ppm > policy.max_validation_overclaim_ppm {
        CoverageValidationVerdict::RejectedOverclaim
    } else {
        CoverageValidationVerdict::Validated
    };

    Ok(CoverageValidationReport {
        twin_digest: receipt.twin_digest,
        coverage_map_digest: receipt.receipt_digest,
        probes_evaluated,
        true_visible,
        true_not_visible,
        false_visible_overclaims,
        false_not_visible_conservative,
        overclaim_rate_ppm,
        overclaimed_probe_ids,
        verdict,
    })
}

fn compute_coverage_map_digest(r: &CoverageMapReceipt) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(TWIN_COVERAGE_MAP_RECEIPT_DOMAIN);
    e.u64(r.policy_generation);
    e.digest(r.twin_digest);
    e.u8(r.scale_status.tag());
    e.text(&r.principal);
    e.i128(r.evaluated_at.0);
    e.u32(r.grid_side);
    e.u32(r.total_sensors);
    e.u32(r.admissible_sensors);
    e.u64(r.excluded_sensors.len() as u64);
    for s in &r.excluded_sensors {
        e.text(s);
    }
    e.u64(r.zones.len() as u64);
    for z in &r.zones {
        e.text(&z.zone_id);
        e.u32(z.total_cells);
        e.u32(z.covered_cells);
        e.u32(z.uncovered_cells);
        e.u32(z.single_point_cells);
        e.u32(z.shared_domain_cells);
        e.u32(z.independent_corroborated_cells);
        e.u32(z.privacy_masked_cells);
        e.u32(z.mesh_occluded_cells);
        e.u32(z.visible_ppm);
        e.u32(z.required_visible_ppm);
        e.bool(z.meets_zone_threshold);
        e.bool(z.absence_certifiable_from_map_alone);
        e.u64(z.cells.len() as u64);
        for c in &z.cells {
            e.u32(c.col);
            e.u32(c.row);
            e.u8(c.coverage_class.tag());
            e.u64(c.observing_sensors.len() as u64);
            for sid in &c.observing_sensors {
                e.text(sid);
            }
            e.u64(c.distinct_failure_domains.len() as u64);
            for dom in &c.distinct_failure_domains {
                e.text(dom);
            }
            e.u64(c.sensor_verdicts.len() as u64);
            for (sid, v) in &c.sensor_verdicts {
                e.text(sid);
                e.u8(v.tag());
            }
            match c.best_pixels_per_metre_milli {
                Some(d) => {
                    e.bool(true);
                    e.u32(d);
                }
                None => e.bool(false),
            }
        }
    }
    e.u64(r.blind_spot_priority_zones.len() as u64);
    for z in &r.blind_spot_priority_zones {
        e.text(z);
    }
    e.bool(r.certifies_physical_absence);
    e.bool(r.grants_effect_authority);
    ContentDigest::sha256(&e.finish())
}
