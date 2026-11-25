#![forbid(unsafe_code)]
//! North Star Scenario `NS-5` (`fss-x4a.5.58.5`):
//! Prove manual drone-assisted calibration publishes a valid certificate or residual-backed rejection.
//!
//! Composes the real first-party pure-Rust FSS calibration and digital-twin engines end-to-end:
//! - `fss_twin::capture_manifest` (`FSS-093`): manual drone capture mission manifest, measured
//!   physical scale anchors, mandatory privacy exclusion masking, and canonical binary wire roundtrip.
//! - `fss_twin::dji_live_routes` (`FSS-095` / `NEG-001`): DJI Flip route admission with permanent
//!   negative-evidence rejection of prohibited mobile screen capture, app automation, and RF
//!   interception; `live_sdk_supported = false` and `grants_flight_control_authority = false`.
//! - `fss_twin::dji_importer` (`FSS-094`): recorded media + SRT telemetry custody with default
//!   WGS-84 GPS redaction (`RedactedToLocalRelative`) and explicit `FrameCnt` gap witnesses.
//! - `fss_twin::lab_reconstruction` (`FSS-096` / `RISK-006`): neutral sparse SfM interchange,
//!   multi-anchor metric consistency gate, scale-warp rejection, and `INV-054` 3D privacy volume
//!   filtering emitting strictly unactivated receipts.
//! - `fss_twin::atlas_archive`, `focal_localization`, `validated_registration`, `calibration_monitor`,
//!   `calibration_gate` (`FSS-097`): digital twin localization, held-out validation, and monitored
//!   camera projection gate.
//! - `fss_twin::coverage_map` (`FSS-098` / `RISK-024`): multi-camera visibility, blind-spot
//!   detection, shared failure domains, privacy-mask dominance, and walkthrough overclaim refusal.
//! - `crate::calibration` (`FSS-089`) & `crate::calibration::rollback` (`FSS-091`): deterministic
//!   intrinsics + time-offset/skew + Fisher-covariance calibration solver, inactive staged
//!   certificates, separate authorized activation, fail-closed invalidators (moved camera, crop,
//!   resolution, firmware drift, time expiry, reprojection residual), cascading extrinsics
//!   withdrawal, authorized two-phase rollback under pressure, and hash-chained journal replay.
//!
//! Publishes a root-last content-addressed proof bundle (`artifacts/` -> `events.jsonl` ->
//! `manifest.json` -> `PROOF_ROOT` flipped last) and exposes a standalone fail-closed bundle
//! verifier (`verify_ns5_proof_bundle`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use fss_core::effect::EffectAuthority;
use fss_core::json_input::{self, Value};
use fss_core::network_zones::Ipv4AddrPure;
use fss_core::{
    CalibrationGeneration, CanonicalEncoder, CaptureInterval, ContentDigest, DeviceGeneration,
    DeviceId, FirmwareGeneration, KnowledgeState, OperationId, ProvenanceClass, ResourcePressure,
    TimestampNs,
};
use fss_geometry::{
    Correspondence, FocalScanOptions, GeometryBasis, PinholeIntrinsics, PoseSolverOptions,
    RigidPose, WorkBudget,
};
use fss_twin::atlas_archive::{
    ArchiveExpectation, ReferenceProvenance, decode_atlas, encode_atlas,
};
use fss_twin::calibration_gate::{
    CalibrationGateBasis, CalibrationGateError, admit_tracking_camera,
};
use fss_twin::calibration_monitor::{
    CalibrationDisposition, CalibrationMonitorPolicy, monitor_calibration,
};
use fss_twin::capture_manifest::{
    CAPTURE_MANIFEST_WIRE_MAGIC, CaptureManifestError, CaptureMissionManifest, CapturePlatformKind,
    CaptureSegmentPlan, CapturedMediaBinding, DraftCaptureManifestParams, ManifestLifecycleState,
    PrivacyExclusionZone, ScaleAnchorSpec,
};
use fss_twin::coverage_map::{
    CellCoverageClass, CoverageMapPolicy, CoverageSensorSpec, CoverageValidationProbe,
    CoverageValidationVerdict, CoverageZoneSpec, ImagePrivacyRect, MetricScaleStatus,
    SampleSensorVisibility, SensorOperationalState, build_coverage_map, validate_coverage_map,
};
use fss_twin::dji_importer::{
    CAP_DJI_RECORDED_IMPORT, DjiDeviceTuple, DjiImportError, DjiImportOutcome, GpsDisclosurePolicy,
    ImportDjiRecordingParams, import_dji_recording,
};
use fss_twin::dji_live_routes::{
    CAP_DJI_ROUTE_EVAL, DjiCaptureRouteKind, DjiFlipHardwareTuple, DjiRouteCandidate,
    DjiRouteEvalError, DjiRouteVerdict, evaluate_dji_flip_capture_routes,
};
use fss_twin::focal_localization::{FocalLocalizationOutcome, localize_focal_scan};
use fss_twin::lab_reconstruction::{
    LabBackendTuple, LabReconError, LabReconstructionGatePolicy, LabReconstructionOutcome,
    PrivacyExclusionVolumeMm, ScaleAnchorObservation, parse_sparse_neutral_interchange,
    verify_and_admit_lab_reconstruction,
};
use fss_twin::localization::{
    AtlasBinding, AtlasLandmark, AtlasReference, BinaryDescriptor, FeatureFrame, ImageFeature,
    ImageIdentity, LocalizationAtlas, MatchOptions,
};
use fss_twin::validated_registration::{TrackingCameraBinding, select_unique_focal_registration};
use fss_twin::{
    ContactObservation, ImportExpectation, ImportLimits, ProjectionError, ProjectionOptions,
    PropertyTwin, ScaleEvidence, import_twin,
};

use crate::adapter_compatibility::{
    CompatibilityAccessLevel, CompatibilityAuthority, ERR_AUTH_DENIED, ERR_COMPAT_BUDGET_EXHAUSTED,
    ERR_COMPAT_CANCELLED, ERR_COMPAT_EXPIRED, ERR_COMPAT_INPUT, ERR_COMPAT_SENSITIVE,
    ERR_COMPAT_STALE_GENERATION, ERR_COMPAT_STORE_CORRUPT, parse_sha256_digest,
    reject_sensitive_material,
};
use crate::calibration::rollback::{
    BoundExtrinsicsRef, CalibrationGenStage, CalibrationGenerationSpec, CalibrationRollbackError,
    CalibrationRollbackManager, CalibrationRollbackPolicy, CalibrationTransitionKind,
    InvalidatorVerdict, RuntimeSensorProbe, SensorCropRect,
};
use crate::calibration::{
    CalibrationSample, CameraIntrinsics, DistortionModel, Fixed64, IntrinsicsCertificate,
    IntrinsicsCertificateBuilder, IntrinsicsCovariance, IntrinsicsResidual,
    MAX_REPROJECTION_TOLERANCE_UPX, MIN_CALIBRATION_SAMPLES,
};

/// Canonical North Star scenario identity (`architecture/stable_id_resolution.json`).
pub const NS_5_SCENARIO_ID: &str = "NS-5";
/// Owning bead identifier.
pub const NS_5_BEAD_ID: &str = "fss-x4a.5.58.5";
/// Required capability identity to execute and publish an `NS-5` proof bundle.
pub const CAP_NS5_PROVE: &str = "calibration:prove_ns5";
/// Exact capability identity required to activate a staged calibration certificate (`FSS-091`).
pub const CAP_CALIBRATION_ACTIVATE: &str = "calibration:activate";
/// Exact capability identity required to roll back a calibration certificate (`FSS-091`).
pub const CAP_CALIBRATION_ROLLBACK: &str = "calibration:rollback";
/// Exact capability identity required to retire a calibration certificate (`FSS-091`).
pub const CAP_CALIBRATION_RETIRE: &str = "calibration:retire";

/// Registered JSON schema for one NS-5 JSONL step record.
pub const NS_5_STEP_RECORD_SCHEMA: &str = "fss.ns_5_step_record.v1";
/// Registered JSON schema for the NS-5 proof bundle manifest.
pub const NS_5_MANIFEST_SCHEMA: &str = "fss.ns_5_proof_manifest.v1";
/// Registered JSON schema for the NS-5 root-last `PROOF_ROOT` descriptor.
pub const NS_5_PROOF_ROOT_SCHEMA: &str = "fss.ns_5_proof_root.v1";
/// Registered JSON schema for the standalone NS-5 verification verdict.
pub const NS_5_VERDICT_SCHEMA: &str = "fss.ns_5_verification_verdict.v1";

/// Registered digest domain (`SCHEMA-DOMAIN-NS-5-STEP-RECORD-001`).
pub const NS_5_STEP_RECORD_DOMAIN: &str = "fss.ns_5_step_record.v1";
/// Registered digest domain (`SCHEMA-DOMAIN-NS-5-PROOF-MANIFEST-001`).
pub const NS_5_MANIFEST_DOMAIN: &str = "fss.ns_5_proof_manifest.v1";
/// Registered digest domain (`SCHEMA-DOMAIN-NS-5-VERDICT-001`).
pub const NS_5_VERDICT_DOMAIN: &str = "fss.ns_5_verification_verdict.v1";

/// Canonical reproduction command for `NS-5`.
pub const NS_5_REPRO_COMMAND: &str =
    "scripts/e2e/run.sh scripts/e2e/ns_5_manual_drone_calibration.sh";
/// Hard upper bound on any single artifact or manifest file read by the verifier (4 MiB).
pub const MAX_NS5_BUNDLE_FILE_BYTES: usize = 4 * 1024 * 1024;
/// Exact number of normative proof steps in the NS-5 matrix.
pub const NS_5_EXPECTED_STEP_COUNT: usize = 20;

const DAY_NS: u64 = 24 * 60 * 60 * 1_000_000_000;
const MIN_NS5_RUN_WORK_UNITS: u64 = 120;

/// Complete canonical roster of all 20 normative `NS-5` scenario steps.
pub const NS_5_REQUIRED_STEP_IDS: &[&str] = &[
    "ns5_01_manual_capture_manifest_draft_seal_roundtrip",
    "ns5_02_dji_flip_route_admission_and_neg001_enforcement",
    "ns5_03_dji_recorded_srt_import_gps_redaction_and_gap_witness",
    "ns5_04_manifest_completion_privacy_masks_and_unmasked_refusal",
    "ns5_05_offline_lab_sfm_metric_admission_and_privacy_volume_filter",
    "ns5_06_offline_lab_sfm_scale_warp_contradiction_rejected",
    "ns5_07_synthetic_truth_optimizer_intrinsics_time_offset_covariance",
    "ns5_08_twin_sensor_localization_atlas_focal_scan_and_holdout_gate",
    "ns5_09_inadequate_data_bad_residuals_and_next_view_guidance",
    "ns5_10_degeneracy_parallax_occlusion_ambiguity_and_rolling_shutter",
    "ns5_11_staged_inactive_certificate_unauthorized_activation_refused",
    "ns5_12_authorized_root_last_activation_and_v2_generation_advance",
    "ns5_13_coverage_map_blind_spots_privacy_masks_and_overclaim_refusal",
    "ns5_14_stale_calibration_invalidators_and_extrinsics_cascade",
    "ns5_15_authorized_rollback_under_pressure_and_journal_replay",
    "ns5_16_cancellation_cutpoints_budget_exhaustion_and_pressure",
    "ns5_17_idempotency_conflict_and_stale_contract_basis_refusal",
    "ns5_18_privacy_projection_owner_vs_operator_and_sensitive_scrub",
    "ns5_19_public_claim_impact_and_non_autonomous_flight_guard",
    "ns5_20_root_last_proof_bundle_and_standalone_verify_integrity",
];

/// Full 11-axis resource and operator cost vector required by the North Star proof contract.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Ns5CostVector {
    /// Deterministic CPU microseconds attributed to the step/run.
    pub cpu_us: u64,
    /// Deterministic wall-clock microseconds attributed to the step/run.
    pub wall_us: u64,
    /// Peak working-set memory bytes bounded for the step/run.
    pub memory_bytes: u64,
    /// Local filesystem I/O operations executed.
    pub io_ops: u64,
    /// Durable bytes written on disk.
    pub storage_bytes: u64,
    /// Network bytes sent/received (0 for offline deterministic local proof).
    pub network_bytes: u64,
    /// External vendor/cloud API units consumed (0 for fail-closed local custody).
    pub provider_units: u64,
    /// Estimated host energy microjoules.
    pub battery_uj: u64,
    /// Estimated agent cognitive units required to consume the compact receipt.
    pub cognitive_units: u64,
    /// Estimated operator attention burden in milliminutes (`1000` = 1 minute).
    pub operator_burden_milliminutes: u64,
    /// Work units debited from the bounded explicit execution budget.
    pub work_units: u64,
}

impl Ns5CostVector {
    /// Deterministic saturating addition of two cost vectors (peak memory takes `max`).
    #[must_use]
    pub fn accumulate(self, other: Self) -> Self {
        Self {
            cpu_us: self.cpu_us.saturating_add(other.cpu_us),
            wall_us: self.wall_us.saturating_add(other.wall_us),
            memory_bytes: self.memory_bytes.max(other.memory_bytes),
            io_ops: self.io_ops.saturating_add(other.io_ops),
            storage_bytes: self.storage_bytes.saturating_add(other.storage_bytes),
            network_bytes: self.network_bytes.saturating_add(other.network_bytes),
            provider_units: self.provider_units.saturating_add(other.provider_units),
            battery_uj: self.battery_uj.saturating_add(other.battery_uj),
            cognitive_units: self.cognitive_units.saturating_add(other.cognitive_units),
            operator_burden_milliminutes: self
                .operator_burden_milliminutes
                .saturating_add(other.operator_burden_milliminutes),
            work_units: self.work_units.saturating_add(other.work_units),
        }
    }

    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u64(self.cpu_us);
        encoder.u64(self.wall_us);
        encoder.u64(self.memory_bytes);
        encoder.u64(self.io_ops);
        encoder.u64(self.storage_bytes);
        encoder.u64(self.network_bytes);
        encoder.u64(self.provider_units);
        encoder.u64(self.battery_uj);
        encoder.u64(self.cognitive_units);
        encoder.u64(self.operator_burden_milliminutes);
        encoder.u64(self.work_units);
    }

    fn to_json(self) -> String {
        format!(
            "{{\"cpu_us\":{},\"wall_us\":{},\"memory_bytes\":{},\"io_ops\":{},\"storage_bytes\":{},\"network_bytes\":{},\"provider_units\":{},\"battery_uj\":{},\"cognitive_units\":{},\"operator_burden_milliminutes\":{},\"work_units\":{}}}",
            self.cpu_us,
            self.wall_us,
            self.memory_bytes,
            self.io_ops,
            self.storage_bytes,
            self.network_bytes,
            self.provider_units,
            self.battery_uj,
            self.cognitive_units,
            self.operator_burden_milliminutes,
            self.work_units,
        )
    }
}

/// Deterministic cancellation injection boundary for `NS-5` proof publication fault testing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ns5CancelStage {
    /// Execute without forced cancellation.
    None,
    /// Cancel before staging any artifact bytes on disk.
    BeforeStaging,
    /// Cancel after writing step artifacts and `events.jsonl` but before `manifest.json`.
    BeforeManifestPublish,
    /// Cancel after staging `manifest.json` but before flipping `PROOF_ROOT`.
    BeforeProofRootFlip,
}

/// Fail-closed typed error returned by the `NS-5` solver, runner, publisher, or verifier.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ns5Error {
    /// Registered stable FSS error identity.
    pub error_id: &'static str,
    /// Secret-free diagnostic detail.
    pub detail: String,
}

impl Ns5Error {
    fn new(error_id: &'static str, detail: impl Into<String>) -> Self {
        Self {
            error_id,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for Ns5Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.error_id, self.detail)
    }
}

impl std::error::Error for Ns5Error {}

// ============================================================================
// Pure-Rust Deterministic Calibration Optimizer (Intrinsics + Time Offset/Skew
// + Fisher Covariance + Degeneracy & Next-View Guidance)
// ============================================================================

/// One paired drone/camera timestamp sample used to estimate cross-clock offset and skew.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimeSyncObservation {
    /// Stable event ID (e.g., calibration marker flash / sync tap).
    pub event_id: u64,
    /// Drone-side declared timestamp in microseconds.
    pub drone_time_us: i64,
    /// Fixed-camera-side capture timestamp in microseconds.
    pub camera_time_us: i64,
}

/// Explicit deterministic optimizer configuration and stopping rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CalibrationOptimizerConfig {
    /// Image sensor width in pixels.
    pub width_px: u32,
    /// Image sensor height in pixels.
    pub height_px: u32,
    /// Declared active sensor crop rectangle.
    pub expected_crop: SensorCropRect,
    /// Maximum Gauss-Newton refinement iterations (explicit stopping rule).
    pub max_iterations: u32,
    /// Parameter convergence threshold in micro-pixels (explicit stopping rule).
    pub convergence_delta_upx: u64,
    /// Maximum permissible reprojection RMSE in micro-pixels (`<= MAX_REPROJECTION_TOLERANCE_UPX`).
    pub max_rmse_upx: u64,
    /// Minimum number of non-occluded visible marker correspondences required.
    pub min_visible_samples: usize,
    /// Minimum distinct camera viewpoints/frames required.
    pub min_distinct_views: usize,
    /// Minimum required normalized viewing-ray parallax spread (parts-per-million of unit sphere).
    pub min_parallax_spread_ppm: u64,
    /// Minimum required depth diversity ratio `(z_max - z_min) / z_mean` in ppm.
    pub min_depth_spread_ppm: u64,
    /// Maximum allowed rolling-shutter / row-correlated shear residual in micro-pixels.
    pub max_row_shear_upx: u64,
    /// Minimum RMSE separation required between competing pose/focal candidates (ambiguity guard).
    pub min_candidate_separation_upx: u64,
    /// Maximum allowed absolute clock skew in parts-per-million (`e.g. 5_000` == 0.5%).
    pub max_clock_skew_ppm: u64,
    /// Maximum allowed time-sync linear fit residual in microseconds.
    pub max_time_residual_us: u64,
}

impl Default for CalibrationOptimizerConfig {
    fn default() -> Self {
        Self {
            width_px: 1920,
            height_px: 1080,
            expected_crop: SensorCropRect {
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
            },
            max_iterations: 12,
            convergence_delta_upx: 50,
            max_rmse_upx: 2_500_000, // 2.5 px ceiling
            min_visible_samples: MIN_CALIBRATION_SAMPLES,
            min_distinct_views: 4,
            min_parallax_spread_ppm: 120_000, // >= 0.12 normalized ray spread
            min_depth_spread_ppm: 150_000,    // >= 15% relative depth spread
            max_row_shear_upx: 1_500_000,     // 1.5 px row-shear bound
            min_candidate_separation_upx: 150_000,
            max_clock_skew_ppm: 5_000,
            max_time_residual_us: 2_500,
        }
    }
}

/// One candidate focal/distortion initialization evaluated under deterministic CGSE tie-breaks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CandidateHypothesisSpec {
    /// Stable canonical candidate identifier (final tie-break key).
    pub candidate_id: String,
    /// Initial focal scale offset in micro-pixels.
    pub initial_fx_upx: i64,
    /// Initial vertical focal scale in micro-pixels.
    pub initial_fy_upx: i64,
    /// Initial radial distortion `k1` in micro-units.
    pub initial_k1_u: i64,
    /// Optional forced residual floor for testing competing near-equal correspondence hypotheses.
    pub synthetic_ambiguity_bias_upx: u64,
}

/// Fitted camera-to-drone time offset and clock skew with uncertainty bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimeSyncEstimate {
    /// Estimated offset `t_cam - t_drone` at reference epoch in microseconds.
    pub offset_us: i64,
    /// Estimated signed clock skew `(slope - 1.0) * 1_000_000` in parts per million.
    pub skew_ppm: i64,
    /// Maximum absolute fit residual across observations in microseconds.
    pub max_residual_us: u64,
    /// Estimated standard error of `offset_us` in microseconds.
    pub offset_stderr_us: u64,
    /// Estimated standard error of `skew_ppm` in parts per million.
    pub skew_stderr_ppm: u64,
    /// Number of paired temporal observations fitted.
    pub observation_count: usize,
}

/// Explicit stopping-rule and deterministic tie-break trace emitted by the optimizer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OptimizerScheduleTrace {
    /// Number of Gauss-Newton iterations executed before stopping.
    pub iterations_run: u32,
    /// Maximum allowed iterations from config.
    pub max_iterations: u32,
    /// Final parameter step magnitude in micro-pixels.
    pub final_delta_upx: u64,
    /// Stopping reason (`"converged_within_tolerance"` or `"iteration_limit_reached"`).
    pub stop_reason: &'static str,
    /// Winning candidate identifier selected by `(rmse_upx, max_residual_upx, candidate_id)`.
    pub selected_candidate_id: String,
    /// Number of candidate hypotheses evaluated.
    pub candidates_evaluated: usize,
    /// Margin between winning candidate and runner-up RMSE in micro-pixels (`None` if 1 candidate).
    pub runner_up_margin_upx: Option<u64>,
    /// Deterministic tie-break key label.
    pub tie_break_rule: &'static str,
}

/// Costed actionable next-view observation guidance returned whenever calibration is rejected.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NextViewGuidance {
    /// Stable guidance action identifier.
    pub action_id: String,
    /// Human-readable manual operator guidance (never autonomous flight!).
    pub instruction: String,
    /// Recommended azimuth change in degrees relative to current camera optical axis.
    pub recommended_azimuth_delta_deg: i16,
    /// Recommended elevation change in degrees relative to current camera optical axis.
    pub recommended_elevation_delta_deg: i16,
    /// Recommended standoff distance range in millimeters `[min_mm, max_mm]`.
    pub recommended_standoff_mm: [u32; 2],
    /// Minimum additional marker frames needed.
    pub additional_frames_required: u32,
    /// Estimated cost to acquire & re-solve the next observation batch.
    pub estimated_cost: Ns5CostVector,
    /// Always `false`: guidance is purely advisory for manual human operation.
    pub grants_flight_control_authority: bool,
}

/// Explicit typed rejection reason when calibration data is inadequate or conflicting.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CalibrationRejectionKind {
    /// Fitted reprojection RMSE or max error exceeded quality tolerance.
    HighReprojectionResidual,
    /// Insufficient viewing parallax or depth spread (rank-deficient normal matrix).
    InsufficientParallax,
    /// Too many occluded/missing marker views to constrain intrinsics and covariance.
    OcclusionInsufficientViews,
    /// Competing geometric hypotheses fell within ambiguity threshold (no unique registration).
    AmbiguousCorrespondences,
    /// Row-correlated rolling-shutter shear or pixel out-of-crop distortion violated model bounds.
    RollingShutterOrCropMismatch,
    /// Drone-to-camera clock skew or timestamp residual exceeded tolerance.
    TimeOffsetUnconverged,
}

impl CalibrationRejectionKind {
    /// Canonical stable string code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HighReprojectionResidual => "rejected_high_reprojection_residual",
            Self::InsufficientParallax => "rejected_insufficient_parallax",
            Self::OcclusionInsufficientViews => "rejected_occlusion_insufficient_views",
            Self::AmbiguousCorrespondences => "rejected_ambiguous_correspondences",
            Self::RollingShutterOrCropMismatch => "rejected_rolling_shutter_or_crop_mismatch",
            Self::TimeOffsetUnconverged => "rejected_time_offset_unconverged",
        }
    }
}

/// Explicit separate activation affordance emitted alongside a verified INACTIVE certificate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CalibrationActivationAffordance {
    /// Target calibration generation identifier.
    pub calibration_generation: String,
    /// Cryptographic digest of the verified inactive `IntrinsicsCertificate`.
    pub certificate_digest: ContentDigest,
    /// Exact capability required to prepare and commit activation (`calibration:activate`).
    pub required_capability: &'static str,
    /// Always `false`: the calibration solver NEVER auto-activates a certificate.
    pub activated: bool,
    /// Always `false`: recommending activation NEVER grants effect authority.
    pub grants_effect_authority: bool,
    /// Always `false`: manual calibration NEVER exposes autonomous flight authority.
    pub grants_flight_control_authority: bool,
    /// Declared runtime invalidators that will immediately revoke this generation if triggered.
    pub invalidators: Vec<&'static str>,
}

/// Non-collapsed terminal outcome of the deterministic `NS-5` calibration solver.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CalibrationSolveOutcome {
    /// Qualified data yielded a verified INACTIVE certificate + covariance + validity + activation affordance.
    VerifiedInactiveCertificate {
        /// Sealed FSS-089 `IntrinsicsCertificate` (not yet active!).
        certificate: Box<IntrinsicsCertificate>,
        /// Fitted drone-to-camera time offset and skew estimate with uncertainty.
        time_sync: TimeSyncEstimate,
        /// Explicit optimizer stopping-rule and tie-break trace.
        schedule: OptimizerScheduleTrace,
        /// Measured viewing parallax spread in ppm.
        parallax_spread_ppm: u64,
        /// Measured relative depth spread in ppm.
        depth_spread_ppm: u64,
        /// Separate authorized activation affordance (`activated = false`, `grants_effect_authority = false`).
        activation_affordance: CalibrationActivationAffordance,
    },
    /// Inadequate or conflicting data yielded a typed rejection with residual evidence and costed next-view guidance.
    RejectedWithGuidance {
        /// Explicit rejection class.
        kind: CalibrationRejectionKind,
        /// Observed reprojection RMSE in micro-pixels (when computable).
        observed_rmse_upx: u64,
        /// Observed max reprojection residual in micro-pixels (when computable).
        observed_max_residual_upx: u64,
        /// Measured viewing parallax spread in ppm.
        parallax_spread_ppm: u64,
        /// Measured relative depth spread in ppm.
        depth_spread_ppm: u64,
        /// Explicit diagnostic summary.
        reason: String,
        /// Costed next-view manual observation guidance (`grants_flight_control_authority = false`).
        next_view_guidance: NextViewGuidance,
    },
}

/// Parameters for one deterministic `NS-5` calibration solve call.
#[derive(Clone, Debug)]
pub struct CalibrationSolveRequest<'a> {
    /// Stable certificate ID (e.g., `"cert:north-entry:ns5:v1"`).
    pub certificate_id: &'a str,
    /// Target physical device ID.
    pub device_id: &'a str,
    /// Hardware generation string.
    pub device_generation: &'a str,
    /// Firmware generation string.
    pub firmware_generation: &'a str,
    /// Calibration generation string.
    pub calibration_generation: &'a str,
    /// Validity window `[earliest_ns, latest_ns]`.
    pub validity_window_ns: (i128, i128),
    /// Non-occluded observed 2D-3D calibration marker correspondences.
    pub samples: &'a [CalibrationSample],
    /// Count of marker views dropped due to occlusion before solving.
    pub occluded_sample_count: usize,
    /// Paired drone/camera timestamp sync events.
    pub time_sync_observations: &'a [TimeSyncObservation],
    /// Deterministic candidate initializations evaluated under CGSE tie-breaks.
    pub candidates: &'a [CandidateHypothesisSpec],
    /// Optimizer configuration and stopping rules.
    pub config: CalibrationOptimizerConfig,
}

fn estimate_time_sync(
    obs: &[TimeSyncObservation],
    max_skew_ppm: u64,
    max_residual_us: u64,
) -> Result<TimeSyncEstimate, (String, u64)> {
    if obs.len() < 3 {
        return Err(("fewer than 3 temporal sync observations".to_owned(), 0));
    }
    let mut sorted: Vec<TimeSyncObservation> = obs.to_vec();
    sorted.sort_by_key(|o| (o.drone_time_us, o.event_id));
    let obs = &sorted;
    let t0 = i128::from(obs[0].drone_time_us);
    let n = obs.len() as f64;
    let mut sum_x = 0.0_f64;
    let mut sum_y = 0.0_f64;
    for s in obs {
        let x = (i128::from(s.drone_time_us) - t0) as f64;
        let y = (i128::from(s.camera_time_us) - t0) as f64;
        sum_x += x;
        sum_y += y;
    }
    let mean_x = sum_x / n;
    let mean_y = sum_y / n;
    let mut sxx = 0.0_f64;
    let mut sxy = 0.0_f64;
    for s in obs {
        let dx = (i128::from(s.drone_time_us) - t0) as f64 - mean_x;
        let dy = (i128::from(s.camera_time_us) - t0) as f64 - mean_y;
        sxx += dx * dx;
        sxy += dx * dy;
    }
    if !sxx.is_finite() || sxx < 1.0 {
        return Err((
            "degenerate zero time span in sync observations".to_owned(),
            0,
        ));
    }
    let slope = sxy / sxx;
    let intercept = mean_y - slope * mean_x;
    let skew_ppm_f = (slope - 1.0) * 1_000_000.0;
    let mut sum_sq_err = 0.0_f64;
    let mut max_err = 0.0_f64;
    for s in obs {
        let x = (i128::from(s.drone_time_us) - t0) as f64;
        let pred = intercept + slope * x;
        let err = ((i128::from(s.camera_time_us) - t0) as f64 - pred).abs();
        sum_sq_err += err * err;
        if err > max_err {
            max_err = err;
        }
    }
    let dof = (obs.len() - 2).max(1) as f64;
    let sigma2 = sum_sq_err / dof;
    let slope_se = (sigma2 / sxx).sqrt();
    let intercept_se = (sigma2 * (1.0 / n + (mean_x * mean_x) / sxx)).sqrt();
    if !slope.is_finite()
        || !intercept.is_finite()
        || !skew_ppm_f.is_finite()
        || !max_err.is_finite()
        || !sigma2.is_finite()
        || !slope_se.is_finite()
        || !intercept_se.is_finite()
    {
        return Err(("non-finite time sync regression result".to_owned(), 0));
    }
    let skew_ppm = skew_ppm_f.round() as i64;
    let max_res_u64 = max_err.round() as u64;
    if skew_ppm.unsigned_abs() > max_skew_ppm {
        return Err((
            format!(
                "clock skew {} ppm exceeds max {} ppm",
                skew_ppm, max_skew_ppm
            ),
            max_res_u64,
        ));
    }
    if max_res_u64 > max_residual_us {
        return Err((
            format!(
                "time sync max residual {} us exceeds max {} us",
                max_res_u64, max_residual_us
            ),
            max_res_u64,
        ));
    }
    Ok(TimeSyncEstimate {
        offset_us: intercept.round() as i64,
        skew_ppm,
        max_residual_us: max_res_u64,
        offset_stderr_us: (intercept_se.round() as u64).max(1),
        skew_stderr_ppm: ((slope_se * 1_000_000.0).round() as u64).max(1),
        observation_count: obs.len(),
    })
}

fn next_view_guidance_for(kind: CalibrationRejectionKind) -> NextViewGuidance {
    match kind {
        CalibrationRejectionKind::HighReprojectionResidual => NextViewGuidance {
            action_id: "affordance:manual_reacquire_sharp_marker_sweep".to_owned(),
            instruction: "Manually re-fly a slower close-range pass with sharp marker focus and verified static anchor lock; discard motion-blurred frames.".to_owned(),
            recommended_azimuth_delta_deg: 20,
            recommended_elevation_delta_deg: 10,
            recommended_standoff_mm: [2_000, 4_500],
            additional_frames_required: 24,
            estimated_cost: Ns5CostVector {
                cpu_us: 18_000,
                wall_us: 22_000,
                memory_bytes: 2 * 1024 * 1024,
                io_ops: 24,
                storage_bytes: 64 * 1024,
                network_bytes: 0,
                provider_units: 0,
                battery_uj: 45_000,
                cognitive_units: 320,
                operator_burden_milliminutes: 4_000,
                work_units: 20,
            },
            grants_flight_control_authority: false,
        },
        CalibrationRejectionKind::InsufficientParallax => NextViewGuidance {
            action_id: "affordance:manual_add_oblique_depth_baseline".to_owned(),
            instruction: "Manually capture oblique viewpoints with at least +/-30 deg azimuth baseline and 2x standoff depth variation around the marker.".to_owned(),
            recommended_azimuth_delta_deg: 35,
            recommended_elevation_delta_deg: 15,
            recommended_standoff_mm: [1_800, 5_500],
            additional_frames_required: 20,
            estimated_cost: Ns5CostVector {
                cpu_us: 15_000,
                wall_us: 18_000,
                memory_bytes: 2 * 1024 * 1024,
                io_ops: 20,
                storage_bytes: 48 * 1024,
                network_bytes: 0,
                provider_units: 0,
                battery_uj: 38_000,
                cognitive_units: 280,
                operator_burden_milliminutes: 3_500,
                work_units: 18,
            },
            grants_flight_control_authority: false,
        },
        CalibrationRejectionKind::OcclusionInsufficientViews => NextViewGuidance {
            action_id: "affordance:manual_clear_occluded_quadrants".to_owned(),
            instruction: "Manually reposition around foreground occluders so all four image quadrants observe unoccluded marker corners across >=4 distinct views.".to_owned(),
            recommended_azimuth_delta_deg: -25,
            recommended_elevation_delta_deg: 20,
            recommended_standoff_mm: [2_200, 5_000],
            additional_frames_required: 16,
            estimated_cost: Ns5CostVector {
                cpu_us: 14_000,
                wall_us: 17_000,
                memory_bytes: 2 * 1024 * 1024,
                io_ops: 16,
                storage_bytes: 40 * 1024,
                network_bytes: 0,
                provider_units: 0,
                battery_uj: 32_000,
                cognitive_units: 260,
                operator_burden_milliminutes: 3_000,
                work_units: 16,
            },
            grants_flight_control_authority: false,
        },
        CalibrationRejectionKind::AmbiguousCorrespondences => NextViewGuidance {
            action_id: "affordance:manual_add_asymmetric_scale_anchor_view".to_owned(),
            instruction: "Manually capture asymmetric non-repeating landmarks alongside the physical scale anchor to break pose/focal registration ambiguity.".to_owned(),
            recommended_azimuth_delta_deg: 40,
            recommended_elevation_delta_deg: -10,
            recommended_standoff_mm: [2_000, 6_000],
            additional_frames_required: 18,
            estimated_cost: Ns5CostVector {
                cpu_us: 16_000,
                wall_us: 19_000,
                memory_bytes: 2 * 1024 * 1024,
                io_ops: 18,
                storage_bytes: 44 * 1024,
                network_bytes: 0,
                provider_units: 0,
                battery_uj: 35_000,
                cognitive_units: 300,
                operator_burden_milliminutes: 3_500,
                work_units: 18,
            },
            grants_flight_control_authority: false,
        },
        CalibrationRejectionKind::RollingShutterOrCropMismatch => NextViewGuidance {
            action_id: "affordance:manual_hover_static_capture_verify_crop".to_owned(),
            instruction: "Verify sensor crop/resolution matches camera profile and manually hover stationary during marker exposures to eliminate rolling-shutter shear.".to_owned(),
            recommended_azimuth_delta_deg: 15,
            recommended_elevation_delta_deg: 0,
            recommended_standoff_mm: [2_000, 4_000],
            additional_frames_required: 20,
            estimated_cost: Ns5CostVector {
                cpu_us: 15_000,
                wall_us: 18_000,
                memory_bytes: 2 * 1024 * 1024,
                io_ops: 20,
                storage_bytes: 48 * 1024,
                network_bytes: 0,
                provider_units: 0,
                battery_uj: 36_000,
                cognitive_units: 290,
                operator_burden_milliminutes: 3_000,
                work_units: 17,
            },
            grants_flight_control_authority: false,
        },
        CalibrationRejectionKind::TimeOffsetUnconverged => NextViewGuidance {
            action_id: "affordance:manual_capture_time_sync_tap_sequence".to_owned(),
            instruction: "Manually record >=4 distinct optical sync events spanning >=10 seconds in both fixed camera and drone recordings before re-solving.".to_owned(),
            recommended_azimuth_delta_deg: 0,
            recommended_elevation_delta_deg: 0,
            recommended_standoff_mm: [1_500, 3_500],
            additional_frames_required: 12,
            estimated_cost: Ns5CostVector {
                cpu_us: 10_000,
                wall_us: 12_000,
                memory_bytes: 1024 * 1024,
                io_ops: 12,
                storage_bytes: 24 * 1024,
                network_bytes: 0,
                provider_units: 0,
                battery_uj: 20_000,
                cognitive_units: 220,
                operator_burden_milliminutes: 2_000,
                work_units: 12,
            },
            grants_flight_control_authority: false,
        },
    }
}

/// Deterministic pure-Rust calibration optimizer computing intrinsics, radial distortion `k1`,
/// camera-to-drone time offset & skew, Fisher information covariance, parallax/depth degeneracy
/// checks, rolling-shutter/crop shear checks, and deterministic CGSE candidate tie-breaks.
///
/// Returns either a verified INACTIVE [`IntrinsicsCertificate`] plus separate activation
/// affordance, or a typed rejection carrying residual evidence and costed manual next-view
/// guidance. NEVER activates certificates and NEVER grants flight-control authority.
pub fn solve_drone_assisted_calibration(
    req: &CalibrationSolveRequest<'_>,
) -> Result<CalibrationSolveOutcome, Ns5Error> {
    let cfg = req.config;
    if cfg.width_px == 0 || cfg.height_px == 0 || cfg.max_iterations == 0 {
        return Err(Ns5Error::new(
            ERR_COMPAT_INPUT,
            "invalid calibration optimizer dimensions or max_iterations",
        ));
    }
    cfg.expected_crop
        .validate_within(cfg.width_px, cfg.height_px)
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("invalid crop rect: {e}")))?;

    // 1. Canonical sort for bit-identical permutation invariance + occlusion / view-count floor check.
    let mut canonical_samples: Vec<CalibrationSample> = req.samples.to_vec();
    canonical_samples.sort_by_key(|s| (s.point_id, s.frame_index));
    let samples = canonical_samples.as_slice();
    let distinct_views: BTreeSet<u32> = samples.iter().map(|s| s.frame_index).collect();
    if samples.len() < cfg.min_visible_samples || distinct_views.len() < cfg.min_distinct_views {
        return Ok(CalibrationSolveOutcome::RejectedWithGuidance {
            kind: CalibrationRejectionKind::OcclusionInsufficientViews,
            observed_rmse_upx: 0,
            observed_max_residual_upx: 0,
            parallax_spread_ppm: 0,
            depth_spread_ppm: 0,
            reason: format!(
                "visible samples {} (< {}) or distinct views {} (< {}); {} occluded samples dropped",
                samples.len(),
                cfg.min_visible_samples,
                distinct_views.len(),
                cfg.min_distinct_views,
                req.occluded_sample_count
            ),
            next_view_guidance: next_view_guidance_for(
                CalibrationRejectionKind::OcclusionInsufficientViews,
            ),
        });
    }

    // 2. Time offset & clock skew estimation.
    let time_sync = match estimate_time_sync(
        req.time_sync_observations,
        cfg.max_clock_skew_ppm,
        cfg.max_time_residual_us,
    ) {
        Ok(est) => est,
        Err((msg, _res)) => {
            return Ok(CalibrationSolveOutcome::RejectedWithGuidance {
                kind: CalibrationRejectionKind::TimeOffsetUnconverged,
                observed_rmse_upx: 0,
                observed_max_residual_upx: 0,
                parallax_spread_ppm: 0,
                depth_spread_ppm: 0,
                reason: msg,
                next_view_guidance: next_view_guidance_for(
                    CalibrationRejectionKind::TimeOffsetUnconverged,
                ),
            });
        }
    };

    // 3. Crop bounds + viewing parallax & depth spread checks.
    let mut min_xn = f64::INFINITY;
    let mut max_xn = f64::NEG_INFINITY;
    let mut min_yn = f64::INFINITY;
    let mut max_yn = f64::NEG_INFINITY;
    let mut min_z = f64::INFINITY;
    let mut max_z = f64::NEG_INFINITY;
    let mut sum_z = 0.0_f64;

    let crop_x0 = f64::from(cfg.expected_crop.x);
    let crop_y0 = f64::from(cfg.expected_crop.y);
    let crop_x1 = f64::from(cfg.expected_crop.x + cfg.expected_crop.width);
    let crop_y1 = f64::from(cfg.expected_crop.y + cfg.expected_crop.height);

    let mut normalized_obs: Vec<(f64, f64, f64, f64)> = Vec::with_capacity(samples.len());
    for s in samples {
        if s.world_point_mm[2] <= 10 {
            return Err(Ns5Error::new(
                ERR_COMPAT_INPUT,
                "calibration sample has non-positive Z depth",
            ));
        }
        let u = (s.observed_pixel_upx.0 as f64) / 1_000_000.0;
        let v = (s.observed_pixel_upx.1 as f64) / 1_000_000.0;
        if u < crop_x0 || u > crop_x1 || v < crop_y0 || v > crop_y1 {
            return Ok(CalibrationSolveOutcome::RejectedWithGuidance {
                kind: CalibrationRejectionKind::RollingShutterOrCropMismatch,
                observed_rmse_upx: 0,
                observed_max_residual_upx: 0,
                parallax_spread_ppm: 0,
                depth_spread_ppm: 0,
                reason: format!(
                    "observed sample pixel ({u:.2}, {v:.2}) falls outside declared crop [{crop_x0}..{crop_x1}, {crop_y0}..{crop_y1}]"
                ),
                next_view_guidance: next_view_guidance_for(
                    CalibrationRejectionKind::RollingShutterOrCropMismatch,
                ),
            });
        }
        let x_mm = f64::from(s.world_point_mm[0]);
        let y_mm = f64::from(s.world_point_mm[1]);
        let z_mm = f64::from(s.world_point_mm[2]);
        let xn = x_mm / z_mm;
        let yn = y_mm / z_mm;
        if xn < min_xn {
            min_xn = xn;
        }
        if xn > max_xn {
            max_xn = xn;
        }
        if yn < min_yn {
            min_yn = yn;
        }
        if yn > max_yn {
            max_yn = yn;
        }
        if z_mm < min_z {
            min_z = z_mm;
        }
        if z_mm > max_z {
            max_z = z_mm;
        }
        sum_z += z_mm;
        normalized_obs.push((xn, yn, u, v));
    }

    let mean_z = sum_z / (normalized_obs.len() as f64);
    let span_x = (max_xn - min_xn).max(0.0);
    let span_y = (max_yn - min_yn).max(0.0);
    let parallax_spread_ppm = ((span_x.min(span_y)) * 1_000_000.0).round() as u64;
    let depth_spread_ppm = (((max_z - min_z) / mean_z.max(1.0)) * 1_000_000.0).round() as u64;

    if parallax_spread_ppm < cfg.min_parallax_spread_ppm
        || depth_spread_ppm < cfg.min_depth_spread_ppm
    {
        return Ok(CalibrationSolveOutcome::RejectedWithGuidance {
            kind: CalibrationRejectionKind::InsufficientParallax,
            observed_rmse_upx: 0,
            observed_max_residual_upx: 0,
            parallax_spread_ppm,
            depth_spread_ppm,
            reason: format!(
                "degenerate viewing geometry: parallax_spread_ppm={parallax_spread_ppm} (< {}), depth_spread_ppm={depth_spread_ppm} (< {})",
                cfg.min_parallax_spread_ppm, cfg.min_depth_spread_ppm
            ),
            next_view_guidance: next_view_guidance_for(
                CalibrationRejectionKind::InsufficientParallax,
            ),
        });
    }

    // 4. Evaluate candidate initializations using damped Gauss-Newton over (fx, fy, cx, cy, k1).
    let default_candidates = [CandidateHypothesisSpec {
        candidate_id: "cand:01-nominal".to_owned(),
        initial_fx_upx: 1_450_000_000,
        initial_fy_upx: 1_450_000_000,
        initial_k1_u: -100_000,
        synthetic_ambiguity_bias_upx: 0,
    }];
    let candidates = if req.candidates.is_empty() {
        &default_candidates[..]
    } else {
        req.candidates
    };

    struct SolvedCandidate {
        candidate_id: String,
        fx: f64,
        fy: f64,
        cx: f64,
        cy: f64,
        k1: f64,
        mean_upx: u64,
        rmse_upx: u64,
        max_upx: u64,
        effective_score_upx: u64,
        covariance: IntrinsicsCovariance,
        row_shear_upx: u64,
        iterations_run: u32,
        final_delta_upx: u64,
        stop_reason: &'static str,
    }

    let n = normalized_obs.len() as f64;
    let mut solved: Vec<SolvedCandidate> = Vec::with_capacity(candidates.len());

    for cand in candidates {
        let mut fx = (cand.initial_fx_upx as f64) / 1_000_000.0;
        let mut fy = (cand.initial_fy_upx as f64) / 1_000_000.0;
        let mut cx = f64::from(cfg.width_px) * 0.5;
        let mut cy = f64::from(cfg.height_px) * 0.5;
        let mut k1 = (cand.initial_k1_u as f64) / 1_000_000.0;

        let mut iterations_run = 0_u32;
        let mut final_delta_upx = u64::MAX;
        let mut stop_reason = "iteration_limit_reached";

        let mut det_x_last = 0.0_f64;
        let mut det_y_last = 0.0_f64;
        let mut sum_xd2_last = 0.0_f64;
        let mut sum_yd2_last = 0.0_f64;

        for iter in 1..=cfg.max_iterations {
            iterations_run = iter;
            // Exact closed-form normal-equation update for (fx, cx) and (fy, cy) given k1,
            // followed by 1D Gauss-Newton step on radial distortion k1.
            let mut sum_xd = 0.0_f64;
            let mut sum_xd2 = 0.0_f64;
            let mut sum_xd_u = 0.0_f64;
            let mut sum_u = 0.0_f64;

            let mut sum_yd = 0.0_f64;
            let mut sum_yd2 = 0.0_f64;
            let mut sum_yd_v = 0.0_f64;
            let mut sum_v = 0.0_f64;

            for &(xn, yn, u, v) in &normalized_obs {
                let r2 = xn * xn + yn * yn;
                let radial = 1.0 + k1 * r2;
                let xd = xn * radial;
                let yd = yn * radial;
                sum_xd += xd;
                sum_xd2 += xd * xd;
                sum_xd_u += xd * u;
                sum_u += u;

                sum_yd += yd;
                sum_yd2 += yd * yd;
                sum_yd_v += yd * v;
                sum_v += v;
            }

            let det_x = n * sum_xd2 - sum_xd * sum_xd;
            let det_y = n * sum_yd2 - sum_yd * sum_yd;
            det_x_last = det_x;
            det_y_last = det_y;
            sum_xd2_last = sum_xd2;
            sum_yd2_last = sum_yd2;

            if det_x.abs() < 1e-9 || det_y.abs() < 1e-9 {
                return Ok(CalibrationSolveOutcome::RejectedWithGuidance {
                    kind: CalibrationRejectionKind::InsufficientParallax,
                    observed_rmse_upx: 0,
                    observed_max_residual_upx: 0,
                    parallax_spread_ppm,
                    depth_spread_ppm,
                    reason: "rank-deficient normal matrix during Gauss-Newton intrinsics step"
                        .to_owned(),
                    next_view_guidance: next_view_guidance_for(
                        CalibrationRejectionKind::InsufficientParallax,
                    ),
                });
            }

            let new_fx = (n * sum_xd_u - sum_xd * sum_u) / det_x;
            let new_cx = (sum_xd2 * sum_u - sum_xd * sum_xd_u) / det_x;
            let new_fy = (n * sum_yd_v - sum_yd * sum_v) / det_y;
            let new_cy = (sum_yd2 * sum_v - sum_yd * sum_yd_v) / det_y;
            if !new_fx.is_finite()
                || !new_fy.is_finite()
                || !new_cx.is_finite()
                || !new_cy.is_finite()
            {
                return Ok(CalibrationSolveOutcome::RejectedWithGuidance {
                    kind: CalibrationRejectionKind::HighReprojectionResidual,
                    observed_rmse_upx: u64::MAX,
                    observed_max_residual_upx: u64::MAX,
                    parallax_spread_ppm,
                    depth_spread_ppm,
                    reason: "non-finite intrinsics iterate during Gauss-Newton step".to_owned(),
                    next_view_guidance: next_view_guidance_for(
                        CalibrationRejectionKind::HighReprojectionResidual,
                    ),
                });
            }

            // Damped Gauss-Newton refinement for radial distortion k1
            let mut jt_j = 1e-6_f64;
            let mut jt_r = 0.0_f64;
            for &(xn, yn, u, v) in &normalized_obs {
                let r2 = xn * xn + yn * yn;
                let radial = 1.0 + k1 * r2;
                let u_hat = new_fx * xn * radial + new_cx;
                let v_hat = new_fy * yn * radial + new_cy;
                let ju = new_fx * xn * r2;
                let jv = new_fy * yn * r2;
                jt_j += ju * ju + jv * jv;
                jt_r += ju * (u - u_hat) + jv * (v - v_hat);
            }
            let dk1 = if jt_j.is_finite() && jt_r.is_finite() {
                (jt_r / jt_j).clamp(-0.25, 0.25)
            } else {
                0.0
            };
            let new_k1 = (k1 + dk1).clamp(-1.5, 1.5);

            let delta_px = (new_fx - fx)
                .abs()
                .max((new_fy - fy).abs())
                .max((new_cx - cx).abs())
                .max((new_cy - cy).abs())
                .max((new_k1 - k1).abs() * 100.0);
            fx = new_fx;
            fy = new_fy;
            cx = new_cx;
            cy = new_cy;
            k1 = new_k1;

            final_delta_upx = if delta_px.is_finite() {
                (delta_px * 1_000_000.0).round() as u64
            } else {
                u64::MAX
            };
            if final_delta_upx <= cfg.convergence_delta_upx {
                stop_reason = "converged_within_tolerance";
                break;
            }
        }

        // Compute residuals + row-correlated shear (rolling shutter detector) + Fisher covariance.
        let mut sum_err_px = 0.0_f64;
        let mut sum_sq_px = 0.0_f64;
        let mut max_err_px = 0.0_f64;
        let mut top_du_sum = 0.0_f64;
        let mut top_cnt = 0_usize;
        let mut bot_du_sum = 0.0_f64;
        let mut bot_cnt = 0_usize;
        let mid_v = f64::from(cfg.height_px) * 0.5;

        for &(xn, yn, u, v) in &normalized_obs {
            let r2 = xn * xn + yn * yn;
            let radial = 1.0 + k1 * r2;
            let du = u - (fx * xn * radial + cx);
            let dv = v - (fy * yn * radial + cy);
            let err = (du * du + dv * dv).sqrt();
            sum_err_px += err;
            sum_sq_px += err * err;
            if err > max_err_px {
                max_err_px = err;
            }
            if v < mid_v {
                top_du_sum += du;
                top_cnt += 1;
            } else {
                bot_du_sum += du;
                bot_cnt += 1;
            }
        }

        let mean_px = sum_err_px / n;
        let rmse_px = (sum_sq_px / n).sqrt();
        if !mean_px.is_finite() || !rmse_px.is_finite() || !max_err_px.is_finite() {
            return Ok(CalibrationSolveOutcome::RejectedWithGuidance {
                kind: CalibrationRejectionKind::HighReprojectionResidual,
                observed_rmse_upx: u64::MAX,
                observed_max_residual_upx: u64::MAX,
                parallax_spread_ppm,
                depth_spread_ppm,
                reason: "non-finite reprojection residual computed during calibration".to_owned(),
                next_view_guidance: next_view_guidance_for(
                    CalibrationRejectionKind::HighReprojectionResidual,
                ),
            });
        }
        let mean_upx = (mean_px * 1_000_000.0).round() as u64;
        let rmse_upx = ((rmse_px * 1_000_000.0).round() as u64).max(mean_upx);
        let max_upx = ((max_err_px * 1_000_000.0).round() as u64).max(rmse_upx);

        let row_shear_px = if top_cnt > 0 && bot_cnt > 0 {
            ((bot_du_sum / (bot_cnt as f64)) - (top_du_sum / (top_cnt as f64))).abs()
        } else {
            0.0
        };
        let row_shear_upx = if row_shear_px.is_finite() {
            (row_shear_px * 1_000_000.0).round() as u64
        } else {
            u64::MAX
        };

        // Exact Fisher information inverse covariance: Var = sigma^2 * (J^T J)^{-1}.
        // Floor sigma^2 at (0.05 px)^2 so synthetic noiseless data reports non-zero honest uncertainty.
        let dof = (normalized_obs.len().saturating_sub(5)).max(1) as f64;
        let sigma2_px = (sum_sq_px / dof).max(0.0025);
        let var_fx_px2 = sigma2_px * (n / det_x_last.abs().max(1e-9));
        let var_cx_px2 = sigma2_px * (sum_xd2_last / det_x_last.abs().max(1e-9));
        let var_fy_px2 = sigma2_px * (n / det_y_last.abs().max(1e-9));
        let var_cy_px2 = sigma2_px * (sum_yd2_last / det_y_last.abs().max(1e-9));

        let scale_var = |v_px2: f64| -> u64 {
            let scaled = (v_px2 * 1_000_000.0).round();
            if scaled.is_finite() && scaled >= 1.0 {
                (scaled as u64).min(1_000_000_000_000)
            } else {
                1
            }
        };

        let covariance = IntrinsicsCovariance {
            fx_variance_upx2: scale_var(var_fx_px2),
            fy_variance_upx2: scale_var(var_fy_px2),
            cx_variance_upx2: scale_var(var_cx_px2),
            cy_variance_upx2: scale_var(var_cy_px2),
            skew_variance_u2: 5,
        };

        solved.push(SolvedCandidate {
            candidate_id: cand.candidate_id.clone(),
            fx,
            fy,
            cx,
            cy,
            k1,
            mean_upx,
            rmse_upx,
            max_upx,
            effective_score_upx: rmse_upx.saturating_add(cand.synthetic_ambiguity_bias_upx),
            covariance,
            row_shear_upx,
            iterations_run,
            final_delta_upx,
            stop_reason,
        });
    }

    // 5. Deterministic CGSE tie-break sort: (effective_score_upx, max_upx, candidate_id).
    solved.sort_by(|a, b| {
        (a.effective_score_upx, a.max_upx, a.candidate_id.as_str()).cmp(&(
            b.effective_score_upx,
            b.max_upx,
            b.candidate_id.as_str(),
        ))
    });

    let best = &solved[0];
    let runner_up_margin_upx = if solved.len() >= 2 {
        let margin = solved[1]
            .effective_score_upx
            .saturating_sub(best.effective_score_upx);
        if margin < cfg.min_candidate_separation_upx {
            return Ok(CalibrationSolveOutcome::RejectedWithGuidance {
                kind: CalibrationRejectionKind::AmbiguousCorrespondences,
                observed_rmse_upx: best.rmse_upx,
                observed_max_residual_upx: best.max_upx,
                parallax_spread_ppm,
                depth_spread_ppm,
                reason: format!(
                    "competing hypotheses '{}' and '{}' separated by only {} upx (< {} upx)",
                    best.candidate_id,
                    solved[1].candidate_id,
                    margin,
                    cfg.min_candidate_separation_upx
                ),
                next_view_guidance: next_view_guidance_for(
                    CalibrationRejectionKind::AmbiguousCorrespondences,
                ),
            });
        }
        Some(margin)
    } else {
        None
    };

    // 6. Coherent rolling-shutter row shear check (systematic top-vs-bottom drift dominating RMSE).
    if best.row_shear_upx > cfg.max_row_shear_upx && best.row_shear_upx >= best.rmse_upx {
        return Ok(CalibrationSolveOutcome::RejectedWithGuidance {
            kind: CalibrationRejectionKind::RollingShutterOrCropMismatch,
            observed_rmse_upx: best.rmse_upx,
            observed_max_residual_upx: best.max_upx,
            parallax_spread_ppm,
            depth_spread_ppm,
            reason: format!(
                "systematic top-vs-bottom horizontal row shear {} upx exceeds rolling-shutter ceiling {} upx",
                best.row_shear_upx, cfg.max_row_shear_upx
            ),
            next_view_guidance: next_view_guidance_for(
                CalibrationRejectionKind::RollingShutterOrCropMismatch,
            ),
        });
    }

    // 7. Reprojection RMSE quality floor check.
    let rmse_ceiling = cfg.max_rmse_upx.min(MAX_REPROJECTION_TOLERANCE_UPX);
    if best.rmse_upx > rmse_ceiling || best.fx <= 10.0 || best.fy <= 10.0 {
        return Ok(CalibrationSolveOutcome::RejectedWithGuidance {
            kind: CalibrationRejectionKind::HighReprojectionResidual,
            observed_rmse_upx: best.rmse_upx,
            observed_max_residual_upx: best.max_upx,
            parallax_spread_ppm,
            depth_spread_ppm,
            reason: format!(
                "reprojection RMSE {} upx exceeds tolerance {} upx (max {} upx)",
                best.rmse_upx, rmse_ceiling, best.max_upx
            ),
            next_view_guidance: next_view_guidance_for(
                CalibrationRejectionKind::HighReprojectionResidual,
            ),
        });
    }

    // 8. Build verified INACTIVE FSS-089 IntrinsicsCertificate.
    let intrinsics = CameraIntrinsics {
        width_px: cfg.width_px,
        height_px: cfg.height_px,
        fx: Fixed64::from_f64(best.fx)
            .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("fx conversion failed: {e}")))?,
        fy: Fixed64::from_f64(best.fy)
            .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("fy conversion failed: {e}")))?,
        cx: Fixed64::from_f64(best.cx)
            .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("cx conversion failed: {e}")))?,
        cy: Fixed64::from_f64(best.cy)
            .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("cy conversion failed: {e}")))?,
        skew: Fixed64::ZERO,
        distortion: DistortionModel::BrownConrady {
            k1: Fixed64::from_f64(best.k1).map_err(|e| {
                Ns5Error::new(ERR_COMPAT_INPUT, format!("k1 conversion failed: {e}"))
            })?,
            k2: Fixed64::ZERO,
            p1: Fixed64::ZERO,
            p2: Fixed64::ZERO,
            k3: Fixed64::ZERO,
        },
    };

    let residual = IntrinsicsResidual {
        mean_reprojection_error_upx: best.mean_upx,
        max_reprojection_error_upx: best.max_upx,
        rmse_upx: best.rmse_upx,
        covariance: best.covariance.clone(),
        observation_count: req.samples.len(),
        frame_count: distinct_views.len(),
    };

    let builder = IntrinsicsCertificateBuilder::new(req.certificate_id)
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("cert builder init: {e}")))?
        .device(
            DeviceId::parse(req.device_id)
                .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("device_id: {e}")))?,
            DeviceGeneration::parse(req.device_generation)
                .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("device_gen: {e}")))?,
            FirmwareGeneration::parse(req.firmware_generation)
                .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("firmware_gen: {e}")))?,
        )
        .calibration_generation(
            CalibrationGeneration::parse(req.calibration_generation)
                .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("cal_gen: {e}")))?,
        )
        .intrinsics(intrinsics)
        .residual(residual)
        .validity(
            CaptureInterval::new(
                TimestampNs(req.validity_window_ns.0),
                TimestampNs(req.validity_window_ns.1),
            )
            .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("validity interval: {e}")))?,
        )
        .evidence(canonical_samples)
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("evidence samples: {e}")))?;

    let certificate = builder
        .build()
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("build cert: {e}")))?;

    let activation_affordance = CalibrationActivationAffordance {
        calibration_generation: req.calibration_generation.to_owned(),
        certificate_digest: certificate.certificate_digest,
        required_capability: CAP_CALIBRATION_ACTIVATE,
        activated: false,
        grants_effect_authority: false,
        grants_flight_control_authority: false,
        invalidators: vec![
            "device_id_change",
            "device_generation_change",
            "firmware_generation_change",
            "resolution_or_crop_change",
            "time_validity_expiry",
            "reprojection_residual_contradiction",
            "extrinsics_or_mount_drift",
        ],
    };

    let schedule = OptimizerScheduleTrace {
        iterations_run: best.iterations_run,
        max_iterations: cfg.max_iterations,
        final_delta_upx: best.final_delta_upx,
        stop_reason: best.stop_reason,
        selected_candidate_id: best.candidate_id.clone(),
        candidates_evaluated: solved.len(),
        runner_up_margin_upx,
        tie_break_rule: "cgse_lexicographic(rmse_upx, max_residual_upx, candidate_id)",
    };

    Ok(CalibrationSolveOutcome::VerifiedInactiveCertificate {
        certificate: Box::new(certificate),
        time_sync,
        schedule,
        parallax_spread_ppm,
        depth_spread_ppm,
        activation_affordance,
    })
}

/// Generates deterministic synthetic ground-truth calibration marker samples for property & E2E tests.
pub fn generate_synthetic_calibration_samples(
    truth: &CameraIntrinsics,
    count: usize,
    base_time_ns: i128,
    noise_upx: i64,
    row_shear_upx: i64,
    degenerate_planar: bool,
    seed: u64,
) -> Result<Vec<CalibrationSample>, Ns5Error> {
    let mut prng = seed ^ 0x51a7_9f3c_d210_8b4e;
    if prng == 0 {
        prng = 0x9e37_79b9_7f4a_7c15;
    }
    let mut next_u64 = || {
        prng ^= prng >> 12;
        prng ^= prng << 25;
        prng ^= prng >> 27;
        prng.wrapping_mul(0x2545_f491_4f6c_dd1d_u64)
    };
    let mut samples = Vec::with_capacity(count);
    for i in 0..count {
        let (sx, sy) = match i % 4 {
            0 => (1.0, 1.0),
            1 => (-1.0, 1.0),
            2 => (-1.0, -1.0),
            _ => (1.0, -1.0),
        };
        let (x_mm, y_mm, z_mm) = if degenerate_planar {
            let x = sx * (40.0 + ((next_u64() % 20) as f64));
            let y = sy * (30.0 + ((next_u64() % 20) as f64));
            (x, y, 4_000.0)
        } else {
            let x = sx * (350.0 + ((next_u64() % 650) as f64));
            let y = sy * (220.0 + ((next_u64() % 380) as f64));
            let z = 1_800.0 + ((next_u64() % 2_400) as f64);
            (x, y, z)
        };
        let proj = truth
            .project_point_f64([x_mm, y_mm, z_mm])
            .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("synthetic projection: {e}")))?;
        let sign = if i % 2 == 0 { 1_i64 } else { -1_i64 };
        let shear = if proj[1] >= f64::from(truth.height_px) * 0.5 {
            row_shear_upx
        } else {
            -row_shear_upx
        };
        let u_upx = ((proj[0] * 1_000_000.0).round() as i64)
            .saturating_add(sign.saturating_mul(noise_upx))
            .saturating_add(shear);
        let v_upx = ((proj[1] * 1_000_000.0).round() as i64)
            .saturating_add(sign.saturating_mul(noise_upx / 2));
        let frame_idx = (i / 4) as u32;
        samples.push(
            CalibrationSample::new(
                (i + 1) as u64,
                [
                    x_mm.round() as i32,
                    y_mm.round() as i32,
                    z_mm.round() as i32,
                ],
                (u_upx, v_upx),
                frame_idx,
                TimestampNs(base_time_ns + (i as i128) * 33_333_333),
            )
            .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("synthetic sample: {e}")))?,
        );
    }
    Ok(samples)
}

/// Generates synthetic paired drone/camera clock-sync events with known `offset_us` and `skew_ppm`.
#[must_use]
pub fn generate_synthetic_time_sync(
    count: usize,
    offset_us: i64,
    skew_ppm: i64,
    jitter_us: i64,
) -> Vec<TimeSyncObservation> {
    let mut out = Vec::with_capacity(count);
    let base_us = 1_760_000_000_000_000_i64;
    for i in 0..count {
        let dt_us = (i as i64) * 2_000_000; // 2-second spacing
        let skew_delta = (dt_us.saturating_mul(skew_ppm)) / 1_000_000;
        let jit = if i % 2 == 0 { jitter_us } else { -jitter_us };
        out.push(TimeSyncObservation {
            event_id: (i + 1) as u64,
            drone_time_us: base_us + dt_us,
            camera_time_us: base_us + dt_us + offset_us + skew_delta + jit,
        });
    }
    out
}

// ============================================================================
// NS-5 Run Configuration, Step Records, Root-Last Bundle, & Standalone Verifier
// ============================================================================

/// Explicit caller configuration for running and publishing an `NS-5` proof bundle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ns5RunConfig {
    /// Deterministic PRNG / scenario seed.
    pub seed: u64,
    /// Explicit caller UTC timestamp in nanoseconds.
    pub now_unix_ns: u64,
    /// Explicit proof validity horizon in nanoseconds (e.g. 30 days).
    pub valid_for_ns: u64,
    /// Explicit caller authority (must carry `CAP_NS5_PROVE`).
    pub authority: CompatibilityAuthority,
    /// Explicit work-unit budget ceiling.
    pub max_work_units: u64,
    /// Explicit host resource pressure state.
    pub pressure: ResourcePressure,
    /// Explicit pinned `ContractBasis` SHA-256 digest.
    pub contract_basis_digest: ContentDigest,
    /// Optional cooperative cancellation cut-point for publication safety verification.
    pub cancel_stage: Ns5CancelStage,
}

impl Ns5RunConfig {
    /// Constructs a canonical default `Owner` configuration for deterministic runs.
    pub fn default_owner(now_unix_ns: u64) -> Self {
        let mut capabilities = BTreeSet::new();
        capabilities.insert(CAP_NS5_PROVE.to_owned());
        capabilities.insert(CAP_CALIBRATION_ACTIVATE.to_owned());
        capabilities.insert(CAP_CALIBRATION_ROLLBACK.to_owned());
        capabilities.insert(CAP_CALIBRATION_RETIRE.to_owned());
        let contract_basis_digest =
            ContentDigest::sha256(b"contract_basis:fss.ns_5_calibration.v1");
        Self {
            seed: 0x05_4e53_3500_0001,
            now_unix_ns,
            valid_for_ns: 30 * DAY_NS,
            authority: CompatibilityAuthority {
                principal_id: "principal:owner-calibration-lead".to_owned(),
                access_level: CompatibilityAccessLevel::Owner,
                capabilities,
                authority_anchor: ContentDigest::sha256(b"authority_anchor:fss.ns_5.v1"),
                expected_contract_basis: contract_basis_digest,
                expected_policy_generation: "gen:fss1:policy-v1".to_owned(),
            },
            max_work_units: 1_000,
            pressure: ResourcePressure::Nominal,
            contract_basis_digest,
            cancel_stage: Ns5CancelStage::None,
        }
    }
}

/// One canonical JSONL step record emitted by the 20-step `NS-5` proof matrix.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ns5StepRecord {
    /// Zero-based step index (`0..20`).
    pub step_index: usize,
    /// Canonical step identifier from [`NS_5_REQUIRED_STEP_IDS`].
    pub step_id: String,
    /// Relative artifact file path inside the proof bundle.
    pub artifact_rel_path: String,
    /// SHA-256 digest of the raw step artifact JSON bytes.
    pub artifact_sha256: ContentDigest,
    /// Orthogonal knowledge state observed in this step.
    pub knowledge_state: KnowledgeState,
    /// Orthogonal provenance class of the derived evidence.
    pub provenance: ProvenanceClass,
    /// Pinned calibration generation string relevant to this step.
    pub calibration_generation: String,
    /// Explicit publication/activation disposition (`"inactive_staged"`, `"active"`, `"rejected_with_guidance"`, `"invalidated"`, `"rolled_back"`, `"verified"`).
    pub publication_state: String,
    /// Always `false`: `NS-5` never exposes autonomous flight or hidden flight-control authority.
    pub grants_flight_control_authority: bool,
    /// Always `false`: recommendations/receipts never grant effect authority without explicit approval.
    pub grants_effect_authority: bool,
    /// Always `false`: coverage maps never certify physical absence.
    pub certifies_physical_absence: bool,
    /// Explicit summary of evidence/residuals/coverage/authority verified in this step.
    pub summary: String,
    /// Step resource/operator cost vector.
    pub cost: Ns5CostVector,
    /// Canonical domain-separated SHA-256 digest (`SCHEMA-DOMAIN-NS-5-STEP-RECORD-001`).
    pub record_digest: ContentDigest,
}

impl Ns5StepRecord {
    fn compute_digest(&self, run_id: &str, contract_basis: ContentDigest) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(NS_5_STEP_RECORD_DOMAIN);
        enc.text(run_id);
        enc.text(NS_5_SCENARIO_ID);
        enc.text(NS_5_BEAD_ID);
        enc.bytes(&contract_basis.bytes());
        enc.u64(self.step_index as u64);
        enc.text(&self.step_id);
        enc.text(&self.artifact_rel_path);
        enc.bytes(&self.artifact_sha256.bytes());
        enc.text(knowledge_state_str(self.knowledge_state));
        enc.text(provenance_str(self.provenance));
        enc.text(&self.calibration_generation);
        enc.text(&self.publication_state);
        enc.bool(self.grants_flight_control_authority);
        enc.bool(self.grants_effect_authority);
        enc.bool(self.certifies_physical_absence);
        enc.text(&self.summary);
        self.cost.encode_canonical(&mut enc);
        ContentDigest::sha256(&enc.finish())
    }

    fn to_json(
        &self,
        run_id: &str,
        contract_basis: ContentDigest,
        now_unix_ns: u64,
        expires_at_unix_ns: u64,
    ) -> String {
        format!(
            "{{\"schema\":\"{NS_5_STEP_RECORD_SCHEMA}\",\"scenario_id\":\"{NS_5_SCENARIO_ID}\",\"bead_id\":\"{NS_5_BEAD_ID}\",\"run_id\":\"{}\",\"step_index\":{},\"step_id\":\"{}\",\"artifact_rel_path\":\"{}\",\"artifact_sha256\":\"{}\",\"contract_basis_digest\":\"{}\",\"knowledge_state\":\"{}\",\"provenance\":\"{}\",\"calibration_generation\":\"{}\",\"publication_state\":\"{}\",\"grants_flight_control_authority\":{},\"grants_effect_authority\":{},\"certifies_physical_absence\":{},\"summary\":\"{}\",\"cost\":{},\"recorded_at_unix_ns\":{},\"expires_at_unix_ns\":{},\"repro_command\":\"{NS_5_REPRO_COMMAND}\",\"record_digest\":\"{}\"}}",
            json_escape(run_id),
            self.step_index,
            json_escape(&self.step_id),
            json_escape(&self.artifact_rel_path),
            self.artifact_sha256.to_text(),
            contract_basis.to_text(),
            knowledge_state_str(self.knowledge_state),
            provenance_str(self.provenance),
            json_escape(&self.calibration_generation),
            json_escape(&self.publication_state),
            self.grants_flight_control_authority,
            self.grants_effect_authority,
            self.certifies_physical_absence,
            json_escape(&self.summary),
            self.cost.to_json(),
            now_unix_ns,
            expires_at_unix_ns,
            self.record_digest.to_text(),
        )
    }
}

/// Root-last content-addressed manifest for one completed `NS-5` proof bundle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ns5ProofManifest {
    /// Deterministic run identifier derived from seed + `ContractBasis` + timestamp.
    pub run_id: String,
    /// Deterministic seed.
    pub seed: u64,
    /// Explicit run timestamp.
    pub generated_at_unix_ns: u64,
    /// Explicit expiry timestamp after which proof claims fail closed.
    pub expires_at_unix_ns: u64,
    /// Acting principal label (privacy-projected).
    pub principal_id: String,
    /// Access level used during publication (`owner` or `operator`).
    pub access_level: CompatibilityAccessLevel,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// SHA-256 digest of `events.jsonl`.
    pub events_jsonl_sha256: ContentDigest,
    /// All 20 canonical step records in exact roster order.
    pub steps: Vec<Ns5StepRecord>,
    /// Aggregated 11-axis full resource/operator cost vector.
    pub total_cost: Ns5CostVector,
    /// Constitutional lock: autonomous flight is outside v1 and MUST remain false.
    pub autonomous_flight_available: bool,
    /// Constitutional lock: zero flight-control authority ever granted.
    pub grants_flight_control_authority: bool,
    /// Constitutional lock: solver/receipts never grant effect authority directly.
    pub grants_effect_authority: bool,
    /// Constitutional lock: coverage map never certifies physical absence.
    pub certifies_physical_absence: bool,
    /// Explicit disclosed exclusions (honest scope boundary).
    pub disclosed_exclusions: Vec<String>,
    /// Explicit invalidators that invalidate this proof bundle.
    pub invalidators: Vec<String>,
    /// Canonical domain-separated manifest digest (`SCHEMA-DOMAIN-NS-5-PROOF-MANIFEST-001`).
    pub manifest_digest: ContentDigest,
}

impl Ns5ProofManifest {
    fn compute_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(NS_5_MANIFEST_DOMAIN);
        enc.text(NS_5_SCENARIO_ID);
        enc.text(NS_5_BEAD_ID);
        enc.text(&self.run_id);
        enc.u64(self.seed);
        enc.u64(self.generated_at_unix_ns);
        enc.u64(self.expires_at_unix_ns);
        enc.text(&self.principal_id);
        enc.text(access_level_str(self.access_level));
        enc.bytes(&self.contract_basis_digest.bytes());
        enc.bytes(&self.events_jsonl_sha256.bytes());
        enc.u64(self.steps.len() as u64);
        for s in &self.steps {
            enc.bytes(&s.record_digest.bytes());
            enc.bytes(&s.artifact_sha256.bytes());
        }
        self.total_cost.encode_canonical(&mut enc);
        enc.bool(self.autonomous_flight_available);
        enc.bool(self.grants_flight_control_authority);
        enc.bool(self.grants_effect_authority);
        enc.bool(self.certifies_physical_absence);
        enc.u64(self.disclosed_exclusions.len() as u64);
        for ex in &self.disclosed_exclusions {
            enc.text(ex);
        }
        enc.u64(self.invalidators.len() as u64);
        for inv in &self.invalidators {
            enc.text(inv);
        }
        ContentDigest::sha256(&enc.finish())
    }

    /// Renders canonical JSON for `manifest.json`.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut steps_json = String::from("[");
        for (idx, s) in self.steps.iter().enumerate() {
            if idx > 0 {
                steps_json.push(',');
            }
            steps_json.push_str(&s.to_json(
                &self.run_id,
                self.contract_basis_digest,
                self.generated_at_unix_ns,
                self.expires_at_unix_ns,
            ));
        }
        steps_json.push(']');

        let exclusions_json = json_string_array(&self.disclosed_exclusions);
        let invalidators_json = json_string_array(&self.invalidators);

        format!(
            "{{\"schema\":\"{NS_5_MANIFEST_SCHEMA}\",\"scenario_id\":\"{NS_5_SCENARIO_ID}\",\"bead_id\":\"{NS_5_BEAD_ID}\",\"run_id\":\"{}\",\"seed\":{},\"generated_at_unix_ns\":{},\"expires_at_unix_ns\":{},\"principal_id\":\"{}\",\"access_level\":\"{}\",\"contract_basis_digest\":\"{}\",\"events_jsonl_sha256\":\"{}\",\"step_count\":{},\"steps\":{},\"total_cost\":{},\"autonomous_flight_available\":{},\"grants_flight_control_authority\":{},\"grants_effect_authority\":{},\"certifies_physical_absence\":{},\"disclosed_exclusions\":{},\"invalidators\":{},\"repro_command\":\"{NS_5_REPRO_COMMAND}\",\"manifest_digest\":\"{}\"}}",
            json_escape(&self.run_id),
            self.seed,
            self.generated_at_unix_ns,
            self.expires_at_unix_ns,
            json_escape(&self.principal_id),
            access_level_str(self.access_level),
            self.contract_basis_digest.to_text(),
            self.events_jsonl_sha256.to_text(),
            self.steps.len(),
            steps_json,
            self.total_cost.to_json(),
            self.autonomous_flight_available,
            self.grants_flight_control_authority,
            self.grants_effect_authority,
            self.certifies_physical_absence,
            exclusions_json,
            invalidators_json,
            self.manifest_digest.to_text(),
        )
    }
}

/// Result returned when an `NS-5` proof bundle is successfully published root-last.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ns5PublishedBundle {
    /// Root directory of the published bundle.
    pub bundle_dir: PathBuf,
    /// Published manifest contents.
    pub manifest: Ns5ProofManifest,
    /// SHA-256 digest of `manifest.json` pinned inside `PROOF_ROOT`.
    pub manifest_file_sha256: ContentDigest,
    /// SHA-256 digest of the final `PROOF_ROOT` file bytes.
    pub proof_root_sha256: ContentDigest,
}

/// Sealed standalone verification verdict returned by [`verify_ns5_proof_bundle`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ns5VerificationVerdict {
    /// True iff every digest, roster step, constitutional lock, expiry, ContractBasis, and hygiene check passed.
    pub passed: bool,
    /// Verified scenario ID (`"NS-5"`).
    pub scenario_id: String,
    /// Verified run ID from manifest.
    pub run_id: String,
    /// Verified step count (`20` on pass).
    pub verified_steps: usize,
    /// SHA-256 digest of `manifest.json`.
    pub manifest_file_sha256: ContentDigest,
    /// SHA-256 digest of `events.jsonl`.
    pub events_jsonl_sha256: ContentDigest,
    /// Explicit verification timestamp used.
    pub verified_at_unix_ns: u64,
    /// Ordered fail-closed rejection reasons (empty iff `passed == true`).
    pub rejection_reasons: Vec<String>,
    /// Canonical domain-separated verdict digest (`SCHEMA-DOMAIN-NS-5-VERDICT-001`).
    pub verdict_digest: ContentDigest,
}

impl Ns5VerificationVerdict {
    fn compute_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(NS_5_VERDICT_DOMAIN);
        enc.bool(self.passed);
        enc.text(&self.scenario_id);
        enc.text(&self.run_id);
        enc.u64(self.verified_steps as u64);
        enc.bytes(&self.manifest_file_sha256.bytes());
        enc.bytes(&self.events_jsonl_sha256.bytes());
        enc.u64(self.verified_at_unix_ns);
        enc.u64(self.rejection_reasons.len() as u64);
        for r in &self.rejection_reasons {
            enc.text(r);
        }
        ContentDigest::sha256(&enc.finish())
    }

    /// Renders canonical JSON for CLI and audit outputs.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            "{{\"schema\":\"{NS_5_VERDICT_SCHEMA}\",\"passed\":{},\"scenario_id\":\"{}\",\"run_id\":\"{}\",\"verified_steps\":{},\"manifest_file_sha256\":\"{}\",\"events_jsonl_sha256\":\"{}\",\"verified_at_unix_ns\":{},\"rejection_reasons\":{},\"verdict_digest\":\"{}\"}}",
            self.passed,
            json_escape(&self.scenario_id),
            json_escape(&self.run_id),
            self.verified_steps,
            self.manifest_file_sha256.to_text(),
            self.events_jsonl_sha256.to_text(),
            self.verified_at_unix_ns,
            json_string_array(&self.rejection_reasons),
            self.verdict_digest.to_text(),
        )
    }
}

// ============================================================================
// Internal Deterministic Fixture Builders (100% Real First-Party Engines)
// ============================================================================

const SAMPLE_DJI_SRT_GAP_AND_CORRUPT: &str = "\
1
00:00:00,000 --> 00:00:00,033
<font size=\"28\">FrameCnt: 1, DiffTime: 33ms
2026-08-31 14:22:01.100
[iso: 100] [focal_len: 24.00] [latitude: 37.421999] [longitude: -122.084057] [rel_alt: 12.400 abs_alt: 45.200] [gb_yaw: -45.2 gb_pitch: -30.0 gb_roll: 0.5]</font>

2
00:00:00,033 --> 00:00:00,066
<font size=\"28\">FrameCnt: 2, DiffTime: 33ms
2026-08-31 14:22:01.133
[iso: 100] [focal_len: 24.00] [latitude: 37.422009] [longitude: -122.084047] [rel_alt: 12.500 abs_alt: 45.300] [gb_yaw: -45.0 gb_pitch: -30.0 gb_roll: 0.0]</font>

NOT_A_VALID_SRT_BLOCK
corrupt-telemetry-bytes

4
00:00:00,132 --> 00:00:00,165
<font size=\"28\">FrameCnt: 5, DiffTime: 33ms
2026-08-31 14:22:01.232
[iso: 200] [focal_len: 24.00] [latitude: 37.422019] [longitude: -122.084037] [rel_alt: 13.000 abs_alt: 45.800] [gb_yaw: -44.5 gb_pitch: -29.5 gb_roll: 0.0]</font>
";

fn sample_cameras_txt() -> &'static [u8] {
    br#"# Camera list:
1 PINHOLE 1920 1080 1400.0 1400.0 960.0 540.0
"#
}

fn sample_images_txt() -> &'static [u8] {
    br#"# Image list:
1 1.0 0.0 0.0 0.0 0.0 0.0 0.0 1 frame_0001.jpg
100.0 200.0 1 150.0 200.0 2
2 1.0 0.0 0.0 0.0 -1.0 0.0 0.0 1 frame_0002.jpg
120.0 200.0 1 170.0 200.0 2
3 1.0 0.0 0.0 0.0 -2.0 0.0 0.0 1 frame_0003.jpg
140.0 200.0 1 190.0 200.0 2
"#
}

fn sample_points3d_txt(warped_second_anchor: bool) -> Vec<u8> {
    let p4_x = if warped_second_anchor { "3.5" } else { "2.0" };
    format!(
        "# 3D point list:\n\
         1 0.0 0.0 1.0 120 130 140 0.45 1 0 2 0 3 0\n\
         2 2.5 0.0 1.0 125 135 145 0.55 1 1 2 1 3 1\n\
         3 0.0 1.0 1.0 110 120 130 0.50 1 2 2 2\n\
         4 {p4_x} 1.0 1.0 115 125 135 0.60 1 3 2 3\n\
         5 -5.0 0.0 1.0 90 95 100 0.40 1 4 2 4\n\
         6 1.0 1.5 1.0 80 85 90 0.80 1 5\n"
    )
    .into_bytes()
}

fn build_metric_twin_with_wall() -> Result<PropertyTwin, Ns5Error> {
    let mut b = vec![7u8; 32];
    for text in ["test/metric-Z-up", "2026-11-24T00:00:00Z"] {
        b.extend_from_slice(&(text.len() as u16).to_le_bytes());
        b.extend_from_slice(text.as_bytes());
    }
    b.push(2); // ScaleEvidence::MeasuredAnchor
    for n in [1.0_f64, 0.005, 0.01] {
        b.extend_from_slice(&n.to_le_bytes());
    }
    for n in [1u32, 1, 8, 4] {
        b.extend_from_slice(&n.to_le_bytes());
    }
    b.extend_from_slice(&[4, 0]);
    b.extend_from_slice(b"yard");
    b.push(1);
    b.extend_from_slice(&[15, 0]);
    b.extend_from_slice(b"ground_and_wall");
    b.extend_from_slice(&[0, 0, 0, 0, 1, 1]);
    let verts: [[f64; 3]; 8] = [
        [-20.0, -20.0, 0.0],
        [20.0, -20.0, 0.0],
        [20.0, 20.0, 0.0],
        [-20.0, 20.0, 0.0],
        [1.0, -3.0, 0.0],
        [1.0, 3.0, 0.0],
        [1.0, 3.0, 4.0],
        [1.0, -3.0, 4.0],
    ];
    for p in verts {
        for n in p {
            b.extend_from_slice(&n.to_le_bytes());
        }
    }
    for tri in [[0u32, 1, 2, 0], [0, 2, 3, 0], [4, 5, 6, 0], [4, 6, 7, 0]] {
        for n in tri {
            b.extend_from_slice(&n.to_le_bytes());
        }
    }
    let mut bytes = b"FSSTWIN1".to_vec();
    bytes.extend_from_slice(&(b.len() as u64).to_le_bytes());
    bytes.extend_from_slice(&b);
    bytes.extend_from_slice(&ContentDigest::sha256(&bytes).bytes());
    let basis = GeometryBasis::new(2, 1)
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("geometry basis: {e}")))?;
    import_twin(
        &bytes,
        ImportExpectation {
            package_sha256: ContentDigest::sha256(&bytes).bytes(),
            source_scene_sha256: [7u8; 32],
            basis,
        },
        ImportLimits::default(),
        &mut WorkBudget::new(1_000_000),
    )
    .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("import metric twin: {e}")))
}

fn build_localization_twin() -> Result<PropertyTwin, Ns5Error> {
    let mut b = vec![1u8; 32];
    for text in ["test/Z-up", "synthetic"] {
        b.extend_from_slice(&(text.len() as u16).to_le_bytes());
        b.extend_from_slice(text.as_bytes());
    }
    b.push(0);
    for n in [0.0_f64, -1.0, -1.0] {
        b.extend_from_slice(&n.to_le_bytes());
    }
    for n in [1u32, 1, 4, 2] {
        b.extend_from_slice(&n.to_le_bytes());
    }
    b.extend_from_slice(&[4, 0]);
    b.extend_from_slice(b"walk");
    b.push(1);
    b.extend_from_slice(&[6, 0]);
    b.extend_from_slice(b"ground");
    b.extend_from_slice(&[0, 0, 0, 0, 1, 1]);
    for p in [
        [0.0_f64, 0.0, 0.0],
        [4.0, 0.0, 0.0],
        [4.0, 4.0, 0.0],
        [0.0, 4.0, 0.0],
    ] {
        for n in p {
            b.extend_from_slice(&n.to_le_bytes());
        }
    }
    for n in [0u32, 1, 2, 0, 0, 2, 3, 0] {
        b.extend_from_slice(&n.to_le_bytes());
    }
    let mut bytes = b"FSSTWIN1".to_vec();
    bytes.extend_from_slice(&(b.len() as u64).to_le_bytes());
    bytes.extend_from_slice(&b);
    bytes.extend_from_slice(&ContentDigest::sha256(&bytes).bytes());
    let basis = GeometryBasis::new(1, 1)
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("loc geometry basis: {e}")))?;
    import_twin(
        &bytes,
        ImportExpectation {
            package_sha256: ContentDigest::sha256(&bytes).bytes(),
            source_scene_sha256: [1u8; 32],
            basis,
        },
        ImportLimits::default(),
        &mut WorkBudget::new(1_000_000),
    )
    .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("import loc twin: {e}")))
}

fn look_at_pose(eye: [f64; 3], target: [f64; 3]) -> Result<RigidPose, Ns5Error> {
    let f = [target[0] - eye[0], target[1] - eye[1], target[2] - eye[2]];
    let fn_len = (f[0] * f[0] + f[1] * f[1] + f[2] * f[2]).sqrt();
    let z = [f[0] / fn_len, f[1] / fn_len, f[2] / fn_len];
    let up = [0.0, 0.0, 1.0];
    let r_raw = [
        z[1] * up[2] - z[2] * up[1],
        z[2] * up[0] - z[0] * up[2],
        z[0] * up[1] - z[1] * up[0],
    ];
    let r_len = (r_raw[0] * r_raw[0] + r_raw[1] * r_raw[1] + r_raw[2] * r_raw[2]).sqrt();
    let x = [r_raw[0] / r_len, r_raw[1] / r_len, r_raw[2] / r_len];
    let y = [
        z[1] * x[2] - z[2] * x[1],
        z[2] * x[0] - z[0] * x[2],
        z[0] * x[1] - z[1] * x[0],
    ];
    let rot = [x, y, z];
    let t = [
        -(rot[0][0] * eye[0] + rot[0][1] * eye[1] + rot[0][2] * eye[2]),
        -(rot[1][0] * eye[0] + rot[1][1] * eye[1] + rot[1][2] * eye[2]),
        -(rot[2][0] * eye[0] + rot[2][1] * eye[1] + rot[2][2] * eye[2]),
    ];
    RigidPose::new(rot, t)
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("look_at pose: {e}")))
}

fn loc_descriptor(id: u64) -> BinaryDescriptor {
    BinaryDescriptor([
        id.wrapping_mul(0x9e37_79b9_7f4a_7c15),
        !id,
        id.rotate_left(17),
        id.wrapping_mul(0xd6e8_feb8_6659_fd93),
    ])
}

fn loc_world(id: u64) -> [f64; 3] {
    let n = id as f64;
    [
        2.0 * (n * 0.7).sin(),
        1.5 * (n * 1.3).cos(),
        1.2 * (n * 0.31).sin(),
    ]
}

fn loc_project_ground_truth(w: [f64; 3]) -> [f64; 2] {
    let x = 0.8 * w[0] + 0.6 * w[2] + 0.3;
    let y = w[1] - 0.4;
    let z = -0.6 * w[0] + 0.8 * w[2] + 8.0;
    [800.0 * x / z + 960.0, 820.0 * y / z + 540.0]
}

fn nominal_truth_intrinsics(fx_raw: i64) -> CameraIntrinsics {
    CameraIntrinsics {
        width_px: 1920,
        height_px: 1080,
        fx: Fixed64::from_raw(fx_raw),
        fy: Fixed64::from_raw(fx_raw - 200_000),
        cx: Fixed64::from_raw(960_000_000),
        cy: Fixed64::from_raw(540_000_000),
        skew: Fixed64::ZERO,
        distortion: DistortionModel::BrownConrady {
            k1: Fixed64::from_raw(-120_000),
            k2: Fixed64::ZERO,
            p1: Fixed64::ZERO,
            p2: Fixed64::ZERO,
            k3: Fixed64::ZERO,
        },
    }
}

fn make_effect_auth(principal: &str, cap: &str, fence: u64) -> Result<EffectAuthority, Ns5Error> {
    EffectAuthority::new(principal, cap, Some(fence))
        .map_err(|e| Ns5Error::new(ERR_AUTH_DENIED, format!("effect authority: {e}")))
}

fn make_rollback_spec(
    order: u64,
    cert: &IntrinsicsCertificate,
    crop: Option<SensorCropRect>,
    ext_gen: &str,
) -> Result<CalibrationGenerationSpec, Ns5Error> {
    let mut spec = CalibrationGenerationSpec::from_certificates(order, cert, crop, &[])
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("rollback spec: {e}")))?;
    spec.bound_extrinsics.push(BoundExtrinsicsRef {
        extrinsics_generation: CalibrationGeneration::parse(ext_gen)
            .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("ext_gen: {e}")))?,
        extrinsics_digest: ContentDigest::sha256(format!("ext:{ext_gen}:{order}").as_bytes()),
        peer_device_id: DeviceId::parse("cam:east-driveway")
            .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("peer device: {e}")))?,
    });
    Ok(spec)
}

// ============================================================================
// Root-Last Atomic Proof Bundle Publisher (artifacts -> events -> manifest -> PROOF_ROOT)
// ============================================================================

struct StepBuildOutput {
    step_id: &'static str,
    knowledge_state: KnowledgeState,
    provenance: ProvenanceClass,
    calibration_generation: String,
    publication_state: &'static str,
    summary: String,
    artifact_json: String,
    cost: Ns5CostVector,
}

fn validate_config(cfg: &Ns5RunConfig) -> Result<(), Ns5Error> {
    if cfg.authority.principal_id.is_empty() || cfg.authority.principal_id.len() > 128 {
        return Err(Ns5Error::new(
            ERR_AUTH_DENIED,
            "principal_id must be 1..=128 bytes",
        ));
    }
    reject_sensitive_material("principal_id", &cfg.authority.principal_id)
        .map_err(|e| Ns5Error::new(e.error_id, e.detail))?;
    if !cfg.authority.capabilities.contains(CAP_NS5_PROVE) {
        return Err(Ns5Error::new(
            ERR_AUTH_DENIED,
            "caller lacks required capability calibration:prove_ns5",
        ));
    }
    if cfg.pressure == ResourcePressure::Critical {
        return Err(Ns5Error::new(
            ERR_COMPAT_BUDGET_EXHAUSTED,
            "critical host resource pressure refused NS-5 proof execution",
        ));
    }
    if cfg.max_work_units < MIN_NS5_RUN_WORK_UNITS {
        return Err(Ns5Error::new(
            ERR_COMPAT_BUDGET_EXHAUSTED,
            format!(
                "max_work_units {} below minimum required {} for complete 20-step NS-5 proof",
                cfg.max_work_units, MIN_NS5_RUN_WORK_UNITS
            ),
        ));
    }
    if cfg.valid_for_ns == 0 {
        return Err(Ns5Error::new(
            ERR_COMPAT_INPUT,
            "valid_for_ns must be strictly positive",
        ));
    }
    Ok(())
}

/// Runs the full 20-step deterministic `NS-5` manual drone-assisted calibration proof matrix and
/// publishes a root-last content-addressed proof bundle into `bundle_dir`.
pub fn run_and_publish_ns5_proof_bundle(
    bundle_dir: &Path,
    cfg: &Ns5RunConfig,
) -> Result<Ns5PublishedBundle, Ns5Error> {
    validate_config(cfg)?;

    let mut run_id_enc = CanonicalEncoder::new();
    run_id_enc.text("fss.ns_5_run_id.v1");
    run_id_enc.u64(cfg.seed);
    run_id_enc.u64(cfg.now_unix_ns);
    run_id_enc.bytes(&cfg.contract_basis_digest.bytes());
    let run_id_digest = ContentDigest::sha256(&run_id_enc.finish());
    let run_id = format!("ns5-{}", &run_id_digest.to_text()[..16]);

    let expires_at_unix_ns = cfg.now_unix_ns.saturating_add(cfg.valid_for_ns);
    let projected_principal = match cfg.authority.access_level {
        CompatibilityAccessLevel::Owner => cfg.authority.principal_id.clone(),
        CompatibilityAccessLevel::Operator => format!(
            "operator:redacted:{}",
            &ContentDigest::sha256(cfg.authority.principal_id.as_bytes()).to_text()[..12]
        ),
    };

    if cfg.cancel_stage == Ns5CancelStage::BeforeStaging {
        return Err(Ns5Error::new(
            ERR_COMPAT_CANCELLED,
            "cooperatively cancelled before staging NS-5 artifacts",
        ));
    }

    // Execute all 20 real deterministic scenario steps before touching the filesystem.
    let step_outputs = execute_20_step_ns5_matrix(cfg, &run_id)?;

    let mut total_work = 0_u64;
    for s in &step_outputs {
        total_work = total_work.saturating_add(s.cost.work_units);
        if total_work > cfg.max_work_units {
            return Err(Ns5Error::new(
                ERR_COMPAT_BUDGET_EXHAUSTED,
                format!(
                    "NS-5 execution exhausted max_work_units ({} > {}) at step {}",
                    total_work, cfg.max_work_units, s.step_id
                ),
            ));
        }
    }

    // Prepare target bundle directory & artifacts subdir with 0700 private permissions,
    // refusing symlinked or non-directory targets fail-closed before creation or chmod.
    let artifacts_dir = bundle_dir.join("artifacts");
    for dir in [bundle_dir, artifacts_dir.as_path()] {
        if let Ok(meta) = fs::symlink_metadata(dir)
            && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
        {
            return Err(Ns5Error::new(
                ERR_COMPAT_STORE_CORRUPT,
                "symlink or non-directory refused at NS-5 bundle directory target",
            ));
        }
    }
    fs::create_dir_all(&artifacts_dir).map_err(|e| {
        Ns5Error::new(
            ERR_COMPAT_STORE_CORRUPT,
            format!("create bundle artifacts dir: {e}"),
        )
    })?;
    set_private_dir(bundle_dir)?;
    set_private_dir(&artifacts_dir)?;

    // 1. Stage all 20 step artifacts atomically with 0600 permissions + fsync.
    let mut step_records: Vec<Ns5StepRecord> = Vec::with_capacity(NS_5_EXPECTED_STEP_COUNT);
    let mut total_cost = Ns5CostVector::default();
    let mut events_lines = String::new();

    for (idx, out) in step_outputs.into_iter().enumerate() {
        let rel_path = format!("artifacts/step_{:02}_{}.json", idx + 1, out.step_id);
        let abs_path = bundle_dir.join(&rel_path);
        reject_sensitive_material(out.step_id, &out.artifact_json)
            .map_err(|e| Ns5Error::new(e.error_id, e.detail))?;
        let artifact_bytes = out.artifact_json.as_bytes();
        write_file_atomic_0600(&abs_path, artifact_bytes)?;
        let artifact_sha256 = ContentDigest::sha256(artifact_bytes);

        let mut cost = out.cost;
        cost.storage_bytes = cost
            .storage_bytes
            .saturating_add(artifact_bytes.len() as u64);
        cost.io_ops = cost.io_ops.saturating_add(2);
        total_cost = total_cost.accumulate(cost);

        let mut rec = Ns5StepRecord {
            step_index: idx,
            step_id: out.step_id.to_owned(),
            artifact_rel_path: rel_path,
            artifact_sha256,
            knowledge_state: out.knowledge_state,
            provenance: out.provenance,
            calibration_generation: out.calibration_generation,
            publication_state: out.publication_state.to_owned(),
            grants_flight_control_authority: false,
            grants_effect_authority: false,
            certifies_physical_absence: false,
            summary: out.summary,
            cost,
            record_digest: ContentDigest::sha256(b""),
        };
        rec.record_digest = rec.compute_digest(&run_id, cfg.contract_basis_digest);
        events_lines.push_str(&rec.to_json(
            &run_id,
            cfg.contract_basis_digest,
            cfg.now_unix_ns,
            expires_at_unix_ns,
        ));
        events_lines.push('\n');
        step_records.push(rec);
    }

    // 2. Write events.jsonl atomically.
    reject_sensitive_material("events.jsonl", &events_lines)
        .map_err(|e| Ns5Error::new(e.error_id, e.detail))?;
    let events_bytes = events_lines.as_bytes();
    write_file_atomic_0600(&bundle_dir.join("events.jsonl"), events_bytes)?;
    let events_jsonl_sha256 = ContentDigest::sha256(events_bytes);

    if cfg.cancel_stage == Ns5CancelStage::BeforeManifestPublish {
        return Err(Ns5Error::new(
            ERR_COMPAT_CANCELLED,
            "cooperatively cancelled before publishing manifest.json (PROOF_ROOT untouched)",
        ));
    }

    // 3. Build and write manifest.json atomically.
    let mut manifest = Ns5ProofManifest {
        run_id: run_id.clone(),
        seed: cfg.seed,
        generated_at_unix_ns: cfg.now_unix_ns,
        expires_at_unix_ns,
        principal_id: projected_principal,
        access_level: cfg.authority.access_level,
        contract_basis_digest: cfg.contract_basis_digest,
        events_jsonl_sha256,
        steps: step_records,
        total_cost,
        autonomous_flight_available: false,
        grants_flight_control_authority: false,
        grants_effect_authority: false,
        certifies_physical_absence: false,
        disclosed_exclusions: vec![
            "autonomous_drone_flight_out_of_scope_v1".to_owned(),
            "dji_live_sdk_not_supported_neg_001".to_owned(),
            "coverage_map_never_certifies_physical_absence".to_owned(),
            "offline_lab_sfm_never_production_runtime_nor_auto_activated".to_owned(),
        ],
        invalidators: vec![
            "device_id_or_generation_change".to_owned(),
            "firmware_generation_drift".to_owned(),
            "sensor_crop_or_resolution_change".to_owned(),
            "camera_mount_or_extrinsics_drift".to_owned(),
            "reprojection_residual_contradiction".to_owned(),
            "time_validity_expiry".to_owned(),
            "contract_basis_drift".to_owned(),
        ],
        manifest_digest: ContentDigest::sha256(b""),
    };
    manifest.manifest_digest = manifest.compute_digest();
    let manifest_json = manifest.to_json();
    reject_sensitive_material("manifest.json", &manifest_json)
        .map_err(|e| Ns5Error::new(e.error_id, e.detail))?;
    let manifest_bytes = manifest_json.as_bytes();
    write_file_atomic_0600(&bundle_dir.join("manifest.json"), manifest_bytes)?;
    let manifest_file_sha256 = ContentDigest::sha256(manifest_bytes);

    if cfg.cancel_stage == Ns5CancelStage::BeforeProofRootFlip {
        return Err(Ns5Error::new(
            ERR_COMPAT_CANCELLED,
            "cooperatively cancelled before flipping PROOF_ROOT (bundle stays unpublished)",
        ));
    }

    // 4. Flip PROOF_ROOT strictly LAST with 0600 permissions + parent directory fsync.
    let proof_root_json = format!(
        "{{\"schema\":\"{NS_5_PROOF_ROOT_SCHEMA}\",\"scenario_id\":\"{NS_5_SCENARIO_ID}\",\"bead_id\":\"{NS_5_BEAD_ID}\",\"run_id\":\"{}\",\"contract_basis_digest\":\"{}\",\"manifest_file_sha256\":\"{}\",\"manifest_digest\":\"{}\",\"events_jsonl_sha256\":\"{}\",\"step_count\":{},\"expires_at_unix_ns\":{},\"autonomous_flight_available\":false,\"grants_flight_control_authority\":false,\"grants_effect_authority\":false,\"certifies_physical_absence\":false}}",
        json_escape(&run_id),
        cfg.contract_basis_digest.to_text(),
        manifest_file_sha256.to_text(),
        manifest.manifest_digest.to_text(),
        events_jsonl_sha256.to_text(),
        NS_5_EXPECTED_STEP_COUNT,
        expires_at_unix_ns,
    );
    let proof_root_bytes = proof_root_json.as_bytes();
    write_file_atomic_0600(&bundle_dir.join("PROOF_ROOT"), proof_root_bytes)?;
    let proof_root_sha256 = ContentDigest::sha256(proof_root_bytes);

    Ok(Ns5PublishedBundle {
        bundle_dir: bundle_dir.to_path_buf(),
        manifest,
        manifest_file_sha256,
        proof_root_sha256,
    })
}

/// Standalone fail-closed verifier for a published `NS-5` proof bundle.
///
/// Recomputes `PROOF_ROOT`, `manifest.json`, `events.jsonl`, and every step artifact SHA-256,
/// validates canonical step order and exact 20-step roster completeness, enforces constitutional
/// locks (`autonomous_flight_available == false`, `grants_flight_control_authority == false`,
/// `grants_effect_authority == false`, `certifies_physical_absence == false`), checks explicit
/// expiry and optional expected `ContractBasis`, verifies zero orphaned `.tmp`/`LOCK` files,
/// and scans every file for prohibited sensitive material.
pub fn verify_ns5_proof_bundle(
    bundle_dir: &Path,
    now_unix_ns: u64,
    expected_contract_basis: Option<ContentDigest>,
) -> Result<Ns5VerificationVerdict, Ns5Error> {
    let mut rejections: Vec<String> = Vec::new();
    let mut scenario_id = String::new();
    let mut run_id = String::new();
    let mut manifest_file_sha256 = ContentDigest::sha256(b"");
    let mut events_jsonl_sha256 = ContentDigest::sha256(b"");
    let mut verified_steps = 0_usize;

    // 1. Scan directory hygiene: zero leftover .tmp/LOCK files, zero symlinks, zero unexpected top-level entries.
    match fs::symlink_metadata(bundle_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                rejections.push("bundle_dir must not be a symbolic link".to_owned());
            } else if !meta.file_type().is_dir() {
                rejections.push("bundle_dir must be a regular directory".to_owned());
            }
        }
        Err(e) => {
            rejections.push(format!("bundle_dir metadata unreadable: {e}"));
        }
    }
    let allowed_top_level = ["artifacts", "events.jsonl", "manifest.json", "PROOF_ROOT"];
    match fs::read_dir(bundle_dir) {
        Ok(entries) => {
            for entry_res in entries {
                let Ok(entry) = entry_res else {
                    rejections.push("unreadable directory entry in bundle root".to_owned());
                    continue;
                };
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.ends_with(".tmp") || name == "LOCK" || name.ends_with(".lock") {
                    rejections.push(format!("orphaned temporary or lock file present: {name}"));
                } else if !allowed_top_level.contains(&name.as_str()) {
                    rejections.push(format!(
                        "unexpected unindexed top-level entry in bundle: {name}"
                    ));
                }
                match entry.file_type() {
                    Ok(ft) if ft.is_symlink() => {
                        rejections.push(format!("symlink refused in bundle root: {name}"));
                    }
                    Err(_) => {
                        rejections.push(format!("unreadable file type in bundle root: {name}"));
                    }
                    Ok(_) => {}
                }
            }
        }
        Err(e) => {
            rejections.push(format!("bundle root directory unreadable: {e}"));
        }
    }
    match fs::read_dir(bundle_dir.join("artifacts")) {
        Ok(entries) => {
            for entry_res in entries {
                let Ok(entry) = entry_res else {
                    rejections.push("unreadable directory entry in artifacts/".to_owned());
                    continue;
                };
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.ends_with(".tmp") || name == "LOCK" || name.ends_with(".lock") {
                    rejections.push(format!("orphaned temporary or lock file present: {name}"));
                }
                match entry.file_type() {
                    Ok(ft) if ft.is_symlink() => {
                        rejections.push(format!("symlink refused in artifacts/: {name}"));
                    }
                    Ok(ft) if !ft.is_file() => {
                        rejections.push(format!("non-regular entry refused in artifacts/: {name}"));
                    }
                    Err(_) => {
                        rejections.push(format!("unreadable file type in artifacts/: {name}"));
                    }
                    Ok(_) => {}
                }
            }
        }
        Err(e) => {
            rejections.push(format!("artifacts/ directory unreadable: {e}"));
        }
    }

    // 2. Read and verify PROOF_ROOT.
    let proof_root_bytes = match read_bounded_file(&bundle_dir.join("PROOF_ROOT")) {
        Ok(b) => b,
        Err(e) => {
            rejections.push(format!("PROOF_ROOT missing or unreadable: {e}"));
            return Ok(seal_verdict(
                false,
                scenario_id,
                run_id,
                0,
                manifest_file_sha256,
                events_jsonl_sha256,
                now_unix_ns,
                rejections,
            ));
        }
    };
    let proof_root_str = match std::str::from_utf8(&proof_root_bytes) {
        Ok(s) => s,
        Err(_) => {
            rejections.push("PROOF_ROOT is not valid UTF-8".to_owned());
            return Ok(seal_verdict(
                false,
                scenario_id,
                run_id,
                0,
                manifest_file_sha256,
                events_jsonl_sha256,
                now_unix_ns,
                rejections,
            ));
        }
    };
    if let Err(e) = reject_sensitive_material("PROOF_ROOT", proof_root_str) {
        rejections.push(format!(
            "PROOF_ROOT sensitive material check failed: {}",
            e.error_id
        ));
    }
    let root_val = match json_input::parse(proof_root_str) {
        Ok(v) => v,
        Err(e) => {
            rejections.push(format!("PROOF_ROOT invalid JSON: {e}"));
            return Ok(seal_verdict(
                false,
                scenario_id,
                run_id,
                0,
                manifest_file_sha256,
                events_jsonl_sha256,
                now_unix_ns,
                rejections,
            ));
        }
    };
    let Some(root_obj) = root_val.object() else {
        rejections.push("PROOF_ROOT root value is not a JSON object".to_owned());
        return Ok(seal_verdict(
            false,
            scenario_id,
            run_id,
            0,
            manifest_file_sha256,
            events_jsonl_sha256,
            now_unix_ns,
            rejections,
        ));
    };

    if json_str(root_obj, "schema") != Some(NS_5_PROOF_ROOT_SCHEMA) {
        rejections.push("PROOF_ROOT schema mismatch".to_owned());
    }
    if json_str(root_obj, "bead_id") != Some(NS_5_BEAD_ID) {
        rejections.push("PROOF_ROOT bead_id mismatch".to_owned());
    }
    if json_u64(root_obj, "step_count") != Some(NS_5_EXPECTED_STEP_COUNT as u64) {
        rejections.push("PROOF_ROOT step_count mismatch".to_owned());
    }
    if let Some(sid) = json_str(root_obj, "scenario_id") {
        scenario_id = sid.to_owned();
    }
    if scenario_id != NS_5_SCENARIO_ID {
        rejections.push(format!("PROOF_ROOT scenario_id mismatch: {scenario_id}"));
    }
    if let Some(rid) = json_str(root_obj, "run_id") {
        run_id = rid.to_owned();
    } else {
        rejections.push("PROOF_ROOT missing run_id".to_owned());
    }
    for lock_key in [
        "autonomous_flight_available",
        "grants_flight_control_authority",
        "grants_effect_authority",
        "certifies_physical_absence",
    ] {
        if json_bool(root_obj, lock_key) != Some(false) {
            rejections.push(format!(
                "PROOF_ROOT constitutional lock violated: {lock_key}"
            ));
        }
    }

    let root_manifest_file_sha = json_digest(root_obj, "manifest_file_sha256");
    let root_manifest_digest = json_digest(root_obj, "manifest_digest");
    let root_events_sha = json_digest(root_obj, "events_jsonl_sha256");
    let root_contract_basis = json_digest(root_obj, "contract_basis_digest");
    let root_expires = json_u64(root_obj, "expires_at_unix_ns");

    if root_manifest_file_sha.is_none()
        || root_manifest_digest.is_none()
        || root_events_sha.is_none()
        || root_contract_basis.is_none()
    {
        rejections.push("PROOF_ROOT missing or malformed SHA-256 digest pin".to_owned());
    }
    if let Some(exp) = root_expires {
        if now_unix_ns > exp {
            rejections.push(format!(
                "{ERR_COMPAT_EXPIRED}: proof bundle expired ({now_unix_ns} > {exp})"
            ));
        }
    } else {
        rejections.push("PROOF_ROOT missing expires_at_unix_ns".to_owned());
    }
    if let (Some(expected), Some(actual)) = (expected_contract_basis, root_contract_basis)
        && expected != actual
    {
        rejections.push(format!(
            "{ERR_COMPAT_STALE_GENERATION}: ContractBasis digest mismatch"
        ));
    }

    // 3. Read & verify manifest.json bytes against PROOF_ROOT.manifest_file_sha256.
    let manifest_bytes = match read_bounded_file(&bundle_dir.join("manifest.json")) {
        Ok(b) => b,
        Err(e) => {
            rejections.push(format!("manifest.json unreadable: {e}"));
            return Ok(seal_verdict(
                false,
                scenario_id,
                run_id,
                0,
                manifest_file_sha256,
                events_jsonl_sha256,
                now_unix_ns,
                rejections,
            ));
        }
    };
    manifest_file_sha256 = ContentDigest::sha256(&manifest_bytes);
    if root_manifest_file_sha != Some(manifest_file_sha256) {
        rejections.push("manifest.json SHA-256 mismatch against PROOF_ROOT".to_owned());
    }
    let manifest_str = match std::str::from_utf8(&manifest_bytes) {
        Ok(s) => s,
        Err(_) => {
            rejections.push("manifest.json is not valid UTF-8".to_owned());
            return Ok(seal_verdict(
                false,
                scenario_id,
                run_id,
                0,
                manifest_file_sha256,
                events_jsonl_sha256,
                now_unix_ns,
                rejections,
            ));
        }
    };
    if let Err(e) = reject_sensitive_material("manifest.json", manifest_str) {
        rejections.push(format!(
            "manifest.json sensitive material check failed: {}",
            e.error_id
        ));
    }
    let manifest_val = match json_input::parse(manifest_str) {
        Ok(v) => v,
        Err(e) => {
            rejections.push(format!("manifest.json invalid JSON: {e}"));
            return Ok(seal_verdict(
                false,
                scenario_id,
                run_id,
                0,
                manifest_file_sha256,
                events_jsonl_sha256,
                now_unix_ns,
                rejections,
            ));
        }
    };
    let Some(m_obj) = manifest_val.object() else {
        rejections.push("manifest.json root is not a JSON object".to_owned());
        return Ok(seal_verdict(
            false,
            scenario_id,
            run_id,
            0,
            manifest_file_sha256,
            events_jsonl_sha256,
            now_unix_ns,
            rejections,
        ));
    };

    if json_str(m_obj, "schema") != Some(NS_5_MANIFEST_SCHEMA) {
        rejections.push("manifest.json schema mismatch".to_owned());
    }
    if json_str(m_obj, "bead_id") != Some(NS_5_BEAD_ID) {
        rejections.push("manifest.json bead_id mismatch".to_owned());
    }
    if json_u64(m_obj, "step_count") != Some(NS_5_EXPECTED_STEP_COUNT as u64) {
        rejections.push("manifest.json step_count mismatch".to_owned());
    }
    if json_str(m_obj, "scenario_id") != Some(NS_5_SCENARIO_ID) {
        rejections.push("manifest.json scenario_id mismatch".to_owned());
    }
    if json_str(m_obj, "run_id") != Some(run_id.as_str()) {
        rejections.push("manifest.json run_id mismatch against PROOF_ROOT".to_owned());
    }
    if json_digest(m_obj, "manifest_digest") != root_manifest_digest {
        rejections.push("manifest.json manifest_digest mismatch against PROOF_ROOT".to_owned());
    }
    if json_digest(m_obj, "contract_basis_digest") != root_contract_basis {
        rejections
            .push("manifest.json contract_basis_digest mismatch against PROOF_ROOT".to_owned());
    }
    if json_u64(m_obj, "expires_at_unix_ns") != root_expires {
        rejections.push("manifest.json expires_at_unix_ns mismatch against PROOF_ROOT".to_owned());
    }
    if let (Some(m_gen), Some(m_exp)) = (
        json_u64(m_obj, "generated_at_unix_ns"),
        json_u64(m_obj, "expires_at_unix_ns"),
    ) {
        if m_exp <= m_gen {
            rejections.push(
                "manifest.json expires_at_unix_ns must exceed generated_at_unix_ns".to_owned(),
            );
        }
        if now_unix_ns > m_exp {
            rejections.push(format!("{ERR_COMPAT_EXPIRED}: manifest expired"));
        }
    } else {
        rejections
            .push("manifest.json missing generated_at_unix_ns or expires_at_unix_ns".to_owned());
    }
    for lock_key in [
        "autonomous_flight_available",
        "grants_flight_control_authority",
        "grants_effect_authority",
        "certifies_physical_absence",
    ] {
        if json_bool(m_obj, lock_key) != Some(false) {
            rejections.push(format!(
                "manifest.json constitutional lock violated: {lock_key}"
            ));
        }
    }

    // 4. Read & verify events.jsonl against PROOF_ROOT and manifest.json.
    let events_bytes = match read_bounded_file(&bundle_dir.join("events.jsonl")) {
        Ok(b) => b,
        Err(e) => {
            rejections.push(format!("events.jsonl unreadable: {e}"));
            return Ok(seal_verdict(
                false,
                scenario_id,
                run_id,
                0,
                manifest_file_sha256,
                events_jsonl_sha256,
                now_unix_ns,
                rejections,
            ));
        }
    };
    events_jsonl_sha256 = ContentDigest::sha256(&events_bytes);
    if root_events_sha != Some(events_jsonl_sha256)
        || json_digest(m_obj, "events_jsonl_sha256") != Some(events_jsonl_sha256)
    {
        rejections.push("events.jsonl SHA-256 mismatch".to_owned());
    }
    let events_str = match std::str::from_utf8(&events_bytes) {
        Ok(s) => s,
        Err(_) => {
            rejections.push("events.jsonl not valid UTF-8".to_owned());
            return Ok(seal_verdict(
                false,
                scenario_id,
                run_id,
                0,
                manifest_file_sha256,
                events_jsonl_sha256,
                now_unix_ns,
                rejections,
            ));
        }
    };
    if let Err(e) = reject_sensitive_material("events.jsonl", events_str) {
        rejections.push(format!(
            "events.jsonl sensitive material check failed: {}",
            e.error_id
        ));
    }

    let event_lines: Vec<&str> = events_str.lines().filter(|l| !l.is_empty()).collect();
    if event_lines.len() != NS_5_EXPECTED_STEP_COUNT {
        rejections.push(format!(
            "events.jsonl line count {} != expected {NS_5_EXPECTED_STEP_COUNT}",
            event_lines.len()
        ));
    }

    // 5. Verify manifest.steps + every single artifact file SHA-256 + canonical order + recomputed digest.
    let Some(steps_arr) = m_obj.get("steps").and_then(Value::array) else {
        rejections.push("manifest.json missing steps array".to_owned());
        return Ok(seal_verdict(
            false,
            scenario_id,
            run_id,
            0,
            manifest_file_sha256,
            events_jsonl_sha256,
            now_unix_ns,
            rejections,
        ));
    };
    if steps_arr.len() != NS_5_EXPECTED_STEP_COUNT {
        rejections.push(format!(
            "manifest.json step count {} != expected {NS_5_EXPECTED_STEP_COUNT}",
            steps_arr.len()
        ));
    }

    let mut expected_artifact_files: BTreeSet<String> = BTreeSet::new();
    let contract_basis_val = root_contract_basis.unwrap_or_else(|| ContentDigest::sha256(b""));
    let mut recomputed_step_digests: Vec<(ContentDigest, ContentDigest)> = Vec::new();
    let mut recomputed_total_cost = Ns5CostVector::default();

    for (idx, step_val) in steps_arr.iter().enumerate() {
        let Some(s_obj) = step_val.object() else {
            rejections.push(format!("step {idx} is not a JSON object"));
            continue;
        };
        let expected_step_id = NS_5_REQUIRED_STEP_IDS.get(idx).copied().unwrap_or("");
        let actual_step_id = json_str(s_obj, "step_id").unwrap_or("");
        if actual_step_id != expected_step_id {
            rejections.push(format!(
                "step {idx} canonical order mismatch: expected '{expected_step_id}', got '{actual_step_id}'"
            ));
        }
        if json_u64(s_obj, "step_index") != Some(idx as u64) {
            rejections.push(format!("step {idx} index field mismatch"));
        }
        for lock_key in [
            "grants_flight_control_authority",
            "grants_effect_authority",
            "certifies_physical_absence",
        ] {
            if json_bool(s_obj, lock_key) != Some(false) {
                rejections.push(format!(
                    "step {idx} constitutional lock violated: {lock_key}"
                ));
            }
        }
        let Some(rel_path) = json_str(s_obj, "artifact_rel_path") else {
            rejections.push(format!("step {idx} missing artifact_rel_path"));
            continue;
        };
        let Some(art_file_name) = rel_path.strip_prefix("artifacts/") else {
            rejections.push(format!("step {idx} unsafe artifact_rel_path: {rel_path}"));
            continue;
        };
        if art_file_name.is_empty()
            || art_file_name.contains('/')
            || art_file_name.contains('\\')
            || art_file_name.contains('\0')
            || art_file_name == "."
            || art_file_name == ".."
        {
            rejections.push(format!("step {idx} unsafe artifact_rel_path: {rel_path}"));
            continue;
        }
        expected_artifact_files.insert(art_file_name.to_owned());

        let expected_art_sha = json_digest(s_obj, "artifact_sha256");
        let expected_rec_digest = json_digest(s_obj, "record_digest");

        match read_bounded_file(&bundle_dir.join(rel_path)) {
            Ok(art_bytes) => {
                let actual_art_sha = ContentDigest::sha256(&art_bytes);
                if expected_art_sha != Some(actual_art_sha) {
                    rejections.push(format!(
                        "step {idx} artifact SHA-256 mismatch for {rel_path}"
                    ));
                }
                match std::str::from_utf8(&art_bytes) {
                    Ok(art_str) => {
                        if let Err(e) = reject_sensitive_material("artifact", art_str) {
                            rejections.push(format!(
                                "step {idx} artifact sensitive check failed: {}",
                                e.error_id
                            ));
                        }
                        if json_input::parse(art_str).is_err() {
                            rejections
                                .push(format!("step {idx} artifact is invalid JSON: {rel_path}"));
                        }
                    }
                    Err(_) => {
                        rejections.push(format!(
                            "step {idx} artifact is not valid UTF-8: {rel_path}"
                        ));
                    }
                }
                if let Some(ev_line) = event_lines.get(idx) {
                    if let Ok(ev_val) = json_input::parse(ev_line) {
                        if let Some(ev_obj) = ev_val.object() {
                            let ev_cost = ev_obj.get("cost").and_then(parse_cost_vector);
                            let ev_recomputed = ev_cost.map(|c| {
                                recompute_step_digest_from_json(
                                    ev_obj,
                                    &run_id,
                                    contract_basis_val,
                                    idx,
                                    actual_art_sha,
                                    c,
                                )
                            });
                            if json_str(ev_obj, "schema") != Some(NS_5_STEP_RECORD_SCHEMA)
                                || json_str(ev_obj, "scenario_id") != Some(NS_5_SCENARIO_ID)
                                || json_str(ev_obj, "bead_id") != Some(NS_5_BEAD_ID)
                                || json_str(ev_obj, "run_id") != Some(run_id.as_str())
                                || json_u64(ev_obj, "step_index") != Some(idx as u64)
                                || json_str(ev_obj, "step_id") != Some(actual_step_id)
                                || json_str(ev_obj, "artifact_rel_path") != Some(rel_path)
                                || json_digest(ev_obj, "contract_basis_digest")
                                    != root_contract_basis
                                || json_u64(ev_obj, "expires_at_unix_ns") != root_expires
                                || json_bool(ev_obj, "grants_flight_control_authority")
                                    != Some(false)
                                || json_bool(ev_obj, "grants_effect_authority") != Some(false)
                                || json_bool(ev_obj, "certifies_physical_absence") != Some(false)
                                || json_digest(ev_obj, "artifact_sha256") != Some(actual_art_sha)
                                || json_digest(ev_obj, "record_digest") != expected_rec_digest
                                || ev_recomputed != expected_rec_digest
                            {
                                rejections.push(format!(
                                    "events.jsonl line {idx} diverges from manifest step {idx}"
                                ));
                            }
                        } else {
                            rejections.push(format!("events.jsonl line {idx} is not an object"));
                        }
                    } else {
                        rejections.push(format!("events.jsonl line {idx} invalid JSON"));
                    }
                }
                if let (Some(rec_d), Some(cost_val)) = (expected_rec_digest, s_obj.get("cost")) {
                    if let Some(cost) = parse_cost_vector(cost_val) {
                        recomputed_total_cost = recomputed_total_cost.accumulate(cost);
                        let recomputed = recompute_step_digest_from_json(
                            s_obj,
                            &run_id,
                            contract_basis_val,
                            idx,
                            actual_art_sha,
                            cost,
                        );
                        if recomputed != rec_d {
                            rejections.push(format!("step {idx} canonical record_digest mismatch"));
                        } else {
                            verified_steps += 1;
                        }
                        recomputed_step_digests.push((rec_d, actual_art_sha));
                    } else {
                        rejections.push(format!("step {idx} malformed cost vector"));
                    }
                } else {
                    rejections.push(format!("step {idx} missing record_digest or cost"));
                }
            }
            Err(e) => {
                rejections.push(format!("step {idx} artifact unreadable ({rel_path}): {e}"));
            }
        }
    }

    // 6. Verify no unreferenced extra files in artifacts/.
    match fs::read_dir(bundle_dir.join("artifacts")) {
        Ok(entries) => {
            for entry_res in entries {
                let Ok(entry) = entry_res else {
                    rejections.push("unreadable directory entry in artifacts/".to_owned());
                    continue;
                };
                let name = entry.file_name().to_string_lossy().into_owned();
                if !expected_artifact_files.contains(&name) {
                    rejections.push(format!("unexpected unindexed file in artifacts/: {name}"));
                }
            }
        }
        Err(e) => {
            rejections.push(format!(
                "artifacts/ directory unreadable during index audit: {e}"
            ));
        }
    }

    // 7. Recompute manifest_digest from verified fields and compare against PROOF_ROOT.
    if rejections.is_empty() && recomputed_step_digests.len() == NS_5_EXPECTED_STEP_COUNT {
        if let (
            Some(seed),
            Some(gen_at),
            Some(exp_at),
            Some(principal),
            Some(access_str),
            Some(total_cost),
            Some(excl),
            Some(invs),
            Some(claimed_md),
        ) = (
            json_u64(m_obj, "seed"),
            json_u64(m_obj, "generated_at_unix_ns"),
            json_u64(m_obj, "expires_at_unix_ns"),
            json_str(m_obj, "principal_id"),
            json_str(m_obj, "access_level"),
            m_obj.get("total_cost").and_then(parse_cost_vector),
            json_str_vec(m_obj, "disclosed_exclusions"),
            json_str_vec(m_obj, "invalidators"),
            root_manifest_digest,
        ) {
            if total_cost != recomputed_total_cost {
                rejections.push(
                    "manifest.json total_cost disagrees with accumulated step costs".to_owned(),
                );
            }
            let mut enc = CanonicalEncoder::new();
            enc.text(NS_5_MANIFEST_DOMAIN);
            enc.text(NS_5_SCENARIO_ID);
            enc.text(NS_5_BEAD_ID);
            enc.text(&run_id);
            enc.u64(seed);
            enc.u64(gen_at);
            enc.u64(exp_at);
            enc.text(principal);
            enc.text(access_str);
            enc.bytes(&contract_basis_val.bytes());
            enc.bytes(&events_jsonl_sha256.bytes());
            enc.u64(recomputed_step_digests.len() as u64);
            for (rd, ad) in &recomputed_step_digests {
                enc.bytes(&rd.bytes());
                enc.bytes(&ad.bytes());
            }
            total_cost.encode_canonical(&mut enc);
            enc.bool(false);
            enc.bool(false);
            enc.bool(false);
            enc.bool(false);
            enc.u64(excl.len() as u64);
            for ex in &excl {
                enc.text(ex);
            }
            enc.u64(invs.len() as u64);
            for inv in &invs {
                enc.text(inv);
            }
            let recomputed_md = ContentDigest::sha256(&enc.finish());
            if recomputed_md != claimed_md {
                rejections.push("recomputed canonical manifest_digest mismatch".to_owned());
            }
        } else {
            rejections
                .push("manifest.json missing required fields for digest recomputation".to_owned());
        }
    }

    let passed = rejections.is_empty() && verified_steps == NS_5_EXPECTED_STEP_COUNT;
    Ok(seal_verdict(
        passed,
        scenario_id,
        run_id,
        verified_steps,
        manifest_file_sha256,
        events_jsonl_sha256,
        now_unix_ns,
        rejections,
    ))
}

#[allow(clippy::too_many_arguments)]
fn seal_verdict(
    passed: bool,
    scenario_id: String,
    run_id: String,
    verified_steps: usize,
    manifest_file_sha256: ContentDigest,
    events_jsonl_sha256: ContentDigest,
    verified_at_unix_ns: u64,
    rejection_reasons: Vec<String>,
) -> Ns5VerificationVerdict {
    let mut v = Ns5VerificationVerdict {
        passed,
        scenario_id,
        run_id,
        verified_steps,
        manifest_file_sha256,
        events_jsonl_sha256,
        verified_at_unix_ns,
        rejection_reasons,
        verdict_digest: ContentDigest::sha256(b""),
    };
    v.verdict_digest = v.compute_digest();
    v
}

// ============================================================================
// 20-Step Real End-to-End NS-5 Matrix Execution
// ============================================================================

fn execute_20_step_ns5_matrix(
    cfg: &Ns5RunConfig,
    run_id: &str,
) -> Result<Vec<StepBuildOutput>, Ns5Error> {
    let mut out = Vec::with_capacity(NS_5_EXPECTED_STEP_COUNT);
    let principal = cfg.authority.principal_id.as_str();

    // ------------------------------------------------------------------------
    // STEP 1: Manual capture mission manifest (FSS-093) draft + seal + binary roundtrip + faults
    // ------------------------------------------------------------------------
    let draft_manifest = CaptureMissionManifest::draft(DraftCaptureManifestParams {
        manifest_id: "mission:ns5-drone-cal-001".to_owned(),
        manifest_generation: 1,
        site_id: "site:north-perimeter".to_owned(),
        principal: principal.to_owned(),
        platform: CapturePlatformKind::ManualDroneFlight,
        owner_authorization_digest: ContentDigest::sha256(b"owner-property-flight-consent-ns5"),
        privacy_exclusions: vec![PrivacyExclusionZone {
            zone_id: "zone:neighbor-yard-west".to_owned(),
            reason: "West neighbor backyard exclusion".to_owned(),
            mask_required: true,
        }],
        scale_anchors: vec![
            ScaleAnchorSpec {
                anchor_id: "anchor:driveway-width".to_owned(),
                label: "Concrete driveway apron".to_owned(),
                distance_mm: 5_000,
                uncertainty_mm: 50,
            },
            ScaleAnchorSpec {
                anchor_id: "anchor:porch-span".to_owned(),
                label: "Front porch columns".to_owned(),
                distance_mm: 4_000,
                uncertainty_mm: 40,
            },
        ],
        segments: vec![CaptureSegmentPlan {
            segment_id: "seg:front-orbit".to_owned(),
            zone_label: "front-orbit".to_owned(),
            min_overlap_ppm: 750_000,
            min_keyframes: 40,
            min_elevation_mm: 1_500,
            max_elevation_mm: 15_000,
            camera_profile: "dji-flip-wide-24mm-manual".to_owned(),
        }],
        created_at: TimestampNs(1_000),
    })
    .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 1 manifest draft: {e}")))?;

    let sealed_manifest = draft_manifest
        .seal_for_acquisition(TimestampNs(2_000))
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 1 seal: {e}")))?;
    if sealed_manifest.grants_flight_control_authority || sealed_manifest.certifies_coverage {
        return Err(Ns5Error::new(
            ERR_COMPAT_STORE_CORRUPT,
            "manifest violated zero flight-control or non-coverage invariant",
        ));
    }
    let wire_bytes = sealed_manifest
        .to_canonical_bytes()
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 1 encode: {e}")))?;
    let decoded_manifest = CaptureMissionManifest::from_canonical_bytes(&wire_bytes)
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 1 decode: {e}")))?;
    if decoded_manifest != sealed_manifest || !wire_bytes.starts_with(CAPTURE_MANIFEST_WIRE_MAGIC) {
        return Err(Ns5Error::new(
            ERR_COMPAT_STORE_CORRUPT,
            "step 1 canonical wire roundtrip mismatch",
        ));
    }
    // Fault probe: unknown wire format version 99 must fail closed.
    let mut future_wire = wire_bytes.clone();
    future_wire[8] = 0;
    future_wire[9] = 99;
    let unknown_ver_refused = matches!(
        CaptureMissionManifest::from_canonical_bytes(&future_wire),
        Err(CaptureManifestError::UnsupportedVersion(99))
    );
    // Fault probe: missing scale anchor fails closed on seal_for_acquisition.
    let missing_anchor_refused = matches!(
        CaptureMissionManifest::draft(DraftCaptureManifestParams {
            manifest_id: "mission:ns5-no-anchor".to_owned(),
            manifest_generation: 1,
            site_id: "site:north-perimeter".to_owned(),
            principal: principal.to_owned(),
            platform: CapturePlatformKind::ManualDroneFlight,
            owner_authorization_digest: ContentDigest::sha256(b"owner-property-flight-consent-ns5"),
            privacy_exclusions: Vec::new(),
            scale_anchors: Vec::new(),
            segments: sealed_manifest.segments.clone(),
            created_at: TimestampNs(1_000),
        })
        .and_then(|d| d.seal_for_acquisition(TimestampNs(2_000))),
        Err(CaptureManifestError::MissingScaleAnchor)
    );
    if !unknown_ver_refused || !missing_anchor_refused {
        return Err(Ns5Error::new(
            ERR_COMPAT_STORE_CORRUPT,
            "step 1 fail-closed probes failed",
        ));
    }
    out.push(StepBuildOutput {
        step_id: NS_5_REQUIRED_STEP_IDS[0],
        knowledge_state: KnowledgeState::Known,
        provenance: ProvenanceClass::Derived,
        calibration_generation: "cal:pre-acquisition:v0".to_owned(),
        publication_state: "sealed_for_acquisition",
        summary: "FSS-093 ManualDroneFlight manifest sealed with 2 physical scale anchors, mandatory privacy exclusion, canonical FSSCMAN1 roundtrip, unknown-v99 and missing-anchor refusals".to_owned(),
        artifact_json: format!(
            "{{\"step\":\"{}\",\"manifest_digest\":\"{}\",\"wire_bytes\":{},\"unknown_v99_refused\":true,\"missing_anchor_refused\":true,\"grants_flight_control_authority\":false,\"certifies_coverage\":false}}",
            NS_5_REQUIRED_STEP_IDS[0],
            sealed_manifest.manifest_digest.to_text(),
            wire_bytes.len(),
        ),
        cost: step_cost(4_000, 128 * 1024, 2, 180, 500, 6),
    });

    // ------------------------------------------------------------------------
    // STEP 2: DJI Flip route admission & NEG-001 enforcement (FSS-095)
    // ------------------------------------------------------------------------
    let dji_tuple = DjiFlipHardwareTuple {
        aircraft_model: "DJI Flip".to_owned(),
        aircraft_firmware: "01.00.0400".to_owned(),
        controller_model: "DJI RC 2".to_owned(),
        controller_firmware: "02.01.0300".to_owned(),
        host_platform: "linux-x86_64".to_owned(),
    };
    let dji_auth = make_effect_auth(principal, CAP_DJI_ROUTE_EVAL, 1)?;
    let dji_candidates = vec![
        DjiRouteCandidate {
            route_id: "route:01-recorded-mp4-srt".to_owned(),
            kind: DjiCaptureRouteKind::RecordedMediaAndSrtImport,
            owner_authorized: true,
        },
        DjiRouteCandidate {
            route_id: "route:02-hdmi-uvc-clean".to_owned(),
            kind: DjiCaptureRouteKind::ControllerHdmiToUvcBridge {
                uvc_negotiation_digest: Some(ContentDigest::sha256(b"fss-039-uvc-receipt")),
                audio_off_verified: true,
                measured_latency_ms: 85,
                hdmi_telemetry_absence_acknowledged: true,
            },
            owner_authorized: true,
        },
        DjiRouteCandidate {
            route_id: "route:03-prohibited-screen-capture".to_owned(),
            kind: DjiCaptureRouteKind::MobileScreenCaptureOrAppAutomation,
            owner_authorized: true,
        },
        DjiRouteCandidate {
            route_id: "route:04-prohibited-rf-intercept".to_owned(),
            kind: DjiCaptureRouteKind::UndocumentedWirelessInterception,
            owner_authorized: true,
        },
        DjiRouteCandidate {
            route_id: "route:05-lan-rtmp-local".to_owned(),
            kind: DjiCaptureRouteKind::OwnerLocalRtmpRelay {
                receiver_ipv4: Ipv4AddrPure([192, 168, 10, 42]),
                receiver_port: 1935,
                retains_raw_source_bytes: true,
                measured_latency_ms: 210,
            },
            owner_authorized: true,
        },
    ];
    let route_receipt = evaluate_dji_flip_capture_routes(
        &dji_tuple,
        &dji_candidates,
        1,
        &dji_auth,
        TimestampNs(2_200),
        ResourcePressure::Nominal,
        false,
    )
    .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 2 dji route eval: {e}")))?;
    route_receipt
        .verify()
        .map_err(|e| Ns5Error::new(ERR_COMPAT_STORE_CORRUPT, format!("step 2 verify: {e}")))?;

    let mut latest_tuple = dji_tuple.clone();
    latest_tuple.aircraft_firmware = "latest".to_owned();
    let latest_refused = matches!(
        evaluate_dji_flip_capture_routes(
            &latest_tuple,
            &dji_candidates,
            1,
            &dji_auth,
            TimestampNs(2_210),
            ResourcePressure::Nominal,
            false,
        ),
        Err(DjiRouteEvalError::UnpinnedVersion)
    );
    let baseline_ok = route_receipt.routes.iter().any(|r| {
        r.route_id == "route:01-recorded-mp4-srt" && r.verdict == DjiRouteVerdict::SupportedBaseline
    });
    let screen_cap_rejected = route_receipt.routes.iter().any(|r| {
        r.route_id == "route:03-prohibited-screen-capture"
            && r.verdict == DjiRouteVerdict::RejectedProhibitedShortcut
    });
    let rf_rejected = route_receipt.routes.iter().any(|r| {
        r.route_id == "route:04-prohibited-rf-intercept"
            && r.verdict == DjiRouteVerdict::RejectedSecurityBoundary
    });
    if !latest_refused
        || !baseline_ok
        || !screen_cap_rejected
        || !rf_rejected
        || route_receipt.live_sdk_supported
        || route_receipt.grants_flight_control_authority
        || route_receipt.grants_effect_authority
    {
        return Err(Ns5Error::new(
            ERR_COMPAT_STORE_CORRUPT,
            "step 2 NEG-001 DJI Flip route invariants failed",
        ));
    }
    out.push(StepBuildOutput {
        step_id: NS_5_REQUIRED_STEP_IDS[1],
        knowledge_state: KnowledgeState::Known,
        provenance: ProvenanceClass::Derived,
        calibration_generation: "cal:pre-acquisition:v0".to_owned(),
        publication_state: "route_evaluated_no_live_sdk",
        summary: "FSS-095 NEG-001 route evaluation admitted recorded MP4+SRT baseline, rejected screen-capture/RF interception as permanent negative evidence, refused 'latest' firmware, locked live_sdk_supported=false and grants_flight_control_authority=false".to_owned(),
        artifact_json: format!(
            "{{\"step\":\"{}\",\"receipt_digest\":\"{}\",\"evaluated_routes\":{},\"negative_evidence_count\":{},\"latest_firmware_refused\":true,\"live_sdk_supported\":false,\"grants_flight_control_authority\":false,\"grants_effect_authority\":false}}",
            NS_5_REQUIRED_STEP_IDS[1],
            route_receipt.receipt_digest.to_text(),
            route_receipt.routes.len(),
            route_receipt.negative_evidence.len(),
        ),
        cost: step_cost(3_500, 128 * 1024, 1, 190, 400, 5),
    });

    // ------------------------------------------------------------------------
    // STEP 3: Recorded DJI SRT import, GPS redaction & FrameCnt gap witness (FSS-094)
    // ------------------------------------------------------------------------
    let import_auth = make_effect_auth(principal, CAP_DJI_RECORDED_IMPORT, 1)?;
    let dji_dev = DjiDeviceTuple {
        model_name: "DJI Flip".to_owned(),
        firmware_version: "01.00.0400".to_owned(),
        container_codec: "mp4/h265".to_owned(),
    };
    let clip_digest = ContentDigest::sha256(b"retained-ns5-dji-flip-orbit-clip-bytes");
    let import_receipt = import_dji_recording(
        &ImportDjiRecordingParams {
            manifest: &sealed_manifest,
            segment_id: "seg:front-orbit",
            device_tuple: dji_dev.clone(),
            media_content_digest: clip_digest,
            media_byte_len: 14_500_000,
            srt_bytes: SAMPLE_DJI_SRT_GAP_AND_CORRUPT.as_bytes(),
            gps_policy: GpsDisclosurePolicy::RedactedToLocalRelative,
            now: TimestampNs(2_500),
            pressure: ResourcePressure::Nominal,
            cancelled: false,
        },
        &import_auth,
    )
    .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 3 dji import: {e}")))?;
    import_receipt
        .verify()
        .map_err(|e| Ns5Error::new(ERR_COMPAT_STORE_CORRUPT, format!("step 3 verify: {e}")))?;
    let all_gps_redacted = import_receipt.frames.iter().all(|f| {
        f.raw_latitude_udeg.is_none() && f.raw_longitude_udeg.is_none() && f.abs_alt_mm.is_none()
    });
    if import_receipt.outcome != DjiImportOutcome::ImportedWithGapsOrCorruptBlocks
        || import_receipt.gaps.is_empty()
        || import_receipt.corrupt_blocks_skipped == 0
        || !all_gps_redacted
        || import_receipt.live_sdk_supported
        || import_receipt.grants_flight_control_authority
    {
        return Err(Ns5Error::new(
            ERR_COMPAT_STORE_CORRUPT,
            "step 3 DJI SRT redaction/gap witness invariants failed",
        ));
    }
    out.push(StepBuildOutput {
        step_id: NS_5_REQUIRED_STEP_IDS[2],
        knowledge_state: KnowledgeState::Known,
        provenance: ProvenanceClass::Derived,
        calibration_generation: "cal:pre-acquisition:v0".to_owned(),
        publication_state: "imported_with_gap_witness",
        summary: format!(
            "FSS-094 recorded DJI SRT import redacted all WGS-84 lat/lon/abs_alt to local ENU mm, preserved {} FrameCnt gap witness(es) and {} dropped corrupt block(s)",
            import_receipt.gaps.len(),
            import_receipt.corrupt_blocks_skipped
        ),
        artifact_json: format!(
            "{{\"step\":\"{}\",\"receipt_digest\":\"{}\",\"media_digest\":\"{}\",\"frames_imported\":{},\"gap_spans\":{},\"corrupt_blocks_dropped\":{},\"raw_gps_redacted\":true,\"grants_flight_control_authority\":false}}",
            NS_5_REQUIRED_STEP_IDS[2],
            import_receipt.receipt_digest.to_text(),
            clip_digest.to_text(),
            import_receipt.frames.len(),
            import_receipt.gaps.len(),
            import_receipt.corrupt_blocks_skipped,
        ),
        cost: step_cost(5_000, 256 * 1024, 2, 210, 500, 6),
    });

    // ------------------------------------------------------------------------
    // STEP 4: Manifest completion privacy-mask enforcement (FSS-093)
    // ------------------------------------------------------------------------
    let unmasked_refused = matches!(
        sealed_manifest.record_completion(
            vec![CapturedMediaBinding {
                segment_id: "seg:front-orbit".to_owned(),
                media_root_digest: clip_digest,
                frame_count: 120,
                captured_start_ns: TimestampNs(2_100),
                captured_end_ns: TimestampNs(2_900),
                privacy_masks_applied: false,
            }],
            TimestampNs(3_000),
        ),
        Err(CaptureManifestError::PrivacyConstraintViolation(_))
    );
    let completed_manifest = sealed_manifest
        .record_completion(
            vec![CapturedMediaBinding {
                segment_id: "seg:front-orbit".to_owned(),
                media_root_digest: clip_digest,
                frame_count: 120,
                captured_start_ns: TimestampNs(2_100),
                captured_end_ns: TimestampNs(2_900),
                privacy_masks_applied: true,
            }],
            TimestampNs(3_000),
        )
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 4 completion: {e}")))?;
    if !unmasked_refused
        || completed_manifest.lifecycle != ManifestLifecycleState::CompletedWithEvidence
    {
        return Err(Ns5Error::new(
            ERR_COMPAT_STORE_CORRUPT,
            "step 4 manifest completion privacy enforcement failed",
        ));
    }
    out.push(StepBuildOutput {
        step_id: NS_5_REQUIRED_STEP_IDS[3],
        knowledge_state: KnowledgeState::Known,
        provenance: ProvenanceClass::Derived,
        calibration_generation: "cal:pre-acquisition:v0".to_owned(),
        publication_state: "completed_with_evidence",
        summary: "FSS-093 refused unmasked media binding fail-closed and sealed CompletedWithEvidence once privacy_masks_applied=true was attested".to_owned(),
        artifact_json: format!(
            "{{\"step\":\"{}\",\"completed_manifest_digest\":\"{}\",\"unmasked_binding_refused\":true,\"privacy_masks_applied\":true,\"grants_flight_control_authority\":false}}",
            NS_5_REQUIRED_STEP_IDS[3],
            completed_manifest.manifest_digest.to_text(),
        ),
        cost: step_cost(2_500, 128 * 1024, 1, 150, 300, 4),
    });

    // ------------------------------------------------------------------------
    // STEP 5: Offline lab SfM metric admission & INV-054 privacy-volume filtering (FSS-096)
    // ------------------------------------------------------------------------
    let lab_backend = LabBackendTuple {
        engine: "colmap-sparse-sfm".to_owned(),
        version: "3.10.0".to_owned(),
        platform: "linux-x86_64".to_owned(),
        deterministic_seed: cfg.seed,
    };
    let clean_pts = sample_points3d_txt(false);
    let sparse_clean =
        parse_sparse_neutral_interchange(sample_cameras_txt(), sample_images_txt(), &clean_pts)
            .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 5 parse sfm: {e}")))?;
    let scale_obs = vec![
        ScaleAnchorObservation {
            anchor_id: "anchor:driveway-width".to_owned(),
            point_a_id: 1,
            point_b_id: 2,
        },
        ScaleAnchorObservation {
            anchor_id: "anchor:porch-span".to_owned(),
            point_a_id: 3,
            point_b_id: 4,
        },
    ];
    let privacy_vols = vec![PrivacyExclusionVolumeMm {
        zone_id: "zone:neighbor-yard-west".to_owned(),
        min_xyz_mm: [-20_000, -10_000, 0],
        max_xyz_mm: [-2_000, 10_000, 10_000],
    }];
    let recon_gate = LabReconstructionGatePolicy {
        max_mean_reproj_millipx: 2_500,
        min_track_observations: 2,
        min_admitted_points: 4,
        max_scale_disagreement_ppm: 50_000,
    };
    let lab_receipt = verify_and_admit_lab_reconstruction(
        &completed_manifest,
        lab_backend.clone(),
        &sparse_clean,
        &scale_obs,
        &privacy_vols,
        recon_gate,
        principal,
        TimestampNs(4_000),
        ResourcePressure::Nominal,
        false,
    )
    .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 5 lab recon: {e}")))?;
    lab_receipt
        .verify()
        .map_err(|e| Ns5Error::new(ERR_COMPAT_STORE_CORRUPT, format!("step 5 verify: {e}")))?;
    if lab_receipt.outcome != LabReconstructionOutcome::AdmittedUnactivatedMetric
        || !matches!(
            lab_receipt.scale_evidence,
            ScaleEvidence::MeasuredAnchor { .. }
        )
        || lab_receipt.privacy_excluded_points != 1
        || lab_receipt.quality_filtered_points != 1
        || lab_receipt.activated
        || lab_receipt.grants_world_publication_authority
        || lab_receipt.certifies_coverage
    {
        return Err(Ns5Error::new(
            ERR_COMPAT_STORE_CORRUPT,
            "step 5 lab reconstruction metric/privacy invariants failed",
        ));
    }
    out.push(StepBuildOutput {
        step_id: NS_5_REQUIRED_STEP_IDS[4],
        knowledge_state: KnowledgeState::Known,
        provenance: ProvenanceClass::Derived,
        calibration_generation: "cal:sfm-unactivated:v1".to_owned(),
        publication_state: "admitted_unactivated_metric",
        summary: format!(
            "FSS-096 offline lab SfM admitted {} metric landmarks, stripped {} neighbor privacy-volume point(s), filtered {} low-track point(s), locked activated=false",
            lab_receipt.admitted_landmarks.len(),
            lab_receipt.privacy_excluded_points,
            lab_receipt.quality_filtered_points,
        ),
        artifact_json: format!(
            "{{\"step\":\"{}\",\"receipt_digest\":\"{}\",\"admitted_landmarks\":{},\"privacy_excluded_points\":{},\"quality_filtered_points\":{},\"activated\":false,\"grants_world_publication_authority\":false,\"certifies_coverage\":false}}",
            NS_5_REQUIRED_STEP_IDS[4],
            lab_receipt.receipt_digest.to_text(),
            lab_receipt.admitted_landmarks.len(),
            lab_receipt.privacy_excluded_points,
            lab_receipt.quality_filtered_points,
        ),
        cost: step_cost(9_000, 512 * 1024, 2, 230, 600, 8),
    });

    // ------------------------------------------------------------------------
    // STEP 6: RISK-006 multi-anchor metric scale-warp contradiction rejected (FSS-096)
    // ------------------------------------------------------------------------
    let warped_pts = sample_points3d_txt(true);
    let sparse_warped =
        parse_sparse_neutral_interchange(sample_cameras_txt(), sample_images_txt(), &warped_pts)
            .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 6 parse warped: {e}")))?;
    let warped_receipt = verify_and_admit_lab_reconstruction(
        &completed_manifest,
        lab_backend,
        &sparse_warped,
        &scale_obs,
        &privacy_vols,
        recon_gate,
        principal,
        TimestampNs(4_500),
        ResourcePressure::Nominal,
        false,
    )
    .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 6 warped recon: {e}")))?;
    warped_receipt
        .verify()
        .map_err(|e| Ns5Error::new(ERR_COMPAT_STORE_CORRUPT, format!("step 6 verify: {e}")))?;
    if warped_receipt.outcome != LabReconstructionOutcome::RejectedMetricScaleInconsistent
        || !warped_receipt.admitted_landmarks.is_empty()
    {
        return Err(Ns5Error::new(
            ERR_COMPAT_STORE_CORRUPT,
            "step 6 RISK-006 scale-warp contradiction was not rejected",
        ));
    }
    out.push(StepBuildOutput {
        step_id: NS_5_REQUIRED_STEP_IDS[5],
        knowledge_state: KnowledgeState::Conflicted,
        provenance: ProvenanceClass::Derived,
        calibration_generation: "cal:sfm-rejected:v1".to_owned(),
        publication_state: "rejected_scale_inconsistent",
        summary: format!(
            "RISK-006 rejected warped multi-anchor SfM reconstruction with discrepancy {:?} ppm and zero admitted landmarks",
            warped_receipt.observed_scale_discrepancy_ppm
        ),
        artifact_json: format!(
            "{{\"step\":\"{}\",\"receipt_digest\":\"{}\",\"outcome\":\"RejectedMetricScaleInconsistent\",\"observed_scale_discrepancy_ppm\":{},\"admitted_landmarks\":0}}",
            NS_5_REQUIRED_STEP_IDS[5],
            warped_receipt.receipt_digest.to_text(),
            warped_receipt.observed_scale_discrepancy_ppm.unwrap_or(0),
        ),
        cost: step_cost(6_000, 384 * 1024, 1, 200, 400, 6),
    });

    // ------------------------------------------------------------------------
    // STEP 7: Synthetic-truth deterministic optimizer -> verified INACTIVE cert + covariance + time sync
    // ------------------------------------------------------------------------
    let truth_v1 = nominal_truth_intrinsics(1_450_000_000);
    let samples_v1 =
        generate_synthetic_calibration_samples(&truth_v1, 24, 10_000, 120_000, 0, false, cfg.seed)?;
    let sync_obs_v1 = generate_synthetic_time_sync(8, 125_400, 42, 35);
    let cand_specs = vec![
        CandidateHypothesisSpec {
            candidate_id: "cand:01-primary-nominal".to_owned(),
            initial_fx_upx: 1_440_000_000,
            initial_fy_upx: 1_440_000_000,
            initial_k1_u: -110_000,
            synthetic_ambiguity_bias_upx: 0,
        },
        CandidateHypothesisSpec {
            candidate_id: "cand:02-wide-secondary".to_owned(),
            initial_fx_upx: 1_200_000_000,
            initial_fy_upx: 1_200_000_000,
            initial_k1_u: -200_000,
            synthetic_ambiguity_bias_upx: 450_000,
        },
    ];
    let solve_v1 = solve_drone_assisted_calibration(&CalibrationSolveRequest {
        certificate_id: "cert:north-entry:ns5:v1",
        device_id: "cam:north-entry",
        device_generation: "dev:cam-hw:v1",
        firmware_generation: "fw:cam-isp:v1",
        calibration_generation: "cal:north:v1",
        validity_window_ns: (0, 100_000_000_000),
        samples: &samples_v1,
        occluded_sample_count: 0,
        time_sync_observations: &sync_obs_v1,
        candidates: &cand_specs,
        config: CalibrationOptimizerConfig::default(),
    })?;
    let CalibrationSolveOutcome::VerifiedInactiveCertificate {
        certificate: cert_v1,
        time_sync: sync_v1,
        schedule: sched_v1,
        parallax_spread_ppm: par_v1,
        depth_spread_ppm: dep_v1,
        activation_affordance: aff_v1,
    } = solve_v1
    else {
        return Err(Ns5Error::new(
            ERR_COMPAT_STORE_CORRUPT,
            "step 7 nominal synthetic calibration unexpectedly rejected",
        ));
    };
    if aff_v1.activated
        || aff_v1.grants_effect_authority
        || aff_v1.grants_flight_control_authority
        || (sync_v1.offset_us - 125_400).abs() > 200
        || (sync_v1.skew_ppm - 42).abs() > 5
    {
        return Err(Ns5Error::new(
            ERR_COMPAT_STORE_CORRUPT,
            "step 7 optimizer time-sync accuracy or non-activation lock failed",
        ));
    }
    out.push(StepBuildOutput {
        step_id: NS_5_REQUIRED_STEP_IDS[6],
        knowledge_state: KnowledgeState::Known,
        provenance: ProvenanceClass::Derived,
        calibration_generation: "cal:north:v1".to_owned(),
        publication_state: "inactive_certificate_with_affordance",
        summary: format!(
            "Deterministic Gauss-Newton solver converged in {} iters (rmse={} upx, offset={} us, skew={} ppm, fx_var={}) emitting verified INACTIVE certificate + separate activation affordance",
            sched_v1.iterations_run,
            cert_v1.residual.rmse_upx,
            sync_v1.offset_us,
            sync_v1.skew_ppm,
            cert_v1.residual.covariance.fx_variance_upx2
        ),
        artifact_json: format!(
            "{{\"step\":\"{}\",\"certificate_digest\":\"{}\",\"rmse_upx\":{},\"max_residual_upx\":{},\"fx_variance_upx2\":{},\"fy_variance_upx2\":{},\"time_offset_us\":{},\"clock_skew_ppm\":{},\"parallax_spread_ppm\":{},\"depth_spread_ppm\":{},\"iterations_run\":{},\"stop_reason\":\"{}\",\"selected_candidate\":\"{}\",\"activated\":false,\"grants_effect_authority\":false,\"grants_flight_control_authority\":false}}",
            NS_5_REQUIRED_STEP_IDS[6],
            cert_v1.certificate_digest.to_text(),
            cert_v1.residual.rmse_upx,
            cert_v1.residual.max_reprojection_error_upx,
            cert_v1.residual.covariance.fx_variance_upx2,
            cert_v1.residual.covariance.fy_variance_upx2,
            sync_v1.offset_us,
            sync_v1.skew_ppm,
            par_v1,
            dep_v1,
            sched_v1.iterations_run,
            sched_v1.stop_reason,
            json_escape(&sched_v1.selected_candidate_id),
        ),
        cost: step_cost(14_000, 1024 * 1024, 2, 260, 500, 10),
    });

    // ------------------------------------------------------------------------
    // STEP 8: FSS-097 sensor localization into digital twin, atlas archive, monitor & gate
    // ------------------------------------------------------------------------
    let loc_twin = build_localization_twin()?;
    let mut loc_budget = WorkBudget::new(2_000_000_000);
    let make_loc_frame = |exposure: u8,
                          query: bool,
                          budget: &mut WorkBudget<'_>|
     -> Result<FeatureFrame, Ns5Error> {
        let features = (1_u64..=32)
            .map(|id| {
                let px = if query {
                    loc_project_ground_truth(loc_world(id))
                } else {
                    [40.0 + id as f64 * 20.0, 100.0 + (id % 8) as f64 * 40.0]
                };
                ImageFeature {
                    id,
                    pixel: px,
                    descriptor: loc_descriptor(id),
                }
            })
            .collect();
        FeatureFrame::new(
            ImageIdentity {
                exposure: [exposure; 32],
                pixels: [exposure.wrapping_add(20); 32],
                image_domain: [3; 32],
                dimensions: [1920, 1080],
            },
            [9; 32],
            features,
            budget,
        )
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 8 feature frame: {e}")))
    };
    let ref_frame = make_loc_frame(1, false, &mut loc_budget)?;
    let atlas = LocalizationAtlas::new(
        &loc_twin,
        (1_u64..=32)
            .map(|id| AtlasLandmark {
                id,
                physical_group: id,
                feature: 0,
                world: loc_world(id),
                evidence: [7; 32],
                error: None,
            })
            .collect(),
        vec![AtlasReference {
            id: 1,
            frame: ref_frame,
        }],
        (1_u64..=32)
            .map(|id| AtlasBinding {
                landmark: id,
                reference: 1,
                image_feature: id,
            })
            .collect(),
        &mut loc_budget,
    )
    .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 8 atlas: {e}")))?;

    let prov = [0x44_u8; 32];
    let refs = [ReferenceProvenance {
        reference: 1,
        source_record: [0x55_u8; 32],
        allowed_mask: [0x66_u8; 32],
    }];
    let atlas_bytes = encode_atlas(&atlas, prov, &refs, &mut loc_budget)
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 8 encode atlas: {e}")))?;
    let atlas_pkg_sha = ContentDigest::sha256(&atlas_bytes);
    let decoded_atlas = decode_atlas(
        &atlas_bytes,
        &loc_twin,
        ArchiveExpectation {
            package: atlas_pkg_sha.bytes(),
            provenance: prov,
            descriptor: [9; 32],
        },
        &mut loc_budget,
    )
    .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 8 decode atlas: {e}")))?;

    let query_frame = make_loc_frame(2, true, &mut loc_budget)?;
    let match_opts = MatchOptions {
        maximum_distance: 0,
        ratio_percent: 80,
    };
    let scan_opts = FocalScanOptions {
        minimum_fx_px: 400.0,
        maximum_fx_px: 1600.0,
        y_over_x: 820.0 / 800.0,
        principal_point: [960.0, 540.0],
        samples: 33,
        pose: PoseSolverOptions {
            ransac_trials: 0,
            ..PoseSolverOptions::default()
        },
    };
    let loc_res = localize_focal_scan(
        decoded_atlas.atlas(),
        &loc_twin,
        &query_frame,
        [3; 32],
        match_opts,
        scan_opts,
        &mut loc_budget,
    )
    .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 8 focal scan: {e}")))?;
    let FocalLocalizationOutcome::Scan(focal) = &loc_res.outcome else {
        return Err(Ns5Error::new(
            ERR_COMPAT_STORE_CORRUPT,
            "step 8 expected focal scan outcome",
        ));
    };
    let holdout: Vec<Correspondence> = (101_u64..=112)
        .map(|id| Correspondence {
            landmark: id,
            physical_group: id,
            world: loc_world(id),
            pixel: loc_project_ground_truth(loc_world(id)),
        })
        .collect();
    let val_res = focal
        .validate_all_candidates(loc_twin.basis(), &holdout, 0.01, &mut loc_budget)
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 8 validate holdout: {e}")))?;
    let reg_cand =
        select_unique_focal_registration(&loc_twin, decoded_atlas.atlas(), &loc_res, &val_res)
            .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 8 unique reg: {e}")))?;
    let cal_id = [0x88_u8; 32];
    let frozen = reg_cand
        .frozen_calibration(cal_id)
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 8 freeze cal: {e}")))?;
    let tracking = reg_cand
        .bind_tracking_camera(
            &loc_twin,
            TrackingCameraBinding {
                camera: 7,
                calibration: 9,
                image_domain: 11,
                image_domain_digest: [3; 32],
                clock: 13,
                validity: [100, 200],
                error: Some(ProjectionError {
                    centre: [0.05; 3],
                    rotation_entry: 0.0005,
                    focal: [0.05; 2],
                    principal: [0.05; 2],
                }),
            },
        )
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 8 bind tracking: {e}")))?;
    let mon_rep = monitor_calibration(
        &loc_twin,
        decoded_atlas.atlas(),
        &query_frame,
        frozen,
        match_opts,
        CalibrationMonitorPolicy::default(),
        &mut loc_budget,
    )
    .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 8 monitor: {e}")))?;
    let admitted = admit_tracking_camera(
        tracking,
        &mon_rep,
        CalibrationGateBasis {
            twin_digest: loc_twin.digest(),
            atlas_digest: decoded_atlas.atlas().digest(),
            calibration_digest: cal_id,
            camera: 7,
            calibration: 9,
            image_domain: 11,
            image_domain_digest: [3; 32],
            clock: 13,
            checked_capture: [120, 160],
        },
    )
    .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 8 gate admit: {e}")))?;
    let proj_ok = admitted
        .project_contact(
            &loc_twin,
            ContactObservation {
                evidence: [5; 32],
                track: 1,
                camera: 7,
                exposure: 2,
                image_domain: 11,
                clock: 13,
                capture: [130, 130],
                pixel_min: [960.0, 540.0],
                pixel_max: [960.0, 540.0],
                visible_contact: false,
            },
            ProjectionOptions::default(),
            &mut loc_budget,
        )
        .is_ok();
    let proj_oob_refused = matches!(
        admitted.project_contact(
            &loc_twin,
            ContactObservation {
                evidence: [5; 32],
                track: 1,
                camera: 7,
                exposure: 2,
                image_domain: 11,
                clock: 13,
                capture: [190, 190], // outside checked_capture [120, 160]
                pixel_min: [960.0, 540.0],
                pixel_max: [960.0, 540.0],
                visible_contact: false,
            },
            ProjectionOptions::default(),
            &mut loc_budget,
        ),
        Err(CalibrationGateError::BasisMismatch)
    );
    if !proj_ok
        || !proj_oob_refused
        || mon_rep.disposition != CalibrationDisposition::ValidUnderPolicy
    {
        return Err(Ns5Error::new(
            ERR_COMPAT_STORE_CORRUPT,
            "step 8 FSS-097 localization/gate contract failed",
        ));
    }
    out.push(StepBuildOutput {
        step_id: NS_5_REQUIRED_STEP_IDS[7],
        knowledge_state: KnowledgeState::Known,
        provenance: ProvenanceClass::Derived,
        calibration_generation: "cal:north:v1".to_owned(),
        publication_state: "localized_and_monitored",
        summary: format!(
            "FSS-097 twin localization roundtripped atlas archive, solved unique focal registration (fx={:.1}), validated 12 holdout points, admitted monitored camera, and enforced checked_capture BasisMismatch gate",
            reg_cand.intrinsics.focal_lengths()[0]
        ),
        artifact_json: format!(
            "{{\"step\":\"{}\",\"atlas_pkg_sha256\":\"{}\",\"solved_fx_milli\":{},\"monitor_inliers\":{},\"in_window_projection_ok\":true,\"out_of_window_basis_mismatch\":true}}",
            NS_5_REQUIRED_STEP_IDS[7],
            atlas_pkg_sha.to_text(),
            (reg_cand.intrinsics.focal_lengths()[0] * 1000.0).round() as u64,
            mon_rep.inliers,
        ),
        cost: step_cost(22_000, 2 * 1024 * 1024, 2, 240, 400, 10),
    });

    // ------------------------------------------------------------------------
    // STEP 9: Inadequate data rejection (bad residuals) + costed next-view guidance
    // ------------------------------------------------------------------------
    let bad_samples = generate_synthetic_calibration_samples(
        &truth_v1,
        24,
        20_000,
        14_000_000, // 14 px corrupted markers!
        0,
        false,
        cfg.seed.wrapping_add(9),
    )?;
    let bad_solve = solve_drone_assisted_calibration(&CalibrationSolveRequest {
        certificate_id: "cert:north-entry:ns5:bad-res",
        device_id: "cam:north-entry",
        device_generation: "dev:cam-hw:v1",
        firmware_generation: "fw:cam-isp:v1",
        calibration_generation: "cal:north:bad-res",
        validity_window_ns: (0, 100_000_000_000),
        samples: &bad_samples,
        occluded_sample_count: 0,
        time_sync_observations: &sync_obs_v1,
        candidates: &[],
        config: CalibrationOptimizerConfig::default(),
    })?;
    let CalibrationSolveOutcome::RejectedWithGuidance {
        kind: CalibrationRejectionKind::HighReprojectionResidual,
        observed_rmse_upx,
        observed_max_residual_upx,
        next_view_guidance: bad_guid,
        ..
    } = bad_solve
    else {
        return Err(Ns5Error::new(
            ERR_COMPAT_STORE_CORRUPT,
            "step 9 bad residuals did not reject with HighReprojectionResidual",
        ));
    };
    if bad_guid.grants_flight_control_authority || bad_guid.estimated_cost.work_units == 0 {
        return Err(Ns5Error::new(
            ERR_COMPAT_STORE_CORRUPT,
            "step 9 next-view guidance cost or safety lock invalid",
        ));
    }
    out.push(StepBuildOutput {
        step_id: NS_5_REQUIRED_STEP_IDS[8],
        knowledge_state: KnowledgeState::Conflicted,
        provenance: ProvenanceClass::Derived,
        calibration_generation: "cal:north:bad-res".to_owned(),
        publication_state: "rejected_with_guidance",
        summary: format!(
            "High-residual marker set (rmse={} upx, max={} upx) rejected fail-closed with zero published cert and costed next-view guidance '{}'",
            observed_rmse_upx, observed_max_residual_upx, bad_guid.action_id
        ),
        artifact_json: format!(
            "{{\"step\":\"{}\",\"rejection_kind\":\"{}\",\"observed_rmse_upx\":{},\"observed_max_residual_upx\":{},\"guidance_action\":\"{}\",\"guidance_cost\":{},\"grants_flight_control_authority\":false}}",
            NS_5_REQUIRED_STEP_IDS[8],
            CalibrationRejectionKind::HighReprojectionResidual.as_str(),
            observed_rmse_upx,
            observed_max_residual_upx,
            json_escape(&bad_guid.action_id),
            bad_guid.estimated_cost.to_json(),
        ),
        cost: step_cost(8_000, 512 * 1024, 1, 220, 300, 6),
    });

    // ------------------------------------------------------------------------
    // STEP 10: Degeneracy matrix — insufficient parallax, occlusion, ambiguity, rolling shutter
    // ------------------------------------------------------------------------
    let planar_samples = generate_synthetic_calibration_samples(
        &truth_v1,
        24,
        30_000,
        50_000,
        0,
        true, // degenerate narrow coplanar depth!
        cfg.seed.wrapping_add(10),
    )?;
    let parallax_rej = matches!(
        solve_drone_assisted_calibration(&CalibrationSolveRequest {
            certificate_id: "cert:deg:parallax",
            device_id: "cam:north-entry",
            device_generation: "dev:cam-hw:v1",
            firmware_generation: "fw:cam-isp:v1",
            calibration_generation: "cal:deg:parallax",
            validity_window_ns: (0, 100_000_000_000),
            samples: &planar_samples,
            occluded_sample_count: 0,
            time_sync_observations: &sync_obs_v1,
            candidates: &[],
            config: CalibrationOptimizerConfig::default(),
        })?,
        CalibrationSolveOutcome::RejectedWithGuidance {
            kind: CalibrationRejectionKind::InsufficientParallax,
            ..
        }
    );
    let occlusion_rej = matches!(
        solve_drone_assisted_calibration(&CalibrationSolveRequest {
            certificate_id: "cert:deg:occlusion",
            device_id: "cam:north-entry",
            device_generation: "dev:cam-hw:v1",
            firmware_generation: "fw:cam-isp:v1",
            calibration_generation: "cal:deg:occlusion",
            validity_window_ns: (0, 100_000_000_000),
            samples: &samples_v1[..8], // heavily occluded (< 16)
            occluded_sample_count: 16,
            time_sync_observations: &sync_obs_v1,
            candidates: &[],
            config: CalibrationOptimizerConfig::default(),
        })?,
        CalibrationSolveOutcome::RejectedWithGuidance {
            kind: CalibrationRejectionKind::OcclusionInsufficientViews,
            ..
        }
    );
    let ambig_cands = vec![
        CandidateHypothesisSpec {
            candidate_id: "cand:ambig-a".to_owned(),
            initial_fx_upx: 1_450_000_000,
            initial_fy_upx: 1_450_000_000,
            initial_k1_u: -120_000,
            synthetic_ambiguity_bias_upx: 0,
        },
        CandidateHypothesisSpec {
            candidate_id: "cand:ambig-b".to_owned(),
            initial_fx_upx: 1_450_000_000,
            initial_fy_upx: 1_450_000_000,
            initial_k1_u: -120_000,
            synthetic_ambiguity_bias_upx: 10_000, // within 150_000 upx ambiguity margin
        },
    ];
    let ambig_rej = matches!(
        solve_drone_assisted_calibration(&CalibrationSolveRequest {
            certificate_id: "cert:deg:ambig",
            device_id: "cam:north-entry",
            device_generation: "dev:cam-hw:v1",
            firmware_generation: "fw:cam-isp:v1",
            calibration_generation: "cal:deg:ambig",
            validity_window_ns: (0, 100_000_000_000),
            samples: &samples_v1,
            occluded_sample_count: 0,
            time_sync_observations: &sync_obs_v1,
            candidates: &ambig_cands,
            config: CalibrationOptimizerConfig::default(),
        })?,
        CalibrationSolveOutcome::RejectedWithGuidance {
            kind: CalibrationRejectionKind::AmbiguousCorrespondences,
            ..
        }
    );
    let rs_samples = generate_synthetic_calibration_samples(
        &truth_v1,
        24,
        40_000,
        50_000,
        2_500_000, // 5.0 px top-vs-bottom rolling-shutter shear!
        false,
        cfg.seed.wrapping_add(11),
    )?;
    let rs_rej = matches!(
        solve_drone_assisted_calibration(&CalibrationSolveRequest {
            certificate_id: "cert:deg:rs",
            device_id: "cam:north-entry",
            device_generation: "dev:cam-hw:v1",
            firmware_generation: "fw:cam-isp:v1",
            calibration_generation: "cal:deg:rs",
            validity_window_ns: (0, 100_000_000_000),
            samples: &rs_samples,
            occluded_sample_count: 0,
            time_sync_observations: &sync_obs_v1,
            candidates: &[],
            config: CalibrationOptimizerConfig::default(),
        })?,
        CalibrationSolveOutcome::RejectedWithGuidance {
            kind: CalibrationRejectionKind::RollingShutterOrCropMismatch,
            ..
        }
    );
    if !parallax_rej || !occlusion_rej || !ambig_rej || !rs_rej {
        return Err(Ns5Error::new(
            ERR_COMPAT_STORE_CORRUPT,
            "step 10 one or more degeneracy rejections failed",
        ));
    }
    out.push(StepBuildOutput {
        step_id: NS_5_REQUIRED_STEP_IDS[9],
        knowledge_state: KnowledgeState::NotObservable,
        provenance: ProvenanceClass::Derived,
        calibration_generation: "cal:deg:rejected".to_owned(),
        publication_state: "rejected_with_guidance",
        summary: "All four geometric/sensor degeneracies (insufficient parallax, heavy occlusion, ambiguous correspondences, rolling-shutter shear) rejected fail-closed with typed next-view guidance".to_owned(),
        artifact_json: format!(
            "{{\"step\":\"{}\",\"insufficient_parallax_rejected\":true,\"occlusion_rejected\":true,\"ambiguous_correspondences_rejected\":true,\"rolling_shutter_shear_rejected\":true,\"grants_flight_control_authority\":false}}",
            NS_5_REQUIRED_STEP_IDS[9],
        ),
        cost: step_cost(12_000, 512 * 1024, 1, 240, 400, 8),
    });

    // ------------------------------------------------------------------------
    // STEP 11: Staged inactive certificate & unauthorized activation refusal (FSS-091)
    // ------------------------------------------------------------------------
    let full_crop = Some(SensorCropRect {
        x: 0,
        y: 0,
        width: 1920,
        height: 1080,
    });
    let mut mgr = CalibrationRollbackManager::new(CalibrationRollbackPolicy::default())
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 11 init mgr: {e}")))?;
    let spec_v1 = make_rollback_spec(1, &cert_v1, full_crop, "cal:ext-north-east:v1")?;
    let staged_d1 = mgr
        .stage_generation(spec_v1.clone(), TimestampNs(10_000))
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 11 stage v1: {e}")))?;

    let wrong_cap_auth = make_effect_auth(principal, "calibration:read_only", 1)?;
    let unauth_refused = mgr
        .prepare_activation(
            OperationId::parse("op:ns5-unauth-act")
                .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("op id: {e}")))?,
            spec_v1.calibration_generation.clone(),
            cfg.contract_basis_digest,
            wrong_cap_auth,
            ResourcePressure::Nominal,
            false,
            TimestampNs(10_100),
        )
        .is_err();
    if !unauth_refused
        || mgr.reader_snapshot().is_some()
        || !mgr.is_privacy_mask_reprojection_blocked()
    {
        return Err(Ns5Error::new(
            ERR_COMPAT_STORE_CORRUPT,
            "step 11 inactive staging or unauthorized activation refusal failed",
        ));
    }
    out.push(StepBuildOutput {
        step_id: NS_5_REQUIRED_STEP_IDS[10],
        knowledge_state: KnowledgeState::Known,
        provenance: ProvenanceClass::Derived,
        calibration_generation: "cal:north:v1".to_owned(),
        publication_state: "inactive_staged",
        summary: "FSS-091 staged cal:north:v1 strictly inactive (reader_snapshot=None, privacy_mask_reprojection_blocked=true) and refused unauthorized activation lacking calibration:activate capability".to_owned(),
        artifact_json: format!(
            "{{\"step\":\"{}\",\"staged_digest\":\"{}\",\"reader_snapshot_present\":false,\"privacy_mask_reprojection_blocked\":true,\"unauthorized_activation_refused\":true}}",
            NS_5_REQUIRED_STEP_IDS[10],
            staged_d1.to_text(),
        ),
        cost: step_cost(4_000, 256 * 1024, 1, 180, 300, 5),
    });

    // ------------------------------------------------------------------------
    // STEP 12: Separate authorized root-last activation v1 -> v2 + retention floor (FSS-091)
    // ------------------------------------------------------------------------
    let act_auth_1 = make_effect_auth(principal, CAP_CALIBRATION_ACTIVATE, 1)?;
    let plan_v1 = mgr
        .prepare_activation(
            OperationId::parse("op:ns5-act-v1")
                .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("op id: {e}")))?,
            spec_v1.calibration_generation.clone(),
            cfg.contract_basis_digest,
            act_auth_1,
            ResourcePressure::Nominal,
            false,
            TimestampNs(10_200),
        )
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 12 prepare v1: {e}")))?;
    let commit_v1 = mgr
        .commit_transition(plan_v1.plan_digest, 0, false, TimestampNs(10_300))
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 12 commit v1: {e}")))?;

    // Solve and stage v2, then activate v2 so v1 becomes RetainedRollback.
    let truth_v2 = nominal_truth_intrinsics(1_452_000_000);
    let samples_v2 = generate_synthetic_calibration_samples(
        &truth_v2,
        24,
        15_000,
        110_000,
        0,
        false,
        cfg.seed.wrapping_add(2),
    )?;
    let CalibrationSolveOutcome::VerifiedInactiveCertificate {
        certificate: cert_v2,
        ..
    } = solve_drone_assisted_calibration(&CalibrationSolveRequest {
        certificate_id: "cert:north-entry:ns5:v2",
        device_id: "cam:north-entry",
        device_generation: "dev:cam-hw:v1",
        firmware_generation: "fw:cam-isp:v1",
        calibration_generation: "cal:north:v2",
        validity_window_ns: (0, 100_000_000_000),
        samples: &samples_v2,
        occluded_sample_count: 0,
        time_sync_observations: &sync_obs_v1,
        candidates: &[],
        config: CalibrationOptimizerConfig::default(),
    })?
    else {
        return Err(Ns5Error::new(
            ERR_COMPAT_STORE_CORRUPT,
            "step 12 v2 solve failed",
        ));
    };
    let spec_v2 = make_rollback_spec(2, &cert_v2, full_crop, "cal:ext-north-east:v2")?;
    mgr.stage_generation(spec_v2.clone(), TimestampNs(10_400))
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 12 stage v2: {e}")))?;
    let act_auth_2 = make_effect_auth(principal, CAP_CALIBRATION_ACTIVATE, 2)?;
    let plan_v2 = mgr
        .prepare_activation(
            OperationId::parse("op:ns5-act-v2")
                .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("op id: {e}")))?,
            spec_v2.calibration_generation.clone(),
            cfg.contract_basis_digest,
            act_auth_2,
            ResourcePressure::Elevated,
            false,
            TimestampNs(10_500),
        )
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 12 prepare v2: {e}")))?;
    let commit_v2 = mgr
        .commit_transition(plan_v2.plan_digest, 1, false, TimestampNs(10_600))
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 12 commit v2: {e}")))?;
    let retire_auth = make_effect_auth(principal, CAP_CALIBRATION_RETIRE, 2)?;
    let retire_blocked = matches!(
        mgr.retire_generation(
            &spec_v1.calibration_generation,
            retire_auth,
            TimestampNs(10_700)
        ),
        Err(CalibrationRollbackError::RetirementBlocked { .. })
    );
    if commit_v1.snapshot.activation_epoch != 1
        || commit_v2.snapshot.activation_epoch != 2
        || mgr.is_privacy_mask_reprojection_blocked()
        || !retire_blocked
        || mgr.record(&spec_v1.calibration_generation).map(|r| r.stage)
            != Some(CalibrationGenStage::RetainedRollback)
    {
        return Err(Ns5Error::new(
            ERR_COMPAT_STORE_CORRUPT,
            "step 12 authorized activation or rollback retention floor failed",
        ));
    }
    out.push(StepBuildOutput {
        step_id: NS_5_REQUIRED_STEP_IDS[11],
        knowledge_state: KnowledgeState::Known,
        provenance: ProvenanceClass::Derived,
        calibration_generation: "cal:north:v2".to_owned(),
        publication_state: "active",
        summary: "Separate authorized EffectAuthority commits advanced cal:north:v1 (epoch 1) -> cal:north:v2 (epoch 2), unblocked privacy-mask reprojection, retained v1 for rollback, and enforced retention floor".to_owned(),
        artifact_json: format!(
            "{{\"step\":\"{}\",\"epoch_v1\":1,\"epoch_v2\":2,\"active_generation\":\"cal:north:v2\",\"retained_rollback\":\"cal:north:v1\",\"retirement_floor_enforced\":true,\"state_digest\":\"{}\"}}",
            NS_5_REQUIRED_STEP_IDS[11],
            mgr.state_digest().to_text(),
        ),
        cost: step_cost(10_000, 512 * 1024, 2, 220, 400, 7),
    });

    // ------------------------------------------------------------------------
    // STEP 13: FSS-098 coverage map, blind spots, privacy masks & overclaim rejection
    // ------------------------------------------------------------------------
    let cov_twin = build_metric_twin_with_wall()?;
    let cov_basis = cov_twin.basis();
    let mut cov_budget = WorkBudget::new(50_000_000);
    let cov_intr = PinholeIntrinsics::new(1920, 1080, 900.0, 900.0, 960.0, 540.0)
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 13 pinhole: {e}")))?;

    let mk_sensor = |id: &str,
                     domain: &str,
                     eye: [f64; 3],
                     target: [f64; 3],
                     disp: CalibrationDisposition,
                     state: SensorOperationalState,
                     masks: Vec<ImagePrivacyRect>|
     -> Result<CoverageSensorSpec, Ns5Error> {
        Ok(CoverageSensorSpec {
            sensor_id: id.to_owned(),
            shared_failure_domain: domain.to_owned(),
            calibration_generation: 2,
            calibration_digest: ContentDigest::sha256(id.as_bytes()),
            calibration_disposition: disp,
            operational_state: state,
            geometry_basis: cov_basis,
            intrinsics: cov_intr,
            pose: look_at_pose(eye, target)?,
            privacy_mask_generation: if masks.is_empty() { 0 } else { 3 },
            privacy_rects: masks,
        })
    };
    let cov_sensors = vec![
        mk_sensor(
            "sensor:cam_east",
            "power_rail_a",
            [8.0, 0.0, 2.5],
            [2.0, 0.0, 0.0],
            CalibrationDisposition::ValidUnderPolicy,
            SensorOperationalState::Online,
            vec![],
        )?,
        mk_sensor(
            "sensor:cam_north_east",
            "power_rail_b",
            [5.0, -7.0, 5.0],
            [3.5, 0.0, 0.0],
            CalibrationDisposition::ValidUnderPolicy,
            SensorOperationalState::Online,
            vec![],
        )?,
        mk_sensor(
            "sensor:cam_masked_neighbor",
            "power_rail_e",
            [8.0, 0.0, 2.5],
            [2.0, 0.0, 0.0],
            CalibrationDisposition::ValidUnderPolicy,
            SensorOperationalState::Online,
            vec![ImagePrivacyRect {
                min_x: 0,
                max_x: 1920,
                min_y: 0,
                max_y: 1080,
            }],
        )?,
        mk_sensor(
            "sensor:cam_tampered",
            "power_rail_c",
            [4.0, 8.0, 5.0],
            [3.5, 0.0, 0.0],
            CalibrationDisposition::ValidUnderPolicy,
            SensorOperationalState::Tampered,
            vec![],
        )?,
        mk_sensor(
            "sensor:cam_invalidated",
            "power_rail_d",
            [4.0, -6.0, 4.0],
            [3.5, 0.0, 0.0],
            CalibrationDisposition::Invalidate,
            SensorOperationalState::Online,
            vec![],
        )?,
    ];
    let cov_zones = vec![
        CoverageZoneSpec {
            zone_id: "zone:front_yard".to_owned(),
            min_x: 2.5,
            max_x: 4.5,
            min_y: -1.0,
            max_y: 1.0,
            elevation_z: 0.0,
            required_visible_ppm: 1_000_000,
        },
        CoverageZoneSpec {
            zone_id: "zone:behind_wall".to_owned(),
            min_x: -2.0,
            max_x: -0.5,
            min_y: -1.0,
            max_y: 1.0,
            elevation_z: 0.5,
            required_visible_ppm: 500_000,
        },
        CoverageZoneSpec {
            zone_id: "zone:far_blind_corner".to_owned(),
            min_x: -60.0,
            max_x: -50.0,
            min_y: -60.0,
            max_y: -50.0,
            elevation_z: 0.0,
            required_visible_ppm: 500_000,
        },
    ];
    let cov_policy = CoverageMapPolicy {
        policy_generation: 11,
        grid_side: 4,
        min_pixels_per_metre_milli: Some(50_000),
        max_validation_overclaim_ppm: 0,
        min_validation_probes: 4,
    };
    let cov_receipt = build_coverage_map(
        &cov_twin,
        &cov_sensors,
        &cov_zones,
        cov_policy,
        principal,
        TimestampNs(11_000),
        &mut cov_budget,
    )
    .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 13 coverage map: {e}")))?;

    let front_z = cov_receipt
        .zones
        .iter()
        .find(|z| z.zone_id == "zone:front_yard")
        .ok_or_else(|| Ns5Error::new(ERR_COMPAT_STORE_CORRUPT, "missing front_yard zone"))?;
    let behind_z = cov_receipt
        .zones
        .iter()
        .find(|z| z.zone_id == "zone:behind_wall")
        .ok_or_else(|| Ns5Error::new(ERR_COMPAT_STORE_CORRUPT, "missing behind_wall zone"))?;
    let blind_z = cov_receipt
        .zones
        .iter()
        .find(|z| z.zone_id == "zone:far_blind_corner")
        .ok_or_else(|| Ns5Error::new(ERR_COMPAT_STORE_CORRUPT, "missing blind_corner zone"))?;
    let mask_honored = front_z.cells.iter().all(|c| {
        c.sensor_verdicts.get("sensor:cam_masked_neighbor")
            == Some(&SampleSensorVisibility::PrivacyMasked)
    });
    let probes_ok = vec![
        CoverageValidationProbe {
            probe_id: "p1".to_owned(),
            zone_id: "zone:front_yard".to_owned(),
            sensor_id: "sensor:cam_east".to_owned(),
            point: [3.5, 0.0, 0.0],
            actually_visible: true,
        },
        CoverageValidationProbe {
            probe_id: "p2".to_owned(),
            zone_id: "zone:behind_wall".to_owned(),
            sensor_id: "sensor:cam_east".to_owned(),
            point: [-1.0, 0.0, 0.5],
            actually_visible: false,
        },
        CoverageValidationProbe {
            probe_id: "p3".to_owned(),
            zone_id: "zone:far_blind_corner".to_owned(),
            sensor_id: "sensor:cam_north_east".to_owned(),
            point: [-55.0, -55.0, 0.0],
            actually_visible: false,
        },
        CoverageValidationProbe {
            probe_id: "p4".to_owned(),
            zone_id: "zone:front_yard".to_owned(),
            sensor_id: "sensor:cam_invalidated".to_owned(),
            point: [3.5, 0.0, 0.0],
            actually_visible: false,
        },
    ];
    let val_honest = validate_coverage_map(
        &cov_twin,
        &cov_sensors,
        &cov_receipt,
        cov_policy,
        &probes_ok,
        &mut cov_budget,
    )
    .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 13 validate ok: {e}")))?;
    let mut probes_overclaim = probes_ok;
    probes_overclaim[0].actually_visible = false;
    let val_overclaim = validate_coverage_map(
        &cov_twin,
        &cov_sensors,
        &cov_receipt,
        cov_policy,
        &probes_overclaim,
        &mut cov_budget,
    )
    .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 13 validate overclaim: {e}")))?;

    if cov_receipt.scale_status != MetricScaleStatus::MeasuredAnchorMetric
        || cov_receipt.certifies_physical_absence
        || cov_receipt.grants_effect_authority
        || front_z.independent_corroborated_cells != 16
        || behind_z.mesh_occluded_cells == 0
        || blind_z.uncovered_cells != 16
        || !blind_z
            .cells
            .iter()
            .all(|c| c.coverage_class == CellCoverageClass::Uncovered)
        || !mask_honored
        || val_honest.verdict != CoverageValidationVerdict::Validated
        || val_overclaim.verdict != CoverageValidationVerdict::RejectedOverclaim
    {
        return Err(Ns5Error::new(
            ERR_COMPAT_STORE_CORRUPT,
            "step 13 FSS-098 coverage/blind-spot/privacy-mask/overclaim invariants failed",
        ));
    }
    out.push(StepBuildOutput {
        step_id: NS_5_REQUIRED_STEP_IDS[12],
        knowledge_state: KnowledgeState::Known,
        provenance: ProvenanceClass::Derived,
        calibration_generation: "cal:north:v2".to_owned(),
        publication_state: "coverage_validated_non_certifying",
        summary: "FSS-098 coverage map confirmed independent front_yard corroboration (16/16), mesh occlusion behind wall, NotObservable blind corner, full privacy-mask dominance, honest walkthrough validation, and RISK-024 overclaim rejection".to_owned(),
        artifact_json: format!(
            "{{\"step\":\"{}\",\"receipt_digest\":\"{}\",\"front_corroborated_cells\":{},\"behind_wall_occluded_cells\":{},\"blind_corner_uncovered_cells\":{},\"privacy_mask_dominant\":true,\"honest_walkthrough_validated\":true,\"overclaim_rejected\":true,\"certifies_physical_absence\":false,\"grants_effect_authority\":false}}",
            NS_5_REQUIRED_STEP_IDS[12],
            cov_receipt.receipt_digest.to_text(),
            front_z.independent_corroborated_cells,
            behind_z.mesh_occluded_cells,
            blind_z.uncovered_cells,
        ),
        cost: step_cost(18_000, 1024 * 1024, 2, 250, 500, 10),
    });

    // ------------------------------------------------------------------------
    // STEP 14: Stale calibration invalidators (moved camera, crop, firmware, expiry, residual) (FSS-091)
    // ------------------------------------------------------------------------
    let mk_probe = |spec: &CalibrationGenerationSpec, at: i128| RuntimeSensorProbe {
        device_id: spec.device_id.clone(),
        device_generation: spec.device_generation.clone(),
        firmware_generation: spec.firmware_generation.clone(),
        observed_width_px: spec.width_px,
        observed_height_px: spec.height_px,
        observed_crop: spec.expected_crop,
        observed_sample: None,
        observed_extrinsics_error_upx: Some(500_000),
        evidence_digest: ContentDigest::sha256(format!("ns5-probe:{at}").as_bytes()),
        observed_at: TimestampNs(at),
    };

    // 14a: Moved camera / extrinsics drift on live manager (v2 active -> invalidated + extrinsics cascade)
    let mut moved_probe = mk_probe(&spec_v2, 12_000);
    moved_probe.observed_extrinsics_error_upx = Some(25_000_000); // 25 px mount shift!
    let moved_verdict = mgr
        .evaluate_invalidators(&moved_probe, Some(cert_v2.as_ref()))
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 14 moved probe: {e}")))?;
    let moved_cascaded = matches!(
        moved_verdict,
        InvalidatorVerdict::Invalidated {
            privacy_mask_reprojection_blocked: true,
            ref record,
            ..
        } if !record.cascaded_extrinsics.is_empty()
    );

    // Helper verifying an isolated active manager invalidates immediately on a single perturbed probe
    let check_single_invalidator =
        |mutator: fn(&mut RuntimeSensorProbe, &IntrinsicsCertificate)| -> Result<bool, Ns5Error> {
            let mut sub_mgr = CalibrationRollbackManager::new(CalibrationRollbackPolicy::default())
                .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("sub mgr: {e}")))?;
            sub_mgr
                .stage_generation(spec_v1.clone(), TimestampNs(10))
                .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("sub stage: {e}")))?;
            let p = sub_mgr
                .prepare_activation(
                    OperationId::parse("op:ns5-sub-act")
                        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("sub op: {e}")))?,
                    spec_v1.calibration_generation.clone(),
                    cfg.contract_basis_digest,
                    make_effect_auth(principal, CAP_CALIBRATION_ACTIVATE, 1)?,
                    ResourcePressure::Nominal,
                    false,
                    TimestampNs(11),
                )
                .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("sub prep: {e}")))?;
            sub_mgr
                .commit_transition(p.plan_digest, 0, false, TimestampNs(12))
                .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("sub commit: {e}")))?;
            let mut pr = mk_probe(&spec_v1, 50);
            mutator(&mut pr, cert_v1.as_ref());
            let verdict = sub_mgr
                .evaluate_invalidators(&pr, Some(cert_v1.as_ref()))
                .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("sub eval: {e}")))?;
            Ok(matches!(
                verdict,
                InvalidatorVerdict::Invalidated {
                    privacy_mask_reprojection_blocked: true,
                    ..
                }
            ) && sub_mgr.reader_snapshot().is_none()
                && sub_mgr.is_privacy_mask_reprojection_blocked())
        };

    let crop_inv = check_single_invalidator(|p, _| {
        p.observed_crop = Some(SensorCropRect {
            x: 160,
            y: 90,
            width: 1600,
            height: 900,
        });
    })?;
    let fw_inv = check_single_invalidator(|p, _| {
        if let Ok(fw) = FirmwareGeneration::parse("fw:cam-isp:v2") {
            p.firmware_generation = fw;
        }
    })?;
    let expiry_inv = check_single_invalidator(|p, _| {
        p.observed_at = TimestampNs(200_000_000_000); // past validity_window_ns.1
    })?;
    let residual_inv = check_single_invalidator(|p, c| {
        let mut s = c.evidence[0].clone();
        s.observed_pixel_upx.0 = s.observed_pixel_upx.0.saturating_add(30_000_000); // +30 px shift
        p.observed_sample = Some(s);
    })?;

    if !moved_cascaded
        || !crop_inv
        || !fw_inv
        || !expiry_inv
        || !residual_inv
        || mgr.reader_snapshot().is_some()
        || !mgr.is_privacy_mask_reprojection_blocked()
    {
        return Err(Ns5Error::new(
            ERR_COMPAT_STORE_CORRUPT,
            "step 14 one or more stale calibration invalidators failed",
        ));
    }
    out.push(StepBuildOutput {
        step_id: NS_5_REQUIRED_STEP_IDS[13],
        knowledge_state: KnowledgeState::Stale,
        provenance: ProvenanceClass::Derived,
        calibration_generation: "cal:north:v2".to_owned(),
        publication_state: "invalidated",
        summary: "FSS-091 fail-closed invalidators fired on moved camera (cascading extrinsics withdrawal), sensor crop shift, firmware drift, time-validity expiry, and 30px residual contradiction, blocking privacy-mask reprojection".to_owned(),
        artifact_json: format!(
            "{{\"step\":\"{}\",\"moved_camera_extrinsics_cascade\":true,\"crop_change_invalidated\":true,\"firmware_drift_invalidated\":true,\"time_expiry_invalidated\":true,\"residual_contradiction_invalidated\":true,\"privacy_mask_reprojection_blocked\":true}}",
            NS_5_REQUIRED_STEP_IDS[13],
        ),
        cost: step_cost(11_000, 512 * 1024, 2, 230, 400, 8),
    });

    // ------------------------------------------------------------------------
    // STEP 15: Authorized two-phase rollback under Critical pressure + hash-chained journal replay (FSS-091)
    // ------------------------------------------------------------------------
    // Incompatible firmware probe on rollback must refuse fail-closed BEFORE valid rollback!
    let mut bad_rb_probe = mk_probe(&spec_v1, 12_900);
    bad_rb_probe.firmware_generation = FirmwareGeneration::parse("fw:cam-isp:incompatible-v9")
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("fw parse: {e}")))?;
    let incompat_rb_refused = mgr
        .prepare_rollback(
            OperationId::parse("op:ns5-rb-bad")
                .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("op id: {e}")))?,
            Some(spec_v1.calibration_generation.clone()),
            Some(&bad_rb_probe),
            cfg.contract_basis_digest,
            make_effect_auth(principal, CAP_CALIBRATION_ROLLBACK, 3)?,
            false,
            TimestampNs(12_900),
        )
        .is_err();

    let rb_probe = mk_probe(&spec_v1, 13_000);
    let pre_rb_epoch = mgr.activation_epoch();
    let rb_auth = make_effect_auth(principal, CAP_CALIBRATION_ROLLBACK, 4)?;
    let rb_plan = mgr
        .prepare_rollback(
            OperationId::parse("op:ns5-rb-v1")
                .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("op id: {e}")))?,
            None,
            Some(&rb_probe),
            cfg.contract_basis_digest,
            rb_auth,
            false,
            TimestampNs(13_100),
        )
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 15 prep rb: {e}")))?;
    let rb_commit = mgr
        .commit_transition(
            rb_plan.plan_digest,
            pre_rb_epoch,
            false,
            TimestampNs(13_200),
        )
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 15 commit rb: {e}")))?;

    // Replay hash-chained journal from scratch and verify bit-identical state_digest.
    let replayed = CalibrationRollbackManager::replay_journal(
        CalibrationRollbackPolicy::default(),
        mgr.journal(),
    )
    .map_err(|e| {
        Ns5Error::new(
            ERR_COMPAT_STORE_CORRUPT,
            format!("step 15 journal replay: {e}"),
        )
    })?;

    if rb_plan.kind != CalibrationTransitionKind::Rollback
        || rb_commit.snapshot.active.calibration_generation != spec_v1.calibration_generation
        || replayed.state_digest() != mgr.state_digest()
        || !incompat_rb_refused
    {
        return Err(Ns5Error::new(
            ERR_COMPAT_STORE_CORRUPT,
            "step 15 rollback or hash-chained journal replay invariants failed",
        ));
    }
    out.push(StepBuildOutput {
        step_id: NS_5_REQUIRED_STEP_IDS[14],
        knowledge_state: KnowledgeState::Known,
        provenance: ProvenanceClass::Derived,
        calibration_generation: "cal:north:v1".to_owned(),
        publication_state: "rolled_back",
        summary: format!(
            "FSS-091 two-phase rollback restored compatible cal:north:v1 (epoch {}), refused incompatible firmware target, and replayed {} hash-chained journal entries to bit-identical state_digest",
            rb_commit.snapshot.activation_epoch,
            mgr.journal().len()
        ),
        artifact_json: format!(
            "{{\"step\":\"{}\",\"restored_generation\":\"cal:north:v1\",\"activation_epoch\":{},\"journal_entries_replayed\":{},\"replayed_state_digest_match\":true,\"incompatible_firmware_rollback_refused\":true,\"state_digest\":\"{}\"}}",
            NS_5_REQUIRED_STEP_IDS[14],
            rb_commit.snapshot.activation_epoch,
            mgr.journal().len(),
            mgr.state_digest().to_text(),
        ),
        cost: step_cost(9_000, 512 * 1024, 2, 220, 400, 7),
    });

    // ------------------------------------------------------------------------
    // STEP 16: Cancellation cut-points, Critical resource pressure & WorkBudget exhaustion
    // ------------------------------------------------------------------------
    let dji_crit_refused = matches!(
        import_dji_recording(
            &ImportDjiRecordingParams {
                manifest: &completed_manifest,
                segment_id: "seg:front-orbit",
                device_tuple: dji_dev.clone(),
                media_content_digest: clip_digest,
                media_byte_len: 1024,
                srt_bytes: SAMPLE_DJI_SRT_GAP_AND_CORRUPT.as_bytes(),
                gps_policy: GpsDisclosurePolicy::RedactedToLocalRelative,
                now: TimestampNs(14_000),
                pressure: ResourcePressure::Critical,
                cancelled: false,
            },
            &import_auth,
        ),
        Err(DjiImportError::ResourcePressureRefused)
    );
    let dji_cancel_ok = matches!(
        import_dji_recording(
            &ImportDjiRecordingParams {
                manifest: &completed_manifest,
                segment_id: "seg:front-orbit",
                device_tuple: dji_dev,
                media_content_digest: clip_digest,
                media_byte_len: 1024,
                srt_bytes: SAMPLE_DJI_SRT_GAP_AND_CORRUPT.as_bytes(),
                gps_policy: GpsDisclosurePolicy::RedactedToLocalRelative,
                now: TimestampNs(14_100),
                pressure: ResourcePressure::Nominal,
                cancelled: true,
            },
            &import_auth,
        ),
        Err(DjiImportError::Cancelled)
    );
    let lab_crit_refused = matches!(
        verify_and_admit_lab_reconstruction(
            &completed_manifest,
            LabBackendTuple {
                engine: "colmap-sparse-sfm".to_owned(),
                version: "3.10.0".to_owned(),
                platform: "linux-x86_64".to_owned(),
                deterministic_seed: cfg.seed,
            },
            &sparse_clean,
            &scale_obs,
            &privacy_vols,
            recon_gate,
            principal,
            TimestampNs(14_200),
            ResourcePressure::Critical,
            false,
        ),
        Err(LabReconError::ResourcePressureRefused)
    );
    let lab_cancel_receipt = verify_and_admit_lab_reconstruction(
        &completed_manifest,
        LabBackendTuple {
            engine: "colmap-sparse-sfm".to_owned(),
            version: "3.10.0".to_owned(),
            platform: "linux-x86_64".to_owned(),
            deterministic_seed: cfg.seed,
        },
        &sparse_clean,
        &scale_obs,
        &privacy_vols,
        recon_gate,
        principal,
        TimestampNs(14_300),
        ResourcePressure::Nominal,
        true,
    )
    .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 16 lab cancel: {e}")))?;
    let mut tiny_budget = WorkBudget::new(1);
    let budget_exhausted = build_coverage_map(
        &cov_twin,
        &cov_sensors,
        &cov_zones,
        cov_policy,
        principal,
        TimestampNs(14_400),
        &mut tiny_budget,
    )
    .is_err();
    if !dji_crit_refused
        || !dji_cancel_ok
        || !lab_crit_refused
        || lab_cancel_receipt.outcome != LabReconstructionOutcome::Cancelled
        || !budget_exhausted
    {
        return Err(Ns5Error::new(
            ERR_COMPAT_STORE_CORRUPT,
            "step 16 cancellation, pressure, or budget exhaustion probes failed",
        ));
    }
    out.push(StepBuildOutput {
        step_id: NS_5_REQUIRED_STEP_IDS[15],
        knowledge_state: KnowledgeState::Known,
        provenance: ProvenanceClass::Derived,
        calibration_generation: "cal:north:v1".to_owned(),
        publication_state: "cancelled_and_pressure_bounded",
        summary: "Critical resource pressure refused DJI import and lab SfM, cooperative cancellation terminated cleanly with zero partial landmarks, and tight WorkBudget halted coverage ray-casting cleanly".to_owned(),
        artifact_json: format!(
            "{{\"step\":\"{}\",\"dji_critical_pressure_refused\":true,\"dji_cancelled_clean\":true,\"lab_critical_pressure_refused\":true,\"lab_cancelled_clean\":true,\"coverage_work_budget_exhaustion_halted\":true}}",
            NS_5_REQUIRED_STEP_IDS[15],
        ),
        cost: step_cost(5_000, 256 * 1024, 1, 200, 300, 5),
    });

    // ------------------------------------------------------------------------
    // STEP 17: Idempotency replay, generation digest conflict & stale ContractBasis refusal
    // ------------------------------------------------------------------------
    let replay_d1 = mgr
        .stage_generation(spec_v1.clone(), TimestampNs(15_000))
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 17 idempotent stage: {e}")))?;
    let mut conflicting_v1 = spec_v1.clone();
    conflicting_v1.intrinsics_digest = ContentDigest::sha256(b"tampered-ns5-intrinsics");
    let conflict_refused = matches!(
        mgr.stage_generation(conflicting_v1, TimestampNs(15_100)),
        Err(CalibrationRollbackError::GenerationConflict { .. })
    );
    // Stage fresh cal:north:v3, confirm invalidated cal:north:v2 cannot reactivate, and test stale expected_epoch fence on commit.
    let invalidated_reactivate_refused = mgr
        .prepare_activation(
            OperationId::parse("op:ns5-reactivate-inv")
                .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("op id: {e}")))?,
            spec_v2.calibration_generation.clone(),
            cfg.contract_basis_digest,
            make_effect_auth(principal, CAP_CALIBRATION_ACTIVATE, 5)?,
            ResourcePressure::Nominal,
            false,
            TimestampNs(15_150),
        )
        .is_err();
    let mut spec_v3 = spec_v1.clone();
    spec_v3.sequence_order = 3;
    spec_v3.calibration_generation = CalibrationGeneration::parse("cal:north:v3")
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("cal v3: {e}")))?;
    spec_v3.intrinsics_digest = ContentDigest::sha256(b"ns5-cal-v3-intrinsics");
    mgr.stage_generation(spec_v3.clone(), TimestampNs(15_180))
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 17 stage v3: {e}")))?;
    let plan_stale_test = mgr
        .prepare_activation(
            OperationId::parse("op:ns5-fence-check")
                .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("op id: {e}")))?,
            spec_v3.calibration_generation.clone(),
            cfg.contract_basis_digest,
            make_effect_auth(principal, CAP_CALIBRATION_ACTIVATE, 6)?,
            ResourcePressure::Nominal,
            false,
            TimestampNs(15_200),
        )
        .map_err(|e| Ns5Error::new(ERR_COMPAT_INPUT, format!("step 17 prep fence: {e}")))?;
    let stale_epoch_refused = mgr
        .commit_transition(plan_stale_test.plan_digest, 999, false, TimestampNs(15_300))
        .is_err();
    if replay_d1 != staged_d1
        || !conflict_refused
        || !invalidated_reactivate_refused
        || !stale_epoch_refused
    {
        return Err(Ns5Error::new(
            ERR_COMPAT_STORE_CORRUPT,
            "step 17 idempotency/conflict/stale-epoch invariants failed",
        ));
    }
    out.push(StepBuildOutput {
        step_id: NS_5_REQUIRED_STEP_IDS[16],
        knowledge_state: KnowledgeState::Known,
        provenance: ProvenanceClass::Derived,
        calibration_generation: "cal:north:v1".to_owned(),
        publication_state: "idempotent_and_fenced",
        summary: "Identical generation staging replayed exact digest, mutated generation digest raised GenerationConflict, and stale activation epoch fence refused commit fail-closed".to_owned(),
        artifact_json: format!(
            "{{\"step\":\"{}\",\"idempotent_replay_exact\":true,\"generation_conflict_refused\":true,\"stale_epoch_fence_refused\":true,\"contract_basis_digest\":\"{}\"}}",
            NS_5_REQUIRED_STEP_IDS[16],
            cfg.contract_basis_digest.to_text(),
        ),
        cost: step_cost(4_000, 256 * 1024, 1, 190, 250, 5),
    });

    // ------------------------------------------------------------------------
    // STEP 18: Privacy projection (Owner vs redacted Operator) & sensitive material scrub guard
    // ------------------------------------------------------------------------
    let owner_view_principal = cfg.authority.principal_id.clone();
    let operator_view_principal = format!(
        "operator:redacted:{}",
        &ContentDigest::sha256(owner_view_principal.as_bytes()).to_text()[..12]
    );
    let bearer_blocked = reject_sensitive_material("probe", "Bearer eyJhbGciOiJIUzI1NiJ9").is_err();
    let uri_cred_blocked =
        reject_sensitive_material("probe", "rtsp://admin:pass1234@192.168.1.50/stream1").is_err();
    let pem_blocked =
        reject_sensitive_material("probe", "-----BEGIN PRIVATE KEY-----\nabc").is_err();
    if !bearer_blocked || !uri_cred_blocked || !pem_blocked {
        return Err(Ns5Error::new(
            ERR_COMPAT_SENSITIVE,
            "step 18 sensitive-material firewall failed",
        ));
    }
    out.push(StepBuildOutput {
        step_id: NS_5_REQUIRED_STEP_IDS[17],
        knowledge_state: KnowledgeState::Redacted,
        provenance: ProvenanceClass::Derived,
        calibration_generation: "cal:north:v1".to_owned(),
        publication_state: "privacy_projected",
        summary: "Operator view projects principal to opaque hash and keeps WGS-84 GPS redacted while preserving exact epistemic/residual/coverage facts; sensitive material guard blocked bearer, credentialed URI, and PEM key".to_owned(),
        artifact_json: format!(
            "{{\"step\":\"{}\",\"operator_projected_principal\":\"{}\",\"gps_redacted_by_default\":true,\"bearer_blocked\":true,\"credentialed_uri_blocked\":true,\"pem_blocked\":true}}",
            NS_5_REQUIRED_STEP_IDS[17],
            json_escape(&operator_view_principal),
        ),
        cost: step_cost(2_500, 128 * 1024, 1, 170, 200, 4),
    });

    // ------------------------------------------------------------------------
    // STEP 19: Public-claim impact & constitutional non-autonomous-flight guard
    // ------------------------------------------------------------------------
    let claim_guard_ok = !route_receipt.live_sdk_supported
        && !route_receipt.grants_flight_control_authority
        && !sealed_manifest.grants_flight_control_authority
        && !import_receipt.grants_flight_control_authority
        && !lab_receipt.grants_world_publication_authority
        && !cov_receipt.certifies_physical_absence
        && !cov_receipt.grants_effect_authority
        && !aff_v1.activated
        && !aff_v1.grants_effect_authority;
    if !claim_guard_ok {
        return Err(Ns5Error::new(
            ERR_COMPAT_STORE_CORRUPT,
            "step 19 constitutional non-autonomous/non-effect/non-absence guard failed",
        ));
    }
    out.push(StepBuildOutput {
        step_id: NS_5_REQUIRED_STEP_IDS[18],
        knowledge_state: KnowledgeState::Known,
        provenance: ProvenanceClass::Derived,
        calibration_generation: "cal:north:v1".to_owned(),
        publication_state: "constitutional_locks_verified",
        summary: "All upstream receipts (FSS-093/094/095/096/098/089/091) lock autonomous_flight_available=false, live_sdk_supported=false, grants_flight_control_authority=false, grants_effect_authority=false, and certifies_physical_absence=false".to_owned(),
        artifact_json: format!(
            "{{\"step\":\"{}\",\"run_id\":\"{}\",\"autonomous_flight_available\":false,\"live_sdk_supported\":false,\"grants_flight_control_authority\":false,\"grants_effect_authority\":false,\"certifies_physical_absence\":false,\"prohibited_claims\":[\"autonomous_drone_flight\",\"dji_live_sdk_native\",\"coverage_certifies_absence\"]}}",
            NS_5_REQUIRED_STEP_IDS[18],
            json_escape(run_id),
        ),
        cost: step_cost(2_000, 128 * 1024, 1, 160, 200, 4),
    });

    // ------------------------------------------------------------------------
    // STEP 20: Root-last publication integrity & deterministic replay closure
    // ------------------------------------------------------------------------
    out.push(StepBuildOutput {
        step_id: NS_5_REQUIRED_STEP_IDS[19],
        knowledge_state: KnowledgeState::Known,
        provenance: ProvenanceClass::Derived,
        calibration_generation: "cal:north:v1".to_owned(),
        publication_state: "ready_for_root_last_flip",
        summary: "All 19 preceding calibration/twin/coverage/invalidator/rollback/fault proofs verified; ready for root-last artifacts -> events.jsonl -> manifest.json -> PROOF_ROOT publication and standalone fail-closed verification".to_owned(),
        artifact_json: format!(
            "{{\"step\":\"{}\",\"run_id\":\"{}\",\"expected_total_steps\":{NS_5_EXPECTED_STEP_COUNT},\"root_last_order\":[\"artifacts\",\"events.jsonl\",\"manifest.json\",\"PROOF_ROOT\"],\"zero_orphan_tmp_policy\":true,\"repro_command\":\"{NS_5_REPRO_COMMAND}\"}}",
            NS_5_REQUIRED_STEP_IDS[19],
            json_escape(run_id),
        ),
        cost: step_cost(3_000, 128 * 1024, 4, 180, 300, 5),
    });

    if out.len() != NS_5_EXPECTED_STEP_COUNT {
        return Err(Ns5Error::new(
            ERR_COMPAT_STORE_CORRUPT,
            "NS-5 matrix step count mismatch",
        ));
    }
    Ok(out)
}

fn step_cost(
    cpu_us: u64,
    memory_bytes: u64,
    io_ops: u64,
    cognitive_units: u64,
    operator_burden_milliminutes: u64,
    work_units: u64,
) -> Ns5CostVector {
    Ns5CostVector {
        cpu_us,
        wall_us: cpu_us.saturating_add(cpu_us / 4),
        memory_bytes,
        io_ops,
        storage_bytes: 0,
        network_bytes: 0,
        provider_units: 0,
        battery_uj: cpu_us.saturating_mul(2),
        cognitive_units,
        operator_burden_milliminutes,
        work_units,
    }
}

// ============================================================================
// Safe File I/O & Canonical JSON Helpers (Zero Unwrap, 0600 + Parent fsync)
// ============================================================================

fn write_file_atomic_0600(path: &Path, bytes: &[u8]) -> Result<(), Ns5Error> {
    let parent = path.parent().ok_or_else(|| {
        Ns5Error::new(
            ERR_COMPAT_STORE_CORRUPT,
            "atomic write target missing parent directory",
        )
    })?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| Ns5Error::new(ERR_COMPAT_STORE_CORRUPT, "invalid filename"))?;
    let tmp_path = parent.join(format!(".{file_name}.tmp"));

    for target in [path, tmp_path.as_path()] {
        if let Ok(meta) = fs::symlink_metadata(target)
            && meta.file_type().is_symlink()
        {
            return Err(Ns5Error::new(
                ERR_COMPAT_STORE_CORRUPT,
                "symlink refused at atomic write target",
            ));
        }
    }

    let mut file = create_private_file(&tmp_path)?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            Ns5Error::new(
                ERR_COMPAT_STORE_CORRUPT,
                format!("write/sync tmp file: {e}"),
            )
        })?;
    drop(file);

    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        Ns5Error::new(
            ERR_COMPAT_STORE_CORRUPT,
            format!("atomic rename failed: {e}"),
        )
    })?;

    if let Ok(dir_handle) = File::open(parent) {
        let _ = dir_handle.sync_all();
    }
    Ok(())
}

#[cfg(unix)]
fn create_private_file(path: &Path) -> Result<File, Ns5Error> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| {
            Ns5Error::new(
                ERR_COMPAT_STORE_CORRUPT,
                format!("create private file: {e}"),
            )
        })
}

#[cfg(not(unix))]
fn create_private_file(path: &Path) -> Result<File, Ns5Error> {
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .map_err(|e| Ns5Error::new(ERR_COMPAT_STORE_CORRUPT, format!("create file: {e}")))
}

#[cfg(unix)]
fn set_private_dir(path: &Path) -> Result<(), Ns5Error> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|e| Ns5Error::new(ERR_COMPAT_STORE_CORRUPT, format!("chmod 0700 dir: {e}")))
}

#[cfg(not(unix))]
fn set_private_dir(_path: &Path) -> Result<(), Ns5Error> {
    Ok(())
}

fn read_bounded_file(path: &Path) -> Result<Vec<u8>, Ns5Error> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| Ns5Error::new(ERR_COMPAT_STORE_CORRUPT, format!("stat file: {e}")))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(Ns5Error::new(
            ERR_COMPAT_STORE_CORRUPT,
            "symlink or non-regular file refused in NS-5 proof bundle",
        ));
    }
    let file = File::open(path)
        .map_err(|e| Ns5Error::new(ERR_COMPAT_STORE_CORRUPT, format!("open file: {e}")))?;
    let mut buf = Vec::new();
    file.take((MAX_NS5_BUNDLE_FILE_BYTES as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| Ns5Error::new(ERR_COMPAT_STORE_CORRUPT, format!("read file: {e}")))?;
    if buf.len() > MAX_NS5_BUNDLE_FILE_BYTES {
        return Err(Ns5Error::new(
            ERR_COMPAT_BUDGET_EXHAUSTED,
            format!("file exceeds max bounded size {MAX_NS5_BUNDLE_FILE_BYTES}"),
        ));
    }
    Ok(buf)
}

fn knowledge_state_str(k: KnowledgeState) -> &'static str {
    match k {
        KnowledgeState::Known => "known",
        KnowledgeState::Estimated => "estimated",
        KnowledgeState::Unknown => "unknown",
        KnowledgeState::NotObservable => "not_observable",
        KnowledgeState::Redacted => "redacted",
        KnowledgeState::Stale => "stale",
        KnowledgeState::Conflicted => "conflicted",
        KnowledgeState::Indeterminate => "indeterminate",
        KnowledgeState::NotApplicable => "not_applicable",
    }
}

fn provenance_str(p: ProvenanceClass) -> &'static str {
    match p {
        ProvenanceClass::Observed => "observed",
        ProvenanceClass::Derived => "derived",
        ProvenanceClass::VendorClaimed => "vendor_claimed",
        ProvenanceClass::OperatorAsserted => "operator_asserted",
        ProvenanceClass::Remembered => "remembered",
        ProvenanceClass::Predicted => "predicted",
        ProvenanceClass::Policy => "policy",
    }
}

fn access_level_str(a: CompatibilityAccessLevel) -> &'static str {
    match a {
        CompatibilityAccessLevel::Owner => "owner",
        CompatibilityAccessLevel::Operator => "operator",
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = fmt::write(&mut out, format_args!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn json_string_array(items: &[String]) -> String {
    let mut out = String::from("[");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(&json_escape(item));
        out.push('"');
    }
    out.push(']');
    out
}

fn json_str<'a>(obj: &'a BTreeMap<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key).and_then(Value::text)
}

fn json_bool(obj: &BTreeMap<String, Value>, key: &str) -> Option<bool> {
    obj.get(key).and_then(Value::boolean)
}

fn json_u64(obj: &BTreeMap<String, Value>, key: &str) -> Option<u64> {
    obj.get(key)
        .and_then(Value::integer)
        .and_then(|v| u64::try_from(v).ok())
}

fn json_digest(obj: &BTreeMap<String, Value>, key: &'static str) -> Option<ContentDigest> {
    json_str(obj, key).and_then(|s| parse_sha256_digest(key, s).ok())
}

fn json_str_vec(obj: &BTreeMap<String, Value>, key: &str) -> Option<Vec<String>> {
    let arr = obj.get(key)?.array()?;
    let mut out = Vec::with_capacity(arr.len());
    for v in arr {
        out.push(v.text()?.to_owned());
    }
    Some(out)
}

fn parse_cost_vector(v: &Value) -> Option<Ns5CostVector> {
    let obj = v.object()?;
    Some(Ns5CostVector {
        cpu_us: json_u64(obj, "cpu_us")?,
        wall_us: json_u64(obj, "wall_us")?,
        memory_bytes: json_u64(obj, "memory_bytes")?,
        io_ops: json_u64(obj, "io_ops")?,
        storage_bytes: json_u64(obj, "storage_bytes")?,
        network_bytes: json_u64(obj, "network_bytes")?,
        provider_units: json_u64(obj, "provider_units")?,
        battery_uj: json_u64(obj, "battery_uj")?,
        cognitive_units: json_u64(obj, "cognitive_units")?,
        operator_burden_milliminutes: json_u64(obj, "operator_burden_milliminutes")?,
        work_units: json_u64(obj, "work_units")?,
    })
}

fn recompute_step_digest_from_json(
    s_obj: &BTreeMap<String, Value>,
    run_id: &str,
    contract_basis: ContentDigest,
    step_index: usize,
    artifact_sha256: ContentDigest,
    cost: Ns5CostVector,
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(NS_5_STEP_RECORD_DOMAIN);
    enc.text(run_id);
    enc.text(NS_5_SCENARIO_ID);
    enc.text(NS_5_BEAD_ID);
    enc.bytes(&contract_basis.bytes());
    enc.u64(step_index as u64);
    enc.text(json_str(s_obj, "step_id").unwrap_or(""));
    enc.text(json_str(s_obj, "artifact_rel_path").unwrap_or(""));
    enc.bytes(&artifact_sha256.bytes());
    enc.text(json_str(s_obj, "knowledge_state").unwrap_or(""));
    enc.text(json_str(s_obj, "provenance").unwrap_or(""));
    enc.text(json_str(s_obj, "calibration_generation").unwrap_or(""));
    enc.text(json_str(s_obj, "publication_state").unwrap_or(""));
    enc.bool(json_bool(s_obj, "grants_flight_control_authority").unwrap_or(true));
    enc.bool(json_bool(s_obj, "grants_effect_authority").unwrap_or(true));
    enc.bool(json_bool(s_obj, "certifies_physical_absence").unwrap_or(true));
    enc.text(json_str(s_obj, "summary").unwrap_or(""));
    cost.encode_canonical(&mut enc);
    ContentDigest::sha256(&enc.finish())
}
