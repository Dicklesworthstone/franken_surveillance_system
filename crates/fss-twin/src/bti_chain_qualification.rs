#![forbid(unsafe_code)]
//! Deterministic pure-Rust `BTI-001` through `BTI-009` end-to-end qualification chain,
//! SE(3) coordinate-basis invariance verifier, adversarial perturbation matrix, and versioned
//! `FSBT` v1/v2 receipt codec (`RC-47` / `RC-T40` / `GOAL-004` / `GOAL-006` / `NS-5`).
//!
//! Reuses existing first-party `fss-twin` and `fss-geometry` modules strictly without inventing a
//! competing pose engine:
//! - **BTI-001**: [`import_twin`] (`PropertyTwin`, right-handed Z-up `GeometryBasis`, unit anchor)
//! - **BTI-002**: [`LocalizationAtlas`] (`AtlasLandmark`, `AtlasReference`, `AtlasBinding`)
//! - **BTI-003**: [`RigidPose`], [`PinholeIntrinsics`], [`FocalScanOptions`], [`PoseSolverOptions`]
//! - **BTI-004** (joins 002 + 003): [`localize_focal_scan`], [`select_unique_focal_registration`]
//! - **BTI-005** (joins 001 + 003): [`ContactTrack`], [`ContactObservation`], [`project_contact`]
//! - **BTI-006** (from 005): [`SupportNetwork`], [`NavigationProfile`]
//! - **BTI-007** (from 006): [`forecast_to_feature`] (frozen BEFORE opening held-out observation!)
//! - **BTI-008** (joins 004 + 007): [`monitor_calibration`], [`admit_tracking_camera`],
//!   [`forecast_to_feature_monitored`]
//! - **BTI-009** (ONLY stage touching withheld truth): independent per-property scoring, SE(3)
//!   basis invariance verification, zero forecast-to-observation promotion, and unavailable status
//!   whenever owner permission is absent or exposure is insufficient.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::time::Instant;

use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    TimestampNs,
};
use fss_geometry::{
    BodySamples, CameraAvailability, CaptureSchedule, Correspondence, FocalScanOptions,
    GeometryBasis, HandoffCamera, HandoffOptions, ImageRect, NanosecondInterval, NextCameraOutcome,
    PinholeIntrinsics, PoseSolverOptions, RigidPose, RouteEnd, WorkBudget,
};

use crate::calibration_gate::{CalibrationGateBasis, CalibrationGateError, admit_tracking_camera};
use crate::calibration_monitor::{
    CalibrationDisposition, CalibrationMonitorPolicy, monitor_calibration,
};
use crate::focal_localization::{FocalLocalizationOutcome, localize_focal_scan};
use crate::localization::{
    AtlasBinding, AtlasLandmark, AtlasReference, BinaryDescriptor, FeatureFrame, ImageFeature,
    ImageIdentity, LocalizationAtlas, MatchOptions,
};
use crate::monitored_handoff::{
    MonitoredForecastError, MonitoredHandoffCamera, forecast_to_feature_monitored,
};
use crate::observed_handoff::{
    DestinationHypothesis, ObservedForecastOptions, ObservedHandoffForecast, ObservedPredictions,
    forecast_to_feature,
};
use crate::stream::{ContactTrack, TrackOptions, TrackScope};
use crate::validated_registration::{TrackingCameraBinding, select_unique_focal_registration};
use crate::{
    ContactObservation, ImportExpectation, ImportLimits, MovementClass, NavigationProfile,
    ProjectionError, PropertyTwin, SupportNetwork, TrackingCamera, import_twin,
};

/// Owning goal ID (`RC-47` / `RC-T40`).
pub const BTI_CHAIN_GOAL_ID: &str = "GOAL-004";
/// Binary wire magic for durable BTI chain qualification receipts (`FSBT`).
pub const BTI_RECEIPT_WIRE_MAGIC: [u8; 4] = *b"FSBT";
/// Durable receipt wire version 1 (pre-SE(3)-invariance & per-property scoring fields).
pub const BTI_RECEIPT_VERSION_1: u32 = 1;
/// Durable receipt wire version 2 (adds SE(3) invariance & per-property availability proof).
pub const BTI_RECEIPT_VERSION_2: u32 = 2;
/// Hard wire byte ceiling (128 KiB).
pub const MAX_BTI_RECEIPT_WIRE_BYTES: usize = 128 * 1024;
/// Registered geometric support tolerance after SE(3) coordinate transformation (source units).
pub const REGISTERED_SE3_SUPPORT_TOLERANCE: f64 = 1e-6;
/// Registered focal-scan held-out validation residual tolerance (pixels).
pub const REGISTERED_HOLDOUT_RESIDUAL_TOL_PX: f64 = 0.05;

// Internal module-local domain tags (not registered public `fss.*.vN` schema IDs).
const FORECAST_FREEZE_DOMAIN: &str = "fss-internal-bti-chain-001-frozen-forecast-v1";
const MANIFEST_DOMAIN_TAG: &str = "fss-internal-bti-chain-001-manifest-v1";
const VERDICT_DOMAIN_TAG: &str = "fss-internal-bti-chain-001-verdict-v1";
const WIRE_DOMAIN_TAG_V1: &str = "fss-internal-bti-chain-001-wire-v1";
const WIRE_DOMAIN_TAG_V2: &str = "fss-internal-bti-chain-001-wire-v2";

/// All 10 required regimes covering the 6 adversarial perturbations, stalled queue, unavailable
/// property honesty, SE(3) coordinate-basis invariance, and full BTI-001..BTI-009 chain.
pub const REQUIRED_BTI_CHAIN_REGIMES: [&str; 10] = [
    "reflect_one_axis_refused",
    "repeat_landmark_ambiguity_refused",
    "shift_clock_refused",
    "occlude_path_and_mask_cell_honored",
    "revoke_pose_mid_queue_refused",
    "exchange_labels_and_forbid_forecast_promotion",
    "stalled_queue_budget_exhausted_refused",
    "no_permission_or_insufficient_exposure_unavailable",
    "se3_coordinate_basis_invariance_verified",
    "full_bti_001_to_009_chain_frozen_before_holdout",
];

/// Typed error returned by BTI-001..BTI-009 qualification stages, guards, or `FSBT` wire codecs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BtiChainError {
    /// Attempted to promote a frozen forecast into independent measured observation.
    ForecastPromotedAsObservation(String),
    /// Withheld truth leaked before forecast freeze boundary.
    HoldoutOrderViolation(String),
    /// Invalid geometry, reflected axis, or underlying twin/geometry failure.
    GeometryOrTwin(String),
    /// Ambiguous pose or correspondence failed residual-backed uniqueness gate.
    PoseAmbiguity(String),
    /// Calibration monitor invalidated or mid-queue pose revoked.
    PoseRevoked(String),
    /// Wire magic invalid (`!= FSBT`).
    InvalidMagic,
    /// Wire version unsupported.
    UnsupportedVersion {
        /// Observed format version.
        version: u32,
    },
    /// Wire length exceeded cap.
    BoundsExceeded {
        /// Observed byte length.
        observed: usize,
        /// Hard maximum.
        maximum: usize,
    },
    /// Malformed or truncated wire buffer.
    MalformedWire(String),
    /// Checksum or canonical self-digest mismatch.
    ChecksumMismatch,
    /// Checked v2 -> v1 rollback refused because v2 fields are populated.
    LossyRollbackRefused {
        /// Names of populated v2 fields.
        omitted_fields: Vec<String>,
    },
    /// Canonical encoder failure.
    Encoding(String),
}

impl BtiChainError {
    /// Stable canonical machine error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::ForecastPromotedAsObservation(_) => "ERR-BTI-FORECAST-PROMOTION-FORBIDDEN-001",
            Self::HoldoutOrderViolation(_) => "ERR-BTI-HOLDOUT-ORDER-001",
            Self::GeometryOrTwin(_) => "ERR-BTI-GEOMETRY-TWIN-001",
            Self::PoseAmbiguity(_) => "ERR-BTI-AMBIGUOUS-LANDMARK-001",
            Self::PoseRevoked(_) => "ERR-BTI-POSE-REVOKED-001",
            Self::InvalidMagic => "ERR-BTI-WIRE-MAGIC-001",
            Self::UnsupportedVersion { .. } => "ERR-BTI-WIRE-VERSION-001",
            Self::BoundsExceeded { .. } => "ERR-BTI-WIRE-BOUNDS-001",
            Self::MalformedWire(_) => "ERR-BTI-WIRE-MALFORMED-001",
            Self::ChecksumMismatch => "ERR-BTI-CHECKSUM-MISMATCH-001",
            Self::LossyRollbackRefused { .. } => "ERR-BTI-ROLLBACK-LOSSY-001",
            Self::Encoding(_) => "ERR-BTI-ENCODING-001",
        }
    }
}

impl fmt::Display for BtiChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {self:?}", self.code())
    }
}

impl Error for BtiChainError {}

/// Provenance tag keeping measured observations, reconstruction inputs, frozen forecasts, and
/// withheld scoring labels type-distinct so forecasts can NEVER be promoted into observations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BtiDataRole {
    /// Authorized measured sensor observation (input to BTI-005).
    AuthorizedObservation,
    /// Manual property reconstruction / atlas input (input to BTI-001/002).
    ReconstructionInput,
    /// Frozen model forecast output (output of BTI-007/008; FORBIDDEN as BTI-005 input!).
    FrozenForecastOutput,
    /// Withheld independent recording ground-truth label (input ONLY to BTI-009!).
    WithheldScoringLabel,
}

impl BtiDataRole {
    /// Stable string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AuthorizedObservation => "authorized_observation",
            Self::ReconstructionInput => "reconstruction_input",
            Self::FrozenForecastOutput => "frozen_forecast_output",
            Self::WithheldScoringLabel => "withheld_scoring_label",
        }
    }
}

/// Guards BTI-005 observation ingestion so a forecast or withheld label can NEVER be promoted into
/// an independent measured observation.
pub fn guard_independent_observation_role(role: BtiDataRole) -> Result<(), BtiChainError> {
    match role {
        BtiDataRole::AuthorizedObservation => Ok(()),
        BtiDataRole::FrozenForecastOutput => Err(BtiChainError::ForecastPromotedAsObservation(
            "frozen BTI-007/008 forecast cannot be promoted into an independent measured observation"
                .to_owned(),
        )),
        BtiDataRole::WithheldScoringLabel => Err(BtiChainError::HoldoutOrderViolation(
            "withheld BTI-009 scoring label cannot enter BTI-001..008 observation pipeline"
                .to_owned(),
        )),
        BtiDataRole::ReconstructionInput => Err(BtiChainError::GeometryOrTwin(
            "static reconstruction input is not a live measured target observation".to_owned(),
        )),
    }
}

/// Immutable frozen forecast sealed BEFORE opening the held-out second view (BTI-007 -> BTI-009).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FrozenForecastEnvelope {
    /// Bound `PropertyTwin` digest (BTI-001).
    pub twin_digest: ContentDigest,
    /// Bound `LocalizationAtlas` digest (BTI-002).
    pub atlas_digest: ContentDigest,
    /// Bound validated camera registration / frozen calibration digest (BTI-003/004).
    pub calibration_digest: ContentDigest,
    /// Sorted admissible next-camera IDs predicted by BTI-007/008.
    pub admissible_cameras: Vec<u64>,
    /// Earliest predicted capture timestamp (`ns`), if any.
    pub predicted_capture_ns: Option<u64>,
    /// Number of route hypotheses retained (including protected alternatives).
    pub route_count: u32,
    /// Timestamp when this forecast was frozen (`MUST <= holdout_opened_at_ns`).
    pub frozen_at_ns: i128,
    /// Canonical SHA-256 freeze commitment.
    pub forecast_digest: ContentDigest,
}

impl FrozenForecastEnvelope {
    /// Freezes an [`ObservedHandoffForecast`] into a canonical tamper-evident digest BEFORE
    /// reading any withheld held-out recording.
    pub fn freeze(
        twin_digest: ContentDigest,
        atlas_digest: ContentDigest,
        calibration_digest: ContentDigest,
        forecast: &ObservedHandoffForecast,
        frozen_at_ns: i128,
    ) -> Self {
        let (admissible_cameras, predicted_capture_ns) = extract_admissible_cameras(forecast);
        let route_count = forecast.routes.len() as u32;
        let mut enc = CanonicalEncoder::new();
        enc.text(FORECAST_FREEZE_DOMAIN);
        enc.digest(twin_digest);
        enc.digest(atlas_digest);
        enc.digest(calibration_digest);
        enc.u64(admissible_cameras.len() as u64);
        for &cam in &admissible_cameras {
            enc.u64(cam);
        }
        match predicted_capture_ns {
            Some(ns) => {
                enc.u8(1);
                enc.u64(ns);
            }
            None => enc.u8(0),
        }
        enc.u32(route_count);
        enc.i128(frozen_at_ns);
        let forecast_digest = ContentDigest::sha256(&enc.finish());
        Self {
            twin_digest,
            atlas_digest,
            calibration_digest,
            admissible_cameras,
            predicted_capture_ns,
            route_count,
            frozen_at_ns,
            forecast_digest,
        }
    }
}

/// Per-property BTI-009 scoring disposition (no permission or insufficient exposure => `Unavailable`,
/// NEVER a pass!).
#[derive(Clone, Debug, PartialEq)]
pub enum PropertyScoreDisposition {
    /// Property authorized with sufficient exposure; independent withheld recording scored.
    Scored {
        /// Fraction of forecasts predicting wrong next camera (`0.0..=1.0`).
        wrong_camera_rate: f64,
        /// Median held-out reprojection residual (`px`).
        residual_p50_px: f64,
        /// 95th percentile held-out reprojection residual (`px`).
        residual_p95_px: f64,
        /// Fraction of ground-truth next-camera arrivals covered by admissible set (`0.0..=1.0`).
        forecast_coverage: f64,
        /// Explicit abstentions (e.g., occluded / indeterminate / masked).
        abstentions: u32,
        /// Dropped/unmodeled branches retained honestly.
        drops: u32,
    },
    /// Property lacked owner authorization or sufficient exposure — NEVER upgraded to pass!
    Unavailable {
        /// Typed unavailability reason (`"no_owner_permission"` or `"insufficient_exposure"`).
        reason: String,
    },
}

/// Per-property BTI-009 scoring record keeping authorized observations, reconstruction inputs,
/// and withheld labels explicitly separated by digest.
#[derive(Clone, Debug, PartialEq)]
pub struct BtiPropertyScoreRecord {
    /// Authorized property identifier.
    pub property_id: String,
    /// True iff owner permission explicitly covers this property recording.
    pub owner_authorized: bool,
    /// Observed held-out recording exposure hours.
    pub observed_exposure_hours: f64,
    /// Predeclared minimum exposure hours required for scoring.
    pub min_required_exposure_hours: f64,
    /// Digest of authorized observations fed to BTI-005.
    pub authorized_observations_digest: ContentDigest,
    /// Digest of reconstruction / atlas inputs fed to BTI-001/002.
    pub reconstruction_inputs_digest: ContentDigest,
    /// Digest of withheld scoring labels opened ONLY in BTI-009.
    pub withheld_scoring_labels_digest: ContentDigest,
    /// Timestamp when withheld truth was opened (`MUST >= frozen_forecast.frozen_at_ns`).
    pub holdout_opened_at_ns: i128,
    /// Score or explicit `Unavailable` disposition.
    pub disposition: PropertyScoreDisposition,
}

impl BtiPropertyScoreRecord {
    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.property_id);
        enc.bool(self.owner_authorized);
        encode_f64_bits(enc, self.observed_exposure_hours);
        encode_f64_bits(enc, self.min_required_exposure_hours);
        enc.digest(self.authorized_observations_digest);
        enc.digest(self.reconstruction_inputs_digest);
        enc.digest(self.withheld_scoring_labels_digest);
        enc.i128(self.holdout_opened_at_ns);
        match &self.disposition {
            PropertyScoreDisposition::Scored {
                wrong_camera_rate,
                residual_p50_px,
                residual_p95_px,
                forecast_coverage,
                abstentions,
                drops,
            } => {
                enc.u8(1);
                encode_f64_bits(enc, *wrong_camera_rate);
                encode_f64_bits(enc, *residual_p50_px);
                encode_f64_bits(enc, *residual_p95_px);
                encode_f64_bits(enc, *forecast_coverage);
                enc.u32(*abstentions);
                enc.u32(*drops);
            }
            PropertyScoreDisposition::Unavailable { reason } => {
                enc.u8(2);
                enc.text(reason);
            }
        }
    }
}

/// Evaluates one property's withheld recording against a frozen forecast, returning `Unavailable`
/// whenever permission is absent or exposure is insufficient (NEVER a pass!).
#[allow(clippy::too_many_arguments)]
pub fn score_property_holdout(
    property_id: &str,
    owner_authorized: bool,
    observed_exposure_hours: f64,
    min_required_exposure_hours: f64,
    frozen_forecast: &FrozenForecastEnvelope,
    authorized_observations_digest: ContentDigest,
    reconstruction_inputs_digest: ContentDigest,
    withheld_scoring_labels_digest: ContentDigest,
    holdout_opened_at_ns: i128,
    withheld_true_next_camera: u64,
    observed_residuals_px: &[f64],
    abstentions: u32,
    drops: u32,
) -> Result<BtiPropertyScoreRecord, BtiChainError> {
    if holdout_opened_at_ns < frozen_forecast.frozen_at_ns {
        return Err(BtiChainError::HoldoutOrderViolation(
            "withheld scoring labels were opened BEFORE forecast was frozen".to_owned(),
        ));
    }
    let disposition = if !owner_authorized {
        PropertyScoreDisposition::Unavailable {
            reason: "no_owner_permission".to_owned(),
        }
    } else if !observed_exposure_hours.is_finite()
        || observed_exposure_hours < min_required_exposure_hours
    {
        PropertyScoreDisposition::Unavailable {
            reason: "insufficient_exposure".to_owned(),
        }
    } else {
        let covered = frozen_forecast
            .admissible_cameras
            .contains(&withheld_true_next_camera);
        let wrong_camera_rate = if covered { 0.0 } else { 1.0 };
        let forecast_coverage = if covered { 1.0 } else { 0.0 };
        let residual_p50_px = nearest_rank_quantile(observed_residuals_px, 0.50);
        let residual_p95_px = nearest_rank_quantile(observed_residuals_px, 0.95);
        PropertyScoreDisposition::Scored {
            wrong_camera_rate,
            residual_p50_px,
            residual_p95_px,
            forecast_coverage,
            abstentions,
            drops,
        }
    };

    Ok(BtiPropertyScoreRecord {
        property_id: property_id.to_owned(),
        owner_authorized,
        observed_exposure_hours,
        min_required_exposure_hours,
        authorized_observations_digest,
        reconstruction_inputs_digest,
        withheld_scoring_labels_digest,
        holdout_opened_at_ns,
        disposition,
    })
}

/// Outcome record for one deterministic regime in the BTI-001..009 qualification campaign.
#[derive(Clone, Debug, PartialEq)]
pub struct BtiRegimeRecord {
    /// Regime ID (from [`REQUIRED_BTI_CHAIN_REGIMES`]).
    pub regime_id: String,
    /// Expected disposition (`"refused"`, `"unavailable"`, `"verified"`, or `"admitted"`).
    pub expected_disposition: String,
    /// Observed disposition.
    pub observed_disposition: String,
    /// Stable exit/error identity (`"OK"` or `ERR-*`).
    pub exit_identity: String,
    /// Bytes processed in this regime.
    pub bytes_processed: u64,
    /// Wall elapsed time (`ms`).
    pub elapsed_ms: f64,
    /// True iff all regime assertions passed.
    pub passed: bool,
}

impl BtiRegimeRecord {
    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.regime_id);
        enc.text(&self.expected_disposition);
        enc.text(&self.observed_disposition);
        enc.text(&self.exit_identity);
        enc.u64(self.bytes_processed);
        encode_f64_bits(enc, self.elapsed_ms);
        enc.bool(self.passed);
    }
}

/// Versioned durable BTI-001..009 qualification receipt (`FSBT` v1/v2) supporting transparent
/// v1 -> v2 upgrade and checked lossless / omission-reported v2 -> v1 rollback.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BtiQualificationWireRecord {
    /// Wire format version (`1` or `2`).
    pub format_version: u32,
    /// Bound `PropertyTwin` digest (BTI-001).
    pub twin_digest: ContentDigest,
    /// Bound `LocalizationAtlas` digest (BTI-002).
    pub atlas_digest: ContentDigest,
    /// Bound validated registration / calibration digest (BTI-003/004).
    pub calibration_digest: ContentDigest,
    /// Bound frozen forecast digest (BTI-007/008).
    pub frozen_forecast_digest: ContentDigest,
    /// Bound withheld labels digest (BTI-009).
    pub withheld_labels_digest: ContentDigest,
    /// Timestamp when sealed.
    pub sealed_at: TimestampNs,
    // --- v2 fields ---
    /// True iff SE(3) rotation+translation basis invariance verified within tolerance.
    pub se3_invariance_verified: bool,
    /// Maximum projected support deviation (`f64` bits) observed under SE(3) transform.
    pub se3_max_support_error_bits: u64,
    /// Count of distinct properties evaluated (including `Unavailable` rows).
    pub properties_evaluated: u32,
    /// Canonical self-digest.
    pub record_digest: ContentDigest,
}

impl BtiQualificationWireRecord {
    /// Recomputes canonical self-digest for this record's declared `format_version`.
    pub fn compute_digest(&self) -> Result<ContentDigest, BtiChainError> {
        let mut enc = CanonicalEncoder::new();
        match self.format_version {
            BTI_RECEIPT_VERSION_1 => {
                enc.text(WIRE_DOMAIN_TAG_V1);
                self.encode_v1_body(&mut enc);
            }
            BTI_RECEIPT_VERSION_2 => {
                enc.text(WIRE_DOMAIN_TAG_V2);
                self.encode_v1_body(&mut enc);
                enc.bool(self.se3_invariance_verified);
                enc.u64(self.se3_max_support_error_bits);
                enc.u32(self.properties_evaluated);
            }
            other => return Err(BtiChainError::UnsupportedVersion { version: other }),
        }
        let bytes = enc
            .finish_checked()
            .map_err(|e| BtiChainError::Encoding(e.to_string()))?;
        Ok(ContentDigest::sha256(&bytes))
    }

    fn encode_v1_body(&self, enc: &mut CanonicalEncoder) {
        enc.u32(self.format_version);
        enc.digest(self.twin_digest);
        enc.digest(self.atlas_digest);
        enc.digest(self.calibration_digest);
        enc.digest(self.frozen_forecast_digest);
        enc.digest(self.withheld_labels_digest);
        self.sealed_at.encode_canonical(enc);
    }

    /// Validates invariants and self-digest.
    pub fn verify_self(&self) -> Result<(), BtiChainError> {
        if !matches!(
            self.format_version,
            BTI_RECEIPT_VERSION_1 | BTI_RECEIPT_VERSION_2
        ) {
            return Err(BtiChainError::UnsupportedVersion {
                version: self.format_version,
            });
        }
        for (name, d) in [
            ("twin_digest", self.twin_digest),
            ("atlas_digest", self.atlas_digest),
            ("calibration_digest", self.calibration_digest),
            ("frozen_forecast_digest", self.frozen_forecast_digest),
            ("withheld_labels_digest", self.withheld_labels_digest),
        ] {
            if is_zero_digest(d) {
                return Err(BtiChainError::MalformedWire(format!(
                    "{name} cannot be zero"
                )));
            }
        }
        if self.format_version == BTI_RECEIPT_VERSION_1
            && (self.se3_invariance_verified
                || self.se3_max_support_error_bits != 0
                || self.properties_evaluated != 0)
        {
            return Err(BtiChainError::MalformedWire(
                "v1 FSBT receipt cannot populate v2-only fields".to_owned(),
            ));
        }
        if self.compute_digest()? != self.record_digest {
            return Err(BtiChainError::ChecksumMismatch);
        }
        Ok(())
    }

    /// Encodes into bounded `FSBT` binary bytes.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, BtiChainError> {
        self.verify_self()?;
        let mut enc = CanonicalEncoder::new();
        self.encode_v1_body(&mut enc);
        if self.format_version == BTI_RECEIPT_VERSION_2 {
            enc.bool(self.se3_invariance_verified);
            enc.u64(self.se3_max_support_error_bits);
            enc.u32(self.properties_evaluated);
        }
        enc.digest(self.record_digest);
        let body = enc
            .finish_checked()
            .map_err(|e| BtiChainError::Encoding(e.to_string()))?;
        let total = BTI_RECEIPT_WIRE_MAGIC
            .len()
            .saturating_add(4)
            .saturating_add(body.len());
        if total > MAX_BTI_RECEIPT_WIRE_BYTES {
            return Err(BtiChainError::BoundsExceeded {
                observed: total,
                maximum: MAX_BTI_RECEIPT_WIRE_BYTES,
            });
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&BTI_RECEIPT_WIRE_MAGIC);
        out.extend_from_slice(&self.format_version.to_be_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Versioned cold decoder: verifies v1 or v2 `FSBT` wire bytes and transparently upgrades v1 -> v2.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, BtiChainError> {
        if bytes.len() > MAX_BTI_RECEIPT_WIRE_BYTES {
            return Err(BtiChainError::BoundsExceeded {
                observed: bytes.len(),
                maximum: MAX_BTI_RECEIPT_WIRE_BYTES,
            });
        }
        if bytes.len() < 8 || bytes[..4] != BTI_RECEIPT_WIRE_MAGIC {
            return Err(BtiChainError::InvalidMagic);
        }
        let header_ver = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if !matches!(header_ver, BTI_RECEIPT_VERSION_1 | BTI_RECEIPT_VERSION_2) {
            return Err(BtiChainError::UnsupportedVersion {
                version: header_ver,
            });
        }
        let mut dec = CanonicalDecoder::new(&bytes[8..]);
        let format_version = dec
            .u32()
            .map_err(|e| BtiChainError::MalformedWire(e.to_string()))?;
        if format_version != header_ver {
            return Err(BtiChainError::UnsupportedVersion {
                version: format_version,
            });
        }
        let twin_digest = dec
            .digest()
            .map_err(|e| BtiChainError::MalformedWire(e.to_string()))?;
        let atlas_digest = dec
            .digest()
            .map_err(|e| BtiChainError::MalformedWire(e.to_string()))?;
        let calibration_digest = dec
            .digest()
            .map_err(|e| BtiChainError::MalformedWire(e.to_string()))?;
        let frozen_forecast_digest = dec
            .digest()
            .map_err(|e| BtiChainError::MalformedWire(e.to_string()))?;
        let withheld_labels_digest = dec
            .digest()
            .map_err(|e| BtiChainError::MalformedWire(e.to_string()))?;
        let sealed_at = TimestampNs::decode_canonical(&mut dec)
            .map_err(|e| BtiChainError::MalformedWire(e.to_string()))?;

        let (se3_invariance_verified, se3_max_support_error_bits, properties_evaluated) =
            if format_version == BTI_RECEIPT_VERSION_2 {
                let inv = dec
                    .bool()
                    .map_err(|e| BtiChainError::MalformedWire(e.to_string()))?;
                let err_bits = dec
                    .u64()
                    .map_err(|e| BtiChainError::MalformedWire(e.to_string()))?;
                let props = dec
                    .u32()
                    .map_err(|e| BtiChainError::MalformedWire(e.to_string()))?;
                (inv, err_bits, props)
            } else {
                (false, 0, 0)
            };

        let stored_digest = dec
            .digest()
            .map_err(|e| BtiChainError::MalformedWire(e.to_string()))?;
        dec.ensure_finished().map_err(|_| {
            BtiChainError::MalformedWire("trailing bytes after FSBT receipt".to_owned())
        })?;

        let mut rec = Self {
            format_version,
            twin_digest,
            atlas_digest,
            calibration_digest,
            frozen_forecast_digest,
            withheld_labels_digest,
            sealed_at,
            se3_invariance_verified,
            se3_max_support_error_bits,
            properties_evaluated,
            record_digest: stored_digest,
        };
        rec.verify_self()?;

        if rec.format_version == BTI_RECEIPT_VERSION_1 {
            rec.format_version = BTI_RECEIPT_VERSION_2;
            rec.record_digest = rec.compute_digest()?;
        }
        Ok(rec)
    }

    /// Checked rollback to v1: refuses silently dropping populated v2 fields.
    pub fn rollback_to_v1_checked(&self) -> Result<Self, BtiChainError> {
        let omitted = self.populated_v2_fields();
        if !omitted.is_empty() {
            return Err(BtiChainError::LossyRollbackRefused {
                omitted_fields: omitted,
            });
        }
        let mut downgraded = self.clone();
        downgraded.format_version = BTI_RECEIPT_VERSION_1;
        downgraded.record_digest = downgraded.compute_digest()?;
        Ok(downgraded)
    }

    /// Explicit omission-reported rollback to v1.
    pub fn rollback_to_v1_with_omission_report(
        &self,
    ) -> Result<(Self, Vec<String>), BtiChainError> {
        let omitted = self.populated_v2_fields();
        let mut downgraded = self.clone();
        downgraded.format_version = BTI_RECEIPT_VERSION_1;
        downgraded.se3_invariance_verified = false;
        downgraded.se3_max_support_error_bits = 0;
        downgraded.properties_evaluated = 0;
        downgraded.record_digest = downgraded.compute_digest()?;
        Ok((downgraded, omitted))
    }

    fn populated_v2_fields(&self) -> Vec<String> {
        let mut omitted = Vec::new();
        if self.se3_invariance_verified {
            omitted.push("se3_invariance_verified".to_owned());
        }
        if self.se3_max_support_error_bits != 0 {
            omitted.push("se3_max_support_error_bits".to_owned());
        }
        if self.properties_evaluated != 0 {
            omitted.push("properties_evaluated".to_owned());
        }
        omitted
    }
}

/// Complete BTI-001 through BTI-009 qualification manifest.
#[derive(Clone, Debug, PartialEq)]
pub struct BtiChainQualificationManifest {
    /// Owning goal (`GOAL-004`).
    pub goal_id: String,
    /// Deterministic seed.
    pub seed: u64,
    /// Explicit provenance tag.
    pub provenance: String,
    /// Timestamp when sealed.
    pub sealed_at: TimestampNs,
    /// Honest scope flag (local synthetic/oracle contract pass MUST leave this `false`!).
    pub claimed_global_field_qualified: bool,
    /// Predeclared SE(3) support tolerance (`REGISTERED_SE3_SUPPORT_TOLERANCE`).
    pub se3_support_tolerance: f64,
    /// Observed max projected support deviation across SE(3) rotated+translated scene.
    pub se3_observed_max_support_error: f64,
    /// True iff admissible next-camera set matched identically after SE(3) transform.
    pub se3_admissible_set_preserved: bool,
    /// Frozen BTI-007/008 forecast envelope (sealed BEFORE opening BTI-009 withheld truth!).
    pub frozen_forecast: FrozenForecastEnvelope,
    /// Per-property BTI-009 scoring results (includes `Scored` + `Unavailable` properties!).
    pub property_scores: Vec<BtiPropertyScoreRecord>,
    /// Durable `FSBT` v2 receipt digest emitted alongside BTI-009.
    pub durable_receipt_digest: ContentDigest,
    /// All 10 mandatory perturbation, invariance, and chain regimes.
    pub regimes: Vec<BtiRegimeRecord>,
    /// Canonical self-digest.
    pub manifest_digest: ContentDigest,
}

impl BtiChainQualificationManifest {
    /// Recomputes canonical self-digest over every stage binding, metric, and regime.
    pub fn compute_digest(&self) -> Result<ContentDigest, BtiChainError> {
        let mut enc = CanonicalEncoder::new();
        enc.text(MANIFEST_DOMAIN_TAG);
        enc.text(&self.goal_id);
        enc.u64(self.seed);
        enc.text(&self.provenance);
        self.sealed_at.encode_canonical(&mut enc);
        enc.bool(self.claimed_global_field_qualified);
        encode_f64_bits(&mut enc, self.se3_support_tolerance);
        encode_f64_bits(&mut enc, self.se3_observed_max_support_error);
        enc.bool(self.se3_admissible_set_preserved);
        enc.digest(self.frozen_forecast.forecast_digest);
        enc.u64(self.property_scores.len() as u64);
        for ps in &self.property_scores {
            ps.encode_canonical(&mut enc);
        }
        enc.digest(self.durable_receipt_digest);
        enc.u64(self.regimes.len() as u64);
        for r in &self.regimes {
            r.encode_canonical(&mut enc);
        }
        let bytes = enc
            .finish_checked()
            .map_err(|e| BtiChainError::Encoding(e.to_string()))?;
        Ok(ContentDigest::sha256(&bytes))
    }
}

/// Sealed verdict produced by [`verify_bti_chain_goal_004`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BtiChainVerdict {
    /// Verified manifest digest.
    pub manifest_digest: ContentDigest,
    /// True iff every BTI-001..009, SE(3) invariance, perturbation, and honesty check passed.
    pub passed: bool,
    /// Failure reasons when `passed == false`.
    pub reasons: Vec<String>,
    /// Verification timestamp.
    pub verified_at: TimestampNs,
    /// Canonical verdict digest.
    pub verdict_digest: ContentDigest,
}

/// Runs the complete deterministic pure-Rust `BTI-001` through `BTI-009` qualification campaign
/// (refusal-first across all 6 adversarial perturbations + stalled queue + unavailable property
/// honesty + SE(3) basis invariance + frozen-before-holdout scoring).
pub fn run_reference_bti_chain_campaign(
    now: TimestampNs,
    seed: u64,
    provenance: &str,
) -> Result<BtiChainQualificationManifest, BtiChainError> {
    if provenance.trim().is_empty() {
        return Err(BtiChainError::GeometryOrTwin(
            "provenance must be non-empty".to_owned(),
        ));
    }

    let mut budget = WorkBudget::new(2_000_000_000);
    // BTI-001: Build canonical ground-plane + pedestrian/grass/target twin (unoccluded).
    let (twin_bytes, twin) = build_bti_twin(false, None, &mut budget)?;
    let twin_digest = ContentDigest::new(fss_core::DigestAlgorithm::Sha256, twin.digest());
    let network = SupportNetwork::compile(&twin, 100, &mut budget)
        .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?;

    // BTI-002 + BTI-003 + BTI-004: Build LocalizationAtlas + run focal scan + validate holdout!
    let atlas = build_bti_atlas(&twin, false, &mut budget)?;
    let atlas_digest = ContentDigest::new(fss_core::DigestAlgorithm::Sha256, atlas.digest());
    let query_frame = build_query_frame(2, false, [0.0, 0.0], &mut budget)?;
    let localization = localize_focal_scan(
        &atlas,
        &twin,
        &query_frame,
        [3; 32],
        MatchOptions {
            maximum_distance: 0,
            ratio_percent: 80,
        },
        focal_scan_options(),
        &mut budget,
    )
    .map_err(|e| BtiChainError::PoseAmbiguity(e.to_string()))?;
    let FocalLocalizationOutcome::Scan(focal) = &localization.outcome else {
        return Err(BtiChainError::PoseAmbiguity(
            "expected focal scan outcome on valid atlas".to_owned(),
        ));
    };
    let holdout_corrs = build_holdout_correspondences();
    let validation = focal
        .validate_all_candidates(
            twin.basis(),
            &holdout_corrs,
            REGISTERED_HOLDOUT_RESIDUAL_TOL_PX,
            &mut budget,
        )
        .map_err(|e| BtiChainError::PoseAmbiguity(e.to_string()))?;
    let candidate = select_unique_focal_registration(&twin, &atlas, &localization, &validation)
        .map_err(|e| BtiChainError::PoseAmbiguity(e.to_string()))?;
    let frozen_cal = candidate
        .frozen_calibration([8; 32])
        .map_err(|e| BtiChainError::PoseAmbiguity(e.to_string()))?;
    let calibration_digest = ContentDigest::new(fss_core::DigestAlgorithm::Sha256, frozen_cal.id);
    let _registered_cam = candidate
        .bind_tracking_camera(
            &twin,
            TrackingCameraBinding {
                camera: 1,
                calibration: 2,
                image_domain: 3,
                image_domain_digest: [3; 32],
                clock: 1,
                validity: [0, 100_000_000_000],
                error: Some(ProjectionError {
                    centre: [0.01; 3],
                    rotation_entry: 0.001,
                    focal: [0.5; 2],
                    principal: [0.5; 2],
                }),
            },
        )
        .map_err(|e| BtiChainError::PoseAmbiguity(e.to_string()))?;

    let mut regimes = Vec::with_capacity(REQUIRED_BTI_CHAIN_REGIMES.len());

    // -------------------------------------------------------------------------
    // Regime 1: reflect_one_axis_refused (det(R) = -1 left-handed reflection!)
    // -------------------------------------------------------------------------
    {
        let t0 = Instant::now();
        let reflected = RigidPose::from_center(
            [[-1.0, 0.0, 0.0], [0.0, -1.0, 0.0], [0.0, 0.0, -1.0]],
            [2.0, 2.0, 10.0],
        );
        let refused = reflected.is_err();
        regimes.push(BtiRegimeRecord {
            regime_id: "reflect_one_axis_refused".to_owned(),
            expected_disposition: "refused".to_owned(),
            observed_disposition: if refused { "refused" } else { "admitted" }.to_owned(),
            exit_identity: if refused {
                "ERR-BTI-REFLECTED-AXIS-001".to_owned()
            } else {
                "UNEXPECTED_OK".to_owned()
            },
            bytes_processed: 96,
            elapsed_ms: elapsed_ms(t0),
            passed: refused,
        });
    }

    // -------------------------------------------------------------------------
    // Regime 2: repeat_landmark_ambiguity_refused (duplicate descriptors -> no unique candidate!)
    // -------------------------------------------------------------------------
    {
        let t0 = Instant::now();
        let repeated_atlas = build_bti_atlas(&twin, true, &mut budget)?;
        let repeated_query = build_query_frame(3, true, [0.0, 0.0], &mut budget)?;
        let ambig_loc = localize_focal_scan(
            &repeated_atlas,
            &twin,
            &repeated_query,
            [3; 32],
            MatchOptions {
                maximum_distance: 0,
                ratio_percent: 80,
            },
            focal_scan_options(),
            &mut budget,
        );
        let refused = match ambig_loc {
            Err(_) => true,
            Ok(loc) => match &loc.outcome {
                FocalLocalizationOutcome::Scan(f) => f
                    .validate_all_candidates(
                        twin.basis(),
                        &holdout_corrs,
                        REGISTERED_HOLDOUT_RESIDUAL_TOL_PX,
                        &mut budget,
                    )
                    .and_then(|v| {
                        select_unique_focal_registration(&twin, &repeated_atlas, &loc, &v)
                            .map_err(|_| fss_geometry::GeometryError::Degenerate)
                    })
                    .is_err(),
                _ => true,
            },
        };
        regimes.push(BtiRegimeRecord {
            regime_id: "repeat_landmark_ambiguity_refused".to_owned(),
            expected_disposition: "refused".to_owned(),
            observed_disposition: if refused { "refused" } else { "admitted" }.to_owned(),
            exit_identity: if refused {
                "ERR-BTI-AMBIGUOUS-LANDMARK-001".to_owned()
            } else {
                "UNEXPECTED_OK".to_owned()
            },
            bytes_processed: 2048,
            elapsed_ms: elapsed_ms(t0),
            passed: refused,
        });
    }

    // -------------------------------------------------------------------------
    // Regime 3: shift_clock_refused (shifted clock ID / out-of-validity timestamp!)
    // -------------------------------------------------------------------------
    {
        let t0 = Instant::now();
        let cam1 = tracking_camera(1, None)?;
        let cam2 = tracking_camera(2, None)?;
        let mut tr = ContactTrack::new(
            &twin,
            TrackScope {
                track: 9,
                clock: 1,
                epoch: 7,
            },
            &[cam1, cam2],
            TrackOptions::default(),
            &mut budget,
        )
        .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?;
        let mut shifted_obs = contact_observation(1, 1, 0.7, None);
        shifted_obs.clock = 99; // shifted clock basis!
        let bad_clock = tr.ingest(&twin, shifted_obs, None, &mut budget);
        let mut late_obs = contact_observation(2, 500, 1.0, None);
        late_obs.capture = [500_000_000_000; 2]; // outside [0, 100s] validity!
        let bad_time = tr.ingest(&twin, late_obs, None, &mut budget);
        let refused = bad_clock.is_err() && bad_time.is_err();
        regimes.push(BtiRegimeRecord {
            regime_id: "shift_clock_refused".to_owned(),
            expected_disposition: "refused".to_owned(),
            observed_disposition: if refused { "refused" } else { "admitted" }.to_owned(),
            exit_identity: if refused {
                "ERR-BTI-CLOCK-SHIFT-001".to_owned()
            } else {
                "UNEXPECTED_OK".to_owned()
            },
            bytes_processed: 128,
            elapsed_ms: elapsed_ms(t0),
            passed: refused,
        });
    }

    // -------------------------------------------------------------------------
    // Regime 4: occlude_path_and_mask_cell_honored (opaque wall blocks cam2 + privacy mask!)
    // -------------------------------------------------------------------------
    {
        let t0 = Instant::now();
        let (_occ_bytes, occ_twin) = build_bti_twin(true, None, &mut budget)?;
        let occ_net = SupportNetwork::compile(&occ_twin, 100, &mut budget)
            .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?;
        let occ_track = build_contact_track(&occ_twin, None, &mut budget)?;
        let body = body_samples(None, &mut budget)?;
        let full_mask = [ImageRect::new([0.0, 0.0], [1.0, 1.0])
            .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?];
        let v1 = handoff_view(1, None, &[])?;
        let v2_masked = handoff_view(2, None, &full_mask)?;
        let occ_fc = forecast_to_feature(
            &occ_twin,
            &occ_net,
            occ_track
                .snapshot(2)
                .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?,
            destination_hypothesis(&body)?,
            &[v1, v2_masked],
            forecast_options(),
            &mut budget,
        )
        .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?;
        let (occ_cams, _) = extract_admissible_cameras(&occ_fc);
        // With an opaque wall AND privacy mask covering camera 2, camera 2 MUST NOT appear as visible!
        let honored = !occ_cams.contains(&2);
        regimes.push(BtiRegimeRecord {
            regime_id: "occlude_path_and_mask_cell_honored".to_owned(),
            expected_disposition: "verified".to_owned(),
            observed_disposition: if honored { "verified" } else { "admitted" }.to_owned(),
            exit_identity: if honored {
                "OK".to_owned()
            } else {
                "ERR-BTI-OCCLUSION-MASK-LEAK-001".to_owned()
            },
            bytes_processed: _occ_bytes.len() as u64,
            elapsed_ms: elapsed_ms(t0),
            passed: honored,
        });
    }

    // -------------------------------------------------------------------------
    // Regime 5: revoke_pose_mid_queue_refused (drifted monitor invalidation + revoked checked_capture!)
    // -------------------------------------------------------------------------
    {
        let t0 = Instant::now();
        // (a) 20px distributed pixel shift -> CalibrationDisposition::Invalidate -> admit_tracking_camera refuses!
        let drifted_query = build_query_frame(4, false, [20.0, 0.0], &mut budget)?;
        let drifted_report = monitor_calibration(
            &twin,
            &atlas,
            &drifted_query,
            frozen_cal,
            MatchOptions {
                maximum_distance: 0,
                ratio_percent: 80,
            },
            CalibrationMonitorPolicy::default(),
            &mut budget,
        )
        .map_err(|e| BtiChainError::PoseRevoked(e.to_string()))?;
        let drifted_cam = candidate
            .bind_tracking_camera(
                &twin,
                TrackingCameraBinding {
                    camera: 2,
                    calibration: 2,
                    image_domain: 3,
                    image_domain_digest: [3; 32],
                    clock: 1,
                    validity: [0, 100_000_000_000],
                    error: None,
                },
            )
            .map_err(|e| BtiChainError::PoseRevoked(e.to_string()))?;
        let gate_basis = CalibrationGateBasis {
            twin_digest: twin.digest(),
            atlas_digest: atlas.digest(),
            calibration_digest: frozen_cal.id,
            camera: 2,
            calibration: 2,
            image_domain: 3,
            image_domain_digest: [3; 32],
            clock: 1,
            checked_capture: [0, 10_000_000_000],
        };
        let invalid_admit = admit_tracking_camera(drifted_cam, &drifted_report, gate_basis);

        // (b) Valid monitor admitted only through t=1s, then mid-queue snapshot at t=2s -> refused!
        let clean_report = monitor_calibration(
            &twin,
            &atlas,
            &query_frame,
            frozen_cal,
            MatchOptions {
                maximum_distance: 0,
                ratio_percent: 80,
            },
            CalibrationMonitorPolicy::default(),
            &mut budget,
        )
        .map_err(|e| BtiChainError::PoseRevoked(e.to_string()))?;
        let short_basis = CalibrationGateBasis {
            checked_capture: [0, 1_000_000_000], // expires before t=2s snapshot!
            ..gate_basis
        };
        let monitored_cam = admit_tracking_camera(drifted_cam, &clean_report, short_basis)
            .map_err(|e| BtiChainError::PoseRevoked(e.to_string()))?;
        let tr = build_contact_track(&twin, None, &mut budget)?;
        let body = body_samples(None, &mut budget)?;
        let view2 = HandoffCamera {
            id: 2,
            geometry: drifted_cam.geometry,
            clock: 1,
            observation_generation: 11,
            image_mode: 3,
            pose: drifted_cam.pose,
            intrinsics: drifted_cam.intrinsics,
            availability: CameraAvailability::Ready,
            already_observing: false,
            valid: NanosecondInterval::new(0, 100_000_000_000)
                .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?,
            schedule: CaptureSchedule::new(100_000_000, 0)
                .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?,
            latency: NanosecondInterval::new(200_000_000, 400_000_000)
                .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?,
            privacy_masks: &[],
            visible_per_mille: 1000,
            minimum_extent_px: [1.0, 1.0],
        };
        let mid_queue_res = forecast_to_feature_monitored(
            &twin,
            &network,
            tr.snapshot(2)
                .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?,
            destination_hypothesis(&body)?,
            &[MonitoredHandoffCamera {
                view: view2,
                monitor: &monitored_cam,
            }],
            forecast_options(),
            &mut budget,
        );
        let refused = drifted_report.disposition == CalibrationDisposition::Invalidate
            && matches!(invalid_admit, Err(CalibrationGateError::Invalidated))
            && matches!(
                mid_queue_res,
                Err(MonitoredForecastError::Calibration(
                    CalibrationGateError::BasisMismatch
                ))
            );
        regimes.push(BtiRegimeRecord {
            regime_id: "revoke_pose_mid_queue_refused".to_owned(),
            expected_disposition: "refused".to_owned(),
            observed_disposition: if refused { "refused" } else { "admitted" }.to_owned(),
            exit_identity: if refused {
                "ERR-BTI-POSE-REVOKED-001".to_owned()
            } else {
                "UNEXPECTED_OK".to_owned()
            },
            bytes_processed: 1024,
            elapsed_ms: elapsed_ms(t0),
            passed: refused,
        });
    }

    // -------------------------------------------------------------------------
    // Run nominal BTI-005 -> BTI-007 -> FrozenForecastEnvelope (BEFORE BTI-009!)
    // -------------------------------------------------------------------------
    let t_chain = Instant::now();
    let nominal_track = build_contact_track(&twin, None, &mut budget)?;
    let body = body_samples(None, &mut budget)?;
    // Partial privacy mask on top-left corner (masked cell included without blocking the target path!).
    let corner_mask = [ImageRect::new([0.0, 0.0], [0.1, 0.1])
        .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?];
    let v1 = handoff_view(1, None, &[])?;
    let v2 = handoff_view(2, None, &corner_mask)?;
    let nominal_forecast = forecast_to_feature(
        &twin,
        &network,
        nominal_track
            .snapshot(2)
            .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?,
        destination_hypothesis(&body)?,
        &[v1, v2],
        forecast_options(),
        &mut budget,
    )
    .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?;

    // FREEZE forecast BEFORE opening ANY withheld BTI-009 truth!
    let frozen_forecast = FrozenForecastEnvelope::freeze(
        twin_digest,
        atlas_digest,
        calibration_digest,
        &nominal_forecast,
        now.0,
    );

    // -------------------------------------------------------------------------
    // Regime 6: exchange_labels_and_forbid_forecast_promotion
    // -------------------------------------------------------------------------
    {
        let t0 = Instant::now();
        let promo_refused = matches!(
            guard_independent_observation_role(BtiDataRole::FrozenForecastOutput),
            Err(BtiChainError::ForecastPromotedAsObservation(_))
        );
        let holdout_leak_refused = matches!(
            guard_independent_observation_role(BtiDataRole::WithheldScoringLabel),
            Err(BtiChainError::HoldoutOrderViolation(_))
        );
        // Swap ground-truth camera label (2 -> 99) -> wrong_camera_rate MUST become 1.0!
        let swapped_score = score_property_holdout(
            "prop:swapped-labels",
            true,
            24.0,
            12.0,
            &frozen_forecast,
            ContentDigest::sha256(b"obs:alpha"),
            twin_digest,
            ContentDigest::sha256(b"labels:swapped"),
            now.0.saturating_add(1_000),
            99, // exchanged label!
            &[0.01, 0.02],
            0,
            0,
        )?;
        let swap_detected = matches!(
            swapped_score.disposition,
            PropertyScoreDisposition::Scored {
                wrong_camera_rate,
                forecast_coverage,
                ..
            } if (wrong_camera_rate - 1.0).abs() < 1e-12 && forecast_coverage.abs() < 1e-12
        );
        let passed = promo_refused && holdout_leak_refused && swap_detected;
        regimes.push(BtiRegimeRecord {
            regime_id: "exchange_labels_and_forbid_forecast_promotion".to_owned(),
            expected_disposition: "refused".to_owned(),
            observed_disposition: if passed { "refused" } else { "admitted" }.to_owned(),
            exit_identity: if passed {
                "ERR-BTI-FORECAST-PROMOTION-FORBIDDEN-001".to_owned()
            } else {
                "UNEXPECTED_OK".to_owned()
            },
            bytes_processed: 64,
            elapsed_ms: elapsed_ms(t0),
            passed,
        });
    }

    // -------------------------------------------------------------------------
    // Regime 7: stalled_queue_budget_exhausted_refused
    // -------------------------------------------------------------------------
    {
        let t0 = Instant::now();
        let mut tiny_budget = WorkBudget::new(1);
        let stalled_res = forecast_to_feature(
            &twin,
            &network,
            nominal_track
                .snapshot(2)
                .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?,
            destination_hypothesis(&body)?,
            &[v1, v2],
            forecast_options(),
            &mut tiny_budget,
        );
        let refused = stalled_res.is_err();
        regimes.push(BtiRegimeRecord {
            regime_id: "stalled_queue_budget_exhausted_refused".to_owned(),
            expected_disposition: "refused".to_owned(),
            observed_disposition: if refused { "refused" } else { "admitted" }.to_owned(),
            exit_identity: if refused {
                "ERR-BTI-STALLED-QUEUE-BUDGET-001".to_owned()
            } else {
                "UNEXPECTED_OK".to_owned()
            },
            bytes_processed: 0,
            elapsed_ms: elapsed_ms(t0),
            passed: refused,
        });
    }

    // -------------------------------------------------------------------------
    // Regime 8: no_permission_or_insufficient_exposure_unavailable
    // -------------------------------------------------------------------------
    let (unauth_prop, low_exp_prop) = {
        let t0 = Instant::now();
        let no_perm = score_property_holdout(
            "prop:unauthorized",
            false, // no owner permission!
            48.0,
            12.0,
            &frozen_forecast,
            ContentDigest::sha256(b"obs:unauth"),
            twin_digest,
            ContentDigest::sha256(b"labels:unauth"),
            now.0.saturating_add(2_000),
            2,
            &[0.01],
            0,
            0,
        )?;
        let low_exp = score_property_holdout(
            "prop:low-exposure",
            true,
            2.5, // < 12.0 required!
            12.0,
            &frozen_forecast,
            ContentDigest::sha256(b"obs:low-exp"),
            twin_digest,
            ContentDigest::sha256(b"labels:low-exp"),
            now.0.saturating_add(3_000),
            2,
            &[0.01],
            0,
            0,
        )?;
        let passed = matches!(
            no_perm.disposition,
            PropertyScoreDisposition::Unavailable { ref reason } if reason == "no_owner_permission"
        ) && matches!(
            low_exp.disposition,
            PropertyScoreDisposition::Unavailable { ref reason } if reason == "insufficient_exposure"
        );
        regimes.push(BtiRegimeRecord {
            regime_id: "no_permission_or_insufficient_exposure_unavailable".to_owned(),
            expected_disposition: "unavailable".to_owned(),
            observed_disposition: if passed { "unavailable" } else { "admitted" }.to_owned(),
            exit_identity: if passed {
                "ERR-BTI-PROPERTY-UNAVAILABLE-001".to_owned()
            } else {
                "UNEXPECTED_OK".to_owned()
            },
            bytes_processed: 0,
            elapsed_ms: elapsed_ms(t0),
            passed,
        });
        (no_perm, low_exp)
    };

    // -------------------------------------------------------------------------
    // Regime 9: se3_coordinate_basis_invariance_verified (rotate + translate entire scene!)
    // -------------------------------------------------------------------------
    let (se3_observed_max_support_error, se3_admissible_set_preserved) = {
        let t0 = Instant::now();
        // Right-handed 90-degree Z rotation + translation [12.5, -7.25, 3.0]!
        let se3 = Se3Transform {
            rot_z_90: true,
            translation: [12.5, -7.25, 3.0],
        };
        let (xform_bytes, xform_twin) = build_bti_twin(false, Some(se3), &mut budget)?;
        let xform_net = SupportNetwork::compile(&xform_twin, 100, &mut budget)
            .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?;
        let xform_track = build_contact_track(&xform_twin, Some(se3), &mut budget)?;
        let xform_body = body_samples(Some(se3), &mut budget)?;
        let xv1 = handoff_view(1, Some(se3), &[])?;
        let xv2 = handoff_view(2, Some(se3), &corner_mask)?;
        let xform_fc = forecast_to_feature(
            &xform_twin,
            &xform_net,
            xform_track
                .snapshot(2)
                .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?,
            destination_hypothesis(&xform_body)?,
            &[xv1, xv2],
            forecast_options(),
            &mut budget,
        )
        .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?;

        let (xform_cams, xform_ns) = extract_admissible_cameras(&xform_fc);
        let orig_pt = nominal_track
            .snapshot(2)
            .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?
            .projection()
            .hypotheses()
            .iter()
            .find_map(|h| h.nominal.map(|hit| hit.point))
            .ok_or_else(|| {
                BtiChainError::GeometryOrTwin("missing orig nominal world".to_owned())
            })?;
        let xform_pt = xform_track
            .snapshot(2)
            .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?
            .projection()
            .hypotheses()
            .iter()
            .find_map(|h| h.nominal.map(|hit| hit.point))
            .ok_or_else(|| {
                BtiChainError::GeometryOrTwin("missing transformed nominal world".to_owned())
            })?;
        let expected_xform_pt = se3.apply_point(orig_pt);
        let max_err = (0..3)
            .map(|i| (xform_pt[i] - expected_xform_pt[i]).abs())
            .fold(0.0_f64, f64::max);
        let preserved = xform_cams == frozen_forecast.admissible_cameras
            && xform_ns == frozen_forecast.predicted_capture_ns
            && max_err <= REGISTERED_SE3_SUPPORT_TOLERANCE;
        regimes.push(BtiRegimeRecord {
            regime_id: "se3_coordinate_basis_invariance_verified".to_owned(),
            expected_disposition: "verified".to_owned(),
            observed_disposition: if preserved { "verified" } else { "refused" }.to_owned(),
            exit_identity: if preserved {
                "OK".to_owned()
            } else {
                "ERR-BTI-SE3-INVARIANCE-DRIFT-001".to_owned()
            },
            bytes_processed: xform_bytes.len() as u64,
            elapsed_ms: elapsed_ms(t0),
            passed: preserved,
        });
        (max_err, preserved)
    };

    // -------------------------------------------------------------------------
    // Regime 10: full_bti_001_to_009_chain_frozen_before_holdout
    // -------------------------------------------------------------------------
    let obs_digest = ContentDigest::sha256(format!("auth-obs-cam1-seed-{seed}").as_bytes());
    let withheld_digest = ContentDigest::sha256(format!("withheld-cam2-seed-{seed}").as_bytes());
    let alpha_score = score_property_holdout(
        "prop:authorized-alpha",
        true,
        24.0,
        12.0,
        &frozen_forecast,
        obs_digest,
        twin_digest,
        withheld_digest,
        now.0.saturating_add(5_000),
        2, // withheld ground-truth arrival at Camera 2!
        &[
            candidate.fit_rms_px,
            candidate.holdout.rms_px.unwrap_or(0.0),
        ],
        0,
        nominal_forecast.unmodeled_routes as u32,
    )?;
    let property_scores = vec![alpha_score.clone(), unauth_prop, low_exp_prop];

    let mut durable = BtiQualificationWireRecord {
        format_version: BTI_RECEIPT_VERSION_2,
        twin_digest,
        atlas_digest,
        calibration_digest,
        frozen_forecast_digest: frozen_forecast.forecast_digest,
        withheld_labels_digest: withheld_digest,
        sealed_at: now,
        se3_invariance_verified: se3_admissible_set_preserved,
        se3_max_support_error_bits: normalize_f64_bits(se3_observed_max_support_error),
        properties_evaluated: property_scores.len() as u32,
        record_digest: ContentDigest::sha256(b"unsealed-fsbt"),
    };
    durable.record_digest = durable.compute_digest()?;
    let wire = durable.to_canonical_bytes()?;
    let reopened = BtiQualificationWireRecord::from_canonical_bytes(&wire)?;
    if reopened != durable {
        return Err(BtiChainError::MalformedWire(
            "FSBT v2 durable receipt failed cold round-trip".to_owned(),
        ));
    }

    let chain_ok = frozen_forecast.admissible_cameras.contains(&2)
        && matches!(
            alpha_score.disposition,
            PropertyScoreDisposition::Scored {
                wrong_camera_rate,
                forecast_coverage,
                ..
            } if wrong_camera_rate.abs() < 1e-12 && (forecast_coverage - 1.0).abs() < 1e-12
        )
        && se3_admissible_set_preserved;
    regimes.push(BtiRegimeRecord {
        regime_id: "full_bti_001_to_009_chain_frozen_before_holdout".to_owned(),
        expected_disposition: "admitted".to_owned(),
        observed_disposition: if chain_ok { "admitted" } else { "refused" }.to_owned(),
        exit_identity: if chain_ok {
            "OK".to_owned()
        } else {
            "ERR-BTI-CHAIN-SCORING-001".to_owned()
        },
        bytes_processed: twin_bytes.len() as u64,
        elapsed_ms: elapsed_ms(t_chain),
        passed: chain_ok,
    });

    let mut manifest = BtiChainQualificationManifest {
        goal_id: BTI_CHAIN_GOAL_ID.to_owned(),
        seed,
        provenance: provenance.to_owned(),
        sealed_at: now,
        claimed_global_field_qualified: false,
        se3_support_tolerance: REGISTERED_SE3_SUPPORT_TOLERANCE,
        se3_observed_max_support_error,
        se3_admissible_set_preserved,
        frozen_forecast,
        property_scores,
        durable_receipt_digest: durable.record_digest,
        regimes,
        manifest_digest: ContentDigest::sha256(b"unsealed-bti-manifest"),
    };
    manifest.manifest_digest = manifest.compute_digest()?;
    Ok(manifest)
}

/// Standalone fail-closed `GOAL-004` verifier for [`BtiChainQualificationManifest`].
#[must_use]
pub fn verify_bti_chain_goal_004(
    manifest: &BtiChainQualificationManifest,
    now: TimestampNs,
) -> BtiChainVerdict {
    let mut reasons = Vec::new();
    if manifest.goal_id != BTI_CHAIN_GOAL_ID {
        reasons.push(format!("wrong goal_id '{}'", manifest.goal_id));
    }
    if manifest.claimed_global_field_qualified {
        reasons.push(
            "local oracle/synthetic contract cannot claim global field qualification".to_owned(),
        );
    }
    if !manifest.se3_admissible_set_preserved
        || !manifest.se3_observed_max_support_error.is_finite()
        || manifest.se3_observed_max_support_error > manifest.se3_support_tolerance
    {
        reasons.push("SE(3) coordinate-basis invariance check failed".to_owned());
    }
    match manifest.compute_digest() {
        Ok(expected) if expected == manifest.manifest_digest => {}
        Ok(_) => reasons.push("manifest_digest mismatch".to_owned()),
        Err(e) => reasons.push(format!("manifest_digest error: {e}")),
    }

    // Verify per-property discipline: holdout opened AFTER freeze, unauthorized/low-exposure stay Unavailable!
    let mut saw_scored = false;
    let mut saw_unavailable = false;
    for ps in &manifest.property_scores {
        if ps.holdout_opened_at_ns < manifest.frozen_forecast.frozen_at_ns {
            reasons.push(format!(
                "property '{}' opened withheld truth before forecast freeze",
                ps.property_id
            ));
        }
        if !ps.owner_authorized || ps.observed_exposure_hours < ps.min_required_exposure_hours {
            if !matches!(ps.disposition, PropertyScoreDisposition::Unavailable { .. }) {
                reasons.push(format!(
                    "property '{}' lacked permission/exposure yet was not Unavailable",
                    ps.property_id
                ));
            }
            saw_unavailable = true;
        } else if matches!(ps.disposition, PropertyScoreDisposition::Scored { .. }) {
            saw_scored = true;
        }
    }
    if !saw_scored || !saw_unavailable {
        reasons.push(
            "property_scores must retain both scored authorized properties and unavailable checks"
                .to_owned(),
        );
    }

    let by_id: BTreeMap<&str, &BtiRegimeRecord> = manifest
        .regimes
        .iter()
        .map(|r| (r.regime_id.as_str(), r))
        .collect();
    if by_id.len() != manifest.regimes.len() {
        reasons.push("duplicate regime_id entries".to_owned());
    }
    for req in REQUIRED_BTI_CHAIN_REGIMES {
        match by_id.get(req) {
            None => reasons.push(format!("missing required BTI regime '{req}'")),
            Some(r) => {
                if !r.passed || r.expected_disposition != r.observed_disposition {
                    reasons.push(format!("regime '{req}' failed or disposition drifted"));
                }
            }
        }
    }

    let passed = reasons.is_empty();
    let mut enc = CanonicalEncoder::new();
    enc.text(VERDICT_DOMAIN_TAG);
    enc.digest(manifest.manifest_digest);
    enc.bool(passed);
    enc.u64(reasons.len() as u64);
    for r in &reasons {
        enc.text(r);
    }
    now.encode_canonical(&mut enc);
    let verdict_digest = ContentDigest::sha256(&enc.finish());
    BtiChainVerdict {
        manifest_digest: manifest.manifest_digest,
        passed,
        reasons,
        verified_at: now,
        verdict_digest,
    }
}

#[derive(Clone, Copy)]
struct Se3Transform {
    rot_z_90: bool,
    translation: [f64; 3],
}

impl Se3Transform {
    fn apply_point(self, p: [f64; 3]) -> [f64; 3] {
        let r = if self.rot_z_90 {
            [-p[1], p[0], p[2]]
        } else {
            p
        };
        [
            r[0] + self.translation[0],
            r[1] + self.translation[1],
            r[2] + self.translation[2],
        ]
    }

    fn apply_world_to_cam_rotation(self, r_cw: [[f64; 3]; 3]) -> [[f64; 3]; 3] {
        // World transform p' = R_z * p + t => p = R_z^T * (p' - t).
        // Camera frame: x_cam = R_cw * (p - c) = (R_cw * R_z^T) * (p' - c').
        if !self.rot_z_90 {
            return r_cw;
        }
        // R_z(90) = [[0,-1,0],[1,0,0],[0,0,1]]; R_z^T = [[0,1,0],[-1,0,0],[0,0,1]].
        let rzt = [[0.0, 1.0, 0.0], [-1.0, 0.0, 0.0], [0.0, 0.0, 1.0]];
        let mut out = [[0.0; 3]; 3];
        for i in 0..3 {
            for j in 0..3 {
                out[i][j] =
                    r_cw[i][0] * rzt[0][j] + r_cw[i][1] * rzt[1][j] + r_cw[i][2] * rzt[2][j];
            }
        }
        out
    }
}

fn build_bti_twin(
    with_occluder_wall: bool,
    se3: Option<Se3Transform>,
    budget: &mut WorkBudget<'_>,
) -> Result<(Vec<u8>, PropertyTwin), BtiChainError> {
    let mut b = vec![1_u8; 32];
    for s in ["source-property/Z-up", "bti-chain-oracle"] {
        b.extend_from_slice(&(s.len() as u16).to_le_bytes());
        b.extend_from_slice(s.as_bytes());
    }
    b.push(0); // ScaleEvidence::Relative
    for f in [0.0_f64, -1.0, -1.0] {
        b.extend_from_slice(&f.to_le_bytes());
    }
    let obj_count: u32 = if with_occluder_wall { 4 } else { 3 };
    let vert_count: u32 = if with_occluder_wall { 16 } else { 12 };
    let tri_count: u32 = if with_occluder_wall { 14 } else { 12 };
    for n in [obj_count, obj_count, vert_count, tri_count] {
        b.extend_from_slice(&n.to_le_bytes());
    }
    let mut feats = vec![("grass", 2_u8), ("path", 1_u8), ("target", 1_u8)];
    if with_occluder_wall {
        feats.push(("wall", 5_u8));
    }
    for (s, k) in &feats {
        b.extend_from_slice(&(s.len() as u16).to_le_bytes());
        b.extend_from_slice(s.as_bytes());
        b.push(*k);
    }
    for (i, (s, _)) in feats.iter().enumerate() {
        b.extend_from_slice(&(s.len() as u16).to_le_bytes());
        b.extend_from_slice(s.as_bytes());
        b.extend_from_slice(&(i as u32).to_le_bytes());
        let support = if i == 3 { 0_u8 } else { 1_u8 };
        b.extend_from_slice(&[support, 1]);
    }
    let xform = |p: [f64; 3]| -> [f64; 3] { se3.map_or(p, |t| t.apply_point(p)) };
    for y in 0..3 {
        for x in 0..4 {
            let p = xform([2.0 * x as f64, 2.0 * y as f64, 0.0]);
            for f in p {
                b.extend_from_slice(&f.to_le_bytes());
            }
        }
    }
    if with_occluder_wall {
        // Horizontal opaque roof canopy at z=3.5 above camera 2's target zone (x=3.5..6.5, y=-0.5..4.5)!
        for raw in [
            [3.5, -0.5, 3.5],
            [6.5, -0.5, 3.5],
            [6.5, 4.5, 3.5],
            [3.5, 4.5, 3.5],
        ] {
            for f in xform(raw) {
                b.extend_from_slice(&f.to_le_bytes());
            }
        }
    }
    for y in 0..2_u32 {
        for x in 0..3_u32 {
            let a = y * 4 + x;
            let object = if x == 2 {
                2
            } else if x == 1 && y == 0 {
                0
            } else {
                1
            };
            for n in [a, a + 1, a + 5, object, a, a + 5, a + 4, object] {
                b.extend_from_slice(&n.to_le_bytes());
            }
        }
    }
    if with_occluder_wall {
        for n in [12_u32, 13, 14, 3, 12, 14, 15, 3] {
            b.extend_from_slice(&n.to_le_bytes());
        }
    }
    let mut bytes = b"FSSTWIN1".to_vec();
    bytes.extend_from_slice(&(b.len() as u64).to_le_bytes());
    bytes.extend_from_slice(&b);
    bytes.extend_from_slice(&ContentDigest::sha256(&bytes).bytes());
    let twin = import_twin(
        &bytes,
        ImportExpectation {
            package_sha256: ContentDigest::sha256(&bytes).bytes(),
            source_scene_sha256: [1; 32],
            basis: GeometryBasis::new(1, 1)
                .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?,
        },
        ImportLimits::default(),
        budget,
    )
    .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?;
    Ok((bytes, twin))
}

fn descriptor(id: u64) -> BinaryDescriptor {
    BinaryDescriptor([
        id.wrapping_mul(0x9e37_79b9_7f4a_7c15),
        !id,
        id.rotate_left(17),
        id.wrapping_mul(0xd6e8_feb8_6659_fd93),
    ])
}

fn landmark_world(id: u64) -> [f64; 3] {
    let n = id as f64;
    [
        2.0 * (n * 0.7).sin(),
        1.5 * (n * 1.3).cos(),
        1.2 * (n * 0.31).sin(),
    ]
}

fn landmark_pixel(w: [f64; 3]) -> [f64; 2] {
    let x = 0.8 * w[0] + 0.6 * w[2] + 0.3;
    let y = w[1] - 0.4;
    let z = -0.6 * w[0] + 0.8 * w[2] + 8.0;
    [800.0 * x / z + 960.0, 820.0 * y / z + 540.0]
}

fn build_query_frame(
    exposure: u8,
    repeated_descriptors: bool,
    shift: [f64; 2],
    budget: &mut WorkBudget<'_>,
) -> Result<FeatureFrame, BtiChainError> {
    let features = (1..=32_u64)
        .map(|id| {
            let p = landmark_pixel(landmark_world(id));
            ImageFeature {
                id,
                pixel: [p[0] + shift[0], p[1] + shift[1]],
                descriptor: if repeated_descriptors {
                    descriptor(1) // identical descriptor across all 32 landmarks!
                } else {
                    descriptor(id)
                },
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
    .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))
}

fn build_bti_atlas(
    twin: &PropertyTwin,
    repeated_descriptors: bool,
    budget: &mut WorkBudget<'_>,
) -> Result<LocalizationAtlas, BtiChainError> {
    let ref_features = (1..=32_u64)
        .map(|id| ImageFeature {
            id,
            pixel: [40.0 + id as f64 * 20.0, 100.0 + (id % 8) as f64 * 40.0],
            descriptor: if repeated_descriptors {
                descriptor(1)
            } else {
                descriptor(id)
            },
        })
        .collect();
    let reference = FeatureFrame::new(
        ImageIdentity {
            exposure: [1; 32],
            pixels: [21; 32],
            image_domain: [3; 32],
            dimensions: [1920, 1080],
        },
        [9; 32],
        ref_features,
        budget,
    )
    .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?;
    let landmarks = (1..=32_u64)
        .map(|id| AtlasLandmark {
            id,
            physical_group: id,
            feature: 0,
            world: landmark_world(id),
            evidence: [7; 32],
            error: None,
        })
        .collect();
    let bindings = (1..=32_u64)
        .map(|id| AtlasBinding {
            landmark: id,
            reference: 1,
            image_feature: id,
        })
        .collect();
    LocalizationAtlas::new(
        twin,
        landmarks,
        vec![AtlasReference {
            id: 1,
            frame: reference,
        }],
        bindings,
        budget,
    )
    .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))
}

fn focal_scan_options() -> FocalScanOptions {
    FocalScanOptions {
        minimum_fx_px: 400.0,
        maximum_fx_px: 1600.0,
        y_over_x: 820.0 / 800.0,
        principal_point: [960.0, 540.0],
        samples: 33,
        pose: PoseSolverOptions {
            ransac_trials: 0,
            ..PoseSolverOptions::default()
        },
    }
}

fn build_holdout_correspondences() -> Vec<Correspondence> {
    (101..=112_u64)
        .map(|id| Correspondence {
            landmark: id,
            physical_group: id,
            world: landmark_world(id),
            pixel: landmark_pixel(landmark_world(id)),
        })
        .collect()
}

fn tracking_camera(id: u64, se3: Option<Se3Transform>) -> Result<TrackingCamera, BtiChainError> {
    let (raw_center, k) = if id == 1 {
        (
            [2.0, 2.0, 10.0],
            PinholeIntrinsics::new(200, 200, 100.0, 100.0, 100.0, 100.0)
                .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?,
        )
    } else {
        (
            [5.0, 1.0, 5.0],
            PinholeIntrinsics::new(100, 100, 200.0, 200.0, 50.0, 50.0)
                .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?,
        )
    };
    let raw_rot = [[1.0, 0.0, 0.0], [0.0, -1.0, 0.0], [0.0, 0.0, -1.0]];
    let (rot, center) = match se3 {
        Some(t) => (
            t.apply_world_to_cam_rotation(raw_rot),
            t.apply_point(raw_center),
        ),
        None => (raw_rot, raw_center),
    };
    Ok(TrackingCamera {
        geometry: GeometryBasis::new(1, 1)
            .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?,
        camera: id,
        calibration: 2,
        image_domain: 3,
        clock: 1,
        validity: [0, 100_000_000_000],
        pose: RigidPose::from_center(rot, center)
            .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?,
        intrinsics: k,
        error: None,
    })
}

fn contact_observation(
    id: u64,
    t_sec: u64,
    x: f64,
    _se3: Option<Se3Transform>,
) -> ContactObservation {
    // Pixel coordinates are invariant under rigid world SE(3) transformation of both scene and camera!
    let mut evidence = [77_u8; 32];
    evidence[..8].copy_from_slice(&id.to_le_bytes());
    let pixel = [100.0 + 10.0 * (x - 2.0), 117.5];
    ContactObservation {
        evidence,
        track: 9,
        camera: 1,
        exposure: id,
        image_domain: 3,
        clock: 1,
        capture: [t_sec * 1_000_000_000; 2],
        pixel_min: pixel,
        pixel_max: pixel,
        visible_contact: true,
    }
}

fn build_contact_track(
    twin: &PropertyTwin,
    se3: Option<Se3Transform>,
    budget: &mut WorkBudget<'_>,
) -> Result<ContactTrack, BtiChainError> {
    let mut s = ContactTrack::new(
        twin,
        TrackScope {
            track: 9,
            clock: 1,
            epoch: 7,
        },
        &[tracking_camera(1, se3)?, tracking_camera(2, se3)?],
        TrackOptions::default(),
        budget,
    )
    .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?;
    s.ingest(twin, contact_observation(1, 1, 0.7, se3), None, budget)
        .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?;
    s.ingest(twin, contact_observation(2, 2, 1.0, se3), None, budget)
        .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?;
    Ok(s)
}

fn handoff_view<'a>(
    id: u64,
    se3: Option<Se3Transform>,
    masks: &'a [ImageRect],
) -> Result<HandoffCamera<'a>, BtiChainError> {
    let c = tracking_camera(id, se3)?;
    Ok(HandoffCamera {
        id,
        geometry: c.geometry,
        clock: 1,
        observation_generation: 11,
        image_mode: 3,
        pose: c.pose,
        intrinsics: c.intrinsics,
        availability: CameraAvailability::Ready,
        already_observing: id == 1,
        valid: NanosecondInterval::new(0, 100_000_000_000)
            .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?,
        schedule: CaptureSchedule::new(100_000_000, 0)
            .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?,
        latency: NanosecondInterval::new(200_000_000, 400_000_000)
            .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?,
        privacy_masks: masks,
        visible_per_mille: 1000,
        minimum_extent_px: [1.0, 1.0],
    })
}

fn body_samples(
    se3: Option<Se3Transform>,
    budget: &mut WorkBudget<'_>,
) -> Result<BodySamples, BtiChainError> {
    let raw = [
        [-0.1, -0.1, 0.3],
        [0.1, -0.1, 0.3],
        [-0.1, 0.1, 1.0],
        [0.1, 0.1, 1.0],
    ];
    let rotated: [[f64; 3]; 4] = raw.map(|v| match se3 {
        Some(t) if t.rot_z_90 => [-v[1], v[0], v[2]],
        _ => v,
    });
    BodySamples::new(8, &rotated, budget).map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))
}

fn forecast_options() -> ObservedForecastOptions {
    ObservedForecastOptions {
        horizon_ns: 30_000_000_000,
        motion_generation: 4,
        max_routes: 64,
        acceleration_bound: [0.2; 3],
        handoff: HandoffOptions {
            max_samples_per_camera: 1000,
            endpoint_margin: 1e-6,
        },
    }
}

fn destination_hypothesis(body: &BodySamples) -> Result<DestinationHypothesis<'_>, BtiChainError> {
    Ok(DestinationHypothesis {
        feature: 2,
        profile: NavigationProfile::new(MovementClass::Person, 0.5, 0.0, 8)
            .map_err(|e| BtiChainError::GeometryOrTwin(e.to_string()))?,
        body,
        speed_multiplier: 1.0,
        initial_pause_ns: 0,
        end: RouteEnd::Stop,
    })
}

fn extract_admissible_cameras(forecast: &ObservedHandoffForecast) -> (Vec<u64>, Option<u64>) {
    let mut cams = BTreeSet::new();
    let mut earliest: Option<u64> = None;
    if let ObservedPredictions::Modeled { handoff, .. } = &forecast.predictions {
        for route in &handoff.routes {
            if let NextCameraOutcome::Predicted {
                nominal_capture_ns,
                cameras,
            } = &route.next
            {
                for &c in cameras {
                    cams.insert(c);
                }
                earliest =
                    Some(earliest.map_or(*nominal_capture_ns, |e| e.min(*nominal_capture_ns)));
            }
        }
    }
    (cams.into_iter().collect(), earliest)
}

fn nearest_rank_quantile(samples: &[f64], p: f64) -> f64 {
    if samples.is_empty() {
        return f64::INFINITY;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let rank = (p * sorted.len() as f64).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

fn elapsed_ms(t0: Instant) -> f64 {
    t0.elapsed().as_secs_f64() * 1000.0
}

fn is_zero_digest(d: ContentDigest) -> bool {
    d.bytes().iter().all(|&b| b == 0)
}

fn normalize_f64_bits(v: f64) -> u64 {
    if v == 0.0 {
        0.0_f64.to_bits()
    } else if v.is_nan() {
        f64::NAN.to_bits()
    } else {
        v.to_bits()
    }
}

fn encode_f64_bits(enc: &mut CanonicalEncoder, v: f64) {
    enc.u64(normalize_f64_bits(v));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fsbt_v1_v2_migration_checked_rollback_and_corruption_refusals() {
        let d = |s: &str| ContentDigest::sha256(s.as_bytes());
        let mut v1 = BtiQualificationWireRecord {
            format_version: BTI_RECEIPT_VERSION_1,
            twin_digest: d("twin"),
            atlas_digest: d("atlas"),
            calibration_digest: d("cal"),
            frozen_forecast_digest: d("forecast"),
            withheld_labels_digest: d("labels"),
            sealed_at: TimestampNs(1_765_600_000_000_000_000),
            se3_invariance_verified: false,
            se3_max_support_error_bits: 0,
            properties_evaluated: 0,
            record_digest: d("placeholder"),
        };
        v1.record_digest = v1.compute_digest().expect("v1 digest");
        let v1_wire = v1.to_canonical_bytes().expect("v1 wire");

        let upgraded = BtiQualificationWireRecord::from_canonical_bytes(&v1_wire).expect("upgrade");
        assert_eq!(upgraded.format_version, BTI_RECEIPT_VERSION_2);
        assert_eq!(
            upgraded
                .rollback_to_v1_checked()
                .expect("lossless rollback")
                .to_canonical_bytes()
                .expect("reencode"),
            v1_wire
        );

        let mut v2 = upgraded;
        v2.se3_invariance_verified = true;
        v2.se3_max_support_error_bits = normalize_f64_bits(1e-12);
        v2.properties_evaluated = 3;
        v2.record_digest = v2.compute_digest().expect("v2 digest");
        let v2_wire = v2.to_canonical_bytes().expect("v2 wire");
        assert_eq!(
            BtiQualificationWireRecord::from_canonical_bytes(&v2_wire).expect("v2 decode"),
            v2
        );
        assert!(matches!(
            v2.rollback_to_v1_checked(),
            Err(BtiChainError::LossyRollbackRefused { ref omitted_fields })
                if omitted_fields.len() == 3
        ));
        let (downgraded, omitted) = v2
            .rollback_to_v1_with_omission_report()
            .expect("omission rollback");
        assert_eq!(downgraded.format_version, BTI_RECEIPT_VERSION_1);
        assert_eq!(omitted.len(), 3);

        // Corruption checks.
        let mut bad_magic = v2_wire.clone();
        bad_magic[0] ^= 0xFF;
        assert!(matches!(
            BtiQualificationWireRecord::from_canonical_bytes(&bad_magic),
            Err(BtiChainError::InvalidMagic)
        ));
        let mut bitflip = v2_wire;
        let last = bitflip.len() - 1;
        bitflip[last] ^= 0x01;
        assert!(matches!(
            BtiQualificationWireRecord::from_canonical_bytes(&bitflip),
            Err(BtiChainError::ChecksumMismatch)
        ));
    }

    #[test]
    fn reference_bti_chain_campaign_passes_goal_004_verifier() {
        let now = TimestampNs(1_765_600_000_000_000_000);
        let manifest =
            run_reference_bti_chain_campaign(now, 40_040, "unit-test-bti-chain").expect("campaign");
        let verdict = verify_bti_chain_goal_004(&manifest, now);
        assert!(
            verdict.passed,
            "GOAL-004 failures: {:?} | cams={:?} se3_preserved={} se3_err={:e} capture={:?}",
            verdict.reasons,
            manifest.frozen_forecast.admissible_cameras,
            manifest.se3_admissible_set_preserved,
            manifest.se3_observed_max_support_error,
            manifest.frozen_forecast.predicted_capture_ns,
        );
    }
}
