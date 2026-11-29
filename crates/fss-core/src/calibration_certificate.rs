#![forbid(unsafe_code)]
//! `CalibrationCertificateV1` (`schemas/calibration_certificate.v1.json`,
//! `SCHEMA-CALIBRATION-CERT-001`).
//!
//! Semantic plane: `"authority"`.
//!
//! Canonical machine contract for an immutable multi-sensor geometric and temporal
//! calibration certificate pinning:
//! - exact `certificateId`, strictly positive immutable `generation`, and `worldFrame`;
//! - bounded, canonically ordered per-sensor `intrinsicsDigest`, orthonormal right-handed
//!   4x4 homogeneous rigid `extrinsics`, finite `timeOffsetNs`, and `uncertainty` vector
//!   (6..=36 entries, with diagonal variance non-negativity and 6x6 symmetry/Cauchy-Schwarz
//!   checks);
//! - explicit `coverage` (`protectedVolumeDigest`, `observedFractionLowerBound` in `[0, 1]`,
//!   `blindSpotDigest`);
//! - monotonic `residuals` (`0 <= reprojectionP50Px <= reprojectionP95Px`,
//!   `timeAlignmentP95Ms >= 0`);
//! - bounded `validity` window (`expiresAtNs > issuedAtNs`) and canonical `invalidators`;
//! - retained `evidenceRoot`.
//!
//! Compatibility rule (`registries/SCHEMAS.md`):
//! `generation immutable; invalidation creates new state`.
//! Same-generation mutations and silent generation downgrades are refused by
//! [`CalibrationCertificateV1::verify_generation_transition`]. A calibration certificate
//! carries authority state for geometric/temporal interpretation and NEVER grants effect
//! authority.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use crate::digest::Sha256Hasher;
use crate::json_input::{self, Value};
use crate::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    ContractError, RecoveryClass,
};

/// Magic 8-byte header for canonical `CalibrationCertificateV1` binary wire envelopes.
pub const CALIBRATION_CERT_WIRE_MAGIC: [u8; 8] = *b"FSSCLC01";
/// Current format version for `CalibrationCertificateV1` binary wire envelopes.
pub const CALIBRATION_CERT_FORMAT_VERSION: u32 = 1;
/// Hard upper bound on serialized `CalibrationCertificateV1` binary wire bytes (128 KiB).
pub const MAX_CALIBRATION_CERT_WIRE_BYTES: usize = 128 * 1024;
/// Maximum UTF-8 byte length of `certificateId`.
pub const MAX_CALIBRATION_CERT_ID_LEN: usize = 128;
/// Maximum UTF-8 byte length of `worldFrame` (matches `maxLength: 128` in schema).
pub const MAX_CALIBRATION_WORLD_FRAME_LEN: usize = 128;
/// Maximum UTF-8 byte length of one `sensorId`.
pub const MAX_CALIBRATION_SENSOR_ID_LEN: usize = 128;
/// Maximum sensors in one `CalibrationCertificateV1`.
pub const MAX_CALIBRATION_CERT_SENSORS: usize = 128;
/// Maximum invalidator entries in one `CalibrationCertificateV1`.
pub const MAX_CALIBRATION_CERT_INVALIDATORS: usize = 64;
/// Maximum UTF-8 byte length of one invalidator entry.
pub const MAX_CALIBRATION_INVALIDATOR_LEN: usize = 128;
/// Minimum entries in per-sensor `uncertainty` vector (matches `minItems: 6`).
pub const MIN_CALIBRATION_UNCERTAINTY_LEN: usize = 6;
/// Maximum entries in per-sensor `uncertainty` vector (matches `maxItems: 36`).
pub const MAX_CALIBRATION_UNCERTAINTY_LEN: usize = 36;

const WIRE_HEADER_BYTES: usize = 16;
const WIRE_CHECKSUM_BYTES: usize = 32;
const HOMOGENEOUS_BOTTOM_ROW_TOL: f64 = 1e-6;
const ORTHONORMAL_TOL: f64 = 1e-4;
const COVARIANCE_SYMMETRY_TOL: f64 = 1e-6;
const COVARIANCE_CAUCHY_TOL: f64 = 1e-9;

/// Typed codec, validation, and compatibility errors for `SCHEMA-CALIBRATION-CERT-001`
/// (`fss.calibration_certificate.v1`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CalibrationCertificateCodecError {
    /// Underlying contract validation failure.
    Contract(ContractError),
    /// Schema identity in JSON did not match [`CalibrationCertificateV1::SCHEMA`].
    SchemaMismatch {
        /// Expected schema identity.
        expected: &'static str,
        /// Observed schema identity.
        observed: String,
    },
    /// Wire envelope magic header did not match [`CALIBRATION_CERT_WIRE_MAGIC`].
    InvalidMagic,
    /// Wire envelope carried an unsupported format version.
    UnsupportedVersion {
        /// Unsupported version tag observed on the wire.
        version: u32,
    },
    /// Trailing SHA-256 checksum verification failed.
    ChecksumMismatch,
    /// Encoded or offered wire payload exceeded [`MAX_CALIBRATION_CERT_WIRE_BYTES`].
    WireTooLarge {
        /// Observed wire length in bytes.
        observed: usize,
        /// Configured hard maximum in bytes.
        maximum: usize,
    },
    /// Structural JSON, physical invariant, or binary envelope error.
    MalformedPayload(String),
    /// Compatibility rule violated (`generation immutable; invalidation creates new state`).
    CompatibilityViolation(String),
    /// Certificate queried before `issuedAtNs` or at/after `expiresAtNs`.
    OutsideValidityWindow {
        /// Query timestamp in nanoseconds.
        queried_at_ns: i64,
        /// Certificate `issuedAtNs`.
        issued_at_ns: i64,
        /// Certificate `expiresAtNs`.
        expires_at_ns: i64,
    },
}

impl CalibrationCertificateCodecError {
    /// Stable error identity aligned with `registries/ERRORS.md`.
    #[must_use]
    pub const fn error_id(&self) -> &'static str {
        match self {
            Self::Contract(_) => "ERR-CALIBRATION-CERT-CONTRACT-001",
            Self::SchemaMismatch { .. }
            | Self::InvalidMagic
            | Self::UnsupportedVersion { .. }
            | Self::WireTooLarge { .. } => "ERR-SCHEMA-UNSUPPORTED-001",
            Self::ChecksumMismatch => "ERR-NEG-CHECKSUM-MISMATCH-001",
            Self::MalformedPayload(_) => "ERR-CALIBRATION-CERT-MALFORMED-001",
            Self::CompatibilityViolation(_) => "ERR-CALIBRATION-CERT-COMPAT-001",
            Self::OutsideValidityWindow { .. } => "ERR-CALIBRATION-INVALID-001",
        }
    }

    /// Deterministic operator/agent recovery class.
    #[must_use]
    pub const fn recovery_class(&self) -> RecoveryClass {
        RecoveryClass::OperatorActionRequired
    }
}

impl fmt::Display for CalibrationCertificateCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Contract(err) => write!(f, "calibration certificate contract error: {err}"),
            Self::SchemaMismatch { expected, observed } => write!(
                f,
                "calibration certificate schema mismatch: expected '{expected}', observed '{observed}'"
            ),
            Self::InvalidMagic => write!(f, "calibration certificate wire magic mismatch"),
            Self::UnsupportedVersion { version } => {
                write!(
                    f,
                    "unsupported calibration certificate wire version {version}"
                )
            }
            Self::ChecksumMismatch => write!(f, "calibration certificate wire checksum mismatch"),
            Self::WireTooLarge { observed, maximum } => write!(
                f,
                "calibration certificate wire length {observed} exceeds maximum {maximum}"
            ),
            Self::MalformedPayload(detail) => {
                write!(f, "malformed calibration certificate: {detail}")
            }
            Self::CompatibilityViolation(detail) => {
                write!(
                    f,
                    "calibration certificate compatibility violation: {detail}"
                )
            }
            Self::OutsideValidityWindow {
                queried_at_ns,
                issued_at_ns,
                expires_at_ns,
            } => write!(
                f,
                "calibration certificate outside validity window [{issued_at_ns}, {expires_at_ns}) at {queried_at_ns}"
            ),
        }
    }
}

impl Error for CalibrationCertificateCodecError {}

impl From<ContractError> for CalibrationCertificateCodecError {
    fn from(value: ContractError) -> Self {
        Self::Contract(value)
    }
}

/// Classification of a verified transition between two [`CalibrationCertificateV1`] states.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CalibrationTransitionKind {
    /// Same generation and identical canonical digest (generation immutability satisfied).
    IdenticalSameGeneration {
        /// Preserved generation number.
        generation: u64,
        /// Canonical digest shared by both certificates.
        digest: ContentDigest,
    },
    /// Invalidation or recalibration created a genuinely new state at a strictly higher generation.
    SupersededNewState {
        /// Superseded prior generation.
        prior_generation: u64,
        /// Newly issued generation (strictly greater than `prior_generation`).
        new_generation: u64,
        /// Canonical digest of the prior certificate.
        prior_digest: ContentDigest,
        /// Canonical digest of the new certificate.
        new_digest: ContentDigest,
    },
}

/// One sensor entry inside [`CalibrationCertificateV1`].
#[derive(Clone, Debug, PartialEq)]
pub struct CalibrationSensorEntryV1 {
    sensor_id: String,
    intrinsics_digest: ContentDigest,
    extrinsics: [f64; 16],
    time_offset_ns: f64,
    uncertainty: Vec<f64>,
}

/// Unvalidated sensor entry parameters passed to [`CalibrationSensorEntryV1::new`].
#[derive(Clone, Debug, PartialEq)]
pub struct CalibrationSensorEntryV1Params {
    /// Stable sensor identifier.
    pub sensor_id: String,
    /// Content digest of the bound intrinsics certificate (`sha256:...`).
    pub intrinsics_digest: ContentDigest,
    /// Row-major 4x4 homogeneous rigid transform `[R | t; 0 0 0 1]` into `worldFrame`.
    pub extrinsics: [f64; 16],
    /// Sensor clock offset relative to reference clock in nanoseconds.
    pub time_offset_ns: f64,
    /// Pose/calibration uncertainty vector (6..=36 entries; e.g. 6 diagonal variances or 6x6 covariance).
    pub uncertainty: Vec<f64>,
}

impl CalibrationSensorEntryV1 {
    /// Constructs and validates one sensor calibration entry.
    pub fn new(
        params: CalibrationSensorEntryV1Params,
    ) -> Result<Self, CalibrationCertificateCodecError> {
        validate_identifier(
            &params.sensor_id,
            "sensorId",
            MAX_CALIBRATION_SENSOR_ID_LEN,
            false,
        )?;
        let extrinsics = validate_and_normalize_extrinsics(params.extrinsics)?;
        let time_offset_ns = normalize_finite_f64(params.time_offset_ns, "timeOffsetNs")?;
        let uncertainty = validate_and_normalize_uncertainty(params.uncertainty)?;
        Ok(Self {
            sensor_id: params.sensor_id,
            intrinsics_digest: params.intrinsics_digest,
            extrinsics,
            time_offset_ns,
            uncertainty,
        })
    }

    /// Stable sensor identifier.
    #[must_use]
    pub fn sensor_id(&self) -> &str {
        &self.sensor_id
    }

    /// Content digest of the bound intrinsics certificate.
    #[must_use]
    pub const fn intrinsics_digest(&self) -> ContentDigest {
        self.intrinsics_digest
    }

    /// Validated row-major 4x4 rigid homogeneous extrinsics matrix.
    #[must_use]
    pub const fn extrinsics(&self) -> &[f64; 16] {
        &self.extrinsics
    }

    /// Finite sensor clock offset in nanoseconds.
    #[must_use]
    pub const fn time_offset_ns(&self) -> f64 {
        self.time_offset_ns
    }

    /// Validated uncertainty vector (`6..=36` entries).
    #[must_use]
    pub fn uncertainty(&self) -> &[f64] {
        &self.uncertainty
    }

    fn encode_canonical_inner(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.sensor_id);
        encoder.digest(self.intrinsics_digest);
        for v in self.extrinsics {
            encoder.u64(normalize_zero_bits(v));
        }
        encoder.u64(normalize_zero_bits(self.time_offset_ns));
        encoder.u64(self.uncertainty.len() as u64);
        for v in &self.uncertainty {
            encoder.u64(normalize_zero_bits(*v));
        }
    }

    fn decode_canonical_inner(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let sensor_id = decoder.text()?.to_owned();
        let intrinsics_digest = decoder.digest()?;
        let mut extrinsics = [0.0_f64; 16];
        for slot in &mut extrinsics {
            *slot = decode_canonical_f64(decoder)?;
        }
        let time_offset_ns = decode_canonical_f64(decoder)?;
        let raw_len = decoder.u64()?;
        let len = usize::try_from(raw_len).map_err(|_| ContractError::CountBoundExceeded)?;
        if !(MIN_CALIBRATION_UNCERTAINTY_LEN..=MAX_CALIBRATION_UNCERTAINTY_LEN).contains(&len)
            || len.saturating_mul(8) > decoder.remaining()
        {
            return Err(ContractError::CountBoundExceeded);
        }
        let mut uncertainty = Vec::with_capacity(len);
        for _ in 0..len {
            uncertainty.push(decode_canonical_f64(decoder)?);
        }
        Self::new(CalibrationSensorEntryV1Params {
            sensor_id,
            intrinsics_digest,
            extrinsics,
            time_offset_ns,
            uncertainty,
        })
        .map_err(|err| match err {
            CalibrationCertificateCodecError::Contract(c) => c,
            _ => ContractError::InvalidDigest,
        })
    }
}

/// Protected-volume and blind-spot coverage summary inside [`CalibrationCertificateV1`].
#[derive(Clone, Debug, PartialEq)]
pub struct CalibrationCoverageV1 {
    protected_volume_digest: ContentDigest,
    observed_fraction_lower_bound: f64,
    blind_spot_digest: ContentDigest,
}

impl CalibrationCoverageV1 {
    /// Constructs and validates coverage bounds.
    pub fn new(
        protected_volume_digest: ContentDigest,
        observed_fraction_lower_bound: f64,
        blind_spot_digest: ContentDigest,
    ) -> Result<Self, CalibrationCertificateCodecError> {
        let fraction =
            normalize_finite_f64(observed_fraction_lower_bound, "observedFractionLowerBound")?;
        if !(0.0..=1.0).contains(&fraction) {
            return Err(CalibrationCertificateCodecError::MalformedPayload(
                "observedFractionLowerBound must be within [0, 1]".to_owned(),
            ));
        }
        Ok(Self {
            protected_volume_digest,
            observed_fraction_lower_bound: fraction,
            blind_spot_digest,
        })
    }

    /// Digest of the protected volume geometry.
    #[must_use]
    pub const fn protected_volume_digest(&self) -> ContentDigest {
        self.protected_volume_digest
    }

    /// Conservative lower bound on observed protected-volume fraction in `[0.0, 1.0]`.
    #[must_use]
    pub const fn observed_fraction_lower_bound(&self) -> f64 {
        self.observed_fraction_lower_bound
    }

    /// Digest of the computed blind-spot volume geometry.
    #[must_use]
    pub const fn blind_spot_digest(&self) -> ContentDigest {
        self.blind_spot_digest
    }
}

/// Reprojection and temporal alignment residuals inside [`CalibrationCertificateV1`].
#[derive(Clone, Debug, PartialEq)]
pub struct CalibrationResidualsV1 {
    reprojection_p50_px: f64,
    reprojection_p95_px: f64,
    time_alignment_p95_ms: f64,
}

impl CalibrationResidualsV1 {
    /// Constructs and validates non-negative, quantile-monotonic residuals.
    pub fn new(
        reprojection_p50_px: f64,
        reprojection_p95_px: f64,
        time_alignment_p95_ms: f64,
    ) -> Result<Self, CalibrationCertificateCodecError> {
        let p50 = normalize_non_negative_f64(reprojection_p50_px, "reprojectionP50Px")?;
        let p95 = normalize_non_negative_f64(reprojection_p95_px, "reprojectionP95Px")?;
        if p95 < p50 {
            return Err(CalibrationCertificateCodecError::MalformedPayload(
                "reprojectionP95Px must be greater than or equal to reprojectionP50Px".to_owned(),
            ));
        }
        let time_p95 = normalize_non_negative_f64(time_alignment_p95_ms, "timeAlignmentP95Ms")?;
        Ok(Self {
            reprojection_p50_px: p50,
            reprojection_p95_px: p95,
            time_alignment_p95_ms: time_p95,
        })
    }

    /// Median (p50) reprojection error in pixels.
    #[must_use]
    pub const fn reprojection_p50_px(&self) -> f64 {
        self.reprojection_p50_px
    }

    /// 95th-percentile (p95) reprojection error in pixels.
    #[must_use]
    pub const fn reprojection_p95_px(&self) -> f64 {
        self.reprojection_p95_px
    }

    /// 95th-percentile (p95) time alignment residual in milliseconds.
    #[must_use]
    pub const fn time_alignment_p95_ms(&self) -> f64 {
        self.time_alignment_p95_ms
    }
}

/// Explicit validity interval and invalidator triggers inside [`CalibrationCertificateV1`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CalibrationValidityV1 {
    issued_at_ns: i64,
    expires_at_ns: i64,
    invalidators: Vec<String>,
}

impl CalibrationValidityV1 {
    /// Constructs and validates a validity interval and its bounded unique invalidator list.
    ///
    /// Invalidators are canonically sorted ascending; duplicate invalidator names are refused.
    pub fn new(
        issued_at_ns: i64,
        expires_at_ns: i64,
        invalidators: Vec<String>,
    ) -> Result<Self, CalibrationCertificateCodecError> {
        if expires_at_ns <= issued_at_ns {
            return Err(CalibrationCertificateCodecError::MalformedPayload(
                "validity.expiresAtNs must be strictly greater than validity.issuedAtNs".to_owned(),
            ));
        }
        if invalidators.len() > MAX_CALIBRATION_CERT_INVALIDATORS {
            return Err(CalibrationCertificateCodecError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let mut seen = BTreeSet::new();
        for item in &invalidators {
            validate_identifier(
                item,
                "validity.invalidators[]",
                MAX_CALIBRATION_INVALIDATOR_LEN,
                false,
            )?;
            if !seen.insert(item.clone()) {
                return Err(CalibrationCertificateCodecError::MalformedPayload(format!(
                    "duplicate invalidator '{item}'"
                )));
            }
        }
        Ok(Self {
            issued_at_ns,
            expires_at_ns,
            invalidators: seen.into_iter().collect(),
        })
    }

    /// Inclusive issuance timestamp in nanoseconds.
    #[must_use]
    pub const fn issued_at_ns(&self) -> i64 {
        self.issued_at_ns
    }

    /// Exclusive expiration timestamp in nanoseconds.
    #[must_use]
    pub const fn expires_at_ns(&self) -> i64 {
        self.expires_at_ns
    }

    /// Canonically sorted unique invalidator condition identifiers.
    #[must_use]
    pub fn invalidators(&self) -> &[String] {
        &self.invalidators
    }

    /// Returns `true` iff `now_ns` lies inside the half-open interval `[issued_at_ns, expires_at_ns)`.
    #[must_use]
    pub const fn is_valid_at(&self, now_ns: i64) -> bool {
        now_ns >= self.issued_at_ns && now_ns < self.expires_at_ns
    }
}

/// Complete validated parameters for constructing a [`CalibrationCertificateV1`].
#[derive(Clone, Debug, PartialEq)]
pub struct CalibrationCertificateV1Params {
    /// Stable unique certificate identifier (forbids `"latest"`).
    pub certificate_id: String,
    /// Strictly positive immutable generation number (`>= 1`).
    pub generation: u64,
    /// Metric world coordinate frame name (1..=128 bytes).
    pub world_frame: String,
    /// Non-empty set of calibrated sensors (sorted canonically by `sensorId`, unique IDs required).
    pub sensors: Vec<CalibrationSensorEntryV1>,
    /// Protected-volume and blind-spot coverage summary.
    pub coverage: CalibrationCoverageV1,
    /// Reprojection and temporal alignment residual summary.
    pub residuals: CalibrationResidualsV1,
    /// Validity window and invalidator list.
    pub validity: CalibrationValidityV1,
    /// Content-addressed root digest over retained calibration evidence.
    pub evidence_root: ContentDigest,
}

/// Canonical immutable calibration certificate (`SCHEMA-CALIBRATION-CERT-001`,
/// `fss.calibration_certificate.v1`).
#[derive(Clone, Debug, PartialEq)]
pub struct CalibrationCertificateV1 {
    certificate_id: String,
    generation: u64,
    world_frame: String,
    sensors: Vec<CalibrationSensorEntryV1>,
    coverage: CalibrationCoverageV1,
    residuals: CalibrationResidualsV1,
    validity: CalibrationValidityV1,
    evidence_root: ContentDigest,
}

impl CalibrationCertificateV1 {
    /// Registered schema identity (`registries/SCHEMAS.md`, `SCHEMA-CALIBRATION-CERT-001`).
    pub const SCHEMA: &'static str = "fss.calibration_certificate.v1";
    /// Registered canonical digest domain (`SCHEMA-DOMAIN-CALIBRATION-CERTIFICATE-001`).
    pub const DIGEST_DOMAIN: &'static str = "fss.calibration_certificate.record.v1";

    /// Constructs and validates an immutable [`CalibrationCertificateV1`].
    ///
    /// Sensors are sorted canonically by `sensor_id`; duplicate sensor identities are rejected.
    pub fn new(
        params: CalibrationCertificateV1Params,
    ) -> Result<Self, CalibrationCertificateCodecError> {
        validate_identifier(
            &params.certificate_id,
            "certificateId",
            MAX_CALIBRATION_CERT_ID_LEN,
            true,
        )?;
        if params.generation == 0 {
            return Err(CalibrationCertificateCodecError::MalformedPayload(
                "generation must be >= 1".to_owned(),
            ));
        }
        validate_identifier(
            &params.world_frame,
            "worldFrame",
            MAX_CALIBRATION_WORLD_FRAME_LEN,
            false,
        )?;
        if params.sensors.is_empty() {
            return Err(CalibrationCertificateCodecError::MalformedPayload(
                "sensors must contain at least one calibrated sensor".to_owned(),
            ));
        }
        if params.sensors.len() > MAX_CALIBRATION_CERT_SENSORS {
            return Err(CalibrationCertificateCodecError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }

        let mut by_sensor: BTreeMap<String, CalibrationSensorEntryV1> = BTreeMap::new();
        for sensor in params.sensors {
            if by_sensor.contains_key(sensor.sensor_id()) {
                return Err(CalibrationCertificateCodecError::MalformedPayload(format!(
                    "duplicate sensorId '{}'",
                    sensor.sensor_id()
                )));
            }
            by_sensor.insert(sensor.sensor_id.clone(), sensor);
        }

        Ok(Self {
            certificate_id: params.certificate_id,
            generation: params.generation,
            world_frame: params.world_frame,
            sensors: by_sensor.into_values().collect(),
            coverage: params.coverage,
            residuals: params.residuals,
            validity: params.validity,
            evidence_root: params.evidence_root,
        })
    }

    /// Stable certificate identifier.
    #[must_use]
    pub fn certificate_id(&self) -> &str {
        &self.certificate_id
    }

    /// Strictly positive immutable calibration generation (`>= 1`).
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// World coordinate frame identifier.
    #[must_use]
    pub fn world_frame(&self) -> &str {
        &self.world_frame
    }

    /// Canonically sorted per-sensor calibration entries.
    #[must_use]
    pub fn sensors(&self) -> &[CalibrationSensorEntryV1] {
        &self.sensors
    }

    /// Looks up one sensor entry by exact `sensor_id` using binary search on canonical order.
    #[must_use]
    pub fn sensor(&self, sensor_id: &str) -> Option<&CalibrationSensorEntryV1> {
        self.sensors
            .binary_search_by(|entry| entry.sensor_id.as_str().cmp(sensor_id))
            .ok()
            .map(|idx| &self.sensors[idx])
    }

    /// Protected-volume and blind-spot coverage summary.
    #[must_use]
    pub const fn coverage(&self) -> &CalibrationCoverageV1 {
        &self.coverage
    }

    /// Reprojection and temporal alignment residuals.
    #[must_use]
    pub const fn residuals(&self) -> &CalibrationResidualsV1 {
        &self.residuals
    }

    /// Validity interval and invalidator triggers.
    #[must_use]
    pub const fn validity(&self) -> &CalibrationValidityV1 {
        &self.validity
    }

    /// Retained evidence root digest.
    #[must_use]
    pub const fn evidence_root(&self) -> ContentDigest {
        self.evidence_root
    }

    /// A calibration certificate is authority state for geometric/temporal interpretation and
    /// never grants effect authority.
    #[must_use]
    pub const fn grants_effect_authority(&self) -> bool {
        false
    }

    /// Verifies that `now_ns` falls within `[issued_at_ns, expires_at_ns)`.
    pub fn verify_validity_at(&self, now_ns: i64) -> Result<(), CalibrationCertificateCodecError> {
        if self.validity.is_valid_at(now_ns) {
            Ok(())
        } else {
            Err(CalibrationCertificateCodecError::OutsideValidityWindow {
                queried_at_ns: now_ns,
                issued_at_ns: self.validity.issued_at_ns,
                expires_at_ns: self.validity.expires_at_ns,
            })
        }
    }

    /// Domain-separated canonical SHA-256 digest of the certificate.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        let mut encoder = CanonicalEncoder::new();
        self.encode_canonical(&mut encoder);
        ContentDigest::sha256(&encoder.finish())
    }

    /// Enforces the schema compatibility rule:
    /// `generation immutable; invalidation creates new state`.
    ///
    /// - If `self.generation == prior.generation`: digests MUST match identically (no in-place
    ///   mutation of an existing generation).
    /// - If `self.generation > prior.generation`: `certificate_id` and canonical `digest` MUST
    ///   both advance so invalidation/recalibration creates a genuinely new state.
    /// - If `self.generation < prior.generation`: refused (no silent generation downgrade).
    pub fn verify_generation_transition(
        &self,
        prior: &Self,
    ) -> Result<CalibrationTransitionKind, CalibrationCertificateCodecError> {
        let prior_digest = prior.digest();
        let new_digest = self.digest();
        if self.generation < prior.generation {
            return Err(CalibrationCertificateCodecError::CompatibilityViolation(
                format!(
                    "calibration generation downgrade refused: prior={} -> candidate={}",
                    prior.generation, self.generation
                ),
            ));
        }
        if self.generation == prior.generation {
            if new_digest != prior_digest {
                return Err(CalibrationCertificateCodecError::CompatibilityViolation(
                    format!(
                        "generation {} is immutable: digest drift {} -> {}",
                        self.generation, prior_digest, new_digest
                    ),
                ));
            }
            return Ok(CalibrationTransitionKind::IdenticalSameGeneration {
                generation: self.generation,
                digest: new_digest,
            });
        }
        if self.certificate_id == prior.certificate_id {
            return Err(CalibrationCertificateCodecError::CompatibilityViolation(
                format!(
                    "superseding generation {} -> {} must mint a new certificateId (reused '{}')",
                    prior.generation, self.generation, self.certificate_id
                ),
            ));
        }
        if new_digest == prior_digest {
            return Err(CalibrationCertificateCodecError::CompatibilityViolation(
                "superseding generation failed to produce a distinct certificate state".to_owned(),
            ));
        }
        Ok(CalibrationTransitionKind::SupersededNewState {
            prior_generation: prior.generation,
            new_generation: self.generation,
            prior_digest,
            new_digest,
        })
    }

    /// Serializes the certificate into a versioned, checksum-protected canonical binary envelope.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, CalibrationCertificateCodecError> {
        let mut encoder = CanonicalEncoder::new();
        self.encode_canonical(&mut encoder);
        let body = encoder.finish_checked()?;
        let total = WIRE_HEADER_BYTES
            .saturating_add(body.len())
            .saturating_add(WIRE_CHECKSUM_BYTES);
        if total > MAX_CALIBRATION_CERT_WIRE_BYTES {
            return Err(CalibrationCertificateCodecError::WireTooLarge {
                observed: total,
                maximum: MAX_CALIBRATION_CERT_WIRE_BYTES,
            });
        }
        let body_len = u32::try_from(body.len()).map_err(|_| {
            CalibrationCertificateCodecError::WireTooLarge {
                observed: total,
                maximum: MAX_CALIBRATION_CERT_WIRE_BYTES,
            }
        })?;
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&CALIBRATION_CERT_WIRE_MAGIC);
        out.extend_from_slice(&CALIBRATION_CERT_FORMAT_VERSION.to_be_bytes());
        out.extend_from_slice(&body_len.to_be_bytes());
        out.extend_from_slice(&body);
        let checksum = wire_checksum(&out)?;
        out.extend_from_slice(&checksum);
        Ok(out)
    }

    /// Decodes a [`CalibrationCertificateV1`] from a versioned, checksum-protected wire envelope.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CalibrationCertificateCodecError> {
        if bytes.len() > MAX_CALIBRATION_CERT_WIRE_BYTES {
            return Err(CalibrationCertificateCodecError::WireTooLarge {
                observed: bytes.len(),
                maximum: MAX_CALIBRATION_CERT_WIRE_BYTES,
            });
        }
        if bytes.len() < WIRE_HEADER_BYTES + WIRE_CHECKSUM_BYTES {
            return Err(CalibrationCertificateCodecError::MalformedPayload(
                "wire envelope shorter than header and checksum".to_owned(),
            ));
        }
        if bytes[0..8] != CALIBRATION_CERT_WIRE_MAGIC {
            return Err(CalibrationCertificateCodecError::InvalidMagic);
        }
        let version = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if version != CALIBRATION_CERT_FORMAT_VERSION {
            return Err(CalibrationCertificateCodecError::UnsupportedVersion { version });
        }
        let body_len = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
        let expected_len = WIRE_HEADER_BYTES
            .checked_add(body_len)
            .and_then(|n| n.checked_add(WIRE_CHECKSUM_BYTES))
            .ok_or_else(|| {
                CalibrationCertificateCodecError::MalformedPayload(
                    "wire body length overflow".to_owned(),
                )
            })?;
        if bytes.len() != expected_len {
            return Err(CalibrationCertificateCodecError::MalformedPayload(format!(
                "wire envelope length {} does not match header-declared length {}",
                bytes.len(),
                expected_len
            )));
        }
        let split = WIRE_HEADER_BYTES + body_len;
        let expected_checksum = wire_checksum(&bytes[..split])?;
        if bytes[split..] != expected_checksum {
            return Err(CalibrationCertificateCodecError::ChecksumMismatch);
        }
        let mut decoder = CanonicalDecoder::new(&bytes[WIRE_HEADER_BYTES..split]);
        let cert = Self::decode_canonical(&mut decoder)?;
        if !decoder.is_empty() {
            return Err(CalibrationCertificateCodecError::MalformedPayload(
                "trailing bytes after canonical calibration certificate body".to_owned(),
            ));
        }
        Ok(cert)
    }

    /// Renders canonical compact JSON with sorted object keys conforming strictly to
    /// `schemas/calibration_certificate.v1.json`.
    #[must_use]
    pub fn to_canonical_json(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push('{');
        push_kv_str(&mut out, "certificateId", &self.certificate_id);
        out.push(',');
        push_key(&mut out, "coverage");
        out.push('{');
        push_kv_str(
            &mut out,
            "blindSpotDigest",
            &self.coverage.blind_spot_digest.to_string(),
        );
        out.push(',');
        push_key(&mut out, "observedFractionLowerBound");
        push_f64(&mut out, self.coverage.observed_fraction_lower_bound);
        out.push(',');
        push_kv_str(
            &mut out,
            "protectedVolumeDigest",
            &self.coverage.protected_volume_digest.to_string(),
        );
        out.push('}');
        out.push(',');
        push_kv_str(&mut out, "evidenceRoot", &self.evidence_root.to_string());
        out.push(',');
        push_key(&mut out, "generation");
        out.push_str(&self.generation.to_string());
        out.push(',');
        push_key(&mut out, "residuals");
        out.push('{');
        push_key(&mut out, "reprojectionP50Px");
        push_f64(&mut out, self.residuals.reprojection_p50_px);
        out.push(',');
        push_key(&mut out, "reprojectionP95Px");
        push_f64(&mut out, self.residuals.reprojection_p95_px);
        out.push(',');
        push_key(&mut out, "timeAlignmentP95Ms");
        push_f64(&mut out, self.residuals.time_alignment_p95_ms);
        out.push('}');
        out.push(',');
        push_kv_str(&mut out, "schema", Self::SCHEMA);
        out.push(',');
        push_key(&mut out, "sensors");
        out.push('[');
        for (idx, sensor) in self.sensors.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push('{');
            push_key(&mut out, "extrinsics");
            push_f64_array(&mut out, &sensor.extrinsics);
            out.push(',');
            push_kv_str(
                &mut out,
                "intrinsicsDigest",
                &sensor.intrinsics_digest.to_string(),
            );
            out.push(',');
            push_kv_str(&mut out, "sensorId", &sensor.sensor_id);
            out.push(',');
            push_key(&mut out, "timeOffsetNs");
            push_f64(&mut out, sensor.time_offset_ns);
            out.push(',');
            push_key(&mut out, "uncertainty");
            push_f64_array(&mut out, &sensor.uncertainty);
            out.push('}');
        }
        out.push(']');
        out.push(',');
        push_key(&mut out, "validity");
        out.push('{');
        push_key(&mut out, "expiresAtNs");
        out.push_str(&self.validity.expires_at_ns.to_string());
        out.push(',');
        push_key(&mut out, "invalidators");
        out.push('[');
        for (idx, inv) in self.validity.invalidators.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_escaped_str(&mut out, inv);
        }
        out.push(']');
        out.push(',');
        push_key(&mut out, "issuedAtNs");
        out.push_str(&self.validity.issued_at_ns.to_string());
        out.push('}');
        out.push(',');
        push_kv_str(&mut out, "worldFrame", &self.world_frame);
        out.push('}');
        out
    }

    /// Strictly parses JSON conforming to `schemas/calibration_certificate.v1.json`.
    ///
    /// Rejects unknown properties (`additionalProperties: false`), duplicate JSON keys,
    /// wrong schema identity, missing required fields, non-finite/out-of-range numbers,
    /// non-rigid extrinsics, invalid covariance, inverted validity windows, and duplicate
    /// sensors or invalidators.
    pub fn from_json(text: &str) -> Result<Self, CalibrationCertificateCodecError> {
        let value = json_input::parse(text)
            .map_err(|e| CalibrationCertificateCodecError::MalformedPayload(e.to_string()))?;
        Self::from_json_value(&value)
    }

    /// Strictly decodes a parsed [`json_input::Value`] conforming to
    /// `schemas/calibration_certificate.v1.json`.
    pub fn from_json_value(value: &Value) -> Result<Self, CalibrationCertificateCodecError> {
        let obj = value.object().ok_or_else(|| {
            CalibrationCertificateCodecError::MalformedPayload(
                "calibration certificate root must be a JSON object".to_owned(),
            )
        })?;
        reject_unknown_keys(
            obj,
            "calibration_certificate",
            &[
                "schema",
                "certificateId",
                "generation",
                "worldFrame",
                "sensors",
                "coverage",
                "residuals",
                "validity",
                "evidenceRoot",
            ],
        )?;

        let schema = req_str(obj, "schema")?;
        if schema != Self::SCHEMA {
            return Err(CalibrationCertificateCodecError::SchemaMismatch {
                expected: Self::SCHEMA,
                observed: schema.to_owned(),
            });
        }
        let certificate_id = req_str(obj, "certificateId")?.to_owned();
        let generation = req_u64(obj, "generation")?;
        let world_frame = req_str(obj, "worldFrame")?.to_owned();

        let sensors_arr = req_array(obj, "sensors")?;
        if sensors_arr.is_empty() {
            return Err(CalibrationCertificateCodecError::MalformedPayload(
                "sensors must contain at least one element".to_owned(),
            ));
        }
        if sensors_arr.len() > MAX_CALIBRATION_CERT_SENSORS {
            return Err(CalibrationCertificateCodecError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let mut sensors = Vec::with_capacity(sensors_arr.len());
        for (idx, item) in sensors_arr.iter().enumerate() {
            sensors.push(parse_sensor_entry(item, idx)?);
        }

        let coverage_obj = req_object(obj, "coverage")?;
        reject_unknown_keys(
            coverage_obj,
            "coverage",
            &[
                "protectedVolumeDigest",
                "observedFractionLowerBound",
                "blindSpotDigest",
            ],
        )?;
        let protected_volume_digest =
            ContentDigest::parse(req_str(coverage_obj, "protectedVolumeDigest")?)?;
        let observed_fraction_lower_bound = req_f64(coverage_obj, "observedFractionLowerBound")?;
        let blind_spot_digest = ContentDigest::parse(req_str(coverage_obj, "blindSpotDigest")?)?;
        let coverage = CalibrationCoverageV1::new(
            protected_volume_digest,
            observed_fraction_lower_bound,
            blind_spot_digest,
        )?;

        let residuals_obj = req_object(obj, "residuals")?;
        reject_unknown_keys(
            residuals_obj,
            "residuals",
            &[
                "reprojectionP50Px",
                "reprojectionP95Px",
                "timeAlignmentP95Ms",
            ],
        )?;
        let reprojection_p50_px = req_f64(residuals_obj, "reprojectionP50Px")?;
        let reprojection_p95_px = req_f64(residuals_obj, "reprojectionP95Px")?;
        let time_alignment_p95_ms = req_f64(residuals_obj, "timeAlignmentP95Ms")?;
        let residuals = CalibrationResidualsV1::new(
            reprojection_p50_px,
            reprojection_p95_px,
            time_alignment_p95_ms,
        )?;

        let validity_obj = req_object(obj, "validity")?;
        reject_unknown_keys(
            validity_obj,
            "validity",
            &["issuedAtNs", "expiresAtNs", "invalidators"],
        )?;
        let issued_at_ns = req_i64(validity_obj, "issuedAtNs")?;
        let expires_at_ns = req_i64(validity_obj, "expiresAtNs")?;
        let invalidators_arr = req_array(validity_obj, "invalidators")?;
        if invalidators_arr.len() > MAX_CALIBRATION_CERT_INVALIDATORS {
            return Err(CalibrationCertificateCodecError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let mut invalidators = Vec::with_capacity(invalidators_arr.len());
        for (idx, item) in invalidators_arr.iter().enumerate() {
            let text = item.text().ok_or_else(|| {
                CalibrationCertificateCodecError::MalformedPayload(format!(
                    "validity.invalidators[{idx}] must be string"
                ))
            })?;
            invalidators.push(text.to_owned());
        }
        let validity = CalibrationValidityV1::new(issued_at_ns, expires_at_ns, invalidators)?;

        let evidence_root = ContentDigest::parse(req_str(obj, "evidenceRoot")?)?;

        Self::new(CalibrationCertificateV1Params {
            certificate_id,
            generation,
            world_frame,
            sensors,
            coverage,
            residuals,
            validity,
            evidence_root,
        })
    }
}

impl CanonicalEncode for CalibrationCertificateV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(Self::DIGEST_DOMAIN);
        encoder.text(&self.certificate_id);
        encoder.u64(self.generation);
        encoder.text(&self.world_frame);
        encoder.u64(self.sensors.len() as u64);
        for sensor in &self.sensors {
            sensor.encode_canonical_inner(encoder);
        }
        encoder.digest(self.coverage.protected_volume_digest);
        encoder.u64(normalize_zero_bits(
            self.coverage.observed_fraction_lower_bound,
        ));
        encoder.digest(self.coverage.blind_spot_digest);
        encoder.u64(normalize_zero_bits(self.residuals.reprojection_p50_px));
        encoder.u64(normalize_zero_bits(self.residuals.reprojection_p95_px));
        encoder.u64(normalize_zero_bits(self.residuals.time_alignment_p95_ms));
        encoder.i128(i128::from(self.validity.issued_at_ns));
        encoder.i128(i128::from(self.validity.expires_at_ns));
        encoder.u64(self.validity.invalidators.len() as u64);
        for inv in &self.validity.invalidators {
            encoder.text(inv);
        }
        encoder.digest(self.evidence_root);
    }
}

impl CanonicalDecode for CalibrationCertificateV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let domain = decoder.text()?;
        if domain != Self::DIGEST_DOMAIN {
            return Err(ContractError::InvalidIdentifier);
        }
        let certificate_id = decoder.text()?.to_owned();
        let generation = decoder.u64()?;
        let world_frame = decoder.text()?.to_owned();

        let raw_sensor_count = decoder.u64()?;
        let sensor_count =
            usize::try_from(raw_sensor_count).map_err(|_| ContractError::CountBoundExceeded)?;
        if sensor_count == 0
            || sensor_count > MAX_CALIBRATION_CERT_SENSORS
            || sensor_count.saturating_mul(16) > decoder.remaining()
        {
            return Err(ContractError::CountBoundExceeded);
        }
        let mut sensors = Vec::with_capacity(sensor_count);
        for _ in 0..sensor_count {
            let entry = CalibrationSensorEntryV1::decode_canonical_inner(decoder)?;
            if sensors
                .last()
                .is_some_and(|prev: &CalibrationSensorEntryV1| prev.sensor_id >= entry.sensor_id)
            {
                return Err(ContractError::NonCanonicalOrdering);
            }
            sensors.push(entry);
        }

        let protected_volume_digest = decoder.digest()?;
        let observed_fraction_lower_bound = decode_canonical_f64(decoder)?;
        let blind_spot_digest = decoder.digest()?;
        let coverage = CalibrationCoverageV1::new(
            protected_volume_digest,
            observed_fraction_lower_bound,
            blind_spot_digest,
        )
        .map_err(map_codec_to_contract)?;

        let reprojection_p50_px = decode_canonical_f64(decoder)?;
        let reprojection_p95_px = decode_canonical_f64(decoder)?;
        let time_alignment_p95_ms = decode_canonical_f64(decoder)?;
        let residuals = CalibrationResidualsV1::new(
            reprojection_p50_px,
            reprojection_p95_px,
            time_alignment_p95_ms,
        )
        .map_err(map_codec_to_contract)?;

        let issued_at_raw = decoder.i128()?;
        let expires_at_raw = decoder.i128()?;
        let issued_at_ns =
            i64::try_from(issued_at_raw).map_err(|_| ContractError::InvalidDigest)?;
        let expires_at_ns =
            i64::try_from(expires_at_raw).map_err(|_| ContractError::InvalidDigest)?;
        let raw_inv_count = decoder.u64()?;
        let inv_count =
            usize::try_from(raw_inv_count).map_err(|_| ContractError::CountBoundExceeded)?;
        if inv_count > MAX_CALIBRATION_CERT_INVALIDATORS
            || inv_count.saturating_mul(4) > decoder.remaining()
        {
            return Err(ContractError::CountBoundExceeded);
        }
        let mut invalidators = Vec::with_capacity(inv_count);
        for _ in 0..inv_count {
            let item = decoder.text()?.to_owned();
            if invalidators
                .last()
                .is_some_and(|prev: &String| prev >= &item)
            {
                return Err(ContractError::NonCanonicalOrdering);
            }
            invalidators.push(item);
        }
        let validity = CalibrationValidityV1::new(issued_at_ns, expires_at_ns, invalidators)
            .map_err(map_codec_to_contract)?;

        let evidence_root = decoder.digest()?;

        Self::new(CalibrationCertificateV1Params {
            certificate_id,
            generation,
            world_frame,
            sensors,
            coverage,
            residuals,
            validity,
            evidence_root,
        })
        .map_err(map_codec_to_contract)
    }
}

fn map_codec_to_contract(err: CalibrationCertificateCodecError) -> ContractError {
    match err {
        CalibrationCertificateCodecError::Contract(c) => c,
        _ => ContractError::InvalidDigest,
    }
}

fn wire_checksum(prefix: &[u8]) -> Result<[u8; 32], ContractError> {
    let mut hasher = Sha256Hasher::new();
    hasher.update(CalibrationCertificateV1::DIGEST_DOMAIN.as_bytes());
    hasher.update(&[0]);
    hasher.update(prefix);
    hasher.finalize()
}

fn validate_identifier(
    value: &str,
    field: &str,
    max_len: usize,
    forbid_latest: bool,
) -> Result<(), CalibrationCertificateCodecError> {
    if value.is_empty() || value.len() > max_len {
        return Err(CalibrationCertificateCodecError::MalformedPayload(format!(
            "{field} length must be within 1..={max_len}"
        )));
    }
    if value.trim() != value {
        return Err(CalibrationCertificateCodecError::MalformedPayload(format!(
            "{field} must not have leading or trailing whitespace"
        )));
    }
    if value.chars().any(is_forbidden_identifier_char) {
        return Err(CalibrationCertificateCodecError::MalformedPayload(format!(
            "{field} must not contain control or invisible/bidi formatting characters"
        )));
    }
    if forbid_latest
        && value
            .to_ascii_lowercase()
            .split(|c: char| !c.is_alphanumeric())
            .any(|tok| tok == "latest")
    {
        return Err(CalibrationCertificateCodecError::MalformedPayload(format!(
            "{field} must not reference floating alias 'latest'"
        )));
    }
    Ok(())
}

fn is_forbidden_identifier_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

fn normalize_finite_f64(value: f64, field: &str) -> Result<f64, CalibrationCertificateCodecError> {
    if !value.is_finite() {
        return Err(CalibrationCertificateCodecError::MalformedPayload(format!(
            "{field} must be finite"
        )));
    }
    Ok(if value == 0.0 { 0.0 } else { value })
}

fn normalize_non_negative_f64(
    value: f64,
    field: &str,
) -> Result<f64, CalibrationCertificateCodecError> {
    let norm = normalize_finite_f64(value, field)?;
    if norm < 0.0 {
        return Err(CalibrationCertificateCodecError::MalformedPayload(format!(
            "{field} must be >= 0"
        )));
    }
    Ok(norm)
}

fn normalize_zero_bits(value: f64) -> u64 {
    let norm = if value == 0.0 { 0.0 } else { value };
    norm.to_bits()
}

fn decode_canonical_f64(decoder: &mut CanonicalDecoder<'_>) -> Result<f64, ContractError> {
    let bits = decoder.u64()?;
    let val = f64::from_bits(bits);
    if !val.is_finite() || (val == 0.0 && bits != 0.0_f64.to_bits()) {
        return Err(ContractError::InvalidDigest);
    }
    Ok(val)
}

fn validate_and_normalize_extrinsics(
    raw: [f64; 16],
) -> Result<[f64; 16], CalibrationCertificateCodecError> {
    let mut m = [0.0_f64; 16];
    for (idx, &v) in raw.iter().enumerate() {
        m[idx] = normalize_finite_f64(v, "sensors[].extrinsics[]")?;
    }
    if m[12].abs() > HOMOGENEOUS_BOTTOM_ROW_TOL
        || m[13].abs() > HOMOGENEOUS_BOTTOM_ROW_TOL
        || m[14].abs() > HOMOGENEOUS_BOTTOM_ROW_TOL
        || (m[15] - 1.0).abs() > HOMOGENEOUS_BOTTOM_ROW_TOL
    {
        return Err(CalibrationCertificateCodecError::MalformedPayload(
            "extrinsics bottom row must be [0, 0, 0, 1]".to_owned(),
        ));
    }
    let r = [[m[0], m[1], m[2]], [m[4], m[5], m[6]], [m[8], m[9], m[10]]];
    for i in 0..3 {
        for j in 0..3 {
            let dot = r[0][i] * r[0][j] + r[1][i] * r[1][j] + r[2][i] * r[2][j];
            let target = if i == j { 1.0 } else { 0.0 };
            if (dot - target).abs() > ORTHONORMAL_TOL {
                return Err(CalibrationCertificateCodecError::MalformedPayload(
                    "extrinsics 3x3 rotation block is not orthonormal".to_owned(),
                ));
            }
        }
    }
    let det = r[0][0] * (r[1][1] * r[2][2] - r[1][2] * r[2][1])
        - r[0][1] * (r[1][0] * r[2][2] - r[1][2] * r[2][0])
        + r[0][2] * (r[1][0] * r[2][1] - r[1][1] * r[2][0]);
    if (det - 1.0).abs() > ORTHONORMAL_TOL {
        return Err(CalibrationCertificateCodecError::MalformedPayload(format!(
            "extrinsics 3x3 rotation determinant must be +1 (observed {det:.6})"
        )));
    }
    Ok(m)
}

fn validate_and_normalize_uncertainty(
    raw: Vec<f64>,
) -> Result<Vec<f64>, CalibrationCertificateCodecError> {
    if !(MIN_CALIBRATION_UNCERTAINTY_LEN..=MAX_CALIBRATION_UNCERTAINTY_LEN).contains(&raw.len()) {
        return Err(CalibrationCertificateCodecError::MalformedPayload(format!(
            "uncertainty length {} must be within {}..={}",
            raw.len(),
            MIN_CALIBRATION_UNCERTAINTY_LEN,
            MAX_CALIBRATION_UNCERTAINTY_LEN
        )));
    }
    let mut out = Vec::with_capacity(raw.len());
    for v in raw {
        out.push(normalize_finite_f64(v, "sensors[].uncertainty[]")?);
    }
    match out.len() {
        6 => {
            for (idx, &v) in out.iter().enumerate() {
                if v < 0.0 {
                    return Err(CalibrationCertificateCodecError::MalformedPayload(format!(
                        "diagonal uncertainty[{idx}] must be >= 0"
                    )));
                }
            }
        }
        21 => {
            // Packed upper-triangular 6x6 covariance: diagonal positions 0, 6, 11, 15, 18, 20.
            let diag_idx = [0_usize, 6, 11, 15, 18, 20];
            for &idx in &diag_idx {
                if out[idx] < 0.0 {
                    return Err(CalibrationCertificateCodecError::MalformedPayload(format!(
                        "packed covariance diagonal uncertainty[{idx}] must be >= 0"
                    )));
                }
            }
            let mut mat = [[0.0_f64; 6]; 6];
            for r in 0..6 {
                mat[r][r] = out[diag_idx[r]];
                for c in (r + 1)..6 {
                    let pos = diag_idx[r] + (c - r);
                    let cov = out[pos];
                    let diag_prod = out[diag_idx[r]] * out[diag_idx[c]];
                    if cov * cov > diag_prod + COVARIANCE_CAUCHY_TOL * (1.0 + diag_prod) {
                        return Err(CalibrationCertificateCodecError::MalformedPayload(format!(
                            "packed 6x6 covariance violates Cauchy-Schwarz bound at ({r},{c})"
                        )));
                    }
                    mat[r][c] = cov;
                    mat[c][r] = cov;
                }
            }
            if !is_symmetric_6x6_psd(&mat) {
                return Err(CalibrationCertificateCodecError::MalformedPayload(
                    "packed 6x6 covariance matrix is not positive semidefinite".to_owned(),
                ));
            }
        }
        36 => {
            let mut mat = [[0.0_f64; 6]; 6];
            for i in 0..6 {
                let diag = out[i * 6 + i];
                if diag < 0.0 {
                    return Err(CalibrationCertificateCodecError::MalformedPayload(format!(
                        "covariance diagonal ({i},{i}) must be >= 0"
                    )));
                }
                mat[i][i] = diag;
            }
            for r in 0..6 {
                for c in (r + 1)..6 {
                    let a = out[r * 6 + c];
                    let b = out[c * 6 + r];
                    let scale = 1.0 + a.abs().max(b.abs());
                    if (a - b).abs() > COVARIANCE_SYMMETRY_TOL * scale {
                        return Err(CalibrationCertificateCodecError::MalformedPayload(format!(
                            "6x6 covariance matrix is not symmetric at ({r},{c})"
                        )));
                    }
                    let diag_prod = out[r * 6 + r] * out[c * 6 + c];
                    if a * a > diag_prod + COVARIANCE_CAUCHY_TOL * (1.0 + diag_prod) {
                        return Err(CalibrationCertificateCodecError::MalformedPayload(format!(
                            "6x6 covariance violates Cauchy-Schwarz bound at ({r},{c})"
                        )));
                    }
                    let sym = 0.5 * (a + b);
                    mat[r][c] = sym;
                    mat[c][r] = sym;
                }
            }
            if !is_symmetric_6x6_psd(&mat) {
                return Err(CalibrationCertificateCodecError::MalformedPayload(
                    "6x6 covariance matrix is not positive semidefinite".to_owned(),
                ));
            }
        }
        _ => {}
    }
    Ok(out)
}

/// Complete-diagonal-pivoting Cholesky positive-semidefinite check for symmetric 6x6 covariance.
fn is_symmetric_6x6_psd(m: &[[f64; 6]; 6]) -> bool {
    let mut a = *m;
    let mut max_diag = 0.0_f64;
    for (i, row) in a.iter().enumerate() {
        if row[i] < 0.0 || !row[i].is_finite() {
            return false;
        }
        max_diag = max_diag.max(row[i]);
    }
    let tol = 1e-9 * (1.0 + max_diag);
    let residual_tol = 1e-6 * (1.0 + max_diag);
    let mut active = [true; 6];
    for _ in 0..6 {
        let mut pivot_idx = None;
        let mut pivot_val = f64::NEG_INFINITY;
        for (i, row) in a.iter().enumerate() {
            if active[i] && row[i] > pivot_val {
                pivot_val = row[i];
                pivot_idx = Some(i);
            }
        }
        let Some(p) = pivot_idx else {
            break;
        };
        if !pivot_val.is_finite() || pivot_val < -tol {
            return false;
        }
        if pivot_val <= tol {
            for i in 0..6 {
                if !active[i] {
                    continue;
                }
                if !a[i][i].is_finite() || a[i][i] < -tol {
                    return false;
                }
                for j in 0..6 {
                    if active[j] && (!a[i][j].is_finite() || a[i][j].abs() > residual_tol) {
                        return false;
                    }
                }
            }
            break;
        }
        active[p] = false;
        for i in 0..6 {
            if !active[i] {
                continue;
            }
            let factor = a[i][p] / pivot_val;
            for j in 0..6 {
                if !active[j] {
                    continue;
                }
                a[i][j] -= factor * a[p][j];
            }
        }
    }
    true
}

fn parse_sensor_entry(
    value: &Value,
    idx: usize,
) -> Result<CalibrationSensorEntryV1, CalibrationCertificateCodecError> {
    let obj = value.object().ok_or_else(|| {
        CalibrationCertificateCodecError::MalformedPayload(format!(
            "sensors[{idx}] must be a JSON object"
        ))
    })?;
    reject_unknown_keys(
        obj,
        &format!("sensors[{idx}]"),
        &[
            "sensorId",
            "intrinsicsDigest",
            "extrinsics",
            "timeOffsetNs",
            "uncertainty",
        ],
    )?;
    let sensor_id = req_str(obj, "sensorId")?.to_owned();
    let intrinsics_digest = ContentDigest::parse(req_str(obj, "intrinsicsDigest")?)?;
    let ext_arr = req_array(obj, "extrinsics")?;
    if ext_arr.len() != 16 {
        return Err(CalibrationCertificateCodecError::MalformedPayload(format!(
            "sensors[{idx}].extrinsics must have exactly 16 numbers"
        )));
    }
    let mut extrinsics = [0.0_f64; 16];
    for (j, item) in ext_arr.iter().enumerate() {
        extrinsics[j] = parse_json_f64(item, &format!("sensors[{idx}].extrinsics[{j}]"))?;
    }
    let time_offset_ns = req_f64(obj, "timeOffsetNs")?;
    let unc_arr = req_array(obj, "uncertainty")?;
    if !(MIN_CALIBRATION_UNCERTAINTY_LEN..=MAX_CALIBRATION_UNCERTAINTY_LEN).contains(&unc_arr.len())
    {
        return Err(CalibrationCertificateCodecError::MalformedPayload(format!(
            "sensors[{idx}].uncertainty length {} must be within {}..={}",
            unc_arr.len(),
            MIN_CALIBRATION_UNCERTAINTY_LEN,
            MAX_CALIBRATION_UNCERTAINTY_LEN
        )));
    }
    let mut uncertainty = Vec::with_capacity(unc_arr.len());
    for (j, item) in unc_arr.iter().enumerate() {
        uncertainty.push(parse_json_f64(
            item,
            &format!("sensors[{idx}].uncertainty[{j}]"),
        )?);
    }
    CalibrationSensorEntryV1::new(CalibrationSensorEntryV1Params {
        sensor_id,
        intrinsics_digest,
        extrinsics,
        time_offset_ns,
        uncertainty,
    })
}

fn reject_unknown_keys(
    obj: &BTreeMap<String, Value>,
    scope: &str,
    allowed: &[&str],
) -> Result<(), CalibrationCertificateCodecError> {
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(CalibrationCertificateCodecError::MalformedPayload(format!(
                "unknown property '{k}' in {scope} (additionalProperties: false)"
            )));
        }
    }
    Ok(())
}

fn req_str<'a>(
    obj: &'a BTreeMap<String, Value>,
    key: &str,
) -> Result<&'a str, CalibrationCertificateCodecError> {
    obj.get(key)
        .ok_or_else(|| {
            CalibrationCertificateCodecError::MalformedPayload(format!("missing {key}"))
        })?
        .text()
        .ok_or_else(|| {
            CalibrationCertificateCodecError::MalformedPayload(format!("{key} must be string"))
        })
}

fn req_object<'a>(
    obj: &'a BTreeMap<String, Value>,
    key: &str,
) -> Result<&'a BTreeMap<String, Value>, CalibrationCertificateCodecError> {
    obj.get(key)
        .ok_or_else(|| {
            CalibrationCertificateCodecError::MalformedPayload(format!("missing {key}"))
        })?
        .object()
        .ok_or_else(|| {
            CalibrationCertificateCodecError::MalformedPayload(format!("{key} must be JSON object"))
        })
}

fn req_array<'a>(
    obj: &'a BTreeMap<String, Value>,
    key: &str,
) -> Result<&'a [Value], CalibrationCertificateCodecError> {
    obj.get(key)
        .ok_or_else(|| {
            CalibrationCertificateCodecError::MalformedPayload(format!("missing {key}"))
        })?
        .array()
        .ok_or_else(|| {
            CalibrationCertificateCodecError::MalformedPayload(format!("{key} must be JSON array"))
        })
}

fn req_u64(
    obj: &BTreeMap<String, Value>,
    key: &str,
) -> Result<u64, CalibrationCertificateCodecError> {
    match obj.get(key).ok_or_else(|| {
        CalibrationCertificateCodecError::MalformedPayload(format!("missing {key}"))
    })? {
        Value::Number(raw) => raw.parse::<u64>().map_err(|_| {
            CalibrationCertificateCodecError::MalformedPayload(format!(
                "{key} must be an unsigned integer"
            ))
        }),
        _ => Err(CalibrationCertificateCodecError::MalformedPayload(format!(
            "{key} must be an integer"
        ))),
    }
}

fn req_i64(
    obj: &BTreeMap<String, Value>,
    key: &str,
) -> Result<i64, CalibrationCertificateCodecError> {
    match obj.get(key).ok_or_else(|| {
        CalibrationCertificateCodecError::MalformedPayload(format!("missing {key}"))
    })? {
        Value::Number(raw) => {
            let digits = raw.strip_prefix('-').unwrap_or(raw);
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return Err(CalibrationCertificateCodecError::MalformedPayload(format!(
                    "{key} must be a strict integer"
                )));
            }
            raw.parse::<i64>().map_err(|_| {
                CalibrationCertificateCodecError::MalformedPayload(format!(
                    "{key} integer out of i64 range"
                ))
            })
        }
        _ => Err(CalibrationCertificateCodecError::MalformedPayload(format!(
            "{key} must be an integer"
        ))),
    }
}

fn req_f64(
    obj: &BTreeMap<String, Value>,
    key: &str,
) -> Result<f64, CalibrationCertificateCodecError> {
    let val = obj.get(key).ok_or_else(|| {
        CalibrationCertificateCodecError::MalformedPayload(format!("missing {key}"))
    })?;
    parse_json_f64(val, key)
}

fn parse_json_f64(val: &Value, field: &str) -> Result<f64, CalibrationCertificateCodecError> {
    match val {
        Value::Number(raw) => {
            let parsed = raw.parse::<f64>().map_err(|_| {
                CalibrationCertificateCodecError::MalformedPayload(format!(
                    "{field} must be a finite JSON number"
                ))
            })?;
            normalize_finite_f64(parsed, field)
        }
        _ => Err(CalibrationCertificateCodecError::MalformedPayload(format!(
            "{field} must be a JSON number"
        ))),
    }
}

fn push_escaped_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_key(out: &mut String, key: &str) {
    push_escaped_str(out, key);
    out.push(':');
}

fn push_kv_str(out: &mut String, key: &str, val: &str) {
    push_key(out, key);
    push_escaped_str(out, val);
}

fn push_f64(out: &mut String, value: f64) {
    let norm = if value == 0.0 { 0.0 } else { value };
    out.push_str(&norm.to_string());
}

fn push_f64_array(out: &mut String, values: &[f64]) {
    out.push('[');
    for (idx, &v) in values.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_f64(out, v);
    }
    out.push(']');
}
