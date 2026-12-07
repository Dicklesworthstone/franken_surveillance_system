#![forbid(unsafe_code)]
//! Canonical machine contract owning `SCHEMA-ADAPTER-CERT-001`
//! (`fss.adapter_compatibility_certificate.v1`).
//!
//! Realizes `schemas/adapter_compatibility_certificate.v1.json` in dependency-free pure Rust
//! (`#![forbid(unsafe_code)]`, zero direct Serde, zero Tokio, zero ambient clocks or authority):
//! - **Exact-tuple compatibility (`INV-024`):** binds exact `(adapterId, deviceManufacturer,
//!   deviceModel, hardwareRevision, firmwareVersion, applicationVersion, protocolProfile,
//!   platform)` coordinates; wildcards and silent drift fail closed with `ERR-FIRMWARE-DRIFT-001`.
//! - **Status honesty & non-collapse:** distinguishes `qualified`, `degraded`, `revoked`, and
//!   `lab_only`. `qualified` REQUIRES a retained `liveEvidenceRoot`; lab-only, degraded, or
//!   revoked certificates can NEVER claim qualified support.
//! - **Invalidator lifecycle transitions:** enforces `SCHEMA-ADAPTER-CERT-001`'s immutable
//!   compatibility rule (`"exact tuple only; invalidator transitions revoke/degrade"`):
//!   declared invalidators transition a certificate strictly to `degraded` or `revoked` at a new
//!   immutable `certificateId`, `revoked` is terminal (no silent resurrection), and re-qualification
//!   from `lab_only`/`degraded` requires both retained live evidence and a new qualification receipt.
//! - **Direct identity & capsule binding:** bridges live [`AdapterIdentity`], [`DeviceIdentity`],
//!   and [`SensorCapsuleV1`] records (verifying `NEG-002` standards compliance and declared
//!   [`AdapterCapabilities`] subsets so unproven capabilities cannot be claimed).
//! - **Effect separation (`INV-001`):** a compatibility certificate NEVER grants credentials,
//!   device control, retention, or effect authority (`grants_effect_authority() == false`).
//! - **Versioned checksummed binary wire (`FSSACC01`) + strict sorted-key canonical JSON:**
//!   bounded pre-allocation decoding, duplicate-key rejection, `additionalProperties: false`,
//!   secret-leakage guards, and registered digest domain
//!   `SCHEMA-DOMAIN-ADAPTER-COMPATIBILITY-CERTIFICATE-001`
//!   (`fss.adapter_compatibility_certificate.record.v1`).

use core::fmt::{self, Write as _};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use crate::canonical::{CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder};
use crate::contract::{ContractError, RecoveryClass};
use crate::digest::{ContentDigest, Sha256Hasher};
use crate::identity::{AdapterCapabilities, AdapterIdentity, DeviceIdentity};
use crate::json_input::{self, Value};
use crate::sensor_capsule::SensorCapsuleV1;

/// Eight-byte wire magic for canonical `AdapterCompatibilityCertificateV1` binary frames.
pub const ADAPTER_CERT_WIRE_MAGIC: [u8; 8] = *b"FSSACC01";

/// Binary wire format version for `AdapterCompatibilityCertificateV1`.
pub const ADAPTER_CERT_FORMAT_VERSION: u32 = 1;

/// Maximum serialized wire size (512 KiB).
pub const MAX_ADAPTER_CERT_WIRE_BYTES: usize = 512 * 1024;

/// Maximum byte length for short identifier/tuple/capability/invalidator/clock-basis fields (`256`).
pub const MAX_ADAPTER_CERT_SHORT_BYTES: usize = 256;

/// Maximum byte length for each `limitations[*]` entry (`2048`).
pub const MAX_ADAPTER_CERT_LIMITATION_BYTES: usize = 2048;

/// Maximum byte length for `validFrom.uncertaintyReason` (`1024`).
pub const MAX_ADAPTER_CERT_UNCERTAINTY_BYTES: usize = 1024;

/// Maximum entries in `capabilities`.
pub const MAX_ADAPTER_CERT_CAPABILITIES: usize = 128;

/// Maximum entries in `limitations`.
pub const MAX_ADAPTER_CERT_LIMITATIONS: usize = 256;

/// Maximum entries in `invalidators`.
pub const MAX_ADAPTER_CERT_INVALIDATORS: usize = 256;

/// Typed errors emitted by [`AdapterCompatibilityCertificateV1`] validation, decoding,
/// exact-tuple verification, and lifecycle transition checks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AdapterCompatibilityCertificateError {
    /// Wire header magic did not equal [`ADAPTER_CERT_WIRE_MAGIC`].
    BadMagic([u8; 8]),
    /// Wire format version is not supported (`!= 1`).
    UnsupportedVersion(u32),
    /// Wire buffer ended before the declared payload/checksum completed.
    Truncated,
    /// Trailing bytes remained after the declared wire frame or payload.
    TrailingBytes,
    /// SHA-256 wire frame checksum did not match.
    ChecksumMismatch,
    /// Encoded or incoming wire buffer exceeded [`MAX_ADAPTER_CERT_WIRE_BYTES`].
    Oversized {
        /// Maximum permitted byte length.
        limit: usize,
        /// Observed byte length.
        actual: usize,
    },
    /// Root schema identifier did not equal [`AdapterCompatibilityCertificateV1::SCHEMA`].
    SchemaMismatch {
        /// Expected schema identifier.
        expected: &'static str,
        /// Observed schema identifier.
        observed: String,
    },
    /// Payload failed structural, pattern, uniqueness, interval, or JSON schema validation.
    MalformedPayload(String),
    /// Embedded credential or secret parameter detected in a certificate field.
    SecretLeakage(String),
    /// Observed adapter/device/platform tuple did not match the certificate's exact tuple
    /// (`INV-024`, `ERR-FIRMWARE-DRIFT-001`).
    TupleMismatch {
        /// First diverging tuple coordinate name.
        field: &'static str,
        /// Certificate's pinned value.
        expected: String,
        /// Observed runtime/device value.
        observed: String,
    },
    /// Certificate status is not `qualified` (`lab_only`, `degraded`, or `revoked`).
    NotQualified {
        /// Current certificate status.
        status: AdapterCompatibilityStatusV1,
        /// Concise failure explanation.
        reason: String,
    },
    /// Compatibility/transition/capability-subset invariant violated.
    CompatibilityViolation(String),
    /// Underlying canonical contract/codec/identity error.
    Contract(ContractError),
}

impl AdapterCompatibilityCertificateError {
    /// Registered stable error ID (`registries/ERRORS.md`).
    #[must_use]
    pub const fn error_id(&self) -> &'static str {
        match self {
            Self::BadMagic(_) | Self::Truncated | Self::TrailingBytes | Self::ChecksumMismatch => {
                "ERR-NEG-CHECKSUM-MISMATCH-001"
            }
            Self::UnsupportedVersion(_) | Self::Oversized { .. } | Self::SchemaMismatch { .. } => {
                "ERR-SCHEMA-UNSUPPORTED-001"
            }
            Self::TupleMismatch { .. } => "ERR-FIRMWARE-DRIFT-001",
            Self::SecretLeakage(_)
            | Self::NotQualified { .. }
            | Self::CompatibilityViolation(_) => "ERR-ADAPTER-SEMANTIC-INVARIANT-001",
            Self::MalformedPayload(_) | Self::Contract(_) => "ERR-ADAPTER-PROTOCOL-001",
        }
    }

    /// Deterministic recovery classification for callers and orchestration loops.
    #[must_use]
    pub const fn recovery_class(&self) -> RecoveryClass {
        match self {
            Self::TupleMismatch { .. } | Self::CompatibilityViolation(_) => {
                RecoveryClass::RebaseRequired
            }
            Self::NotQualified { .. } => RecoveryClass::OperatorActionRequired,
            Self::BadMagic(_)
            | Self::UnsupportedVersion(_)
            | Self::Truncated
            | Self::TrailingBytes
            | Self::ChecksumMismatch
            | Self::Oversized { .. }
            | Self::SchemaMismatch { .. }
            | Self::MalformedPayload(_)
            | Self::SecretLeakage(_)
            | Self::Contract(_) => RecoveryClass::NeverUnchanged,
        }
    }
}

impl fmt::Display for AdapterCompatibilityCertificateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMagic(magic) => {
                write!(f, "{}: bad wire magic {:?}", self.error_id(), magic)
            }
            Self::UnsupportedVersion(v) => {
                write!(f, "{}: unsupported wire version {v}", self.error_id())
            }
            Self::Truncated => write!(f, "{}: truncated wire frame", self.error_id()),
            Self::TrailingBytes => write!(f, "{}: trailing wire bytes", self.error_id()),
            Self::ChecksumMismatch => write!(f, "{}: wire checksum mismatch", self.error_id()),
            Self::Oversized { limit, actual } => write!(
                f,
                "{}: wire size {actual} exceeds limit {limit}",
                self.error_id()
            ),
            Self::SchemaMismatch { expected, observed } => write!(
                f,
                "{}: expected schema '{expected}', observed '{observed}'",
                self.error_id()
            ),
            Self::MalformedPayload(msg) => write!(f, "{}: {msg}", self.error_id()),
            Self::SecretLeakage(msg) => write!(f, "{}: secret leakage: {msg}", self.error_id()),
            Self::TupleMismatch {
                field,
                expected,
                observed,
            } => write!(
                f,
                "{}: exact tuple mismatch on '{field}' (expected '{expected}', observed '{observed}')",
                self.error_id()
            ),
            Self::NotQualified { status, reason } => write!(
                f,
                "{}: certificate status '{}' is not qualified: {reason}",
                self.error_id(),
                status.as_str()
            ),
            Self::CompatibilityViolation(msg) => write!(f, "{}: {msg}", self.error_id()),
            Self::Contract(err) => write!(f, "{}: contract error {err:?}", self.error_id()),
        }
    }
}

impl Error for AdapterCompatibilityCertificateError {}

impl From<ContractError> for AdapterCompatibilityCertificateError {
    fn from(value: ContractError) -> Self {
        Self::Contract(value)
    }
}

/// Complete four-valued compatibility status enum from
/// `schemas/adapter_compatibility_certificate.v1.json#/properties/status`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum AdapterCompatibilityStatusV1 {
    /// Exact tuple qualified against retained fixture AND live hardware evidence.
    Qualified,
    /// Previously valid tuple degraded after an explicit invalidator or runtime regression.
    Degraded,
    /// Terminally revoked tuple; cannot be resurrected without a distinct certificate/tuple.
    Revoked,
    /// Fixture or owner-authorized laboratory scope only; never claims production qualification.
    LabOnly,
}

impl AdapterCompatibilityStatusV1 {
    /// Exact schema string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Qualified => "qualified",
            Self::Degraded => "degraded",
            Self::Revoked => "revoked",
            Self::LabOnly => "lab_only",
        }
    }

    /// Parses a status from its exact schema spelling.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        match token {
            "qualified" => Some(Self::Qualified),
            "degraded" => Some(Self::Degraded),
            "revoked" => Some(Self::Revoked),
            "lab_only" => Some(Self::LabOnly),
            _ => None,
        }
    }

    /// Returns `true` iff this status represents qualified support.
    #[must_use]
    pub const fn is_qualified(self) -> bool {
        matches!(self, Self::Qualified)
    }

    /// Returns `true` iff this status is terminally revoked.
    #[must_use]
    pub const fn is_terminal_revoked(self) -> bool {
        matches!(self, Self::Revoked)
    }
}

impl CanonicalEncode for AdapterCompatibilityStatusV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(self.as_str());
    }
}

impl CanonicalDecode for AdapterCompatibilityStatusV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::parse(decoder.text()?).ok_or(ContractError::InvalidIdentifier)
    }
}

/// Bounded interval timestamp for `validFrom`
/// (`schemas/adapter_compatibility_certificate.v1.json#/properties/validFrom`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdapterCertValidFromV1 {
    /// Earliest nanosecond timestamp of validity (`earliest_ns <= latest_ns`).
    pub earliest_ns: i128,
    /// Latest nanosecond timestamp of validity (`earliest_ns <= latest_ns`).
    pub latest_ns: i128,
    /// Declared clock basis (`1..=256`, e.g. `host_monotonic`, `ntp_synced`, `virtual_lab_clock`).
    pub clock_basis: String,
    /// Optional explicit reason explaining non-zero clock uncertainty (`<= 1024`).
    pub uncertainty_reason: Option<String>,
}

impl AdapterCertValidFromV1 {
    /// Validates interval ordering, bounded non-empty `clock_basis`, and secret-free text.
    pub fn validate(&self) -> Result<(), AdapterCompatibilityCertificateError> {
        if self.earliest_ns > self.latest_ns {
            return Err(AdapterCompatibilityCertificateError::MalformedPayload(
                format!(
                    "validFrom.earliestNs ({}) > validFrom.latestNs ({})",
                    self.earliest_ns, self.latest_ns
                ),
            ));
        }
        check_nonempty_str(
            &self.clock_basis,
            MAX_ADAPTER_CERT_SHORT_BYTES,
            "validFrom.clockBasis",
        )?;
        check_secret_free(&self.clock_basis, "validFrom.clockBasis")?;
        if let Some(reason) = &self.uncertainty_reason {
            if reason.len() > MAX_ADAPTER_CERT_UNCERTAINTY_BYTES || has_forbidden_char(reason) {
                return Err(AdapterCompatibilityCertificateError::MalformedPayload(
                    "validFrom.uncertaintyReason exceeds limit or contains forbidden chars"
                        .to_owned(),
                ));
            }
            check_secret_free(reason, "validFrom.uncertaintyReason")?;
        }
        Ok(())
    }
}

impl CanonicalEncode for AdapterCertValidFromV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.i128(self.earliest_ns);
        encoder.i128(self.latest_ns);
        encoder.text(&self.clock_basis);
        encode_opt_text(encoder, self.uncertainty_reason.as_deref());
    }
}

impl CanonicalDecode for AdapterCertValidFromV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let earliest_ns = decoder.i128()?;
        let latest_ns = decoder.i128()?;
        let clock_basis = decode_bounded_nonempty_str(decoder, MAX_ADAPTER_CERT_SHORT_BYTES)?;
        let uncertainty_reason =
            decode_opt_bounded_allow_empty_str(decoder, MAX_ADAPTER_CERT_UNCERTAINTY_BYTES)?;
        let valid_from = Self {
            earliest_ns,
            latest_ns,
            clock_basis,
            uncertainty_reason,
        };
        valid_from
            .validate()
            .map_err(|_| ContractError::InvalidIdentifier)?;
        Ok(valid_from)
    }
}

/// Exact eight-coordinate compatibility tuple governed by `SCHEMA-ADAPTER-CERT-001` and `INV-024`.
///
/// Every coordinate matches byte-for-byte; wildcards (`*`) are forbidden so no certificate can
/// claim support across unverified firmware, hardware, protocol, or platform generations.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct AdapterCompatibilityTupleV1 {
    /// Registered adapter identifier (`1..=256`).
    pub adapter_id: String,
    /// Hardware manufacturer name (`1..=256`).
    pub device_manufacturer: String,
    /// Hardware model designation (`1..=256`).
    pub device_model: String,
    /// Hardware board or revision identifier (`1..=256`).
    pub hardware_revision: String,
    /// Exact firmware generation/version (`1..=256`).
    pub firmware_version: String,
    /// Exact vendor application version when applicable (`None` if no app layer applies).
    pub application_version: Option<String>,
    /// Exact protocol profile (`1..=256`).
    pub protocol_profile: String,
    /// Exact host execution platform tuple (`1..=256`, e.g. `aarch64-apple-darwin`).
    pub platform: String,
}

impl AdapterCompatibilityTupleV1 {
    /// Constructs an exact compatibility tuple from verified [`AdapterIdentity`],
    /// [`DeviceIdentity`], and host `platform` string, enforcing `NEG-002` standards compliance.
    pub fn from_identities(
        adapter: &AdapterIdentity,
        device: &DeviceIdentity,
        platform: impl Into<String>,
    ) -> Result<Self, AdapterCompatibilityCertificateError> {
        adapter.verify()?;
        adapter.verify_standards_compliance().map_err(|msg| {
            AdapterCompatibilityCertificateError::CompatibilityViolation(format!(
                "adapter failed NEG-002 standards compliance: {msg}"
            ))
        })?;
        device.verify()?;
        let tuple = Self {
            adapter_id: adapter.adapter_id.as_str().to_owned(),
            device_manufacturer: device.manufacturer.clone(),
            device_model: device.model.clone(),
            hardware_revision: device.hardware_revision.clone(),
            firmware_version: device.firmware_version.as_str().to_owned(),
            application_version: device
                .application_version
                .as_ref()
                .map(|app| app.as_str().to_owned()),
            protocol_profile: adapter.protocol_profile.clone(),
            platform: platform.into(),
        };
        tuple.validate()?;
        Ok(tuple)
    }

    /// Extracts an exact compatibility tuple from a verified [`SensorCapsuleV1`] and `platform`.
    pub fn from_sensor_capsule(
        capsule: &SensorCapsuleV1,
        platform: impl Into<String>,
    ) -> Result<Self, AdapterCompatibilityCertificateError> {
        capsule.verify().map_err(|err| {
            AdapterCompatibilityCertificateError::MalformedPayload(format!(
                "sensor capsule verification failed: {err}"
            ))
        })?;
        Self::from_identities(
            &capsule.adapter_identity,
            &capsule.device_identity,
            platform,
        )
    }

    /// Validates all eight coordinates for bounds, forbidden chars, wildcards, and secret-freeness.
    pub fn validate(&self) -> Result<(), AdapterCompatibilityCertificateError> {
        check_exact_tuple_field(&self.adapter_id, "adapterId")?;
        check_exact_tuple_field(&self.device_manufacturer, "deviceManufacturer")?;
        check_exact_tuple_field(&self.device_model, "deviceModel")?;
        check_exact_tuple_field(&self.hardware_revision, "hardwareRevision")?;
        check_exact_tuple_field(&self.firmware_version, "firmwareVersion")?;
        if let Some(app) = &self.application_version {
            check_exact_tuple_field(app, "applicationVersion")?;
        }
        check_exact_tuple_field(&self.protocol_profile, "protocolProfile")?;
        check_exact_tuple_field(&self.platform, "platform")?;
        Ok(())
    }

    /// Computes a domain-separated canonical SHA-256 digest of this exact 8-field tuple under
    /// `SCHEMA-DOMAIN-ADAPTER-COMPATIBILITY-CERTIFICATE-001` with prefix-free `"tuple"` sub-tag.
    pub fn tuple_digest(&self) -> Result<ContentDigest, AdapterCompatibilityCertificateError> {
        self.validate()?;
        let mut enc = CanonicalEncoder::new();
        enc.text(AdapterCompatibilityCertificateV1::DIGEST_DOMAIN);
        enc.text("tuple");
        self.encode_canonical(&mut enc);
        Ok(ContentDigest::sha256(&enc.finish()))
    }
}

impl CanonicalEncode for AdapterCompatibilityTupleV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.adapter_id);
        encoder.text(&self.device_manufacturer);
        encoder.text(&self.device_model);
        encoder.text(&self.hardware_revision);
        encoder.text(&self.firmware_version);
        encode_opt_text(encoder, self.application_version.as_deref());
        encoder.text(&self.protocol_profile);
        encoder.text(&self.platform);
    }
}

/// Projects [`AdapterCapabilities`] bitflags into sorted canonical capability name tokens.
#[must_use]
pub fn adapter_capability_names(caps: AdapterCapabilities) -> Vec<String> {
    let mut names = Vec::new();
    const MAP: &[(AdapterCapabilities, &str)] = &[
        (AdapterCapabilities::DEVICE_DISCOVERY, "device_discovery"),
        (
            AdapterCapabilities::HARDWARE_DECODE_ASSIST,
            "hardware_decode_assist",
        ),
        (AdapterCapabilities::PTZ_CONTROL, "ptz_control"),
        (AdapterCapabilities::SNAPSHOT, "snapshot"),
        (AdapterCapabilities::STREAMING, "streaming"),
        (AdapterCapabilities::TELEMETRY, "telemetry"),
        (AdapterCapabilities::TIME_SYNC, "time_sync"),
        (AdapterCapabilities::TWO_WAY_AUDIO, "two_way_audio"),
    ];
    for &(flag, name) in MAP {
        if caps.contains(flag) {
            names.push(name.to_owned());
        }
    }
    names
}

/// Parameters for constructing an [`AdapterCompatibilityCertificateV1`] directly from verified
/// [`AdapterIdentity`] and [`DeviceIdentity`] records.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdapterCertificateBuildParams {
    /// Stable unique certificate identifier (`1..=256`).
    pub certificate_id: String,
    /// Host execution platform tuple (`1..=256`, e.g. `aarch64-apple-darwin`).
    pub platform: String,
    /// Optional capability override; when `None`, derived directly from `adapter.capabilities`.
    /// When `Some`, MUST be a subset of `adapter_capability_names(adapter.capabilities)`.
    pub capabilities_override: Option<Vec<String>>,
    /// Explicit operational limitations (`0..=256`, each `<= 2048` bytes).
    pub limitations: Vec<String>,
    /// Retained fixture root (`^[a-z0-9][a-z0-9:+._-]{7,255}$`).
    pub fixture_root: String,
    /// Retained live hardware/evidence root (REQUIRED when `status == Qualified`).
    pub live_evidence_root: Option<String>,
    /// Retained qualification receipt root (`^[a-z0-9][a-z0-9:+._-]{7,255}$`).
    pub qualification_receipt_root: String,
    /// Validity start interval with explicit clock basis.
    pub valid_from: AdapterCertValidFromV1,
    /// Declared invalidators whose occurrence transitions the certificate to `degraded`/`revoked`.
    pub invalidators: Vec<String>,
    /// Four-valued compatibility status (`qualified`, `degraded`, `revoked`, `lab_only`).
    pub status: AdapterCompatibilityStatusV1,
}

/// Canonical machine contract owning `SCHEMA-ADAPTER-CERT-001`
/// (`fss.adapter_compatibility_certificate.v1`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdapterCompatibilityCertificateV1 {
    /// Stable unique certificate identifier (`1..=256`).
    pub certificate_id: String,
    /// Registered adapter identifier (`1..=256`).
    pub adapter_id: String,
    /// Hardware manufacturer name (`1..=256`).
    pub device_manufacturer: String,
    /// Hardware model designation (`1..=256`).
    pub device_model: String,
    /// Hardware board/revision identifier (`1..=256`).
    pub hardware_revision: String,
    /// Exact firmware generation/version (`1..=256`).
    pub firmware_version: String,
    /// Exact vendor application version when applicable (`None` if no app layer applies).
    pub application_version: Option<String>,
    /// Exact protocol profile (`1..=256`).
    pub protocol_profile: String,
    /// Exact host platform tuple (`1..=256`).
    pub platform: String,
    /// Unique declared capabilities (`0..=128`, each `1..=256`).
    pub capabilities: Vec<String>,
    /// Unique declared limitations (`0..=256`, each `<= 2048`).
    pub limitations: Vec<String>,
    /// Retained fixture root (`^[a-z0-9][a-z0-9:+._-]{7,255}$`).
    pub fixture_root: String,
    /// Retained live evidence root (`None` permitted only for non-`qualified` statuses).
    pub live_evidence_root: Option<String>,
    /// Retained qualification receipt root (`^[a-z0-9][a-z0-9:+._-]{7,255}$`).
    pub qualification_receipt_root: String,
    /// Validity start interval with explicit clock basis.
    pub valid_from: AdapterCertValidFromV1,
    /// Unique declared invalidators (`0..=256`, each `1..=256`).
    pub invalidators: Vec<String>,
    /// Compatibility qualification status (`qualified`, `degraded`, `revoked`, `lab_only`).
    pub status: AdapterCompatibilityStatusV1,
}

impl AdapterCompatibilityCertificateV1 {
    /// Registered schema identity (`registries/SCHEMAS.md`, `SCHEMA-ADAPTER-CERT-001`).
    pub const SCHEMA: &'static str = "fss.adapter_compatibility_certificate.v1";

    /// Registered canonical digest domain (`registries/DIGEST_DOMAINS.md`,
    /// `SCHEMA-DOMAIN-ADAPTER-COMPATIBILITY-CERTIFICATE-001`).
    pub const DIGEST_DOMAIN: &'static str = "fss.adapter_compatibility_certificate.record.v1";

    /// An adapter compatibility certificate NEVER grants credentials, device control, retention,
    /// or effect authority (`INV-001`).
    #[must_use]
    pub const fn grants_effect_authority(&self) -> bool {
        false
    }

    /// Constructs a verified [`AdapterCompatibilityCertificateV1`] directly from live
    /// [`AdapterIdentity`] and [`DeviceIdentity`] records, enforcing `NEG-002` standards
    /// compliance and ensuring declared capabilities never exceed `adapter.capabilities`.
    pub fn from_adapter_and_device(
        adapter: &AdapterIdentity,
        device: &DeviceIdentity,
        params: AdapterCertificateBuildParams,
    ) -> Result<Self, AdapterCompatibilityCertificateError> {
        let tuple = AdapterCompatibilityTupleV1::from_identities(adapter, device, params.platform)?;
        let allowed_caps = adapter_capability_names(adapter.capabilities);
        let capabilities = match params.capabilities_override {
            Some(override_caps) => {
                let allowed_set: BTreeSet<&str> = allowed_caps.iter().map(String::as_str).collect();
                for cap in &override_caps {
                    if !allowed_set.contains(cap.as_str()) {
                        return Err(
                            AdapterCompatibilityCertificateError::CompatibilityViolation(format!(
                                "certificate capability '{cap}' is not declared on AdapterIdentity '{}'",
                                adapter.adapter_id.as_str()
                            )),
                        );
                    }
                }
                override_caps
            }
            None => allowed_caps,
        };
        let cert = Self {
            certificate_id: params.certificate_id,
            adapter_id: tuple.adapter_id,
            device_manufacturer: tuple.device_manufacturer,
            device_model: tuple.device_model,
            hardware_revision: tuple.hardware_revision,
            firmware_version: tuple.firmware_version,
            application_version: tuple.application_version,
            protocol_profile: tuple.protocol_profile,
            platform: tuple.platform,
            capabilities,
            limitations: params.limitations,
            fixture_root: params.fixture_root,
            live_evidence_root: params.live_evidence_root,
            qualification_receipt_root: params.qualification_receipt_root,
            valid_from: params.valid_from,
            invalidators: params.invalidators,
            status: params.status,
        };
        cert.validate()?;
        Ok(cert)
    }

    /// Extracts the exact 8-coordinate compatibility tuple pinned by this certificate.
    #[must_use]
    pub fn tuple(&self) -> AdapterCompatibilityTupleV1 {
        AdapterCompatibilityTupleV1 {
            adapter_id: self.adapter_id.clone(),
            device_manufacturer: self.device_manufacturer.clone(),
            device_model: self.device_model.clone(),
            hardware_revision: self.hardware_revision.clone(),
            firmware_version: self.firmware_version.clone(),
            application_version: self.application_version.clone(),
            protocol_profile: self.protocol_profile.clone(),
            platform: self.platform.clone(),
        }
    }

    /// Computes the deterministic canonical SHA-256 digest of this certificate under
    /// `SCHEMA-DOMAIN-ADAPTER-COMPATIBILITY-CERTIFICATE-001` with prefix-free `"certificate"` tag.
    pub fn certificate_digest(
        &self,
    ) -> Result<ContentDigest, AdapterCompatibilityCertificateError> {
        self.validate()?;
        let mut enc = CanonicalEncoder::new();
        enc.text(Self::DIGEST_DOMAIN);
        enc.text("certificate");
        self.encode_canonical(&mut enc);
        Ok(ContentDigest::sha256(&enc.finish()))
    }

    /// Validates every field bound, pattern, uniqueness constraint, secret guard, exact-tuple
    /// wildcard prohibition, and status-honesty invariant.
    pub fn validate(&self) -> Result<(), AdapterCompatibilityCertificateError> {
        check_nonempty_str(
            &self.certificate_id,
            MAX_ADAPTER_CERT_SHORT_BYTES,
            "certificateId",
        )?;
        check_secret_free(&self.certificate_id, "certificateId")?;
        self.tuple().validate()?;

        if self.capabilities.len() > MAX_ADAPTER_CERT_CAPABILITIES {
            return Err(AdapterCompatibilityCertificateError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let mut seen_caps = BTreeSet::new();
        for (idx, cap) in self.capabilities.iter().enumerate() {
            let field = format!("capabilities[{idx}]");
            check_nonempty_str(cap, MAX_ADAPTER_CERT_SHORT_BYTES, &field)?;
            check_secret_free(cap, &field)?;
            if !seen_caps.insert(cap.as_str()) {
                return Err(AdapterCompatibilityCertificateError::MalformedPayload(
                    format!("duplicate capability '{cap}'"),
                ));
            }
        }

        if self.limitations.len() > MAX_ADAPTER_CERT_LIMITATIONS {
            return Err(AdapterCompatibilityCertificateError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let mut seen_lims = BTreeSet::new();
        for (idx, lim) in self.limitations.iter().enumerate() {
            let field = format!("limitations[{idx}]");
            check_nonempty_str(lim, MAX_ADAPTER_CERT_LIMITATION_BYTES, &field)?;
            check_secret_free(lim, &field)?;
            if !seen_lims.insert(lim.as_str()) {
                return Err(AdapterCompatibilityCertificateError::MalformedPayload(
                    format!("duplicate limitation '{lim}'"),
                ));
            }
        }

        validate_root_token(&self.fixture_root, "fixtureRoot")?;
        if let Some(live) = &self.live_evidence_root {
            validate_root_token(live, "liveEvidenceRoot")?;
        }
        validate_root_token(&self.qualification_receipt_root, "qualificationReceiptRoot")?;
        self.valid_from.validate()?;

        if self.invalidators.len() > MAX_ADAPTER_CERT_INVALIDATORS {
            return Err(AdapterCompatibilityCertificateError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let mut seen_invs = BTreeSet::new();
        for (idx, inv) in self.invalidators.iter().enumerate() {
            let field = format!("invalidators[{idx}]");
            check_nonempty_str(inv, MAX_ADAPTER_CERT_SHORT_BYTES, &field)?;
            check_secret_free(inv, &field)?;
            if !seen_invs.insert(inv.as_str()) {
                return Err(AdapterCompatibilityCertificateError::MalformedPayload(
                    format!("duplicate invalidator '{inv}'"),
                ));
            }
        }

        // Qualified support REQUIRES retained live hardware/evidence (`INV-021`, `INV-024`).
        if self.status == AdapterCompatibilityStatusV1::Qualified
            && self.live_evidence_root.is_none()
        {
            return Err(
                AdapterCompatibilityCertificateError::CompatibilityViolation(
                    "status 'qualified' requires a non-null liveEvidenceRoot (use 'lab_only' without live evidence)".to_owned(),
                ),
            );
        }

        // Degraded or revoked certificates MUST carry at least one explicit invalidator or
        // limitation documenting the degradation/revocation basis.
        if matches!(
            self.status,
            AdapterCompatibilityStatusV1::Degraded | AdapterCompatibilityStatusV1::Revoked
        ) && self.invalidators.is_empty()
            && self.limitations.is_empty()
        {
            return Err(
                AdapterCompatibilityCertificateError::CompatibilityViolation(format!(
                    "status '{}' requires at least one declared invalidator or limitation",
                    self.status.as_str()
                )),
            );
        }

        Ok(())
    }

    /// Enforces `SCHEMA-ADAPTER-CERT-001` exact-tuple matching (`"exact tuple only"`):
    /// every coordinate of `observed` MUST equal this certificate's pinned tuple byte-for-byte.
    pub fn verify_exact_tuple(
        &self,
        observed: &AdapterCompatibilityTupleV1,
    ) -> Result<(), AdapterCompatibilityCertificateError> {
        self.validate()?;
        observed.validate()?;

        let checks: [(&'static str, &str, &str); 7] = [
            ("adapterId", &self.adapter_id, &observed.adapter_id),
            (
                "deviceManufacturer",
                &self.device_manufacturer,
                &observed.device_manufacturer,
            ),
            ("deviceModel", &self.device_model, &observed.device_model),
            (
                "hardwareRevision",
                &self.hardware_revision,
                &observed.hardware_revision,
            ),
            (
                "firmwareVersion",
                &self.firmware_version,
                &observed.firmware_version,
            ),
            (
                "protocolProfile",
                &self.protocol_profile,
                &observed.protocol_profile,
            ),
            ("platform", &self.platform, &observed.platform),
        ];
        for (field, expected, actual) in checks {
            if expected != actual {
                return Err(AdapterCompatibilityCertificateError::TupleMismatch {
                    field,
                    expected: expected.to_owned(),
                    observed: actual.to_owned(),
                });
            }
        }
        if self.application_version != observed.application_version {
            return Err(AdapterCompatibilityCertificateError::TupleMismatch {
                field: "applicationVersion",
                expected: self
                    .application_version
                    .clone()
                    .unwrap_or_else(|| "<null>".to_owned()),
                observed: observed
                    .application_version
                    .clone()
                    .unwrap_or_else(|| "<null>".to_owned()),
            });
        }
        Ok(())
    }

    /// Enforces `INV-024`: verifies exact tuple match AND requires `status == Qualified`
    /// (refusing `lab_only`, `degraded`, and `revoked` certificates).
    pub fn verify_qualified_for_tuple(
        &self,
        observed: &AdapterCompatibilityTupleV1,
    ) -> Result<(), AdapterCompatibilityCertificateError> {
        self.verify_exact_tuple(observed)?;
        if self.status != AdapterCompatibilityStatusV1::Qualified {
            return Err(AdapterCompatibilityCertificateError::NotQualified {
                status: self.status,
                reason: "only 'qualified' certificates with liveEvidenceRoot may claim qualified support (INV-024)".to_owned(),
            });
        }
        Ok(())
    }

    /// Verifies that live [`AdapterIdentity`] and [`DeviceIdentity`] on `platform` match this
    /// certificate's exact tuple AND that every declared capability in `self.capabilities` is
    /// authorized by `adapter.capabilities`.
    pub fn verify_matches_identities(
        &self,
        adapter: &AdapterIdentity,
        device: &DeviceIdentity,
        platform: &str,
    ) -> Result<(), AdapterCompatibilityCertificateError> {
        let observed = AdapterCompatibilityTupleV1::from_identities(adapter, device, platform)?;
        self.verify_exact_tuple(&observed)?;
        let allowed = adapter_capability_names(adapter.capabilities);
        let allowed_set: BTreeSet<&str> = allowed.iter().map(String::as_str).collect();
        for cap in &self.capabilities {
            if !allowed_set.contains(cap.as_str()) {
                return Err(
                    AdapterCompatibilityCertificateError::CompatibilityViolation(format!(
                        "certificate claims capability '{cap}' absent from AdapterIdentity '{}'",
                        adapter.adapter_id.as_str()
                    )),
                );
            }
        }
        Ok(())
    }

    /// Enforces `INV-024` against live [`AdapterIdentity`] + [`DeviceIdentity`] + `platform`:
    /// exact tuple match, declared capability subset, AND `status == Qualified`.
    pub fn verify_qualified_for_identities(
        &self,
        adapter: &AdapterIdentity,
        device: &DeviceIdentity,
        platform: &str,
    ) -> Result<(), AdapterCompatibilityCertificateError> {
        self.verify_matches_identities(adapter, device, platform)?;
        if self.status != AdapterCompatibilityStatusV1::Qualified {
            return Err(AdapterCompatibilityCertificateError::NotQualified {
                status: self.status,
                reason: "adapter/device tuple is not qualified for production admission (INV-024)"
                    .to_owned(),
            });
        }
        Ok(())
    }

    /// Verifies that an ingested [`SensorCapsuleV1`] on `platform` matches this certificate's
    /// exact tuple and declared capabilities.
    pub fn verify_sensor_capsule(
        &self,
        capsule: &SensorCapsuleV1,
        platform: &str,
    ) -> Result<(), AdapterCompatibilityCertificateError> {
        capsule.verify().map_err(|err| {
            AdapterCompatibilityCertificateError::MalformedPayload(format!(
                "sensor capsule verification failed: {err}"
            ))
        })?;
        self.verify_matches_identities(
            &capsule.adapter_identity,
            &capsule.device_identity,
            platform,
        )
    }

    /// Enforces `INV-024` for an ingested [`SensorCapsuleV1`] on `platform`: exact tuple,
    /// declared capability subset, AND `status == Qualified`.
    pub fn verify_sensor_capsule_qualified(
        &self,
        capsule: &SensorCapsuleV1,
        platform: &str,
    ) -> Result<(), AdapterCompatibilityCertificateError> {
        self.verify_sensor_capsule(capsule, platform)?;
        if self.status != AdapterCompatibilityStatusV1::Qualified {
            return Err(AdapterCompatibilityCertificateError::NotQualified {
                status: self.status,
                reason: "sensor capsule tuple does not hold a 'qualified' certificate (INV-024)"
                    .to_owned(),
            });
        }
        Ok(())
    }

    /// Applies a declared invalidator transition (`SCHEMA-ADAPTER-CERT-001`:
    /// `"exact tuple only; invalidator transitions revoke/degrade"`), producing a new immutable
    /// successor certificate strictly in `degraded` or `revoked` state.
    pub fn transition_on_invalidator(
        &self,
        triggered_invalidator: &str,
        target_status: AdapterCompatibilityStatusV1,
        new_certificate_id: impl Into<String>,
        new_qualification_receipt_root: impl Into<String>,
        valid_from: AdapterCertValidFromV1,
    ) -> Result<Self, AdapterCompatibilityCertificateError> {
        self.validate()?;
        if self.status == AdapterCompatibilityStatusV1::Revoked {
            return Err(
                AdapterCompatibilityCertificateError::CompatibilityViolation(
                    "revoked certificate is terminal and cannot transition further".to_owned(),
                ),
            );
        }
        if !matches!(
            target_status,
            AdapterCompatibilityStatusV1::Degraded | AdapterCompatibilityStatusV1::Revoked
        ) {
            return Err(
                AdapterCompatibilityCertificateError::CompatibilityViolation(format!(
                    "invalidator transition target must be 'degraded' or 'revoked', got '{}'",
                    target_status.as_str()
                )),
            );
        }
        if !self.invalidators.iter().any(|i| i == triggered_invalidator) {
            return Err(
                AdapterCompatibilityCertificateError::CompatibilityViolation(format!(
                    "triggered invalidator '{triggered_invalidator}' is not declared on certificate '{}'",
                    self.certificate_id
                )),
            );
        }
        let next_id = new_certificate_id.into();
        if next_id == self.certificate_id {
            return Err(
                AdapterCompatibilityCertificateError::CompatibilityViolation(
                    "invalidator transition must allocate a new immutable certificateId".to_owned(),
                ),
            );
        }
        let mut next = self.clone();
        next.certificate_id = next_id;
        next.qualification_receipt_root = new_qualification_receipt_root.into();
        next.valid_from = valid_from;
        next.status = target_status;
        let note = format!("invalidated_by:{triggered_invalidator}");
        if !next.limitations.iter().any(|l| l == &note) {
            next.limitations.push(note);
        }
        next.verify_transition_from(self)?;
        Ok(next)
    }

    /// Verifies that `self` is a lawful successor state to `prior` for the exact same tuple:
    /// - identical 8-coordinate tuple (cross-tuple mutation is forbidden),
    /// - non-regressing `validFrom.earliestNs`,
    /// - distinct `certificateId` whenever any certificate field changes,
    /// - terminal `revoked` (no resurrection), and
    /// - any status transition requires a new `qualificationReceiptRoot` (and `qualified`
    ///   additionally requires `liveEvidenceRoot`).
    pub fn verify_transition_from(
        &self,
        prior: &Self,
    ) -> Result<(), AdapterCompatibilityCertificateError> {
        self.validate()?;
        prior.validate()?;
        self.verify_exact_tuple(&prior.tuple())?;

        if self == prior {
            return Ok(());
        }
        if self.certificate_id == prior.certificate_id {
            return Err(
                AdapterCompatibilityCertificateError::CompatibilityViolation(
                    "mutated certificate reused prior certificateId (generations are immutable)"
                        .to_owned(),
                ),
            );
        }
        if self.valid_from.earliest_ns < prior.valid_from.earliest_ns {
            return Err(
                AdapterCompatibilityCertificateError::CompatibilityViolation(format!(
                    "validFrom.earliestNs regressed ({} < {})",
                    self.valid_from.earliest_ns, prior.valid_from.earliest_ns
                )),
            );
        }
        if prior.status == AdapterCompatibilityStatusV1::Revoked
            && self.status != AdapterCompatibilityStatusV1::Revoked
        {
            return Err(
                AdapterCompatibilityCertificateError::CompatibilityViolation(format!(
                    "cannot resurrect revoked certificate '{}' to '{}'",
                    prior.certificate_id,
                    self.status.as_str()
                )),
            );
        }
        if self.status != prior.status
            && self.qualification_receipt_root == prior.qualification_receipt_root
        {
            return Err(
                AdapterCompatibilityCertificateError::CompatibilityViolation(format!(
                    "status transition '{}' -> '{}' requires a new qualificationReceiptRoot",
                    prior.status.as_str(),
                    self.status.as_str()
                )),
            );
        }
        Ok(())
    }

    /// Encodes this certificate into its versioned checksummed `FSSACC01` binary wire envelope.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, AdapterCompatibilityCertificateError> {
        self.validate()?;
        let payload = self.canonical_bytes();
        let total_len = 8 + 4 + 4 + payload.len() + 32;
        if total_len > MAX_ADAPTER_CERT_WIRE_BYTES {
            return Err(AdapterCompatibilityCertificateError::Oversized {
                limit: MAX_ADAPTER_CERT_WIRE_BYTES,
                actual: total_len,
            });
        }
        let payload_len_u32 = u32::try_from(payload.len()).map_err(|_| {
            AdapterCompatibilityCertificateError::Oversized {
                limit: MAX_ADAPTER_CERT_WIRE_BYTES,
                actual: total_len,
            }
        })?;
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&ADAPTER_CERT_WIRE_MAGIC);
        out.extend_from_slice(&ADAPTER_CERT_FORMAT_VERSION.to_be_bytes());
        out.extend_from_slice(&payload_len_u32.to_be_bytes());
        out.extend_from_slice(&payload);
        let checksum = wire_checksum(&out)?;
        out.extend_from_slice(&checksum);
        Ok(out)
    }

    /// Strictly decodes and verifies an `FSSACC01` binary wire envelope, preserving typed
    /// `SchemaMismatch`, `UnsupportedVersion`, `SecretLeakage`, `CompatibilityViolation`, and
    /// `Contract` diagnostics.
    pub fn from_canonical_bytes(
        bytes: &[u8],
    ) -> Result<Self, AdapterCompatibilityCertificateError> {
        if bytes.len() > MAX_ADAPTER_CERT_WIRE_BYTES {
            return Err(AdapterCompatibilityCertificateError::Oversized {
                limit: MAX_ADAPTER_CERT_WIRE_BYTES,
                actual: bytes.len(),
            });
        }
        if bytes.len() < 48 {
            return Err(AdapterCompatibilityCertificateError::Truncated);
        }
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&bytes[0..8]);
        if magic != ADAPTER_CERT_WIRE_MAGIC {
            return Err(AdapterCompatibilityCertificateError::BadMagic(magic));
        }
        let version = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if version != ADAPTER_CERT_FORMAT_VERSION {
            return Err(AdapterCompatibilityCertificateError::UnsupportedVersion(
                version,
            ));
        }
        let declared_len =
            u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
        let expected_total = 16usize
            .checked_add(declared_len)
            .and_then(|n| n.checked_add(32))
            .ok_or(AdapterCompatibilityCertificateError::Truncated)?;
        if bytes.len() < expected_total {
            return Err(AdapterCompatibilityCertificateError::Truncated);
        }
        if bytes.len() > expected_total {
            return Err(AdapterCompatibilityCertificateError::TrailingBytes);
        }
        let body_end = 16 + declared_len;
        let expected_checksum = wire_checksum(&bytes[..body_end])?;
        if bytes[body_end..] != expected_checksum {
            return Err(AdapterCompatibilityCertificateError::ChecksumMismatch);
        }
        let mut decoder = CanonicalDecoder::new(&bytes[16..body_end]);
        let cert = Self::decode_wire_payload(&mut decoder)?;
        if !decoder.is_empty() {
            return Err(AdapterCompatibilityCertificateError::TrailingBytes);
        }
        cert.validate()?;
        Ok(cert)
    }

    fn decode_wire_payload(
        decoder: &mut CanonicalDecoder<'_>,
    ) -> Result<Self, AdapterCompatibilityCertificateError> {
        let schema = decoder.text()?;
        if schema != Self::SCHEMA {
            return Err(AdapterCompatibilityCertificateError::SchemaMismatch {
                expected: Self::SCHEMA,
                observed: schema.to_owned(),
            });
        }
        let certificate_id = decode_bounded_nonempty_str(decoder, MAX_ADAPTER_CERT_SHORT_BYTES)?;
        let adapter_id = decode_bounded_nonempty_str(decoder, MAX_ADAPTER_CERT_SHORT_BYTES)?;
        let device_manufacturer =
            decode_bounded_nonempty_str(decoder, MAX_ADAPTER_CERT_SHORT_BYTES)?;
        let device_model = decode_bounded_nonempty_str(decoder, MAX_ADAPTER_CERT_SHORT_BYTES)?;
        let hardware_revision = decode_bounded_nonempty_str(decoder, MAX_ADAPTER_CERT_SHORT_BYTES)?;
        let firmware_version = decode_bounded_nonempty_str(decoder, MAX_ADAPTER_CERT_SHORT_BYTES)?;
        let application_version =
            decode_opt_bounded_nonempty_str(decoder, MAX_ADAPTER_CERT_SHORT_BYTES)?;
        let protocol_profile = decode_bounded_nonempty_str(decoder, MAX_ADAPTER_CERT_SHORT_BYTES)?;
        let platform = decode_bounded_nonempty_str(decoder, MAX_ADAPTER_CERT_SHORT_BYTES)?;

        let capabilities = decode_bounded_str_vec(
            decoder,
            MAX_ADAPTER_CERT_CAPABILITIES,
            MAX_ADAPTER_CERT_SHORT_BYTES,
        )?;
        let limitations = decode_bounded_str_vec(
            decoder,
            MAX_ADAPTER_CERT_LIMITATIONS,
            MAX_ADAPTER_CERT_LIMITATION_BYTES,
        )?;

        let fixture_root = decode_bounded_nonempty_str(decoder, MAX_ADAPTER_CERT_SHORT_BYTES)?;
        let live_evidence_root =
            decode_opt_bounded_nonempty_str(decoder, MAX_ADAPTER_CERT_SHORT_BYTES)?;
        let qualification_receipt_root =
            decode_bounded_nonempty_str(decoder, MAX_ADAPTER_CERT_SHORT_BYTES)?;

        let earliest_ns = decoder.i128()?;
        let latest_ns = decoder.i128()?;
        let clock_basis = decode_bounded_nonempty_str(decoder, MAX_ADAPTER_CERT_SHORT_BYTES)?;
        let uncertainty_reason =
            decode_opt_bounded_allow_empty_str(decoder, MAX_ADAPTER_CERT_UNCERTAINTY_BYTES)?;
        let valid_from = AdapterCertValidFromV1 {
            earliest_ns,
            latest_ns,
            clock_basis,
            uncertainty_reason,
        };
        valid_from.validate()?;

        let invalidators = decode_bounded_str_vec(
            decoder,
            MAX_ADAPTER_CERT_INVALIDATORS,
            MAX_ADAPTER_CERT_SHORT_BYTES,
        )?;
        let status_raw = decoder.text()?;
        let status = AdapterCompatibilityStatusV1::parse(status_raw).ok_or_else(|| {
            AdapterCompatibilityCertificateError::MalformedPayload(format!(
                "invalid status '{status_raw}'"
            ))
        })?;

        let cert = Self {
            certificate_id,
            adapter_id,
            device_manufacturer,
            device_model,
            hardware_revision,
            firmware_version,
            application_version,
            protocol_profile,
            platform,
            capabilities,
            limitations,
            fixture_root,
            live_evidence_root,
            qualification_receipt_root,
            valid_from,
            invalidators,
            status,
        };
        cert.validate()?;
        Ok(cert)
    }

    /// Emits deterministic strictly-alphabetical compact JSON conforming to
    /// `schemas/adapter_compatibility_certificate.v1.json`.
    pub fn to_canonical_json(&self) -> Result<String, AdapterCompatibilityCertificateError> {
        self.validate()?;
        let cap = 1024usize
            .saturating_add(self.capabilities.len().saturating_mul(32))
            .saturating_add(self.limitations.len().saturating_mul(64))
            .saturating_add(self.invalidators.len().saturating_mul(32))
            .min(64 * 1024);
        let mut out = String::with_capacity(cap);
        out.push('{');

        // Strictly alphabetical root key emission matching all 18 required properties:
        push_kv_str(&mut out, "adapterId", &self.adapter_id);

        out.push(',');
        push_opt_str(
            &mut out,
            "applicationVersion",
            self.application_version.as_deref(),
        );

        out.push(',');
        push_str_array(&mut out, "capabilities", &self.capabilities);

        out.push(',');
        push_kv_str(&mut out, "certificateId", &self.certificate_id);

        out.push(',');
        push_kv_str(&mut out, "deviceManufacturer", &self.device_manufacturer);

        out.push(',');
        push_kv_str(&mut out, "deviceModel", &self.device_model);

        out.push(',');
        push_kv_str(&mut out, "firmwareVersion", &self.firmware_version);

        out.push(',');
        push_kv_str(&mut out, "fixtureRoot", &self.fixture_root);

        out.push(',');
        push_kv_str(&mut out, "hardwareRevision", &self.hardware_revision);

        out.push(',');
        push_str_array(&mut out, "invalidators", &self.invalidators);

        out.push(',');
        push_str_array(&mut out, "limitations", &self.limitations);

        out.push(',');
        push_opt_str(
            &mut out,
            "liveEvidenceRoot",
            self.live_evidence_root.as_deref(),
        );

        out.push(',');
        push_kv_str(&mut out, "platform", &self.platform);

        out.push(',');
        push_kv_str(&mut out, "protocolProfile", &self.protocol_profile);

        out.push(',');
        push_kv_str(
            &mut out,
            "qualificationReceiptRoot",
            &self.qualification_receipt_root,
        );

        out.push(',');
        push_kv_str(&mut out, "schema", Self::SCHEMA);

        out.push(',');
        push_kv_str(&mut out, "status", self.status.as_str());

        out.push(',');
        push_key(&mut out, "validFrom");
        write_valid_from_json(&mut out, &self.valid_from);

        out.push('}');
        Ok(out)
    }

    /// Strictly parses JSON text conforming to
    /// `schemas/adapter_compatibility_certificate.v1.json`.
    pub fn from_json(text: &str) -> Result<Self, AdapterCompatibilityCertificateError> {
        let val = json_input::parse(text)
            .map_err(|e| AdapterCompatibilityCertificateError::MalformedPayload(e.to_string()))?;
        Self::from_json_value(&val)
    }

    /// Strictly decodes a parsed [`json_input::Value`] conforming to
    /// `schemas/adapter_compatibility_certificate.v1.json`.
    pub fn from_json_value(value: &Value) -> Result<Self, AdapterCompatibilityCertificateError> {
        const ALLOWED: &[&str] = &[
            "schema",
            "certificateId",
            "adapterId",
            "deviceManufacturer",
            "deviceModel",
            "hardwareRevision",
            "firmwareVersion",
            "applicationVersion",
            "protocolProfile",
            "platform",
            "capabilities",
            "limitations",
            "fixtureRoot",
            "liveEvidenceRoot",
            "qualificationReceiptRoot",
            "validFrom",
            "invalidators",
            "status",
        ];
        let obj = value.object().ok_or_else(|| {
            AdapterCompatibilityCertificateError::MalformedPayload(
                "adapter_compatibility_certificate root must be a JSON object".to_owned(),
            )
        })?;
        reject_unknown_keys(obj, ALLOWED, "adapter_compatibility_certificate")?;

        let schema = req_str(obj, "schema")?;
        if schema != Self::SCHEMA {
            return Err(AdapterCompatibilityCertificateError::SchemaMismatch {
                expected: Self::SCHEMA,
                observed: schema.to_owned(),
            });
        }

        let certificate_id = req_str(obj, "certificateId")?.to_owned();
        let adapter_id = req_str(obj, "adapterId")?.to_owned();
        let device_manufacturer = req_str(obj, "deviceManufacturer")?.to_owned();
        let device_model = req_str(obj, "deviceModel")?.to_owned();
        let hardware_revision = req_str(obj, "hardwareRevision")?.to_owned();
        let firmware_version = req_str(obj, "firmwareVersion")?.to_owned();
        let application_version = req_nullable_str(obj, "applicationVersion")?;
        let protocol_profile = req_str(obj, "protocolProfile")?.to_owned();
        let platform = req_str(obj, "platform")?.to_owned();
        let capabilities = req_str_array(obj, "capabilities", MAX_ADAPTER_CERT_CAPABILITIES)?;
        let limitations = req_str_array(obj, "limitations", MAX_ADAPTER_CERT_LIMITATIONS)?;
        let fixture_root = req_str(obj, "fixtureRoot")?.to_owned();
        let live_evidence_root = req_nullable_str(obj, "liveEvidenceRoot")?;
        let qualification_receipt_root = req_str(obj, "qualificationReceiptRoot")?.to_owned();
        let valid_from = parse_valid_from_json(obj.get("validFrom").ok_or_else(|| {
            AdapterCompatibilityCertificateError::MalformedPayload("missing validFrom".to_owned())
        })?)?;
        let invalidators = req_str_array(obj, "invalidators", MAX_ADAPTER_CERT_INVALIDATORS)?;
        let status_raw = req_str(obj, "status")?;
        let status = AdapterCompatibilityStatusV1::parse(status_raw).ok_or_else(|| {
            AdapterCompatibilityCertificateError::MalformedPayload(format!(
                "invalid status '{status_raw}'"
            ))
        })?;

        let cert = Self {
            certificate_id,
            adapter_id,
            device_manufacturer,
            device_model,
            hardware_revision,
            firmware_version,
            application_version,
            protocol_profile,
            platform,
            capabilities,
            limitations,
            fixture_root,
            live_evidence_root,
            qualification_receipt_root,
            valid_from,
            invalidators,
            status,
        };
        cert.validate()?;
        Ok(cert)
    }
}

impl CanonicalEncode for AdapterCompatibilityCertificateV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(Self::SCHEMA);
        encoder.text(&self.certificate_id);
        encoder.text(&self.adapter_id);
        encoder.text(&self.device_manufacturer);
        encoder.text(&self.device_model);
        encoder.text(&self.hardware_revision);
        encoder.text(&self.firmware_version);
        encode_opt_text(encoder, self.application_version.as_deref());
        encoder.text(&self.protocol_profile);
        encoder.text(&self.platform);
        encode_str_vec(encoder, &self.capabilities);
        encode_str_vec(encoder, &self.limitations);
        encoder.text(&self.fixture_root);
        encode_opt_text(encoder, self.live_evidence_root.as_deref());
        encoder.text(&self.qualification_receipt_root);
        self.valid_from.encode_canonical(encoder);
        encode_str_vec(encoder, &self.invalidators);
        self.status.encode_canonical(encoder);
    }
}

impl CanonicalDecode for AdapterCompatibilityCertificateV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::decode_wire_payload(decoder).map_err(|err| match err {
            AdapterCompatibilityCertificateError::Contract(ce) => ce,
            _ => ContractError::InvalidIdentifier,
        })
    }
}

fn wire_checksum(prefix: &[u8]) -> Result<[u8; 32], ContractError> {
    let mut hasher = Sha256Hasher::new();
    hasher.update(AdapterCompatibilityCertificateV1::SCHEMA.as_bytes());
    hasher.update(&[0]);
    hasher.update(prefix);
    hasher.finalize()
}

fn has_forbidden_char(text: &str) -> bool {
    text.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{2069}'
                    | '\u{FEFF}'
            )
    })
}

fn is_secret_param_key(raw_key: &str) -> bool {
    let key = raw_key.trim().to_ascii_lowercase();
    matches!(
        key.as_str(),
        "password"
            | "passwd"
            | "secret"
            | "secret_key"
            | "secret-key"
            | "private_key"
            | "private-key"
            | "session_key"
            | "session-key"
            | "token"
            | "access_token"
            | "access-token"
            | "api_key"
            | "api-key"
            | "apikey"
            | "auth_token"
            | "auth-token"
            | "client_secret"
            | "client-secret"
            | "bearer"
            | "bearer_token"
            | "bearer-token"
            | "aws_secret_access_key"
            | "aws-secret-access-key"
            | "x-amz-signature"
            | "x-amz-security-token"
            | "x-amz-credential"
            | "x-goog-signature"
            | "x-goog-credential"
    )
}

fn has_secret_content(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if (lower.contains("-----begin ") && lower.contains("private key"))
        || lower.contains("authorization:")
        || lower.contains("proxy-authorization:")
        || lower.contains("x-api-key:")
    {
        return true;
    }
    let mut cursor = text;
    while let Some(pos) = cursor.find("://") {
        let after_scheme = &cursor[pos + 3..];
        let uri_tail = match after_scheme.find("://") {
            Some(next_scheme) => &after_scheme[..next_scheme],
            None => after_scheme,
        };
        let authority = uri_tail
            .split(['/', '?', '#', ' ', '\t', ','])
            .next()
            .unwrap_or(uri_tail);
        if authority.contains('@') {
            return true;
        }
        for sep in ['?', '#'] {
            if let Some(spos) = uri_tail.find(sep) {
                let tail = &uri_tail[spos + 1..];
                for part in tail.split(['?', '#']) {
                    for param in part.split(['&', ';']) {
                        let key = param.split('=').next().unwrap_or("");
                        if is_secret_param_key(key) {
                            return true;
                        }
                    }
                }
            }
        }
        cursor = after_scheme;
    }
    for token in text.split(|c: char| c.is_whitespace() || matches!(c, ';' | ',')) {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(flag_body) = trimmed.strip_prefix("--") {
            let key = flag_body.split('=').next().unwrap_or("");
            if is_secret_param_key(key) {
                return true;
            }
        }
        if let Some((lhs, _)) = trimmed.split_once('=')
            && is_secret_param_key(lhs)
        {
            return true;
        }
    }
    false
}

fn check_secret_free(val: &str, field: &str) -> Result<(), AdapterCompatibilityCertificateError> {
    if has_secret_content(val) {
        return Err(AdapterCompatibilityCertificateError::SecretLeakage(
            format!("{field} contains embedded credentials or secret parameter"),
        ));
    }
    Ok(())
}

fn check_nonempty_str(
    val: &str,
    max_len: usize,
    field: &str,
) -> Result<(), AdapterCompatibilityCertificateError> {
    if val.trim().is_empty() || val.len() > max_len || has_forbidden_char(val) {
        return Err(AdapterCompatibilityCertificateError::MalformedPayload(
            format!("{field} must be 1..={max_len} non-whitespace bytes without forbidden chars"),
        ));
    }
    Ok(())
}

fn check_exact_tuple_field(
    val: &str,
    field: &str,
) -> Result<(), AdapterCompatibilityCertificateError> {
    check_nonempty_str(val, MAX_ADAPTER_CERT_SHORT_BYTES, field)?;
    check_secret_free(val, field)?;
    if val.contains('*') || val.contains('?') {
        return Err(AdapterCompatibilityCertificateError::MalformedPayload(
            format!("{field} must be an exact value and cannot contain '*' or '?' wildcards"),
        ));
    }
    let lower = val.trim().to_ascii_lowercase();
    if matches!(lower.as_str(), "latest" | "any" | "all" | "unknown") {
        return Err(AdapterCompatibilityCertificateError::MalformedPayload(
            format!("{field} must name an exact generation, not '{val}'"),
        ));
    }
    if matches!(field, "firmwareVersion" | "applicationVersion")
        && (lower.ends_with(":latest")
            || lower.ends_with("-latest")
            || lower.ends_with("/latest")
            || lower.ends_with("_latest"))
    {
        return Err(AdapterCompatibilityCertificateError::MalformedPayload(
            format!("{field} must pin an immutable generation, not mutable alias '{val}'"),
        ));
    }
    Ok(())
}

/// Validates root identifiers matching `^[a-z0-9][a-z0-9:+._-]{7,255}$` and rejects malformed or
/// all-zero cryptographic digest strings when `sha256:` / `blake3:` prefix is used.
fn validate_root_token(val: &str, field: &str) -> Result<(), AdapterCompatibilityCertificateError> {
    let bytes = val.as_bytes();
    if bytes.len() < 8 || bytes.len() > 256 {
        return Err(AdapterCompatibilityCertificateError::MalformedPayload(
            format!("{field} must match ^[a-z0-9][a-z0-9:+._-]{{7,255}}$"),
        ));
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(AdapterCompatibilityCertificateError::MalformedPayload(
            format!("{field} must start with [a-z0-9]"),
        ));
    }
    for &b in &bytes[1..] {
        if !(b.is_ascii_lowercase()
            || b.is_ascii_digit()
            || matches!(b, b':' | b'+' | b'.' | b'_' | b'-'))
        {
            return Err(AdapterCompatibilityCertificateError::MalformedPayload(
                format!("{field} contains disallowed character outside [a-z0-9:+._-]"),
            ));
        }
    }
    if val.starts_with("sha256:") || val.starts_with("blake3:") {
        let digest = ContentDigest::parse(val).map_err(|_| {
            AdapterCompatibilityCertificateError::MalformedPayload(format!(
                "{field} uses digest prefix but is not a valid 64-hex digest"
            ))
        })?;
        if digest.bytes().iter().all(|&b| b == 0) {
            return Err(AdapterCompatibilityCertificateError::MalformedPayload(
                format!("{field} must not be the all-zero digest"),
            ));
        }
    }
    Ok(())
}

fn encode_opt_text(encoder: &mut CanonicalEncoder, val: Option<&str>) {
    match val {
        Some(s) => {
            encoder.bool(true);
            encoder.text(s);
        }
        None => encoder.bool(false),
    }
}

fn encode_str_vec(encoder: &mut CanonicalEncoder, items: &[String]) {
    encoder.u64(items.len() as u64);
    for item in items {
        encoder.text(item);
    }
}

fn decode_bounded_nonempty_str(
    decoder: &mut CanonicalDecoder<'_>,
    max_len: usize,
) -> Result<String, ContractError> {
    let s = decoder.text()?;
    if s.trim().is_empty() || s.len() > max_len || has_forbidden_char(s) {
        return Err(ContractError::InvalidIdentifier);
    }
    Ok(s.to_owned())
}

fn decode_opt_bounded_nonempty_str(
    decoder: &mut CanonicalDecoder<'_>,
    max_len: usize,
) -> Result<Option<String>, ContractError> {
    if decoder.bool()? {
        Ok(Some(decode_bounded_nonempty_str(decoder, max_len)?))
    } else {
        Ok(None)
    }
}

fn decode_opt_bounded_allow_empty_str(
    decoder: &mut CanonicalDecoder<'_>,
    max_len: usize,
) -> Result<Option<String>, ContractError> {
    if decoder.bool()? {
        let s = decoder.text()?;
        if s.len() > max_len || has_forbidden_char(s) {
            return Err(ContractError::InvalidIdentifier);
        }
        Ok(Some(s.to_owned()))
    } else {
        Ok(None)
    }
}

fn decode_bounded_str_vec(
    decoder: &mut CanonicalDecoder<'_>,
    max_items: usize,
    max_item_len: usize,
) -> Result<Vec<String>, ContractError> {
    let count = usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
    // Each non-empty CanonicalEncoder::text entry consumes at least 4 (u32 len) + 1 = 5 bytes.
    if count > max_items || count.saturating_mul(5) > decoder.remaining() {
        return Err(ContractError::CountBoundExceeded);
    }
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        items.push(decode_bounded_nonempty_str(decoder, max_item_len)?);
    }
    Ok(items)
}

fn write_valid_from_json(out: &mut String, vf: &AdapterCertValidFromV1) {
    out.push('{');
    push_kv_str(out, "clockBasis", &vf.clock_basis);
    out.push(',');
    push_key(out, "earliestNs");
    let _ = write!(out, "{}", vf.earliest_ns);
    out.push(',');
    push_key(out, "latestNs");
    let _ = write!(out, "{}", vf.latest_ns);
    if let Some(reason) = &vf.uncertainty_reason {
        out.push(',');
        push_kv_str(out, "uncertaintyReason", reason);
    }
    out.push('}');
}

fn parse_valid_from_json(
    val: &Value,
) -> Result<AdapterCertValidFromV1, AdapterCompatibilityCertificateError> {
    const ALLOWED: &[&str] = &["earliestNs", "latestNs", "clockBasis", "uncertaintyReason"];
    let obj = val.object().ok_or_else(|| {
        AdapterCompatibilityCertificateError::MalformedPayload(
            "validFrom must be JSON object".to_owned(),
        )
    })?;
    reject_unknown_keys(obj, ALLOWED, "validFrom")?;
    let earliest_ns = req_i128(obj, "earliestNs", "validFrom")?;
    let latest_ns = req_i128(obj, "latestNs", "validFrom")?;
    let clock_basis = req_str(obj, "clockBasis")?.to_owned();
    let uncertainty_reason = match obj.get("uncertaintyReason") {
        None => None,
        Some(Value::Text(s)) => Some(s.clone()),
        Some(_) => {
            return Err(AdapterCompatibilityCertificateError::MalformedPayload(
                "validFrom.uncertaintyReason must be string when present".to_owned(),
            ));
        }
    };
    let vf = AdapterCertValidFromV1 {
        earliest_ns,
        latest_ns,
        clock_basis,
        uncertainty_reason,
    };
    vf.validate()?;
    Ok(vf)
}

fn reject_unknown_keys(
    obj: &BTreeMap<String, Value>,
    allowed: &[&str],
    context: &str,
) -> Result<(), AdapterCompatibilityCertificateError> {
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(AdapterCompatibilityCertificateError::MalformedPayload(
                format!("unknown property '{k}' in {context} (additionalProperties: false)"),
            ));
        }
    }
    Ok(())
}

fn req_str<'a>(
    obj: &'a BTreeMap<String, Value>,
    key: &str,
) -> Result<&'a str, AdapterCompatibilityCertificateError> {
    obj.get(key)
        .ok_or_else(|| {
            AdapterCompatibilityCertificateError::MalformedPayload(format!("missing {key}"))
        })?
        .text()
        .ok_or_else(|| {
            AdapterCompatibilityCertificateError::MalformedPayload(format!("{key} must be string"))
        })
}

fn req_nullable_str(
    obj: &BTreeMap<String, Value>,
    key: &str,
) -> Result<Option<String>, AdapterCompatibilityCertificateError> {
    match obj.get(key) {
        None => Err(AdapterCompatibilityCertificateError::MalformedPayload(
            format!("missing required nullable field {key}"),
        )),
        Some(Value::Null) => Ok(None),
        Some(Value::Text(s)) => Ok(Some(s.clone())),
        Some(_) => Err(AdapterCompatibilityCertificateError::MalformedPayload(
            format!("{key} must be string or null"),
        )),
    }
}

fn req_str_array(
    obj: &BTreeMap<String, Value>,
    key: &str,
    max_items: usize,
) -> Result<Vec<String>, AdapterCompatibilityCertificateError> {
    let arr = obj
        .get(key)
        .ok_or_else(|| {
            AdapterCompatibilityCertificateError::MalformedPayload(format!("missing {key}"))
        })?
        .array()
        .ok_or_else(|| {
            AdapterCompatibilityCertificateError::MalformedPayload(format!(
                "{key} must be JSON array"
            ))
        })?;
    if arr.len() > max_items {
        return Err(AdapterCompatibilityCertificateError::Contract(
            ContractError::CountBoundExceeded,
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let s = item.text().ok_or_else(|| {
            AdapterCompatibilityCertificateError::MalformedPayload(format!(
                "{key}[{idx}] must be string"
            ))
        })?;
        out.push(s.to_owned());
    }
    Ok(out)
}

fn req_i128(
    obj: &BTreeMap<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<i128, AdapterCompatibilityCertificateError> {
    let val = obj.get(key).ok_or_else(|| {
        AdapterCompatibilityCertificateError::MalformedPayload(format!("missing {ctx}.{key}"))
    })?;
    match val {
        Value::Number(raw) if !raw.starts_with('+') => raw.parse::<i128>().map_err(|_| {
            AdapterCompatibilityCertificateError::MalformedPayload(format!(
                "{ctx}.{key} must be integer"
            ))
        }),
        Value::Number(_) => Err(AdapterCompatibilityCertificateError::MalformedPayload(
            format!("{ctx}.{key} must be canonical JSON integer"),
        )),
        _ => Err(AdapterCompatibilityCertificateError::MalformedPayload(
            format!("{ctx}.{key} must be integer"),
        )),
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

fn push_opt_str(out: &mut String, key: &str, val: Option<&str>) {
    push_key(out, key);
    match val {
        Some(s) => push_escaped_str(out, s),
        None => out.push_str("null"),
    }
}

fn push_str_array(out: &mut String, key: &str, items: &[String]) {
    push_key(out, key);
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_escaped_str(out, item);
    }
    out.push(']');
}
