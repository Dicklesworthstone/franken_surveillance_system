#![forbid(unsafe_code)]
//! First-party pure-Rust, zero-Serde canonical contract, versioned checksummed binary wire
//! envelope (`FSSEVB01`), strict sorted-key JSON codec, secret-free URI guard, deterministic
//! replay & decision-fingerprint verifier, and [`ReplayBundleRef`] bridge for
//! `SCHEMA-EVIDENCE-BUNDLE-001` (`fss.evidence_bundle.v1`).
//!
//! Semantic plane: `"authority"` (`authority/export`). An exported evidence proof bundle binds
//! an immutable event root, object inventory with explicit non-collapsed retention states
//! (`embedded`, `local`, `remote`, `intentionally_omitted`), pinned build/config/device/model
//! environment digests, and a deterministic replay specification; it NEVER embeds secrets or
//! grants retention, indexing, activation, or effect authority
//! (`grants_effect_authority() == false`).
//!
//! Compatibility rule (`registries/SCHEMAS.md`, `SCHEMA-EVIDENCE-BUNDLE-001`):
//! "old proof bundles remain replayable or explicitly unsupported".

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{self, Write as _};

use crate::canonical::{CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder};
use crate::contract::{ContractError, RecoveryClass};
use crate::digest::{ContentDigest, Sha256Hasher};
use crate::hydration::{MAX_H4_IDENTIFIER_LEN, ReplayBundleRef};
use crate::json_input::{self, Value};

/// Magic 8-byte header for canonical `EvidenceBundleV1` binary wire envelopes.
pub const EVIDENCE_BUNDLE_WIRE_MAGIC: [u8; 8] = *b"FSSEVB01";
/// Current format version for `EvidenceBundleV1` binary wire envelopes.
pub const EVIDENCE_BUNDLE_FORMAT_VERSION: u32 = 1;
/// Hard upper bound on serialized `EvidenceBundleV1` binary wire bytes (4 MiB).
pub const MAX_EVIDENCE_BUNDLE_WIRE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum byte length of `bundleId`.
pub const MAX_EVIDENCE_BUNDLE_ID_BYTES: usize = 256;
/// Maximum byte length of `objects[*].role` (`schemas/evidence_bundle.v1.json`).
pub const MAX_EVIDENCE_BUNDLE_ROLE_BYTES: usize = 128;
/// Maximum byte length of `objects[*].uriHint` (`schemas/evidence_bundle.v1.json`) and individual
/// `replay.command[*]` tokens.
pub const MAX_EVIDENCE_BUNDLE_URI_BYTES: usize = 1024;
/// Maximum object records permitted in `objects` (`1..=65_536`).
pub const MAX_EVIDENCE_BUNDLE_OBJECTS: usize = 65_536;
/// Maximum command tokens permitted in `replay.command` (`1..=256`).
pub const MAX_EVIDENCE_BUNDLE_COMMAND_ARGS: usize = 256;

/// Typed error returned by `EvidenceBundleV1` validation, wire/JSON codecs, replay verification,
/// and `ReplayBundleRef` bridging.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EvidenceBundleError {
    /// Binary wire header magic did not match `FSSEVB01`.
    BadMagic([u8; 8]),
    /// Binary wire format version is unsupported ("old proof bundles remain replayable or
    /// explicitly unsupported").
    UnsupportedVersion(u32),
    /// Binary wire envelope was truncated before header, payload, or trailing checksum.
    Truncated,
    /// Trailing unconsumed bytes followed the declared payload.
    TrailingBytes,
    /// Wire envelope exceeded `MAX_EVIDENCE_BUNDLE_WIRE_BYTES`.
    Oversized {
        /// Maximum permitted byte length.
        limit: usize,
        /// Observed byte length.
        actual: usize,
    },
    /// Trailing domain-separated SHA-256 wire checksum verification failed.
    ChecksumMismatch,
    /// JSON `schema` field did not equal `fss.evidence_bundle.v1`.
    SchemaMismatch {
        /// Expected canonical schema identity.
        expected: &'static str,
        /// Observed schema string.
        observed: String,
    },
    /// Replayed decision fingerprint did not match `replay.expectedDecisionFingerprint`.
    DecisionFingerprintMismatch {
        /// Expected decision fingerprint recorded in the bundle.
        expected: ContentDigest,
        /// Observed decision fingerprint computed during replay.
        observed: ContentDigest,
    },
    /// Embedded credentials or secret material detected inside `uriHint` or command tokens.
    SecretLeakage(String),
    /// Non-collapsed retention/omission or replay integrity invariant violated.
    ReplayIntegrityViolation(String),
    /// Structural JSON, digest, uniqueness, or field bound violation.
    MalformedPayload(String),
    /// Proof bundle drifted across replay or mismatched a pinned `ReplayBundleRef`.
    CompatibilityViolation(String),
    /// Underlying canonical/contract codec error.
    Contract(ContractError),
}

impl EvidenceBundleError {
    /// Stable diagnostic error identity from `registries/ERRORS.md`.
    #[must_use]
    pub const fn error_id(&self) -> &'static str {
        match self {
            Self::BadMagic(_)
            | Self::UnsupportedVersion(_)
            | Self::Truncated
            | Self::TrailingBytes
            | Self::Oversized { .. }
            | Self::SchemaMismatch { .. } => "ERR-SCHEMA-UNSUPPORTED-001",
            Self::ChecksumMismatch | Self::DecisionFingerprintMismatch { .. } => {
                "ERR-NEG-CHECKSUM-MISMATCH-001"
            }
            Self::SecretLeakage(_)
            | Self::ReplayIntegrityViolation(_)
            | Self::MalformedPayload(_)
            | Self::CompatibilityViolation(_)
            | Self::Contract(_) => "ERR-ARCHIVE-VERIFY-001",
        }
    }

    /// Typed recovery classification for callers handling evidence bundle failures.
    #[must_use]
    pub const fn recovery_class(&self) -> RecoveryClass {
        match self {
            Self::CompatibilityViolation(_) => RecoveryClass::RebaseRequired,
            Self::BadMagic(_)
            | Self::UnsupportedVersion(_)
            | Self::Truncated
            | Self::TrailingBytes
            | Self::Oversized { .. }
            | Self::ChecksumMismatch
            | Self::SchemaMismatch { .. }
            | Self::DecisionFingerprintMismatch { .. }
            | Self::SecretLeakage(_)
            | Self::ReplayIntegrityViolation(_)
            | Self::MalformedPayload(_)
            | Self::Contract(_) => RecoveryClass::OperatorActionRequired,
        }
    }
}

impl fmt::Display for EvidenceBundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMagic(m) => write!(f, "invalid evidence bundle wire magic: {m:?}"),
            Self::UnsupportedVersion(v) => {
                write!(f, "unsupported evidence bundle wire version: {v}")
            }
            Self::Truncated => write!(f, "truncated evidence bundle wire envelope"),
            Self::TrailingBytes => write!(f, "trailing bytes in evidence bundle wire envelope"),
            Self::Oversized { limit, actual } => {
                write!(f, "evidence bundle wire {actual} exceeds {limit}")
            }
            Self::ChecksumMismatch => write!(f, "evidence bundle wire checksum mismatch"),
            Self::SchemaMismatch { expected, observed } => write!(
                f,
                "evidence bundle schema mismatch: expected {expected}, observed {observed}"
            ),
            Self::DecisionFingerprintMismatch { expected, observed } => write!(
                f,
                "evidence bundle decision fingerprint mismatch: expected {expected}, observed {observed}"
            ),
            Self::SecretLeakage(msg) => write!(f, "evidence bundle secret leakage rejected: {msg}"),
            Self::ReplayIntegrityViolation(msg) => {
                write!(f, "evidence bundle replay integrity violation: {msg}")
            }
            Self::MalformedPayload(msg) => write!(f, "malformed evidence bundle: {msg}"),
            Self::CompatibilityViolation(msg) => {
                write!(f, "evidence bundle compatibility violation: {msg}")
            }
            Self::Contract(err) => write!(f, "contract error: {err}"),
        }
    }
}

impl Error for EvidenceBundleError {}

impl From<ContractError> for EvidenceBundleError {
    fn from(value: ContractError) -> Self {
        Self::Contract(value)
    }
}

/// Complete 4-variant object retention/custody state enum from `schemas/evidence_bundle.v1.json`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum EvidenceBundleRetentionStateV1 {
    /// Bytes embedded directly in the exported bundle archive.
    Embedded,
    /// Bytes retained in verified local object storage.
    Local,
    /// Bytes retained in verified remote archive storage.
    Remote,
    /// Bytes explicitly omitted (e.g. privacy redaction or bounded scope); never claims presence.
    IntentionallyOmitted,
}

impl EvidenceBundleRetentionStateV1 {
    /// Exact schema string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Embedded => "embedded",
            Self::Local => "local",
            Self::Remote => "remote",
            Self::IntentionallyOmitted => "intentionally_omitted",
        }
    }

    /// Parses a retention state from its exact schema spelling.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        match token {
            "embedded" => Some(Self::Embedded),
            "local" => Some(Self::Local),
            "remote" => Some(Self::Remote),
            "intentionally_omitted" => Some(Self::IntentionallyOmitted),
            _ => None,
        }
    }
}

impl CanonicalEncode for EvidenceBundleRetentionStateV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(self.as_str());
    }
}

impl CanonicalDecode for EvidenceBundleRetentionStateV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::parse(decoder.text()?).ok_or(ContractError::InvalidIdentifier)
    }
}

/// One object inventory entry inside [`EvidenceBundleV1`]
/// (`schemas/evidence_bundle.v1.json#/properties/objects/items`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceBundleObjectV1 {
    /// Non-zero canonical content digest of this object.
    pub digest: ContentDigest,
    /// Semantic object role (`1..=128`, e.g. `"incident_root"`, `"sensor_capsule"`, `"metadata"`).
    pub role: String,
    /// Exact canonical byte length (`>= 0`).
    pub size_bytes: u64,
    /// Non-collapsed retention state (`embedded`, `local`, `remote`, `intentionally_omitted`).
    pub retention_state: EvidenceBundleRetentionStateV1,
    /// Optional secret-free storage URI hint (`1..=1024`, forbidden on `IntentionallyOmitted`).
    pub uri_hint: Option<String>,
}

impl EvidenceBundleObjectV1 {
    /// Validates digest non-zeroness, role/URI bounds, secret-free URI, and omission honesty.
    pub fn validate(&self, idx: usize) -> Result<(), EvidenceBundleError> {
        check_nonzero_digest(self.digest, &format!("objects[{idx}].digest"))?;
        check_nonempty_str(
            &self.role,
            MAX_EVIDENCE_BUNDLE_ROLE_BYTES,
            &format!("objects[{idx}].role"),
        )?;
        if let Some(uri) = &self.uri_hint {
            if self.retention_state == EvidenceBundleRetentionStateV1::IntentionallyOmitted {
                return Err(EvidenceBundleError::ReplayIntegrityViolation(format!(
                    "objects[{idx}] is intentionally_omitted and must not carry a uriHint"
                )));
            }
            check_nonempty_str(
                uri,
                MAX_EVIDENCE_BUNDLE_URI_BYTES,
                &format!("objects[{idx}].uriHint"),
            )?;
            if has_embedded_uri_credentials(uri) {
                return Err(EvidenceBundleError::SecretLeakage(format!(
                    "objects[{idx}].uriHint contains embedded authority credentials"
                )));
            }
        }
        Ok(())
    }
}

impl CanonicalEncode for EvidenceBundleObjectV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        self.digest.encode_canonical(encoder);
        encoder.text(&self.role);
        encoder.u64(self.size_bytes);
        self.retention_state.encode_canonical(encoder);
        encode_opt_text(encoder, self.uri_hint.as_deref());
    }
}

impl CanonicalDecode for EvidenceBundleObjectV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let digest = ContentDigest::decode_canonical(decoder)?;
        let role = decode_bounded_str(decoder, MAX_EVIDENCE_BUNDLE_ROLE_BYTES)?;
        let size_bytes = decoder.u64()?;
        let retention_state = EvidenceBundleRetentionStateV1::decode_canonical(decoder)?;
        let uri_hint = decode_opt_bounded_str(decoder, MAX_EVIDENCE_BUNDLE_URI_BYTES)?;
        let obj = Self {
            digest,
            role,
            size_bytes,
            retention_state,
            uri_hint,
        };
        obj.validate(0)
            .map_err(|_| ContractError::InvalidIdentifier)?;
        Ok(obj)
    }
}

/// Pinned deterministic build, configuration, device-registry, and model-registry environment
/// (`schemas/evidence_bundle.v1.json#/properties/environment`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EvidenceBundleEnvironmentV1 {
    /// Immutable build artifact / binary closure digest.
    pub build_digest: ContentDigest,
    /// Immutable deployment configuration digest.
    pub config_digest: ContentDigest,
    /// Immutable device/adapter registry digest.
    pub device_registry_digest: ContentDigest,
    /// Immutable model registry digest.
    pub model_registry_digest: ContentDigest,
}

impl EvidenceBundleEnvironmentV1 {
    /// Validates that all four environment digests are non-zero.
    pub fn validate(&self) -> Result<(), EvidenceBundleError> {
        check_nonzero_digest(self.build_digest, "environment.buildDigest")?;
        check_nonzero_digest(self.config_digest, "environment.configDigest")?;
        check_nonzero_digest(
            self.device_registry_digest,
            "environment.deviceRegistryDigest",
        )?;
        check_nonzero_digest(
            self.model_registry_digest,
            "environment.modelRegistryDigest",
        )?;
        Ok(())
    }

    /// Computes the prefix-free canonical SHA-256 environment digest under
    /// `SCHEMA-DOMAIN-EVIDENCE-BUNDLE-001` (`"environment"` sub-domain) matching
    /// [`ReplayBundleRef::environment_digest`].
    pub fn environment_digest(&self) -> Result<ContentDigest, EvidenceBundleError> {
        self.validate()?;
        let mut encoder = CanonicalEncoder::new();
        encoder.text("fss.canonical.v1");
        encoder.text(EvidenceBundleV1::DIGEST_DOMAIN);
        encoder.text("environment");
        self.encode_canonical(&mut encoder);
        Ok(ContentDigest::sha256(&encoder.finish()))
    }
}

impl CanonicalEncode for EvidenceBundleEnvironmentV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        self.build_digest.encode_canonical(encoder);
        self.config_digest.encode_canonical(encoder);
        self.device_registry_digest.encode_canonical(encoder);
        self.model_registry_digest.encode_canonical(encoder);
    }
}

impl CanonicalDecode for EvidenceBundleEnvironmentV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let env = Self {
            build_digest: ContentDigest::decode_canonical(decoder)?,
            config_digest: ContentDigest::decode_canonical(decoder)?,
            device_registry_digest: ContentDigest::decode_canonical(decoder)?,
            model_registry_digest: ContentDigest::decode_canonical(decoder)?,
        };
        env.validate()
            .map_err(|_| ContractError::InvalidIdentifier)?;
        Ok(env)
    }
}

/// Deterministic replay specification (`schemas/evidence_bundle.v1.json#/properties/replay`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceBundleReplayV1 {
    /// Non-empty bounded replay argv tokens (`1..=256`).
    pub command: Vec<String>,
    /// Expected deterministic decision fingerprint produced by executing `command`.
    pub expected_decision_fingerprint: ContentDigest,
    /// Optional explicit deterministic PRNG seed (`None` serializes as JSON `null`).
    pub seed: Option<i128>,
}

impl EvidenceBundleReplayV1 {
    /// Validates non-empty command bounds, secret-free command tokens, and non-zero expected
    /// decision fingerprint.
    pub fn validate(&self) -> Result<(), EvidenceBundleError> {
        if self.command.is_empty() {
            return Err(EvidenceBundleError::MalformedPayload(
                "replay.command must contain at least 1 token".to_owned(),
            ));
        }
        if self.command.len() > MAX_EVIDENCE_BUNDLE_COMMAND_ARGS {
            return Err(EvidenceBundleError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        for (idx, arg) in self.command.iter().enumerate() {
            check_nonempty_str(
                arg,
                MAX_EVIDENCE_BUNDLE_URI_BYTES,
                &format!("replay.command[{idx}]"),
            )?;
            if has_embedded_uri_credentials(arg) || has_inline_secret_flag(arg) {
                return Err(EvidenceBundleError::SecretLeakage(format!(
                    "replay.command[{idx}] contains embedded credentials or secret parameter"
                )));
            }
        }
        check_nonzero_digest(
            self.expected_decision_fingerprint,
            "replay.expectedDecisionFingerprint",
        )?;
        Ok(())
    }
}

impl CanonicalEncode for EvidenceBundleReplayV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u64(self.command.len() as u64);
        for arg in &self.command {
            encoder.text(arg);
        }
        self.expected_decision_fingerprint.encode_canonical(encoder);
        match self.seed {
            Some(s) => {
                encoder.bool(true);
                encoder.i128(s);
            }
            None => encoder.bool(false),
        }
    }
}

impl CanonicalDecode for EvidenceBundleReplayV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let count =
            usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
        if count == 0
            || count > MAX_EVIDENCE_BUNDLE_COMMAND_ARGS
            || count.saturating_mul(5) > decoder.remaining()
        {
            return Err(ContractError::CountBoundExceeded);
        }
        let mut command = Vec::with_capacity(count);
        for _ in 0..count {
            command.push(decode_bounded_str(decoder, MAX_EVIDENCE_BUNDLE_URI_BYTES)?);
        }
        let expected_decision_fingerprint = ContentDigest::decode_canonical(decoder)?;
        let seed = if decoder.bool()? {
            Some(decoder.i128()?)
        } else {
            None
        };
        let replay = Self {
            command,
            expected_decision_fingerprint,
            seed,
        };
        replay
            .validate()
            .map_err(|_| ContractError::InvalidIdentifier)?;
        Ok(replay)
    }
}

/// Canonical machine contract owning `SCHEMA-EVIDENCE-BUNDLE-001` (`fss.evidence_bundle.v1`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceBundleV1 {
    /// Stable non-empty bundle identifier (`1..=256`).
    pub bundle_id: String,
    /// Creation timestamp in nanoseconds (`i128`).
    pub created_at_ns: i128,
    /// Non-zero canonical event or incident root digest.
    pub event_root: ContentDigest,
    /// Non-empty object inventory (`1..=65_536`) with unique `(digest, role)` entries.
    pub objects: Vec<EvidenceBundleObjectV1>,
    /// Pinned deterministic build, config, device-registry, and model-registry digests.
    pub environment: EvidenceBundleEnvironmentV1,
    /// Deterministic replay command, expected decision fingerprint, and optional seed.
    pub replay: EvidenceBundleReplayV1,
}

impl EvidenceBundleV1 {
    /// Registered schema identity (`registries/SCHEMAS.md`, `SCHEMA-EVIDENCE-BUNDLE-001`).
    pub const SCHEMA: &'static str = "fss.evidence_bundle.v1";
    /// Registered canonical digest domain (`registries/DIGEST_DOMAINS.md`,
    /// `SCHEMA-DOMAIN-EVIDENCE-BUNDLE-001`).
    pub const DIGEST_DOMAIN: &'static str = "fss.evidence_bundle.record.v1";

    /// An exported evidence proof bundle NEVER grants retention, indexing, activation, or effect
    /// authority.
    #[must_use]
    pub const fn grants_effect_authority(&self) -> bool {
        false
    }

    /// Computes the deterministic canonical SHA-256 digest of this proof bundle under
    /// `SCHEMA-DOMAIN-EVIDENCE-BUNDLE-001` (`fss.evidence_bundle.record.v1`).
    pub fn bundle_digest(&self) -> Result<ContentDigest, EvidenceBundleError> {
        self.validate()?;
        Ok(self.canonical_digest(Self::DIGEST_DOMAIN))
    }

    /// Validates all schema bounds, uniqueness, non-zero digests, secret-free URIs/commands, and
    /// omission honesty invariants.
    pub fn validate(&self) -> Result<(), EvidenceBundleError> {
        check_nonempty_str(&self.bundle_id, MAX_EVIDENCE_BUNDLE_ID_BYTES, "bundleId")?;
        check_nonzero_digest(self.event_root, "eventRoot")?;

        if self.objects.is_empty() {
            return Err(EvidenceBundleError::MalformedPayload(
                "objects must contain at least 1 entry".to_owned(),
            ));
        }
        if self.objects.len() > MAX_EVIDENCE_BUNDLE_OBJECTS {
            return Err(EvidenceBundleError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let mut seen = BTreeSet::new();
        for (idx, obj) in self.objects.iter().enumerate() {
            obj.validate(idx)?;
            if !seen.insert((obj.digest, obj.role.as_str())) {
                return Err(EvidenceBundleError::MalformedPayload(format!(
                    "duplicate (digest, role) entry ({}, '{}') in objects",
                    obj.digest, obj.role
                )));
            }
        }

        self.environment.validate()?;
        self.replay.validate()?;
        Ok(())
    }

    /// Enforces `SCHEMA-EVIDENCE-BUNDLE-001`'s compatibility rule:
    /// "old proof bundles remain replayable or explicitly unsupported".
    ///
    /// Two observations of the same sealed proof bundle MUST be bit-for-bit identical across
    /// `bundle_id`, `created_at_ns`, `event_root`, `objects`, `environment`, and `replay`.
    pub fn verify_replay_reproducibility(&self, prior: &Self) -> Result<(), EvidenceBundleError> {
        self.validate()?;
        prior.validate()?;
        if self != prior {
            return Err(EvidenceBundleError::CompatibilityViolation(
                "evidence bundle drifted across replay (old proof bundles must replay identically or fail explicitly)".to_owned(),
            ));
        }
        Ok(())
    }

    /// Verifies that an observed replay decision fingerprint matches
    /// `self.replay.expected_decision_fingerprint`.
    pub fn verify_decision_fingerprint(
        &self,
        observed_fingerprint: ContentDigest,
    ) -> Result<(), EvidenceBundleError> {
        self.validate()?;
        if observed_fingerprint != self.replay.expected_decision_fingerprint {
            return Err(EvidenceBundleError::DecisionFingerprintMismatch {
                expected: self.replay.expected_decision_fingerprint,
                observed: observed_fingerprint,
            });
        }
        Ok(())
    }

    /// Projects this canonical `EvidenceBundleV1` into an H4 [`ReplayBundleRef`] handle pinning
    /// `bundle_id`, canonical `bundle_digest`, `manifest_root = event_root`, `seed`,
    /// `delta_batch_count`, and canonical `environment_digest`.
    pub fn to_replay_bundle_ref(
        &self,
        delta_batch_count: u32,
    ) -> Result<ReplayBundleRef, EvidenceBundleError> {
        self.validate()?;
        if self.bundle_id.len() > MAX_H4_IDENTIFIER_LEN {
            return Err(EvidenceBundleError::MalformedPayload(format!(
                "bundleId length {} exceeds H4 ReplayBundleRef limit {}",
                self.bundle_id.len(),
                MAX_H4_IDENTIFIER_LEN
            )));
        }
        let seed_u64 = match self.replay.seed {
            None => 0u64,
            Some(s) => u64::try_from(s).map_err(|_| {
                EvidenceBundleError::ReplayIntegrityViolation(format!(
                    "replay.seed ({s}) must be within 0..={} to bridge to ReplayBundleRef",
                    u64::MAX
                ))
            })?,
        };
        let reference = ReplayBundleRef {
            bundle_id: self.bundle_id.clone(),
            bundle_digest: self.bundle_digest()?,
            manifest_root: self.event_root,
            seed: seed_u64,
            delta_batch_count,
            environment_digest: self.environment.environment_digest()?,
        };
        reference.validate()?;
        Ok(reference)
    }

    /// Verifies that an H4 [`ReplayBundleRef`] cryptographically matches this canonical
    /// `EvidenceBundleV1` across `bundle_id`, `bundle_digest`, `manifest_root`, `seed`, and
    /// `environment_digest`.
    pub fn verify_matches_replay_bundle_ref(
        &self,
        reference: &ReplayBundleRef,
    ) -> Result<(), EvidenceBundleError> {
        self.validate()?;
        reference.validate()?;
        let expected = self.to_replay_bundle_ref(reference.delta_batch_count)?;
        if reference != &expected {
            return Err(EvidenceBundleError::CompatibilityViolation(
                "ReplayBundleRef does not match canonical EvidenceBundleV1 identity/environment/seed"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    /// Encodes this proof bundle into its versioned checksummed `FSSEVB01` binary wire envelope.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, EvidenceBundleError> {
        self.validate()?;
        let payload = self.canonical_bytes();
        let total_len = 8 + 4 + 4 + payload.len() + 32;
        if total_len > MAX_EVIDENCE_BUNDLE_WIRE_BYTES {
            return Err(EvidenceBundleError::Oversized {
                limit: MAX_EVIDENCE_BUNDLE_WIRE_BYTES,
                actual: total_len,
            });
        }
        let payload_len_u32 =
            u32::try_from(payload.len()).map_err(|_| EvidenceBundleError::Oversized {
                limit: MAX_EVIDENCE_BUNDLE_WIRE_BYTES,
                actual: total_len,
            })?;
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&EVIDENCE_BUNDLE_WIRE_MAGIC);
        out.extend_from_slice(&EVIDENCE_BUNDLE_FORMAT_VERSION.to_be_bytes());
        out.extend_from_slice(&payload_len_u32.to_be_bytes());
        out.extend_from_slice(&payload);
        let checksum = wire_checksum(&out)?;
        out.extend_from_slice(&checksum);
        Ok(out)
    }

    /// Strictly decodes and verifies an `FSSEVB01` binary wire envelope, preserving typed
    /// `SchemaMismatch`, `UnsupportedVersion`, `SecretLeakage`, `ReplayIntegrityViolation`, and
    /// `Contract` diagnostics.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, EvidenceBundleError> {
        if bytes.len() > MAX_EVIDENCE_BUNDLE_WIRE_BYTES {
            return Err(EvidenceBundleError::Oversized {
                limit: MAX_EVIDENCE_BUNDLE_WIRE_BYTES,
                actual: bytes.len(),
            });
        }
        if bytes.len() < 48 {
            return Err(EvidenceBundleError::Truncated);
        }
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&bytes[0..8]);
        if magic != EVIDENCE_BUNDLE_WIRE_MAGIC {
            return Err(EvidenceBundleError::BadMagic(magic));
        }
        let version = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if version != EVIDENCE_BUNDLE_FORMAT_VERSION {
            return Err(EvidenceBundleError::UnsupportedVersion(version));
        }
        let declared_len =
            u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
        let expected_total = 16usize
            .checked_add(declared_len)
            .and_then(|n| n.checked_add(32))
            .ok_or(EvidenceBundleError::Truncated)?;
        if bytes.len() < expected_total {
            return Err(EvidenceBundleError::Truncated);
        }
        if bytes.len() > expected_total {
            return Err(EvidenceBundleError::TrailingBytes);
        }
        let body_end = 16 + declared_len;
        let expected_checksum = wire_checksum(&bytes[..body_end])?;
        if bytes[body_end..] != expected_checksum {
            return Err(EvidenceBundleError::ChecksumMismatch);
        }
        let mut decoder = CanonicalDecoder::new(&bytes[16..body_end]);
        let bundle = Self::decode_wire_payload(&mut decoder)?;
        if !decoder.is_empty() {
            return Err(EvidenceBundleError::TrailingBytes);
        }
        bundle.validate()?;
        Ok(bundle)
    }

    fn decode_wire_payload(
        decoder: &mut CanonicalDecoder<'_>,
    ) -> Result<Self, EvidenceBundleError> {
        let schema = decoder.text()?;
        if schema != Self::SCHEMA {
            return Err(EvidenceBundleError::SchemaMismatch {
                expected: Self::SCHEMA,
                observed: schema.to_owned(),
            });
        }
        let bundle_id = decode_bounded_str(decoder, MAX_EVIDENCE_BUNDLE_ID_BYTES)?;
        let created_at_ns = decoder.i128()?;
        let event_root = ContentDigest::decode_canonical(decoder)?;

        let obj_count =
            usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
        // Each encoded object consumes at least:
        //   33 (digest) + 4 (role len) + 1 (role) + 8 (size_bytes) + 4 (state len) + 5 ("local") + 1 (opt bool) = 56 bytes.
        if obj_count == 0
            || obj_count > MAX_EVIDENCE_BUNDLE_OBJECTS
            || obj_count.saturating_mul(56) > decoder.remaining()
        {
            return Err(EvidenceBundleError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let mut objects = Vec::with_capacity(obj_count);
        for idx in 0..obj_count {
            let digest = ContentDigest::decode_canonical(decoder)?;
            let role = decode_bounded_str(decoder, MAX_EVIDENCE_BUNDLE_ROLE_BYTES)?;
            let size_bytes = decoder.u64()?;
            let retention_state = EvidenceBundleRetentionStateV1::decode_canonical(decoder)?;
            let uri_hint = decode_opt_bounded_str(decoder, MAX_EVIDENCE_BUNDLE_URI_BYTES)?;
            let obj = EvidenceBundleObjectV1 {
                digest,
                role,
                size_bytes,
                retention_state,
                uri_hint,
            };
            obj.validate(idx)?;
            objects.push(obj);
        }

        let environment = EvidenceBundleEnvironmentV1 {
            build_digest: ContentDigest::decode_canonical(decoder)?,
            config_digest: ContentDigest::decode_canonical(decoder)?,
            device_registry_digest: ContentDigest::decode_canonical(decoder)?,
            model_registry_digest: ContentDigest::decode_canonical(decoder)?,
        };
        environment.validate()?;

        let cmd_count =
            usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
        if cmd_count == 0
            || cmd_count > MAX_EVIDENCE_BUNDLE_COMMAND_ARGS
            || cmd_count.saturating_mul(5) > decoder.remaining()
        {
            return Err(EvidenceBundleError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let mut command = Vec::with_capacity(cmd_count);
        for _ in 0..cmd_count {
            command.push(decode_bounded_str(decoder, MAX_EVIDENCE_BUNDLE_URI_BYTES)?);
        }
        let expected_decision_fingerprint = ContentDigest::decode_canonical(decoder)?;
        let seed = if decoder.bool()? {
            Some(decoder.i128()?)
        } else {
            None
        };
        let replay = EvidenceBundleReplayV1 {
            command,
            expected_decision_fingerprint,
            seed,
        };
        replay.validate()?;

        let bundle = Self {
            bundle_id,
            created_at_ns,
            event_root,
            objects,
            environment,
            replay,
        };
        bundle.validate()?;
        Ok(bundle)
    }

    /// Emits deterministic sorted-key compact JSON strictly conforming to
    /// `schemas/evidence_bundle.v1.json`.
    pub fn to_canonical_json(&self) -> Result<String, EvidenceBundleError> {
        self.validate()?;
        let cap = 768usize
            .saturating_add(self.objects.len().saturating_mul(192))
            .min(64 * 1024);
        let mut out = String::with_capacity(cap);
        out.push('{');

        // Strictly alphabetical root key emission matching `schemas/evidence_bundle.v1.json`:
        push_kv_str(&mut out, "bundleId", &self.bundle_id);

        out.push(',');
        push_key(&mut out, "createdAtNs");
        let _ = write!(out, "{}", self.created_at_ns);

        out.push(',');
        push_key(&mut out, "environment");
        write_environment_json(&mut out, &self.environment);

        out.push(',');
        push_kv_str(&mut out, "eventRoot", &self.event_root.to_text());

        out.push(',');
        push_key(&mut out, "objects");
        out.push('[');
        for (idx, obj) in self.objects.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            write_object_json(&mut out, obj);
        }
        out.push(']');

        out.push(',');
        push_key(&mut out, "replay");
        write_replay_json(&mut out, &self.replay);

        out.push(',');
        push_kv_str(&mut out, "schema", Self::SCHEMA);

        out.push('}');
        Ok(out)
    }

    /// Strictly parses JSON text conforming to `schemas/evidence_bundle.v1.json`.
    pub fn from_json(text: &str) -> Result<Self, EvidenceBundleError> {
        let val = json_input::parse(text)
            .map_err(|e| EvidenceBundleError::MalformedPayload(e.to_string()))?;
        Self::from_json_value(&val)
    }

    /// Strictly decodes a parsed [`json_input::Value`] conforming to
    /// `schemas/evidence_bundle.v1.json`.
    pub fn from_json_value(value: &Value) -> Result<Self, EvidenceBundleError> {
        const ALLOWED: &[&str] = &[
            "schema",
            "bundleId",
            "createdAtNs",
            "eventRoot",
            "objects",
            "environment",
            "replay",
        ];
        let obj = value.object().ok_or_else(|| {
            EvidenceBundleError::MalformedPayload(
                "evidence_bundle root must be a JSON object".to_owned(),
            )
        })?;
        reject_unknown_keys(obj, ALLOWED, "evidence_bundle")?;

        let schema = req_str(obj, "schema")?;
        if schema != Self::SCHEMA {
            return Err(EvidenceBundleError::SchemaMismatch {
                expected: Self::SCHEMA,
                observed: schema.to_owned(),
            });
        }
        let bundle_id = req_str(obj, "bundleId")?.to_owned();
        let created_at_ns = req_i128(obj, "createdAtNs", "evidence_bundle")?;
        let event_root = req_digest(obj, "eventRoot")?;

        let objects_arr = obj
            .get("objects")
            .ok_or_else(|| EvidenceBundleError::MalformedPayload("missing objects".to_owned()))?
            .array()
            .ok_or_else(|| {
                EvidenceBundleError::MalformedPayload("objects must be JSON array".to_owned())
            })?;
        if objects_arr.is_empty() {
            return Err(EvidenceBundleError::MalformedPayload(
                "objects must contain at least 1 entry".to_owned(),
            ));
        }
        if objects_arr.len() > MAX_EVIDENCE_BUNDLE_OBJECTS {
            return Err(EvidenceBundleError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let mut objects = Vec::with_capacity(objects_arr.len());
        for (idx, item) in objects_arr.iter().enumerate() {
            objects.push(parse_object_json(item, idx)?);
        }

        let environment = parse_environment_json(obj.get("environment").ok_or_else(|| {
            EvidenceBundleError::MalformedPayload("missing environment".to_owned())
        })?)?;

        let replay =
            parse_replay_json(obj.get("replay").ok_or_else(|| {
                EvidenceBundleError::MalformedPayload("missing replay".to_owned())
            })?)?;

        let bundle = Self {
            bundle_id,
            created_at_ns,
            event_root,
            objects,
            environment,
            replay,
        };
        bundle.validate()?;
        Ok(bundle)
    }
}

impl CanonicalEncode for EvidenceBundleV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(Self::SCHEMA);
        encoder.text(&self.bundle_id);
        encoder.i128(self.created_at_ns);
        self.event_root.encode_canonical(encoder);
        encoder.u64(self.objects.len() as u64);
        for obj in &self.objects {
            obj.encode_canonical(encoder);
        }
        self.environment.encode_canonical(encoder);
        self.replay.encode_canonical(encoder);
    }
}

impl CanonicalDecode for EvidenceBundleV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::decode_wire_payload(decoder).map_err(|err| match err {
            EvidenceBundleError::Contract(ce) => ce,
            _ => ContractError::InvalidIdentifier,
        })
    }
}

fn wire_checksum(prefix: &[u8]) -> Result<[u8; 32], ContractError> {
    let mut hasher = Sha256Hasher::new();
    hasher.update(EvidenceBundleV1::SCHEMA.as_bytes());
    hasher.update(&[0]);
    hasher.update(prefix);
    hasher.finalize()
}

fn check_nonzero_digest(digest: ContentDigest, field: &str) -> Result<(), EvidenceBundleError> {
    if digest.bytes().iter().all(|&b| b == 0) {
        return Err(EvidenceBundleError::MalformedPayload(format!(
            "{field} must not be the all-zero digest"
        )));
    }
    Ok(())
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

fn has_embedded_uri_credentials(text: &str) -> bool {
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
    false
}

fn has_inline_secret_flag(arg: &str) -> bool {
    for segment in arg.split(|c: char| c.is_whitespace() || matches!(c, ';' | ',')) {
        let trimmed = segment.trim();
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

fn check_nonempty_str(val: &str, max_len: usize, field: &str) -> Result<(), EvidenceBundleError> {
    if val.trim().is_empty() || val.len() > max_len || has_forbidden_char(val) {
        return Err(EvidenceBundleError::MalformedPayload(format!(
            "{field} must be 1..={max_len} non-whitespace bytes without forbidden chars"
        )));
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

fn decode_bounded_str(
    decoder: &mut CanonicalDecoder<'_>,
    max_len: usize,
) -> Result<String, ContractError> {
    let s = decoder.text()?;
    if s.trim().is_empty() || s.len() > max_len || has_forbidden_char(s) {
        return Err(ContractError::InvalidIdentifier);
    }
    Ok(s.to_owned())
}

fn decode_opt_bounded_str(
    decoder: &mut CanonicalDecoder<'_>,
    max_len: usize,
) -> Result<Option<String>, ContractError> {
    if decoder.bool()? {
        Ok(Some(decode_bounded_str(decoder, max_len)?))
    } else {
        Ok(None)
    }
}

fn write_object_json(out: &mut String, obj: &EvidenceBundleObjectV1) {
    out.push('{');
    push_kv_str(out, "digest", &obj.digest.to_text());
    out.push(',');
    push_kv_str(out, "retentionState", obj.retention_state.as_str());
    out.push(',');
    push_kv_str(out, "role", &obj.role);
    out.push(',');
    push_key(out, "sizeBytes");
    let _ = write!(out, "{}", obj.size_bytes);
    out.push(',');
    push_opt_str(out, "uriHint", obj.uri_hint.as_deref());
    out.push('}');
}

fn write_environment_json(out: &mut String, env: &EvidenceBundleEnvironmentV1) {
    out.push('{');
    push_kv_str(out, "buildDigest", &env.build_digest.to_text());
    out.push(',');
    push_kv_str(out, "configDigest", &env.config_digest.to_text());
    out.push(',');
    push_kv_str(
        out,
        "deviceRegistryDigest",
        &env.device_registry_digest.to_text(),
    );
    out.push(',');
    push_kv_str(
        out,
        "modelRegistryDigest",
        &env.model_registry_digest.to_text(),
    );
    out.push('}');
}

fn write_replay_json(out: &mut String, rep: &EvidenceBundleReplayV1) {
    out.push('{');
    push_key(out, "command");
    out.push('[');
    for (idx, arg) in rep.command.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_escaped_str(out, arg);
    }
    out.push(']');
    out.push(',');
    push_kv_str(
        out,
        "expectedDecisionFingerprint",
        &rep.expected_decision_fingerprint.to_text(),
    );
    out.push(',');
    push_key(out, "seed");
    match rep.seed {
        Some(s) => {
            let _ = write!(out, "{s}");
        }
        None => out.push_str("null"),
    }
    out.push('}');
}

fn parse_object_json(
    val: &Value,
    idx: usize,
) -> Result<EvidenceBundleObjectV1, EvidenceBundleError> {
    const ALLOWED: &[&str] = &["digest", "role", "sizeBytes", "retentionState", "uriHint"];
    let ctx = format!("objects[{idx}]");
    let obj = val.object().ok_or_else(|| {
        EvidenceBundleError::MalformedPayload(format!("{ctx} must be JSON object"))
    })?;
    reject_unknown_keys(obj, ALLOWED, &ctx)?;
    let digest = req_digest(obj, "digest")?;
    let role = req_str(obj, "role")?.to_owned();
    let size_bytes = req_u64(obj, "sizeBytes", &ctx)?;
    let state_str = req_str(obj, "retentionState")?;
    let retention_state = EvidenceBundleRetentionStateV1::parse(state_str).ok_or_else(|| {
        EvidenceBundleError::MalformedPayload(format!("{ctx}.retentionState '{state_str}' invalid"))
    })?;
    let uri_hint = match obj.get("uriHint") {
        None | Some(Value::Null) => None,
        Some(Value::Text(s)) => Some(s.clone()),
        Some(_) => {
            return Err(EvidenceBundleError::MalformedPayload(format!(
                "{ctx}.uriHint must be string or null"
            )));
        }
    };
    let entry = EvidenceBundleObjectV1 {
        digest,
        role,
        size_bytes,
        retention_state,
        uri_hint,
    };
    entry.validate(idx)?;
    Ok(entry)
}

fn parse_environment_json(val: &Value) -> Result<EvidenceBundleEnvironmentV1, EvidenceBundleError> {
    const ALLOWED: &[&str] = &[
        "buildDigest",
        "configDigest",
        "deviceRegistryDigest",
        "modelRegistryDigest",
    ];
    let obj = val.object().ok_or_else(|| {
        EvidenceBundleError::MalformedPayload("environment must be JSON object".to_owned())
    })?;
    reject_unknown_keys(obj, ALLOWED, "environment")?;
    let env = EvidenceBundleEnvironmentV1 {
        build_digest: req_digest(obj, "buildDigest")?,
        config_digest: req_digest(obj, "configDigest")?,
        device_registry_digest: req_digest(obj, "deviceRegistryDigest")?,
        model_registry_digest: req_digest(obj, "modelRegistryDigest")?,
    };
    env.validate()?;
    Ok(env)
}

fn parse_replay_json(val: &Value) -> Result<EvidenceBundleReplayV1, EvidenceBundleError> {
    const ALLOWED: &[&str] = &["command", "expectedDecisionFingerprint", "seed"];
    let obj = val.object().ok_or_else(|| {
        EvidenceBundleError::MalformedPayload("replay must be JSON object".to_owned())
    })?;
    reject_unknown_keys(obj, ALLOWED, "replay")?;
    let cmd_arr = obj
        .get("command")
        .ok_or_else(|| EvidenceBundleError::MalformedPayload("missing replay.command".to_owned()))?
        .array()
        .ok_or_else(|| {
            EvidenceBundleError::MalformedPayload("replay.command must be JSON array".to_owned())
        })?;
    if cmd_arr.is_empty() {
        return Err(EvidenceBundleError::MalformedPayload(
            "replay.command must contain at least 1 token".to_owned(),
        ));
    }
    if cmd_arr.len() > MAX_EVIDENCE_BUNDLE_COMMAND_ARGS {
        return Err(EvidenceBundleError::Contract(
            ContractError::CountBoundExceeded,
        ));
    }
    let mut command = Vec::with_capacity(cmd_arr.len());
    for (idx, item) in cmd_arr.iter().enumerate() {
        let s = item.text().ok_or_else(|| {
            EvidenceBundleError::MalformedPayload(format!("replay.command[{idx}] must be string"))
        })?;
        command.push(s.to_owned());
    }
    let expected_decision_fingerprint = req_digest(obj, "expectedDecisionFingerprint")?;
    let seed = match obj.get("seed") {
        None | Some(Value::Null) => None,
        Some(v) => Some(parse_json_i128(v, "replay.seed")?),
    };
    let replay = EvidenceBundleReplayV1 {
        command,
        expected_decision_fingerprint,
        seed,
    };
    replay.validate()?;
    Ok(replay)
}

fn reject_unknown_keys(
    obj: &BTreeMap<String, Value>,
    allowed: &[&str],
    context: &str,
) -> Result<(), EvidenceBundleError> {
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(EvidenceBundleError::MalformedPayload(format!(
                "unknown property '{k}' in {context} (additionalProperties: false)"
            )));
        }
    }
    Ok(())
}

fn req_str<'a>(
    obj: &'a BTreeMap<String, Value>,
    key: &str,
) -> Result<&'a str, EvidenceBundleError> {
    obj.get(key)
        .ok_or_else(|| EvidenceBundleError::MalformedPayload(format!("missing {key}")))?
        .text()
        .ok_or_else(|| EvidenceBundleError::MalformedPayload(format!("{key} must be string")))
}

fn req_digest(
    obj: &BTreeMap<String, Value>,
    key: &str,
) -> Result<ContentDigest, EvidenceBundleError> {
    let raw = req_str(obj, key)?;
    ContentDigest::parse(raw).map_err(|_| {
        EvidenceBundleError::MalformedPayload(format!(
            "{key} must be a canonical sha256/blake3:<64 lower-hex> digest"
        ))
    })
}

fn req_u64(
    obj: &BTreeMap<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<u64, EvidenceBundleError> {
    let val = obj
        .get(key)
        .ok_or_else(|| EvidenceBundleError::MalformedPayload(format!("missing {ctx}.{key}")))?;
    match val {
        Value::Number(raw) if !raw.starts_with('+') => raw.parse::<u64>().map_err(|_| {
            EvidenceBundleError::MalformedPayload(format!("{ctx}.{key} must be unsigned integer"))
        }),
        Value::Number(_) => Err(EvidenceBundleError::MalformedPayload(format!(
            "{ctx}.{key} must be canonical unsigned JSON integer"
        ))),
        _ => Err(EvidenceBundleError::MalformedPayload(format!(
            "{ctx}.{key} must be integer"
        ))),
    }
}

fn req_i128(
    obj: &BTreeMap<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<i128, EvidenceBundleError> {
    let val = obj
        .get(key)
        .ok_or_else(|| EvidenceBundleError::MalformedPayload(format!("missing {ctx}.{key}")))?;
    parse_json_i128(val, &format!("{ctx}.{key}"))
}

fn parse_json_i128(val: &Value, field: &str) -> Result<i128, EvidenceBundleError> {
    match val {
        Value::Number(raw) if !raw.starts_with('+') => raw
            .parse::<i128>()
            .map_err(|_| EvidenceBundleError::MalformedPayload(format!("{field} must be integer"))),
        Value::Number(_) => Err(EvidenceBundleError::MalformedPayload(format!(
            "{field} must be canonical JSON integer"
        ))),
        _ => Err(EvidenceBundleError::MalformedPayload(format!(
            "{field} must be integer"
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
