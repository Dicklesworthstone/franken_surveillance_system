#![forbid(unsafe_code)]
//! Canonical machine contract owning `SCHEMA-RELEASE-BUILD-001`
//! (`fss.release_build_receipt.v1`).
//!
//! Realizes `schemas/release_build_receipt.v1.json` in dependency-free pure Rust
//! (`#![forbid(unsafe_code)]`, zero direct Serde, zero Tokio, zero ambient clocks or filesystem I/O):
//! - **Native release build custody (`GATE-120`):** binds immutable `version`, native
//!   `target == hostTarget` (forbidding cross-compiled release authority), calendar-valid pinned
//!   `toolchain` (`^nightly-\d{4}-\d{2}-\d{2}$`), full lowercase hex `sourceCommit`
//!   (`^[0-9a-f]{40,64}$`, non-zero), deterministic `sourceDateEpoch`, all five non-zero 64-hex
//!   SHA-256 build input/smoke digests (`cargoLockSha256`, `repositoryManifestSha256`,
//!   `cargoMetadataSha256`, `smokeHelpSha256`, `capabilitiesSha256`), optional all-or-none
//!   layered manifest bindings (`repositoryManifestBaseSha256`, `repositoryManifestDeltaSha256`,
//!   `repositoryManifestEffectiveRoot == "sha256:<repositoryManifestSha256>"`), and typed
//!   `claimBoundary` (`design_skeleton` | `operational_candidate` | `qualified_release`).
//! - **Immutability rule (`registries/SCHEMAS.md`, `SCHEMA-RELEASE-BUILD-001`):**
//!   `"native target/toolchain/source/lock/manifest/smoke identities immutable"` — enforces exact
//!   native identity equivalence via [`ReleaseBuildReceiptV1::verify_immutable_build_identity`]
//!   and sans-IO digest verification via [`ReleaseBuildReceiptV1::verify_observed_inputs`].
//! - **Three-way release custody bridge:** verifies exact cryptographic alignment with
//!   [`ReleaseQualificationReceiptV1`] (`target`, `toolchain`, `sourceCommit`, `cargoLockDigest`),
//!   [`SourceManifestV1`] (`version`, `sourceCommit`, `sourceDateEpoch`, and `Cargo.lock` SHA-256),
//!   and [`ReleaseStageVerificationV1`] (`version`, `target`, `sourceDateEpoch`, plus staged
//!   `MANIFEST.sha256` / `MANIFEST.delta.sha256` SHA-256 when layered manifest bindings are
//!   present).
//! - **Effect separation (`INV-001`):** a native build receipt NEVER grants signing, packaging,
//!   publishing, or effect authority (`grants_effect_authority() == false`).
//! - **Versioned checksummed binary wire (`FSSRBR01`) + strict sorted-key canonical JSON:**
//!   bounded decoding (`<= 64 KiB`), duplicate-key rejection, `additionalProperties: false`,
//!   secret-leakage guards, and registered digest domain `SCHEMA-DOMAIN-RELEASE-BUILD-RECEIPT-001`
//!   (`fss.release_build_receipt.record.v1`).

use core::fmt::{self, Write as _};
use std::collections::BTreeMap;
use std::error::Error;

use crate::canonical::{CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder};
use crate::contract::{ContractError, RecoveryClass};
use crate::digest::{ContentDigest, Sha256Hasher};
use crate::json_input::{self, Value};
use crate::release_qualification_receipt::ReleaseQualificationReceiptV1;
use crate::release_stage_verification::ReleaseStageVerificationV1;
use crate::source_manifest::SourceManifestV1;

/// Eight-byte wire magic for canonical `ReleaseBuildReceiptV1` binary frames.
pub const RELEASE_BUILD_RECEIPT_WIRE_MAGIC: [u8; 8] = *b"FSSRBR01";

/// Binary wire format version for `ReleaseBuildReceiptV1`.
pub const RELEASE_BUILD_RECEIPT_FORMAT_VERSION: u32 = 1;

/// Maximum serialized wire size (`64 KiB` — a single flat release build receipt is `< 4 KiB`).
pub const MAX_RELEASE_BUILD_RECEIPT_WIRE_BYTES: usize = 64 * 1024;

/// Maximum byte length for `version`, `target`, and `hostTarget` (`512`).
pub const MAX_RELEASE_BUILD_STR_BYTES: usize = 512;

/// Typed release claim boundary (`schemas/release_build_receipt.v1.json#/properties/claimBoundary`).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ReleaseClaimBoundaryV1 {
    /// Design skeleton only — NOT an operational candidate or qualified release.
    DesignSkeleton,
    /// Operational candidate — NOT yet a qualified release.
    OperationalCandidate,
    /// Qualified release backed by complete native target matrix qualification.
    QualifiedRelease,
}

impl ReleaseClaimBoundaryV1 {
    /// Canonical JSON string literal.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DesignSkeleton => "design_skeleton",
            Self::OperationalCandidate => "operational_candidate",
            Self::QualifiedRelease => "qualified_release",
        }
    }

    /// Parses exact schema enum literal.
    pub fn parse(raw: &str) -> Result<Self, ReleaseBuildReceiptError> {
        match raw {
            "design_skeleton" => Ok(Self::DesignSkeleton),
            "operational_candidate" => Ok(Self::OperationalCandidate),
            "qualified_release" => Ok(Self::QualifiedRelease),
            _ => Err(ReleaseBuildReceiptError::MalformedPayload(format!(
                "invalid claimBoundary '{raw}'"
            ))),
        }
    }

    const fn wire_tag(self) -> u8 {
        match self {
            Self::DesignSkeleton => 0,
            Self::OperationalCandidate => 1,
            Self::QualifiedRelease => 2,
        }
    }

    fn from_wire_tag(tag: u8) -> Result<Self, ReleaseBuildReceiptError> {
        match tag {
            0 => Ok(Self::DesignSkeleton),
            1 => Ok(Self::OperationalCandidate),
            2 => Ok(Self::QualifiedRelease),
            _ => Err(ReleaseBuildReceiptError::MalformedPayload(format!(
                "invalid claimBoundary wire tag {tag}"
            ))),
        }
    }
}

/// Optional all-or-none layered repository manifest custody binding emitted by
/// `scripts/release_qualify.sh` alongside `repositoryManifestSha256`.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct RepositoryManifestLayerBindingV1 {
    /// Exact 64-char lowercase hex SHA-256 of `MANIFEST.sha256` (base layer).
    pub base_sha256: String,
    /// Exact 64-char lowercase hex SHA-256 of `MANIFEST.delta.sha256` (incremental delta layer).
    pub delta_sha256: String,
    /// Exact `sha256:<64-hex>` effective merged manifest root from `scripts/manifest_audit.py`.
    pub effective_root: String,
}

impl RepositoryManifestLayerBindingV1 {
    /// Validates non-zero lowercase hex digests and requires exact consistency with
    /// `repository_manifest_sha256` (`effective_root == format!("sha256:{repository_manifest_sha256}")`).
    pub fn validate(
        &self,
        repository_manifest_sha256: &str,
    ) -> Result<(), ReleaseBuildReceiptError> {
        validate_lower_hex_exact(&self.base_sha256, 64, "repositoryManifestBaseSha256")?;
        validate_lower_hex_exact(&self.delta_sha256, 64, "repositoryManifestDeltaSha256")?;
        let Some(root_hex) = self.effective_root.strip_prefix("sha256:") else {
            return Err(ReleaseBuildReceiptError::MalformedPayload(format!(
                "repositoryManifestEffectiveRoot '{}' must start with 'sha256:'",
                self.effective_root
            )));
        };
        validate_lower_hex_exact(root_hex, 64, "repositoryManifestEffectiveRoot")?;
        if root_hex != repository_manifest_sha256 {
            return Err(ReleaseBuildReceiptError::CompatibilityViolation(format!(
                "repositoryManifestEffectiveRoot '{}' disagrees with repositoryManifestSha256 '{repository_manifest_sha256}'",
                self.effective_root
            )));
        }
        Ok(())
    }
}

impl CanonicalEncode for RepositoryManifestLayerBindingV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.base_sha256);
        encoder.text(&self.delta_sha256);
        encoder.text(&self.effective_root);
    }
}

/// Typed errors emitted by [`ReleaseBuildReceiptV1`] validation, decoding, native-build checks,
/// immutability checks, sans-IO input checks, and cross-artifact custody bridges.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReleaseBuildReceiptError {
    /// Wire header magic did not equal [`RELEASE_BUILD_RECEIPT_WIRE_MAGIC`].
    BadMagic([u8; 8]),
    /// Wire format version is not supported (`!= 1`).
    UnsupportedVersion(u32),
    /// Wire buffer ended before declared payload/checksum completed.
    Truncated,
    /// Trailing bytes remained after declared wire frame or payload.
    TrailingBytes,
    /// SHA-256 wire frame checksum did not match.
    ChecksumMismatch,
    /// Encoded or incoming wire buffer exceeded [`MAX_RELEASE_BUILD_RECEIPT_WIRE_BYTES`].
    Oversized {
        /// Maximum permitted byte length.
        limit: usize,
        /// Observed byte length.
        actual: usize,
    },
    /// Root schema identifier did not equal [`ReleaseBuildReceiptV1::SCHEMA`].
    SchemaMismatch {
        /// Expected schema identifier.
        expected: &'static str,
        /// Observed schema identifier.
        observed: String,
    },
    /// Cross-compiled release receipt refused (`target != hostTarget`).
    CrossCompileForbidden {
        /// Requested release target triple.
        target: String,
        /// Actual build host triple.
        host_target: String,
    },
    /// One immutable native build identity field drifted between receipts or observed input bytes.
    BuildIdentityDrift {
        /// Canonical field name where drift occurred.
        field: &'static str,
        /// Expected pinned value or digest.
        expected: String,
        /// Observed mismatched value or digest.
        observed: String,
    },
    /// Payload failed structural, pattern, calendar-toolchain, hex-digest, or JSON validation.
    MalformedPayload(String),
    /// Embedded credential, auth header, PEM key, or secret parameter detected.
    SecretLeakage(String),
    /// Cross-artifact compatibility violation (e.g. commit/target/toolchain/lock/manifest drift).
    CompatibilityViolation(String),
    /// Underlying canonical contract/codec error.
    Contract(ContractError),
}

impl ReleaseBuildReceiptError {
    /// Registered stable error ID (`registries/ERRORS.md`).
    #[must_use]
    pub const fn error_id(&self) -> &'static str {
        match self {
            Self::BadMagic(_)
            | Self::Truncated
            | Self::TrailingBytes
            | Self::ChecksumMismatch
            | Self::BuildIdentityDrift { .. } => "ERR-NEG-CHECKSUM-MISMATCH-001",
            Self::UnsupportedVersion(_) | Self::Oversized { .. } | Self::SchemaMismatch { .. } => {
                "ERR-SCHEMA-UNSUPPORTED-001"
            }
            Self::CrossCompileForbidden { .. }
            | Self::MalformedPayload(_)
            | Self::SecretLeakage(_)
            | Self::CompatibilityViolation(_)
            | Self::Contract(_) => "ERR-REPLAY-DIVERGED-001",
        }
    }

    /// Deterministic recovery classification for callers and release orchestration loops.
    #[must_use]
    pub const fn recovery_class(&self) -> RecoveryClass {
        match self {
            Self::CrossCompileForbidden { .. }
            | Self::BuildIdentityDrift { .. }
            | Self::CompatibilityViolation(_) => RecoveryClass::RebaseRequired,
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

impl fmt::Display for ReleaseBuildReceiptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMagic(magic) => write!(f, "{}: bad wire magic {:?}", self.error_id(), magic),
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
            Self::CrossCompileForbidden {
                target,
                host_target,
            } => write!(
                f,
                "{}: cross-compiled release build forbidden (target '{target}' != hostTarget '{host_target}')",
                self.error_id()
            ),
            Self::BuildIdentityDrift {
                field,
                expected,
                observed,
            } => write!(
                f,
                "{}: immutable build identity field '{field}' drifted (expected '{expected}', observed '{observed}')",
                self.error_id()
            ),
            Self::MalformedPayload(msg) => write!(f, "{}: {msg}", self.error_id()),
            Self::SecretLeakage(msg) => write!(f, "{}: secret leakage: {msg}", self.error_id()),
            Self::CompatibilityViolation(msg) => write!(f, "{}: {msg}", self.error_id()),
            Self::Contract(err) => write!(f, "{}: contract error {err:?}", self.error_id()),
        }
    }
}

impl Error for ReleaseBuildReceiptError {}

impl From<ContractError> for ReleaseBuildReceiptError {
    fn from(value: ContractError) -> Self {
        Self::Contract(value)
    }
}

/// Canonical machine contract owning `SCHEMA-RELEASE-BUILD-001` (`fss.release_build_receipt.v1`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReleaseBuildReceiptV1 {
    /// Immutable release version string (`1..=512`, no mutable alias or outer whitespace).
    pub version: String,
    /// Exact native Rust target triple (`1..=512`, MUST equal `host_target`).
    pub target: String,
    /// Exact build host Rust triple (`1..=512`, MUST equal `target`).
    pub host_target: String,
    /// Pinned calendar nightly toolchain (`^nightly-\d{4}-\d{2}-\d{2}$`).
    pub toolchain: String,
    /// Full lowercase hexadecimal git commit hash (`40..=64` hex chars, non-zero).
    pub source_commit: String,
    /// Deterministic `SOURCE_DATE_EPOCH` Unix timestamp in seconds (`>= 0`).
    pub source_date_epoch: u64,
    /// Exact 64-char lowercase hex SHA-256 of `Cargo.lock`.
    pub cargo_lock_sha256: String,
    /// Exact 64-char lowercase hex SHA-256 of the repository manifest (or effective layered root).
    pub repository_manifest_sha256: String,
    /// Optional all-or-none layered manifest binding (`MANIFEST.sha256`, `MANIFEST.delta.sha256`,
    /// and `effectiveRoot = sha256:<repository_manifest_sha256>`).
    pub repository_manifest_layers: Option<RepositoryManifestLayerBindingV1>,
    /// Exact 64-char lowercase hex SHA-256 of `cargo-metadata.json`.
    pub cargo_metadata_sha256: String,
    /// Exact 64-char lowercase hex SHA-256 of `smoke-help.txt`.
    pub smoke_help_sha256: String,
    /// Exact 64-char lowercase hex SHA-256 of `capabilities.json`.
    pub capabilities_sha256: String,
    /// Honest release claim boundary (never collapses `design_skeleton` into `qualified_release`).
    pub claim_boundary: ReleaseClaimBoundaryV1,
}

/// Sans-IO observed raw input bytes verified by [`ReleaseBuildReceiptV1::verify_observed_inputs`].
#[derive(Clone, Copy, Debug)]
pub struct ObservedBuildInputs<'a> {
    /// Raw bytes of `Cargo.lock`.
    pub cargo_lock: &'a [u8],
    /// Raw bytes of `cargo-metadata.json`.
    pub cargo_metadata: &'a [u8],
    /// Raw bytes of `smoke-help.txt`.
    pub smoke_help: &'a [u8],
    /// Raw bytes of `capabilities.json`.
    pub capabilities: &'a [u8],
    /// Optional raw bytes of `(MANIFEST.sha256, MANIFEST.delta.sha256)` when layered bindings exist.
    pub manifest_layers: Option<(&'a [u8], &'a [u8])>,
}

impl ReleaseBuildReceiptV1 {
    /// Registered schema identity (`registries/SCHEMAS.md`, `SCHEMA-RELEASE-BUILD-001`).
    pub const SCHEMA: &'static str = "fss.release_build_receipt.v1";

    /// Registered canonical digest domain (`registries/DIGEST_DOMAINS.md`,
    /// `SCHEMA-DOMAIN-RELEASE-BUILD-RECEIPT-001`).
    pub const DIGEST_DOMAIN: &'static str = "fss.release_build_receipt.record.v1";

    /// A native build receipt NEVER grants signing, packaging, publishing, or effect authority
    /// (`INV-001`).
    #[must_use]
    pub const fn grants_effect_authority(&self) -> bool {
        false
    }

    /// Computes the deterministic canonical SHA-256 digest of this build receipt under
    /// `SCHEMA-DOMAIN-RELEASE-BUILD-RECEIPT-001` with prefix-free `"build_receipt"` sub-tag.
    pub fn build_digest(&self) -> Result<ContentDigest, ReleaseBuildReceiptError> {
        self.validate()?;
        let mut enc = CanonicalEncoder::new();
        enc.text(Self::DIGEST_DOMAIN);
        enc.text("build_receipt");
        self.encode_canonical(&mut enc);
        Ok(ContentDigest::sha256(&enc.finish()))
    }

    /// Validates all schema bounds, native build requirement (`target == hostTarget`), calendar-
    /// valid pinned nightly toolchain, 40..=64 hex `sourceCommit`, all non-zero 64-hex digests,
    /// layered-manifest root consistency, secret-freeness, and mutable-alias prohibition.
    pub fn validate(&self) -> Result<(), ReleaseBuildReceiptError> {
        validate_exact_component(&self.version, "version", false)?;
        validate_exact_component(&self.target, "target", true)?;
        validate_exact_component(&self.host_target, "hostTarget", true)?;
        if self.target != self.host_target {
            return Err(ReleaseBuildReceiptError::CrossCompileForbidden {
                target: self.target.clone(),
                host_target: self.host_target.clone(),
            });
        }

        validate_pinned_nightly_toolchain(&self.toolchain)?;
        validate_lower_hex_range(&self.source_commit, 40, 64, "sourceCommit")?;
        validate_lower_hex_exact(&self.cargo_lock_sha256, 64, "cargoLockSha256")?;
        validate_lower_hex_exact(
            &self.repository_manifest_sha256,
            64,
            "repositoryManifestSha256",
        )?;
        if let Some(layers) = &self.repository_manifest_layers {
            layers.validate(&self.repository_manifest_sha256)?;
        }
        validate_lower_hex_exact(&self.cargo_metadata_sha256, 64, "cargoMetadataSha256")?;
        validate_lower_hex_exact(&self.smoke_help_sha256, 64, "smokeHelpSha256")?;
        validate_lower_hex_exact(&self.capabilities_sha256, 64, "capabilitiesSha256")?;
        Ok(())
    }

    /// Enforces `SCHEMA-RELEASE-BUILD-001`'s compatibility rule:
    /// `"native target/toolchain/source/lock/manifest/smoke identities immutable"`.
    pub fn verify_immutable_build_identity(
        &self,
        observed: &Self,
    ) -> Result<(), ReleaseBuildReceiptError> {
        self.validate()?;
        observed.validate()?;

        check_immutable_str("version", &self.version, &observed.version)?;
        check_immutable_str("target", &self.target, &observed.target)?;
        check_immutable_str("hostTarget", &self.host_target, &observed.host_target)?;
        check_immutable_str("toolchain", &self.toolchain, &observed.toolchain)?;
        check_immutable_str("sourceCommit", &self.source_commit, &observed.source_commit)?;
        if self.source_date_epoch != observed.source_date_epoch {
            return Err(ReleaseBuildReceiptError::BuildIdentityDrift {
                field: "sourceDateEpoch",
                expected: self.source_date_epoch.to_string(),
                observed: observed.source_date_epoch.to_string(),
            });
        }
        check_immutable_str(
            "cargoLockSha256",
            &self.cargo_lock_sha256,
            &observed.cargo_lock_sha256,
        )?;
        check_immutable_str(
            "repositoryManifestSha256",
            &self.repository_manifest_sha256,
            &observed.repository_manifest_sha256,
        )?;
        if self.repository_manifest_layers != observed.repository_manifest_layers {
            return Err(ReleaseBuildReceiptError::BuildIdentityDrift {
                field: "repositoryManifestLayers",
                expected: format!("{:?}", self.repository_manifest_layers),
                observed: format!("{:?}", observed.repository_manifest_layers),
            });
        }
        check_immutable_str(
            "cargoMetadataSha256",
            &self.cargo_metadata_sha256,
            &observed.cargo_metadata_sha256,
        )?;
        check_immutable_str(
            "smokeHelpSha256",
            &self.smoke_help_sha256,
            &observed.smoke_help_sha256,
        )?;
        check_immutable_str(
            "capabilitiesSha256",
            &self.capabilities_sha256,
            &observed.capabilities_sha256,
        )?;
        if self.claim_boundary != observed.claim_boundary {
            return Err(ReleaseBuildReceiptError::BuildIdentityDrift {
                field: "claimBoundary",
                expected: self.claim_boundary.as_str().to_owned(),
                observed: observed.claim_boundary.as_str().to_owned(),
            });
        }
        Ok(())
    }

    /// Sans-IO verifier independently hashing raw observed build/smoke/manifest files against
    /// every pinned SHA-256 digest in this build receipt.
    pub fn verify_observed_inputs(
        &self,
        inputs: ObservedBuildInputs<'_>,
    ) -> Result<(), ReleaseBuildReceiptError> {
        self.validate()?;
        verify_bytes_sha256(
            "cargoLockSha256",
            &self.cargo_lock_sha256,
            inputs.cargo_lock,
        )?;
        verify_bytes_sha256(
            "cargoMetadataSha256",
            &self.cargo_metadata_sha256,
            inputs.cargo_metadata,
        )?;
        verify_bytes_sha256(
            "smokeHelpSha256",
            &self.smoke_help_sha256,
            inputs.smoke_help,
        )?;
        verify_bytes_sha256(
            "capabilitiesSha256",
            &self.capabilities_sha256,
            inputs.capabilities,
        )?;
        match (&self.repository_manifest_layers, inputs.manifest_layers) {
            (Some(layers), Some((base_bytes, delta_bytes))) => {
                verify_bytes_sha256(
                    "repositoryManifestBaseSha256",
                    &layers.base_sha256,
                    base_bytes,
                )?;
                verify_bytes_sha256(
                    "repositoryManifestDeltaSha256",
                    &layers.delta_sha256,
                    delta_bytes,
                )?;
            }
            (Some(_), None) => {
                return Err(ReleaseBuildReceiptError::CompatibilityViolation(
                    "build receipt carries layered manifest bindings but caller omitted manifest_layers bytes".to_owned(),
                ));
            }
            (None, Some(_)) => {
                return Err(ReleaseBuildReceiptError::CompatibilityViolation(
                    "caller supplied manifest_layers bytes for a non-layered build receipt"
                        .to_owned(),
                ));
            }
            (None, None) => {}
        }
        Ok(())
    }

    /// Verifies exact `target`, `toolchain`, `sourceCommit`, and `cargoLockDigest` custody
    /// alignment against a live [`ReleaseQualificationReceiptV1`] (`SCHEMA-RELEASE-RECEIPT-001`).
    pub fn verify_matches_qualification_receipt(
        &self,
        receipt: &ReleaseQualificationReceiptV1,
    ) -> Result<(), ReleaseBuildReceiptError> {
        self.validate()?;
        receipt.validate().map_err(|err| {
            ReleaseBuildReceiptError::CompatibilityViolation(format!(
                "qualification receipt invalid: {err}"
            ))
        })?;
        if self.target != receipt.target {
            return Err(ReleaseBuildReceiptError::CompatibilityViolation(format!(
                "build receipt target '{}' does not match qualification receipt target '{}'",
                self.target, receipt.target
            )));
        }
        if self.toolchain != receipt.toolchain {
            return Err(ReleaseBuildReceiptError::CompatibilityViolation(format!(
                "build receipt toolchain '{}' does not match qualification receipt toolchain '{}'",
                self.toolchain, receipt.toolchain
            )));
        }
        let receipt_hex = receipt
            .source_commit
            .strip_prefix("git:")
            .unwrap_or(&receipt.source_commit);
        if receipt_hex != self.source_commit {
            return Err(ReleaseBuildReceiptError::CompatibilityViolation(format!(
                "build receipt sourceCommit '{}' does not match qualification receipt sourceCommit '{}'",
                self.source_commit, receipt.source_commit
            )));
        }
        if let Some(lock_digest) = &receipt.cargo_lock_digest {
            let expected_lock = format!("sha256:{}", self.cargo_lock_sha256);
            if expected_lock != *lock_digest {
                return Err(ReleaseBuildReceiptError::CompatibilityViolation(format!(
                    "build receipt cargoLockSha256 '{expected_lock}' does not match qualification receipt cargoLockDigest '{lock_digest}'"
                )));
            }
        }
        Ok(())
    }

    /// Verifies exact `version`, `sourceCommit`, `sourceDateEpoch`, and (when present in
    /// `source_manifest.files`) `Cargo.lock` SHA-256 alignment against a frozen
    /// [`SourceManifestV1`] (`SCHEMA-SOURCE-MANIFEST-001`).
    pub fn verify_matches_source_manifest(
        &self,
        source_manifest: &SourceManifestV1,
    ) -> Result<(), ReleaseBuildReceiptError> {
        self.validate()?;
        source_manifest.validate().map_err(|err| {
            ReleaseBuildReceiptError::CompatibilityViolation(format!(
                "source manifest invalid: {err}"
            ))
        })?;
        if self.version != source_manifest.version {
            return Err(ReleaseBuildReceiptError::CompatibilityViolation(format!(
                "build receipt version '{}' does not match source manifest version '{}'",
                self.version, source_manifest.version
            )));
        }
        if self.source_commit != source_manifest.source_commit {
            return Err(ReleaseBuildReceiptError::CompatibilityViolation(format!(
                "build receipt sourceCommit '{}' does not match source manifest sourceCommit '{}'",
                self.source_commit, source_manifest.source_commit
            )));
        }
        if self.source_date_epoch != source_manifest.source_date_epoch {
            return Err(ReleaseBuildReceiptError::CompatibilityViolation(format!(
                "build receipt sourceDateEpoch {} does not match source manifest sourceDateEpoch {}",
                self.source_date_epoch, source_manifest.source_date_epoch
            )));
        }
        if let Some(cargo_lock) = source_manifest
            .files
            .iter()
            .find(|f| f.path == "Cargo.lock")
            && cargo_lock.sha256 != self.cargo_lock_sha256
        {
            return Err(ReleaseBuildReceiptError::CompatibilityViolation(format!(
                "build receipt cargoLockSha256 '{}' does not match source manifest Cargo.lock sha256 '{}'",
                self.cargo_lock_sha256, cargo_lock.sha256
            )));
        }
        Ok(())
    }

    /// Verifies exact `version`, `target`, `sourceDateEpoch`, and (when layered bindings and
    /// staged `MANIFEST.sha256`/`MANIFEST.delta.sha256` are present) staged manifest digest
    /// alignment against a live [`ReleaseStageVerificationV1`] (`SCHEMA-RELEASE-STAGE-001`).
    pub fn verify_matches_stage_verification(
        &self,
        stage: &ReleaseStageVerificationV1,
    ) -> Result<(), ReleaseBuildReceiptError> {
        self.validate()?;
        stage.validate().map_err(|err| {
            ReleaseBuildReceiptError::CompatibilityViolation(format!(
                "stage verification receipt invalid: {err}"
            ))
        })?;
        if self.version != stage.version {
            return Err(ReleaseBuildReceiptError::CompatibilityViolation(format!(
                "build receipt version '{}' does not match stage verification version '{}'",
                self.version, stage.version
            )));
        }
        if self.target != stage.target {
            return Err(ReleaseBuildReceiptError::CompatibilityViolation(format!(
                "build receipt target '{}' does not match stage verification target '{}'",
                self.target, stage.target
            )));
        }
        if self.source_date_epoch != stage.source_date_epoch {
            return Err(ReleaseBuildReceiptError::CompatibilityViolation(format!(
                "build receipt sourceDateEpoch {} does not match stage verification sourceDateEpoch {}",
                self.source_date_epoch, stage.source_date_epoch
            )));
        }
        if let Some(layers) = &self.repository_manifest_layers {
            if let Some(base_entry) = stage.files.iter().find(|f| f.path == "MANIFEST.sha256")
                && base_entry.sha256 != layers.base_sha256
            {
                return Err(ReleaseBuildReceiptError::CompatibilityViolation(format!(
                    "build receipt repositoryManifestBaseSha256 '{}' does not match staged MANIFEST.sha256 '{}'",
                    layers.base_sha256, base_entry.sha256
                )));
            }
            if let Some(delta_entry) = stage
                .files
                .iter()
                .find(|f| f.path == "MANIFEST.delta.sha256")
                && delta_entry.sha256 != layers.delta_sha256
            {
                return Err(ReleaseBuildReceiptError::CompatibilityViolation(format!(
                    "build receipt repositoryManifestDeltaSha256 '{}' does not match staged MANIFEST.delta.sha256 '{}'",
                    layers.delta_sha256, delta_entry.sha256
                )));
            }
        }
        Ok(())
    }

    /// Encodes this build receipt into its versioned checksummed `FSSRBR01` binary wire envelope.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ReleaseBuildReceiptError> {
        self.validate()?;
        let payload = self.canonical_bytes();
        let total_len = 8 + 4 + 4 + payload.len() + 32;
        if total_len > MAX_RELEASE_BUILD_RECEIPT_WIRE_BYTES {
            return Err(ReleaseBuildReceiptError::Oversized {
                limit: MAX_RELEASE_BUILD_RECEIPT_WIRE_BYTES,
                actual: total_len,
            });
        }
        let payload_len_u32 =
            u32::try_from(payload.len()).map_err(|_| ReleaseBuildReceiptError::Oversized {
                limit: MAX_RELEASE_BUILD_RECEIPT_WIRE_BYTES,
                actual: total_len,
            })?;
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&RELEASE_BUILD_RECEIPT_WIRE_MAGIC);
        out.extend_from_slice(&RELEASE_BUILD_RECEIPT_FORMAT_VERSION.to_be_bytes());
        out.extend_from_slice(&payload_len_u32.to_be_bytes());
        out.extend_from_slice(&payload);
        let checksum = wire_checksum(&out)?;
        out.extend_from_slice(&checksum);
        Ok(out)
    }

    /// Strictly decodes and verifies an `FSSRBR01` binary wire envelope, preserving typed
    /// `SchemaMismatch`, `UnsupportedVersion`, `CrossCompileForbidden`, `SecretLeakage`, and
    /// `Contract` diagnostics.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ReleaseBuildReceiptError> {
        if bytes.len() > MAX_RELEASE_BUILD_RECEIPT_WIRE_BYTES {
            return Err(ReleaseBuildReceiptError::Oversized {
                limit: MAX_RELEASE_BUILD_RECEIPT_WIRE_BYTES,
                actual: bytes.len(),
            });
        }
        if bytes.len() < 48 {
            return Err(ReleaseBuildReceiptError::Truncated);
        }
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&bytes[0..8]);
        if magic != RELEASE_BUILD_RECEIPT_WIRE_MAGIC {
            return Err(ReleaseBuildReceiptError::BadMagic(magic));
        }
        let version = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if version != RELEASE_BUILD_RECEIPT_FORMAT_VERSION {
            return Err(ReleaseBuildReceiptError::UnsupportedVersion(version));
        }
        let declared_len =
            u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
        let expected_total = 16usize
            .checked_add(declared_len)
            .and_then(|n| n.checked_add(32))
            .ok_or(ReleaseBuildReceiptError::Truncated)?;
        if bytes.len() < expected_total {
            return Err(ReleaseBuildReceiptError::Truncated);
        }
        if bytes.len() > expected_total {
            return Err(ReleaseBuildReceiptError::TrailingBytes);
        }
        let body_end = 16 + declared_len;
        let expected_checksum = wire_checksum(&bytes[..body_end])?;
        if bytes[body_end..] != expected_checksum {
            return Err(ReleaseBuildReceiptError::ChecksumMismatch);
        }
        let mut decoder = CanonicalDecoder::new(&bytes[16..body_end]);
        let receipt = Self::decode_wire_payload(&mut decoder)?;
        if !decoder.is_empty() {
            return Err(ReleaseBuildReceiptError::TrailingBytes);
        }
        receipt.validate()?;
        Ok(receipt)
    }

    fn decode_wire_payload(
        decoder: &mut CanonicalDecoder<'_>,
    ) -> Result<Self, ReleaseBuildReceiptError> {
        let schema = decoder.text()?;
        if schema != Self::SCHEMA {
            return Err(ReleaseBuildReceiptError::SchemaMismatch {
                expected: Self::SCHEMA,
                observed: schema.to_owned(),
            });
        }
        let version = decode_bounded_nonempty_str(decoder, MAX_RELEASE_BUILD_STR_BYTES)?;
        let target = decode_bounded_nonempty_str(decoder, MAX_RELEASE_BUILD_STR_BYTES)?;
        let host_target = decode_bounded_nonempty_str(decoder, MAX_RELEASE_BUILD_STR_BYTES)?;
        let toolchain = decode_bounded_nonempty_str(decoder, 32)?;
        let source_commit = decode_bounded_nonempty_str(decoder, 64)?;
        let source_date_epoch = decoder.u64()?;
        let cargo_lock_sha256 = decode_bounded_nonempty_str(decoder, 64)?;
        let repository_manifest_sha256 = decode_bounded_nonempty_str(decoder, 64)?;
        let cargo_metadata_sha256 = decode_bounded_nonempty_str(decoder, 64)?;
        let smoke_help_sha256 = decode_bounded_nonempty_str(decoder, 64)?;
        let capabilities_sha256 = decode_bounded_nonempty_str(decoder, 64)?;
        let claim_boundary = ReleaseClaimBoundaryV1::from_wire_tag(decoder.u8()?)?;
        let has_layers = decoder.bool()?;
        let repository_manifest_layers = if has_layers {
            let base_sha256 = decode_bounded_nonempty_str(decoder, 64)?;
            let delta_sha256 = decode_bounded_nonempty_str(decoder, 64)?;
            let effective_root = decode_bounded_nonempty_str(decoder, 71)?;
            Some(RepositoryManifestLayerBindingV1 {
                base_sha256,
                delta_sha256,
                effective_root,
            })
        } else {
            None
        };
        let receipt = Self {
            version,
            target,
            host_target,
            toolchain,
            source_commit,
            source_date_epoch,
            cargo_lock_sha256,
            repository_manifest_sha256,
            repository_manifest_layers,
            cargo_metadata_sha256,
            smoke_help_sha256,
            capabilities_sha256,
            claim_boundary,
        };
        receipt.validate()?;
        Ok(receipt)
    }

    /// Emits deterministic strictly-alphabetical compact JSON conforming to
    /// `schemas/release_build_receipt.v1.json`.
    pub fn to_canonical_json(&self) -> Result<String, ReleaseBuildReceiptError> {
        self.validate()?;
        let mut out = String::with_capacity(1024);
        out.push('{');

        // Strictly alphabetical root keys:
        push_kv_str(&mut out, "capabilitiesSha256", &self.capabilities_sha256);

        out.push(',');
        push_kv_str(&mut out, "cargoLockSha256", &self.cargo_lock_sha256);

        out.push(',');
        push_kv_str(&mut out, "cargoMetadataSha256", &self.cargo_metadata_sha256);

        out.push(',');
        push_kv_str(&mut out, "claimBoundary", self.claim_boundary.as_str());

        out.push(',');
        push_kv_str(&mut out, "hostTarget", &self.host_target);

        if let Some(layers) = &self.repository_manifest_layers {
            out.push(',');
            push_kv_str(
                &mut out,
                "repositoryManifestBaseSha256",
                &layers.base_sha256,
            );

            out.push(',');
            push_kv_str(
                &mut out,
                "repositoryManifestDeltaSha256",
                &layers.delta_sha256,
            );

            out.push(',');
            push_kv_str(
                &mut out,
                "repositoryManifestEffectiveRoot",
                &layers.effective_root,
            );
        }

        out.push(',');
        push_kv_str(
            &mut out,
            "repositoryManifestSha256",
            &self.repository_manifest_sha256,
        );

        out.push(',');
        push_kv_str(&mut out, "schema", Self::SCHEMA);

        out.push(',');
        push_kv_str(&mut out, "smokeHelpSha256", &self.smoke_help_sha256);

        out.push(',');
        push_kv_str(&mut out, "sourceCommit", &self.source_commit);

        out.push(',');
        push_key(&mut out, "sourceDateEpoch");
        let _ = write!(out, "{}", self.source_date_epoch);

        out.push(',');
        push_kv_str(&mut out, "target", &self.target);

        out.push(',');
        push_kv_str(&mut out, "toolchain", &self.toolchain);

        out.push(',');
        push_kv_str(&mut out, "version", &self.version);

        out.push('}');
        Ok(out)
    }

    /// Strictly parses JSON text conforming to `schemas/release_build_receipt.v1.json`
    /// (including `build.json` emitted by `scripts/release_qualify.sh`).
    pub fn from_json(text: &str) -> Result<Self, ReleaseBuildReceiptError> {
        let val = json_input::parse(text)
            .map_err(|e| ReleaseBuildReceiptError::MalformedPayload(e.to_string()))?;
        Self::from_json_value(&val)
    }

    /// Strictly decodes a parsed [`json_input::Value`] conforming to
    /// `schemas/release_build_receipt.v1.json`.
    pub fn from_json_value(value: &Value) -> Result<Self, ReleaseBuildReceiptError> {
        const ALLOWED: &[&str] = &[
            "schema",
            "version",
            "target",
            "hostTarget",
            "toolchain",
            "sourceCommit",
            "sourceDateEpoch",
            "cargoLockSha256",
            "repositoryManifestSha256",
            "repositoryManifestBaseSha256",
            "repositoryManifestDeltaSha256",
            "repositoryManifestEffectiveRoot",
            "cargoMetadataSha256",
            "smokeHelpSha256",
            "capabilitiesSha256",
            "claimBoundary",
        ];
        let obj = value.object().ok_or_else(|| {
            ReleaseBuildReceiptError::MalformedPayload(
                "release_build_receipt root must be a JSON object".to_owned(),
            )
        })?;
        reject_unknown_keys(obj, ALLOWED, "release_build_receipt")?;

        let schema = req_str(obj, "schema")?;
        if schema != Self::SCHEMA {
            return Err(ReleaseBuildReceiptError::SchemaMismatch {
                expected: Self::SCHEMA,
                observed: schema.to_owned(),
            });
        }
        let version = req_str(obj, "version")?.to_owned();
        let target = req_str(obj, "target")?.to_owned();
        let host_target = req_str(obj, "hostTarget")?.to_owned();
        let toolchain = req_str(obj, "toolchain")?.to_owned();
        let source_commit = req_str(obj, "sourceCommit")?.to_owned();
        let source_date_epoch = req_u64(obj, "sourceDateEpoch", "release_build_receipt")?;
        let cargo_lock_sha256 = req_str(obj, "cargoLockSha256")?.to_owned();
        let repository_manifest_sha256 = req_str(obj, "repositoryManifestSha256")?.to_owned();
        let cargo_metadata_sha256 = req_str(obj, "cargoMetadataSha256")?.to_owned();
        let smoke_help_sha256 = req_str(obj, "smokeHelpSha256")?.to_owned();
        let capabilities_sha256 = req_str(obj, "capabilitiesSha256")?.to_owned();
        let claim_boundary = ReleaseClaimBoundaryV1::parse(req_str(obj, "claimBoundary")?)?;

        let opt_base = opt_str(obj, "repositoryManifestBaseSha256")?;
        let opt_delta = opt_str(obj, "repositoryManifestDeltaSha256")?;
        let opt_root = opt_str(obj, "repositoryManifestEffectiveRoot")?;
        let repository_manifest_layers = match (opt_base, opt_delta, opt_root) {
            (None, None, None) => None,
            (Some(base), Some(delta), Some(root)) => Some(RepositoryManifestLayerBindingV1 {
                base_sha256: base.to_owned(),
                delta_sha256: delta.to_owned(),
                effective_root: root.to_owned(),
            }),
            _ => {
                return Err(ReleaseBuildReceiptError::MalformedPayload(
                    "layered repository manifest fields (repositoryManifestBaseSha256, repositoryManifestDeltaSha256, repositoryManifestEffectiveRoot) must be all present or all absent".to_owned(),
                ));
            }
        };

        let receipt = Self {
            version,
            target,
            host_target,
            toolchain,
            source_commit,
            source_date_epoch,
            cargo_lock_sha256,
            repository_manifest_sha256,
            repository_manifest_layers,
            cargo_metadata_sha256,
            smoke_help_sha256,
            capabilities_sha256,
            claim_boundary,
        };
        receipt.validate()?;
        Ok(receipt)
    }
}

impl CanonicalEncode for ReleaseBuildReceiptV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(Self::SCHEMA);
        encoder.text(&self.version);
        encoder.text(&self.target);
        encoder.text(&self.host_target);
        encoder.text(&self.toolchain);
        encoder.text(&self.source_commit);
        encoder.u64(self.source_date_epoch);
        encoder.text(&self.cargo_lock_sha256);
        encoder.text(&self.repository_manifest_sha256);
        encoder.text(&self.cargo_metadata_sha256);
        encoder.text(&self.smoke_help_sha256);
        encoder.text(&self.capabilities_sha256);
        encoder.u8(self.claim_boundary.wire_tag());
        match &self.repository_manifest_layers {
            Some(layers) => {
                encoder.bool(true);
                layers.encode_canonical(encoder);
            }
            None => encoder.bool(false),
        }
    }
}

impl CanonicalDecode for ReleaseBuildReceiptV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::decode_wire_payload(decoder).map_err(|err| match err {
            ReleaseBuildReceiptError::Contract(ce) => ce,
            _ => ContractError::InvalidIdentifier,
        })
    }
}

fn wire_checksum(prefix: &[u8]) -> Result<[u8; 32], ContractError> {
    let mut hasher = Sha256Hasher::new();
    hasher.update(ReleaseBuildReceiptV1::SCHEMA.as_bytes());
    hasher.update(&[0]);
    hasher.update(prefix);
    hasher.finalize()
}

fn lower_hex_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn check_immutable_str(
    field: &'static str,
    expected: &str,
    observed: &str,
) -> Result<(), ReleaseBuildReceiptError> {
    if expected != observed {
        return Err(ReleaseBuildReceiptError::BuildIdentityDrift {
            field,
            expected: expected.to_owned(),
            observed: observed.to_owned(),
        });
    }
    Ok(())
}

fn verify_bytes_sha256(
    field: &'static str,
    expected_hex: &str,
    raw: &[u8],
) -> Result<(), ReleaseBuildReceiptError> {
    let mut hasher = Sha256Hasher::new();
    hasher.update(raw);
    let observed_hex = lower_hex_32(&hasher.finalize()?);
    check_immutable_str(field, expected_hex, &observed_hex)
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
            && (is_secret_param_key(lhs) || lhs.rsplit('/').next().is_some_and(is_secret_param_key))
        {
            return true;
        }
    }
    false
}

fn check_secret_free(val: &str, field: &str) -> Result<(), ReleaseBuildReceiptError> {
    if has_secret_content(val) {
        return Err(ReleaseBuildReceiptError::SecretLeakage(format!(
            "{field} contains embedded credentials or secret parameter"
        )));
    }
    Ok(())
}

fn reject_mutable_alias(val: &str, field: &str) -> Result<(), ReleaseBuildReceiptError> {
    let trimmed = val.trim();
    if trimmed
        .split(['-', '_', ':', '/', '@', '.', '+'])
        .any(|seg| seg.eq_ignore_ascii_case("latest"))
    {
        return Err(ReleaseBuildReceiptError::MalformedPayload(format!(
            "{field} must pin an exact immutable identity, not mutable alias '{val}'"
        )));
    }
    let last_ref_segment = trimmed.rsplit([':', '@', '/']).next().unwrap_or(trimmed);
    if matches!(
        trimmed.to_ascii_lowercase().as_str(),
        "any" | "all" | "head" | "auto" | "current"
    ) || matches!(
        last_ref_segment.to_ascii_lowercase().as_str(),
        "any" | "all" | "head" | "auto" | "current"
    ) {
        return Err(ReleaseBuildReceiptError::MalformedPayload(format!(
            "{field} must pin an exact immutable identity, not mutable alias '{val}'"
        )));
    }
    Ok(())
}

fn validate_exact_component(
    val: &str,
    field: &str,
    forbid_inner_ws_and_slashes: bool,
) -> Result<(), ReleaseBuildReceiptError> {
    if val.trim().is_empty() || val.len() > MAX_RELEASE_BUILD_STR_BYTES || has_forbidden_char(val) {
        return Err(ReleaseBuildReceiptError::MalformedPayload(format!(
            "{field} must be 1..={MAX_RELEASE_BUILD_STR_BYTES} non-whitespace bytes without forbidden chars"
        )));
    }
    if val != val.trim() {
        return Err(ReleaseBuildReceiptError::MalformedPayload(format!(
            "{field} must not have leading or trailing whitespace"
        )));
    }
    check_secret_free(val, field)?;
    if forbid_inner_ws_and_slashes
        && (val.chars().any(char::is_whitespace) || val.contains(['*', '?', '/', '\\']))
    {
        return Err(ReleaseBuildReceiptError::MalformedPayload(format!(
            "{field} '{val}' must be an exact wildcard-free target triple without whitespace or slashes"
        )));
    }
    reject_mutable_alias(val, field)?;
    Ok(())
}

fn validate_pinned_nightly_toolchain(val: &str) -> Result<(), ReleaseBuildReceiptError> {
    let bytes = val.as_bytes();
    // Exact shape: "nightly-YYYY-MM-DD" (18 bytes).
    if bytes.len() != 18
        || !val.starts_with("nightly-")
        || bytes[12] != b'-'
        || bytes[15] != b'-'
        || !bytes[8..12].iter().all(u8::is_ascii_digit)
        || !bytes[13..15].iter().all(u8::is_ascii_digit)
        || !bytes[16..18].iter().all(u8::is_ascii_digit)
    {
        return Err(ReleaseBuildReceiptError::MalformedPayload(format!(
            "toolchain '{val}' must match ^nightly-\\d{{4}}-\\d{{2}}-\\d{{2}}$"
        )));
    }
    let year: u32 = val[8..12].parse().map_err(|_| {
        ReleaseBuildReceiptError::MalformedPayload(format!("invalid toolchain year in '{val}'"))
    })?;
    let month: u32 = val[13..15].parse().map_err(|_| {
        ReleaseBuildReceiptError::MalformedPayload(format!("invalid toolchain month in '{val}'"))
    })?;
    let day: u32 = val[16..18].parse().map_err(|_| {
        ReleaseBuildReceiptError::MalformedPayload(format!("invalid toolchain day in '{val}'"))
    })?;
    let is_leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => 0,
    };
    if year < 2015 || day == 0 || day > max_day {
        return Err(ReleaseBuildReceiptError::MalformedPayload(format!(
            "toolchain '{val}' has invalid calendar date"
        )));
    }
    Ok(())
}

fn validate_lower_hex_range(
    val: &str,
    min_len: usize,
    max_len: usize,
    field: &str,
) -> Result<(), ReleaseBuildReceiptError> {
    let bytes = val.as_bytes();
    if bytes.len() < min_len || bytes.len() > max_len {
        return Err(ReleaseBuildReceiptError::MalformedPayload(format!(
            "{field} must be {min_len}..={max_len} lowercase hex characters"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return Err(ReleaseBuildReceiptError::MalformedPayload(format!(
            "{field} must contain only lowercase hex characters [0-9a-f]"
        )));
    }
    if bytes.iter().all(|&b| b == b'0') {
        return Err(ReleaseBuildReceiptError::MalformedPayload(format!(
            "{field} must not be all-zero hex"
        )));
    }
    Ok(())
}

fn validate_lower_hex_exact(
    val: &str,
    len: usize,
    field: &str,
) -> Result<(), ReleaseBuildReceiptError> {
    validate_lower_hex_range(val, len, len, field)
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

fn reject_unknown_keys(
    obj: &BTreeMap<String, Value>,
    allowed: &[&str],
    context: &str,
) -> Result<(), ReleaseBuildReceiptError> {
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(ReleaseBuildReceiptError::MalformedPayload(format!(
                "unknown property '{k}' in {context} (additionalProperties: false)"
            )));
        }
    }
    Ok(())
}

fn req_str<'a>(
    obj: &'a BTreeMap<String, Value>,
    key: &str,
) -> Result<&'a str, ReleaseBuildReceiptError> {
    obj.get(key)
        .ok_or_else(|| ReleaseBuildReceiptError::MalformedPayload(format!("missing {key}")))?
        .text()
        .ok_or_else(|| ReleaseBuildReceiptError::MalformedPayload(format!("{key} must be string")))
}

fn opt_str<'a>(
    obj: &'a BTreeMap<String, Value>,
    key: &str,
) -> Result<Option<&'a str>, ReleaseBuildReceiptError> {
    match obj.get(key) {
        None => Ok(None),
        Some(v) => v.text().map(Some).ok_or_else(|| {
            ReleaseBuildReceiptError::MalformedPayload(format!("{key} must be string"))
        }),
    }
}

fn req_u64(
    obj: &BTreeMap<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<u64, ReleaseBuildReceiptError> {
    let val = obj.get(key).ok_or_else(|| {
        ReleaseBuildReceiptError::MalformedPayload(format!("missing {ctx}.{key}"))
    })?;
    match val {
        Value::Number(raw) if !raw.starts_with('+') => raw.parse::<u64>().map_err(|_| {
            ReleaseBuildReceiptError::MalformedPayload(format!(
                "{ctx}.{key} must be unsigned integer"
            ))
        }),
        Value::Number(_) => Err(ReleaseBuildReceiptError::MalformedPayload(format!(
            "{ctx}.{key} must be canonical unsigned JSON integer"
        ))),
        _ => Err(ReleaseBuildReceiptError::MalformedPayload(format!(
            "{ctx}.{key} must be integer"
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
