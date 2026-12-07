#![forbid(unsafe_code)]
//! Canonical machine contract owning `SCHEMA-SOURCE-MANIFEST-001`
//! (`fss.source_manifest.v1`).
//!
//! Realizes `schemas/source_manifest.v1.json` in dependency-free pure Rust
//! (`#![forbid(unsafe_code)]`, zero direct Serde, zero Tokio, zero ambient clocks or filesystem I/O):
//! - **Source custody (`GATE-120`):** binds release `version`, lowercase hex `sourceCommit`
//!   (`^[0-9a-f]{7,64}$`, non-zero), `sourceDateEpoch`, exact `fileCount == files.len()`, and
//!   non-empty unique clean relative POSIX `files[*]` (`path`, `bytes`, 64-hex `sha256`,
//!   `executable` bit).
//! - **Clean tracked source & executable bit preservation (`registries/SCHEMAS.md`,
//!   `SCHEMA-SOURCE-MANIFEST-001`):** `"clean tracked source identity and executable bits preserved"`
//!   — rejects absolute paths, `..` / `.` traversal segments, empty `//` segments, backslashes,
//!   duplicate paths, mismatched `fileCount`, zero-byte digest contradictions, and any content or
//!   executable-bit drift via [`SourceManifestV1::verify_clean_tracked_equivalence`] and sans-IO
//!   [`SourceManifestV1::verify_observed_bytes`].
//! - **Live release custody bridge:** verifies exact commit alignment against
//!   [`ReleaseQualificationReceiptV1`] (`SCHEMA-RELEASE-RECEIPT-001`) and parses receipts directly
//!   emitted by `scripts/release_artifacts.py`.
//! - **Effect separation (`INV-001`):** a source manifest NEVER grants build, signing,
//!   publishing, or effect authority (`grants_effect_authority() == false`).
//! - **Versioned checksummed binary wire (`FSSSMF01`) + strict sorted-key canonical JSON:**
//!   bounded pre-allocation decoding, duplicate-key rejection, `additionalProperties: false`,
//!   secret-leakage guards, and registered digest domain `SCHEMA-DOMAIN-SOURCE-MANIFEST-001`
//!   (`fss.source_manifest.record.v1`).

use core::fmt::{self, Write as _};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use crate::canonical::{CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder};
use crate::contract::{ContractError, RecoveryClass};
use crate::digest::{ContentDigest, Sha256Hasher};
use crate::json_input::{self, Value};
use crate::release_qualification_receipt::ReleaseQualificationReceiptV1;

/// Eight-byte wire magic for canonical `SourceManifestV1` binary frames.
pub const SOURCE_MANIFEST_WIRE_MAGIC: [u8; 8] = *b"FSSSMF01";

/// Binary wire format version for `SourceManifestV1`.
pub const SOURCE_MANIFEST_FORMAT_VERSION: u32 = 1;

/// Maximum serialized wire size (32 MiB — accommodates full tracked repositories up to 131k files).
pub const MAX_SOURCE_MANIFEST_WIRE_BYTES: usize = 32 * 1024 * 1024;

/// Maximum byte length for `version` (`512`).
pub const MAX_SOURCE_MANIFEST_VERSION_BYTES: usize = 512;

/// Maximum byte length for each clean relative POSIX `files[*].path` (`4096`).
pub const MAX_SOURCE_MANIFEST_PATH_BYTES: usize = 4096;

/// Maximum tracked file entries in one `SourceManifestV1`.
pub const MAX_SOURCE_MANIFEST_FILES: usize = 131_072;

/// Canonical SHA-256 hex digest of an empty (0-byte) file.
pub const EMPTY_FILE_SHA256_HEX: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Typed errors emitted by [`SourceManifestV1`] validation, decoding, source-custody verification,
/// and release-receipt bridging.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SourceManifestError {
    /// Wire header magic did not equal [`SOURCE_MANIFEST_WIRE_MAGIC`].
    BadMagic([u8; 8]),
    /// Wire format version is not supported (`!= 1`).
    UnsupportedVersion(u32),
    /// Wire buffer ended before declared payload/checksum completed.
    Truncated,
    /// Trailing bytes remained after declared wire frame or payload.
    TrailingBytes,
    /// SHA-256 wire frame checksum did not match.
    ChecksumMismatch,
    /// Encoded or incoming wire buffer exceeded [`MAX_SOURCE_MANIFEST_WIRE_BYTES`].
    Oversized {
        /// Maximum permitted byte length.
        limit: usize,
        /// Observed byte length.
        actual: usize,
    },
    /// Root schema identifier did not equal [`SourceManifestV1::SCHEMA`].
    SchemaMismatch {
        /// Expected schema identifier.
        expected: &'static str,
        /// Observed schema identifier.
        observed: String,
    },
    /// Declared `fileCount` did not equal `files.len()`.
    FileCountMismatch {
        /// Declared `fileCount`.
        declared: u64,
        /// Actual `files.len()`.
        actual: usize,
    },
    /// Tracked file content, byte length, presence, or unexpected untracked file drifted.
    SourceDrift {
        /// Clean relative POSIX path where drift occurred.
        path: String,
        /// Exact deterministic drift explanation.
        detail: String,
    },
    /// Tracked file executable permission bit (`S_IXUSR`) drifted.
    ExecutableBitDrift {
        /// Clean relative POSIX path whose executable bit drifted.
        path: String,
        /// Expected executable bit from manifest.
        expected: bool,
        /// Observed executable bit.
        observed: bool,
    },
    /// Payload failed structural, path-cleanliness, hex-digest, uniqueness, or JSON validation.
    MalformedPayload(String),
    /// Embedded credential, auth header, PEM key, or secret parameter detected.
    SecretLeakage(String),
    /// Cross-artifact compatibility violation (e.g. mismatched commit with qualification receipt).
    CompatibilityViolation(String),
    /// Underlying canonical contract/codec error.
    Contract(ContractError),
}

impl SourceManifestError {
    /// Registered stable error ID (`registries/ERRORS.md`).
    #[must_use]
    pub const fn error_id(&self) -> &'static str {
        match self {
            Self::BadMagic(_)
            | Self::Truncated
            | Self::TrailingBytes
            | Self::ChecksumMismatch
            | Self::SourceDrift { .. }
            | Self::ExecutableBitDrift { .. } => "ERR-NEG-CHECKSUM-MISMATCH-001",
            Self::UnsupportedVersion(_) | Self::Oversized { .. } | Self::SchemaMismatch { .. } => {
                "ERR-SCHEMA-UNSUPPORTED-001"
            }
            Self::FileCountMismatch { .. }
            | Self::MalformedPayload(_)
            | Self::SecretLeakage(_)
            | Self::CompatibilityViolation(_)
            | Self::Contract(_) => "ERR-REPLAY-DIVERGED-001",
        }
    }

    /// Deterministic recovery classification for callers and orchestration loops.
    #[must_use]
    pub const fn recovery_class(&self) -> RecoveryClass {
        match self {
            Self::SourceDrift { .. }
            | Self::ExecutableBitDrift { .. }
            | Self::CompatibilityViolation(_) => RecoveryClass::RebaseRequired,
            Self::BadMagic(_)
            | Self::UnsupportedVersion(_)
            | Self::Truncated
            | Self::TrailingBytes
            | Self::ChecksumMismatch
            | Self::Oversized { .. }
            | Self::SchemaMismatch { .. }
            | Self::FileCountMismatch { .. }
            | Self::MalformedPayload(_)
            | Self::SecretLeakage(_)
            | Self::Contract(_) => RecoveryClass::NeverUnchanged,
        }
    }
}

impl fmt::Display for SourceManifestError {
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
            Self::FileCountMismatch { declared, actual } => write!(
                f,
                "{}: fileCount ({declared}) != files.len() ({actual})",
                self.error_id()
            ),
            Self::SourceDrift { path, detail } => {
                write!(f, "{}: source drift at '{path}': {detail}", self.error_id())
            }
            Self::ExecutableBitDrift {
                path,
                expected,
                observed,
            } => write!(
                f,
                "{}: executable bit drift at '{path}' (expected {expected}, observed {observed})",
                self.error_id()
            ),
            Self::MalformedPayload(msg) => write!(f, "{}: {msg}", self.error_id()),
            Self::SecretLeakage(msg) => write!(f, "{}: secret leakage: {msg}", self.error_id()),
            Self::CompatibilityViolation(msg) => write!(f, "{}: {msg}", self.error_id()),
            Self::Contract(err) => write!(f, "{}: contract error {err:?}", self.error_id()),
        }
    }
}

impl Error for SourceManifestError {}

impl From<ContractError> for SourceManifestError {
    fn from(value: ContractError) -> Self {
        Self::Contract(value)
    }
}

/// One clean tracked source file entry in `files[*]`
/// (`schemas/source_manifest.v1.json#/properties/files/items`).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SourceManifestFileV1 {
    /// Clean relative POSIX path (`1..=4096`, no leading/trailing `/`, no `..`/`.`/`//`/`\`).
    pub path: String,
    /// Exact byte length of the tracked file (`>= 0`).
    pub bytes: u64,
    /// Exact 64-char lowercase hexadecimal SHA-256 digest of the file bytes.
    pub sha256: String,
    /// Exact POSIX executable permission bit (`S_IXUSR`) preserved from tracked source.
    pub executable: bool,
}

impl SourceManifestFileV1 {
    /// Validates clean relative POSIX path, 64-hex SHA-256 (non-zero, and exact empty-file
    /// SHA-256 when `bytes == 0`), and secret-freeness.
    pub fn validate(&self, idx: usize) -> Result<(), SourceManifestError> {
        validate_clean_relative_posix_path(&self.path, idx)?;
        check_secret_free(&self.path, &format!("files[{idx}].path"))?;
        validate_lower_hex_exact(&self.sha256, 64, &format!("files[{idx}].sha256"))?;
        if self.bytes == 0 && self.sha256 != EMPTY_FILE_SHA256_HEX {
            return Err(SourceManifestError::MalformedPayload(format!(
                "files[{idx}] has bytes=0 but sha256 '{}' != empty-file sha256 '{EMPTY_FILE_SHA256_HEX}'",
                self.sha256
            )));
        }
        if self.bytes > 0 && self.sha256 == EMPTY_FILE_SHA256_HEX {
            return Err(SourceManifestError::MalformedPayload(format!(
                "files[{idx}] has bytes={} > 0 but sha256 equals empty-file sha256 '{EMPTY_FILE_SHA256_HEX}'",
                self.bytes
            )));
        }
        Ok(())
    }

    /// Parses `self.sha256` into a canonical [`ContentDigest`].
    pub fn content_digest(&self) -> Result<ContentDigest, SourceManifestError> {
        let prefixed = format!("sha256:{}", self.sha256);
        ContentDigest::parse(&prefixed).map_err(|_| {
            SourceManifestError::MalformedPayload(format!("invalid sha256 '{}'", self.sha256))
        })
    }
}

impl CanonicalEncode for SourceManifestFileV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.path);
        encoder.u64(self.bytes);
        encoder.text(&self.sha256);
        encoder.bool(self.executable);
    }
}

/// Canonical machine contract owning `SCHEMA-SOURCE-MANIFEST-001` (`fss.source_manifest.v1`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceManifestV1 {
    /// Release or snapshot version string (`1..=512`, no mutable `latest` alias).
    pub version: String,
    /// Exact lowercase hexadecimal git commit hash (`7..=64` hex chars, non-zero).
    pub source_commit: String,
    /// Deterministic `SOURCE_DATE_EPOCH` Unix timestamp in seconds (`>= 0`).
    pub source_date_epoch: u64,
    /// Declared count of tracked files (`>= 1`, MUST equal `files.len()`).
    pub file_count: u64,
    /// Non-empty unique tracked source file inventory (`1..=131_072`).
    pub files: Vec<SourceManifestFileV1>,
}

impl SourceManifestV1 {
    /// Registered schema identity (`registries/SCHEMAS.md`, `SCHEMA-SOURCE-MANIFEST-001`).
    pub const SCHEMA: &'static str = "fss.source_manifest.v1";

    /// Registered canonical digest domain (`registries/DIGEST_DOMAINS.md`,
    /// `SCHEMA-DOMAIN-SOURCE-MANIFEST-001`).
    pub const DIGEST_DOMAIN: &'static str = "fss.source_manifest.record.v1";

    /// A frozen source manifest NEVER grants build, signing, publishing, or effect authority
    /// (`INV-001`).
    #[must_use]
    pub const fn grants_effect_authority(&self) -> bool {
        false
    }

    /// Sans-IO deterministic constructor building a canonically path-sorted [`SourceManifestV1`]
    /// from caller-supplied `(relative_posix_path -> (raw_bytes, executable_bit))` entries.
    pub fn from_observed_files(
        version: impl Into<String>,
        source_commit: impl Into<String>,
        source_date_epoch: u64,
        observed: &BTreeMap<String, (&[u8], bool)>,
    ) -> Result<Self, SourceManifestError> {
        if observed.is_empty() {
            return Err(SourceManifestError::MalformedPayload(
                "cannot construct SourceManifestV1 from 0 tracked files".to_owned(),
            ));
        }
        if observed.len() > MAX_SOURCE_MANIFEST_FILES {
            return Err(SourceManifestError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let mut files = Vec::with_capacity(observed.len());
        for (path, &(bytes, executable)) in observed {
            let mut hasher = Sha256Hasher::new();
            hasher.update(bytes);
            let digest_bytes = hasher.finalize()?;
            files.push(SourceManifestFileV1 {
                path: path.clone(),
                bytes: bytes.len() as u64,
                sha256: lower_hex_32(&digest_bytes),
                executable,
            });
        }
        let manifest = Self {
            version: version.into(),
            source_commit: source_commit.into(),
            source_date_epoch,
            file_count: files.len() as u64,
            files,
        };
        manifest.validate()?;
        Ok(manifest)
    }

    /// Computes the deterministic canonical SHA-256 digest of this manifest under
    /// `SCHEMA-DOMAIN-SOURCE-MANIFEST-001` with prefix-free `"manifest"` sub-tag.
    pub fn manifest_digest(&self) -> Result<ContentDigest, SourceManifestError> {
        self.validate()?;
        let mut enc = CanonicalEncoder::new();
        enc.text(Self::DIGEST_DOMAIN);
        enc.text("manifest");
        self.encode_canonical(&mut enc);
        Ok(ContentDigest::sha256(&enc.finish()))
    }

    /// Computes an order-independent canonical SHA-256 digest over the sorted tracked file
    /// inventory `(path, bytes, sha256, executable)` under `SCHEMA-DOMAIN-SOURCE-MANIFEST-001`
    /// with prefix-free `"tree_inventory"` sub-tag.
    pub fn tree_inventory_digest(&self) -> Result<ContentDigest, SourceManifestError> {
        self.validate()?;
        let mut sorted: Vec<&SourceManifestFileV1> = self.files.iter().collect();
        sorted.sort_by(|a, b| a.path.cmp(&b.path));
        let mut enc = CanonicalEncoder::new();
        enc.text(Self::DIGEST_DOMAIN);
        enc.text("tree_inventory");
        enc.u64(sorted.len() as u64);
        for f in sorted {
            f.encode_canonical(&mut enc);
        }
        Ok(ContentDigest::sha256(&enc.finish()))
    }

    /// Validates all schema bounds, clean relative POSIX paths, unique paths, exact `fileCount`,
    /// lowercase hex digests, secret-freeness, and mutable-alias prohibition.
    pub fn validate(&self) -> Result<(), SourceManifestError> {
        check_nonempty_str(&self.version, MAX_SOURCE_MANIFEST_VERSION_BYTES, "version")?;
        if self.version != self.version.trim() {
            return Err(SourceManifestError::MalformedPayload(
                "version must not have leading or trailing whitespace".to_owned(),
            ));
        }
        check_secret_free(&self.version, "version")?;
        reject_mutable_alias(&self.version, "version")?;

        validate_lower_hex_range(&self.source_commit, 7, 64, "sourceCommit")?;

        if self.files.is_empty() {
            return Err(SourceManifestError::MalformedPayload(
                "files must contain at least 1 tracked entry".to_owned(),
            ));
        }
        if self.files.len() > MAX_SOURCE_MANIFEST_FILES {
            return Err(SourceManifestError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        if self.file_count != self.files.len() as u64 {
            return Err(SourceManifestError::FileCountMismatch {
                declared: self.file_count,
                actual: self.files.len(),
            });
        }

        let mut seen_paths = BTreeSet::new();
        for (idx, file) in self.files.iter().enumerate() {
            file.validate(idx)?;
            if !seen_paths.insert(file.path.as_str()) {
                return Err(SourceManifestError::MalformedPayload(format!(
                    "duplicate tracked path '{}' in files",
                    file.path
                )));
            }
        }
        Ok(())
    }

    /// Enforces `SCHEMA-SOURCE-MANIFEST-001`'s compatibility rule:
    /// `"clean tracked source identity and executable bits preserved"`.
    ///
    /// Fails closed on any `sourceCommit` / `sourceDateEpoch` change, missing tracked file,
    /// unexpected extra untracked file, content digest/size drift, or executable-bit drift.
    pub fn verify_clean_tracked_equivalence(
        &self,
        observed: &Self,
    ) -> Result<(), SourceManifestError> {
        self.validate()?;
        observed.validate()?;

        if self.source_commit != observed.source_commit {
            return Err(SourceManifestError::CompatibilityViolation(format!(
                "sourceCommit drifted (expected '{}', observed '{}')",
                self.source_commit, observed.source_commit
            )));
        }
        if self.source_date_epoch != observed.source_date_epoch {
            return Err(SourceManifestError::CompatibilityViolation(format!(
                "sourceDateEpoch drifted (expected {}, observed {})",
                self.source_date_epoch, observed.source_date_epoch
            )));
        }

        let expected_map: BTreeMap<&str, &SourceManifestFileV1> =
            self.files.iter().map(|f| (f.path.as_str(), f)).collect();
        let observed_map: BTreeMap<&str, &SourceManifestFileV1> = observed
            .files
            .iter()
            .map(|f| (f.path.as_str(), f))
            .collect();

        for (path, exp) in &expected_map {
            let Some(obs) = observed_map.get(path) else {
                return Err(SourceManifestError::SourceDrift {
                    path: (*path).to_owned(),
                    detail: "tracked file missing from observed manifest".to_owned(),
                });
            };
            if exp.bytes != obs.bytes || exp.sha256 != obs.sha256 {
                return Err(SourceManifestError::SourceDrift {
                    path: (*path).to_owned(),
                    detail: format!(
                        "content drifted (expected {} bytes {}, observed {} bytes {})",
                        exp.bytes, exp.sha256, obs.bytes, obs.sha256
                    ),
                });
            }
            if exp.executable != obs.executable {
                return Err(SourceManifestError::ExecutableBitDrift {
                    path: (*path).to_owned(),
                    expected: exp.executable,
                    observed: obs.executable,
                });
            }
        }

        for path in observed_map.keys() {
            if !expected_map.contains_key(path) {
                return Err(SourceManifestError::SourceDrift {
                    path: (*path).to_owned(),
                    detail: "unexpected untracked file present in observed manifest".to_owned(),
                });
            }
        }

        Ok(())
    }

    /// Sans-IO custody verifier: independently rehashes caller-supplied `(raw_bytes, executable)`
    /// observations against every tracked file in this manifest, failing closed on missing files,
    /// unexpected untracked files, byte/SHA-256 drift, or executable-bit drift.
    pub fn verify_observed_bytes(
        &self,
        observed: &BTreeMap<String, (&[u8], bool)>,
    ) -> Result<(), SourceManifestError> {
        self.validate()?;
        if observed.len() > MAX_SOURCE_MANIFEST_FILES {
            return Err(SourceManifestError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }

        let expected_map: BTreeMap<&str, &SourceManifestFileV1> =
            self.files.iter().map(|f| (f.path.as_str(), f)).collect();
        for (path, exp) in &expected_map {
            let Some(&(raw_bytes, obs_exec)) = observed.get(*path) else {
                return Err(SourceManifestError::SourceDrift {
                    path: (*path).to_owned(),
                    detail: "tracked file missing from observed bytes".to_owned(),
                });
            };
            let obs_len = raw_bytes.len() as u64;
            if obs_len != exp.bytes {
                return Err(SourceManifestError::SourceDrift {
                    path: (*path).to_owned(),
                    detail: format!(
                        "byte length drifted (expected {}, observed {obs_len})",
                        exp.bytes
                    ),
                });
            }
            let mut hasher = Sha256Hasher::new();
            hasher.update(raw_bytes);
            let obs_hex = lower_hex_32(&hasher.finalize()?);
            if obs_hex != exp.sha256 {
                return Err(SourceManifestError::SourceDrift {
                    path: (*path).to_owned(),
                    detail: format!(
                        "sha256 drifted (expected '{}', observed '{obs_hex}')",
                        exp.sha256
                    ),
                });
            }
            if obs_exec != exp.executable {
                return Err(SourceManifestError::ExecutableBitDrift {
                    path: (*path).to_owned(),
                    expected: exp.executable,
                    observed: obs_exec,
                });
            }
        }

        for path in observed.keys() {
            if !expected_map.contains_key(path.as_str()) {
                return Err(SourceManifestError::SourceDrift {
                    path: path.clone(),
                    detail: "unexpected untracked file present in observed bytes".to_owned(),
                });
            }
        }

        Ok(())
    }

    /// Verifies exact `sourceCommit` (and `Cargo.lock` SHA-256 when both artifacts carry it)
    /// custody alignment between this frozen `SourceManifestV1` and a live
    /// [`ReleaseQualificationReceiptV1`] (`SCHEMA-RELEASE-RECEIPT-001`).
    ///
    /// Matches `receipt.source_commit` against `format!("git:{}", self.source_commit)` (or exact
    /// bare commit hex if no `git:` prefix is present). If `self.files` contains `"Cargo.lock"`
    /// and `receipt.cargo_lock_digest` is `Some(lock_digest)`, also requires exact equality with
    /// `format!("sha256:{}", cargo_lock.sha256)`.
    pub fn verify_matches_qualification_receipt(
        &self,
        receipt: &ReleaseQualificationReceiptV1,
    ) -> Result<(), SourceManifestError> {
        self.validate()?;
        receipt.validate().map_err(|err| {
            SourceManifestError::CompatibilityViolation(format!(
                "qualification receipt invalid: {err}"
            ))
        })?;
        let receipt_hex = receipt
            .source_commit
            .strip_prefix("git:")
            .unwrap_or(&receipt.source_commit);
        if receipt_hex != self.source_commit {
            return Err(SourceManifestError::CompatibilityViolation(format!(
                "source manifest commit '{}' does not match qualification receipt sourceCommit '{}'",
                self.source_commit, receipt.source_commit
            )));
        }
        if let Some(lock_digest) = &receipt.cargo_lock_digest
            && let Some(cargo_lock) = self.files.iter().find(|f| f.path == "Cargo.lock")
        {
            let expected_lock = format!("sha256:{}", cargo_lock.sha256);
            if expected_lock != *lock_digest {
                return Err(SourceManifestError::CompatibilityViolation(format!(
                    "source manifest Cargo.lock digest '{expected_lock}' does not match qualification receipt cargoLockDigest '{lock_digest}'"
                )));
            }
        }
        Ok(())
    }

    /// Encodes this source manifest into its versioned checksummed `FSSSMF01` binary wire envelope.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, SourceManifestError> {
        self.validate()?;
        let payload = self.canonical_bytes();
        let total_len = 8 + 4 + 4 + payload.len() + 32;
        if total_len > MAX_SOURCE_MANIFEST_WIRE_BYTES {
            return Err(SourceManifestError::Oversized {
                limit: MAX_SOURCE_MANIFEST_WIRE_BYTES,
                actual: total_len,
            });
        }
        let payload_len_u32 =
            u32::try_from(payload.len()).map_err(|_| SourceManifestError::Oversized {
                limit: MAX_SOURCE_MANIFEST_WIRE_BYTES,
                actual: total_len,
            })?;
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&SOURCE_MANIFEST_WIRE_MAGIC);
        out.extend_from_slice(&SOURCE_MANIFEST_FORMAT_VERSION.to_be_bytes());
        out.extend_from_slice(&payload_len_u32.to_be_bytes());
        out.extend_from_slice(&payload);
        let checksum = wire_checksum(&out)?;
        out.extend_from_slice(&checksum);
        Ok(out)
    }

    /// Strictly decodes and verifies an `FSSSMF01` binary wire envelope, preserving typed
    /// `SchemaMismatch`, `UnsupportedVersion`, `FileCountMismatch`, `SecretLeakage`, and
    /// `Contract` diagnostics.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, SourceManifestError> {
        if bytes.len() > MAX_SOURCE_MANIFEST_WIRE_BYTES {
            return Err(SourceManifestError::Oversized {
                limit: MAX_SOURCE_MANIFEST_WIRE_BYTES,
                actual: bytes.len(),
            });
        }
        if bytes.len() < 48 {
            return Err(SourceManifestError::Truncated);
        }
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&bytes[0..8]);
        if magic != SOURCE_MANIFEST_WIRE_MAGIC {
            return Err(SourceManifestError::BadMagic(magic));
        }
        let version = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if version != SOURCE_MANIFEST_FORMAT_VERSION {
            return Err(SourceManifestError::UnsupportedVersion(version));
        }
        let declared_len =
            u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
        let expected_total = 16usize
            .checked_add(declared_len)
            .and_then(|n| n.checked_add(32))
            .ok_or(SourceManifestError::Truncated)?;
        if bytes.len() < expected_total {
            return Err(SourceManifestError::Truncated);
        }
        if bytes.len() > expected_total {
            return Err(SourceManifestError::TrailingBytes);
        }
        let body_end = 16 + declared_len;
        let expected_checksum = wire_checksum(&bytes[..body_end])?;
        if bytes[body_end..] != expected_checksum {
            return Err(SourceManifestError::ChecksumMismatch);
        }
        let mut decoder = CanonicalDecoder::new(&bytes[16..body_end]);
        let manifest = Self::decode_wire_payload(&mut decoder)?;
        if !decoder.is_empty() {
            return Err(SourceManifestError::TrailingBytes);
        }
        manifest.validate()?;
        Ok(manifest)
    }

    fn decode_wire_payload(
        decoder: &mut CanonicalDecoder<'_>,
    ) -> Result<Self, SourceManifestError> {
        let schema = decoder.text()?;
        if schema != Self::SCHEMA {
            return Err(SourceManifestError::SchemaMismatch {
                expected: Self::SCHEMA,
                observed: schema.to_owned(),
            });
        }
        let version = decode_bounded_nonempty_str(decoder, MAX_SOURCE_MANIFEST_VERSION_BYTES)?;
        let source_commit = decode_bounded_nonempty_str(decoder, 64)?;
        let source_date_epoch = decoder.u64()?;
        let file_count = decoder.u64()?;
        let actual_count =
            usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
        // Minimum encoded bytes per file entry:
        //   9 (path: u64 len + 1) + 8 (bytes) + 72 (sha256: u64 len + 64) + 1 (executable) = 90 bytes.
        if actual_count == 0
            || actual_count > MAX_SOURCE_MANIFEST_FILES
            || actual_count.saturating_mul(90) > decoder.remaining()
        {
            return Err(SourceManifestError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let mut files = Vec::with_capacity(actual_count);
        for idx in 0..actual_count {
            let path = decode_bounded_nonempty_str(decoder, MAX_SOURCE_MANIFEST_PATH_BYTES)?;
            let bytes = decoder.u64()?;
            let sha256 = decode_bounded_nonempty_str(decoder, 64)?;
            let executable = decoder.bool()?;
            let entry = SourceManifestFileV1 {
                path,
                bytes,
                sha256,
                executable,
            };
            entry.validate(idx)?;
            files.push(entry);
        }
        let manifest = Self {
            version,
            source_commit,
            source_date_epoch,
            file_count,
            files,
        };
        manifest.validate()?;
        Ok(manifest)
    }

    /// Emits deterministic strictly-alphabetical compact JSON conforming to
    /// `schemas/source_manifest.v1.json`.
    pub fn to_canonical_json(&self) -> Result<String, SourceManifestError> {
        self.validate()?;
        let cap = 256usize
            .saturating_add(self.files.len().saturating_mul(140))
            .min(256 * 1024);
        let mut out = String::with_capacity(cap);
        out.push('{');

        // Strictly alphabetical root keys:
        push_key(&mut out, "fileCount");
        let _ = write!(out, "{}", self.file_count);

        out.push(',');
        push_key(&mut out, "files");
        out.push('[');
        for (idx, file) in self.files.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            write_file_json(&mut out, file);
        }
        out.push(']');

        out.push(',');
        push_kv_str(&mut out, "schema", Self::SCHEMA);

        out.push(',');
        push_kv_str(&mut out, "sourceCommit", &self.source_commit);

        out.push(',');
        push_key(&mut out, "sourceDateEpoch");
        let _ = write!(out, "{}", self.source_date_epoch);

        out.push(',');
        push_kv_str(&mut out, "version", &self.version);

        out.push('}');
        Ok(out)
    }

    /// Strictly parses JSON text conforming to `schemas/source_manifest.v1.json`
    /// (including manifests emitted by `scripts/release_artifacts.py`).
    pub fn from_json(text: &str) -> Result<Self, SourceManifestError> {
        let val = json_input::parse(text)
            .map_err(|e| SourceManifestError::MalformedPayload(e.to_string()))?;
        Self::from_json_value(&val)
    }

    /// Strictly decodes a parsed [`json_input::Value`] conforming to
    /// `schemas/source_manifest.v1.json`.
    pub fn from_json_value(value: &Value) -> Result<Self, SourceManifestError> {
        const ALLOWED: &[&str] = &[
            "schema",
            "version",
            "sourceCommit",
            "sourceDateEpoch",
            "fileCount",
            "files",
        ];
        let obj = value.object().ok_or_else(|| {
            SourceManifestError::MalformedPayload(
                "source_manifest root must be a JSON object".to_owned(),
            )
        })?;
        reject_unknown_keys(obj, ALLOWED, "source_manifest")?;

        let schema = req_str(obj, "schema")?;
        if schema != Self::SCHEMA {
            return Err(SourceManifestError::SchemaMismatch {
                expected: Self::SCHEMA,
                observed: schema.to_owned(),
            });
        }
        let version = req_str(obj, "version")?.to_owned();
        let source_commit = req_str(obj, "sourceCommit")?.to_owned();
        let source_date_epoch = req_u64(obj, "sourceDateEpoch", "source_manifest")?;
        let file_count = req_u64(obj, "fileCount", "source_manifest")?;

        let files_arr = obj
            .get("files")
            .ok_or_else(|| SourceManifestError::MalformedPayload("missing files".to_owned()))?
            .array()
            .ok_or_else(|| {
                SourceManifestError::MalformedPayload("files must be JSON array".to_owned())
            })?;
        if files_arr.is_empty() {
            return Err(SourceManifestError::MalformedPayload(
                "files must contain at least 1 entry".to_owned(),
            ));
        }
        if files_arr.len() > MAX_SOURCE_MANIFEST_FILES {
            return Err(SourceManifestError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let mut files = Vec::with_capacity(files_arr.len());
        for (idx, item) in files_arr.iter().enumerate() {
            files.push(parse_file_json(item, idx)?);
        }

        let manifest = Self {
            version,
            source_commit,
            source_date_epoch,
            file_count,
            files,
        };
        manifest.validate()?;
        Ok(manifest)
    }
}

impl CanonicalEncode for SourceManifestV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(Self::SCHEMA);
        encoder.text(&self.version);
        encoder.text(&self.source_commit);
        encoder.u64(self.source_date_epoch);
        encoder.u64(self.file_count);
        encoder.u64(self.files.len() as u64);
        for file in &self.files {
            file.encode_canonical(encoder);
        }
    }
}

impl CanonicalDecode for SourceManifestV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::decode_wire_payload(decoder).map_err(|err| match err {
            SourceManifestError::Contract(ce) => ce,
            _ => ContractError::InvalidIdentifier,
        })
    }
}

fn wire_checksum(prefix: &[u8]) -> Result<[u8; 32], ContractError> {
    let mut hasher = Sha256Hasher::new();
    hasher.update(SourceManifestV1::SCHEMA.as_bytes());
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

fn check_secret_free(val: &str, field: &str) -> Result<(), SourceManifestError> {
    if has_secret_content(val) {
        return Err(SourceManifestError::SecretLeakage(format!(
            "{field} contains embedded credentials or secret parameter"
        )));
    }
    Ok(())
}

fn check_nonempty_str(val: &str, max_len: usize, field: &str) -> Result<(), SourceManifestError> {
    if val.trim().is_empty() || val.len() > max_len || has_forbidden_char(val) {
        return Err(SourceManifestError::MalformedPayload(format!(
            "{field} must be 1..={max_len} non-whitespace bytes without forbidden chars"
        )));
    }
    Ok(())
}

fn reject_mutable_alias(val: &str, field: &str) -> Result<(), SourceManifestError> {
    let trimmed = val.trim();
    if trimmed
        .split(['-', '_', ':', '/', '@', '.', '+'])
        .any(|seg| seg.eq_ignore_ascii_case("latest"))
    {
        return Err(SourceManifestError::MalformedPayload(format!(
            "{field} must pin an immutable version, not mutable alias '{val}'"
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
        return Err(SourceManifestError::MalformedPayload(format!(
            "{field} must pin an immutable version, not mutable alias '{val}'"
        )));
    }
    Ok(())
}

fn validate_lower_hex_range(
    val: &str,
    min_len: usize,
    max_len: usize,
    field: &str,
) -> Result<(), SourceManifestError> {
    let bytes = val.as_bytes();
    if bytes.len() < min_len || bytes.len() > max_len {
        return Err(SourceManifestError::MalformedPayload(format!(
            "{field} must be {min_len}..={max_len} lowercase hex characters"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return Err(SourceManifestError::MalformedPayload(format!(
            "{field} must contain only lowercase hex characters [0-9a-f]"
        )));
    }
    if bytes.iter().all(|&b| b == b'0') {
        return Err(SourceManifestError::MalformedPayload(format!(
            "{field} must not be all-zero hex"
        )));
    }
    Ok(())
}

fn validate_lower_hex_exact(val: &str, len: usize, field: &str) -> Result<(), SourceManifestError> {
    validate_lower_hex_range(val, len, len, field)
}

fn validate_clean_relative_posix_path(path: &str, idx: usize) -> Result<(), SourceManifestError> {
    let field = format!("files[{idx}].path");
    check_nonempty_str(path, MAX_SOURCE_MANIFEST_PATH_BYTES, &field)?;
    if path != path.trim() {
        return Err(SourceManifestError::MalformedPayload(format!(
            "{field} '{path}' must not have leading or trailing whitespace"
        )));
    }
    if path.starts_with('/') || path.ends_with('/') || path.contains('\\') {
        return Err(SourceManifestError::MalformedPayload(format!(
            "{field} '{path}' must be a clean relative POSIX path without leading/trailing '/' or '\\'"
        )));
    }
    for segment in path.split('/') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || segment.eq_ignore_ascii_case(".git")
        {
            return Err(SourceManifestError::MalformedPayload(format!(
                "{field} '{path}' contains forbidden path segment '{segment}'"
            )));
        }
    }
    Ok(())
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

fn write_file_json(out: &mut String, file: &SourceManifestFileV1) {
    out.push('{');
    push_key(out, "bytes");
    let _ = write!(out, "{}", file.bytes);
    out.push(',');
    push_key(out, "executable");
    out.push_str(if file.executable { "true" } else { "false" });
    out.push(',');
    push_kv_str(out, "path", &file.path);
    out.push(',');
    push_kv_str(out, "sha256", &file.sha256);
    out.push('}');
}

fn parse_file_json(val: &Value, idx: usize) -> Result<SourceManifestFileV1, SourceManifestError> {
    const ALLOWED: &[&str] = &["path", "bytes", "sha256", "executable"];
    let ctx = format!("files[{idx}]");
    let obj = val.object().ok_or_else(|| {
        SourceManifestError::MalformedPayload(format!("{ctx} must be JSON object"))
    })?;
    reject_unknown_keys(obj, ALLOWED, &ctx)?;
    let path = req_str(obj, "path")?.to_owned();
    let bytes = req_u64(obj, "bytes", &ctx)?;
    let sha256 = req_str(obj, "sha256")?.to_owned();
    let executable = req_bool(obj, "executable", &ctx)?;
    let entry = SourceManifestFileV1 {
        path,
        bytes,
        sha256,
        executable,
    };
    entry.validate(idx)?;
    Ok(entry)
}

fn reject_unknown_keys(
    obj: &BTreeMap<String, Value>,
    allowed: &[&str],
    context: &str,
) -> Result<(), SourceManifestError> {
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(SourceManifestError::MalformedPayload(format!(
                "unknown property '{k}' in {context} (additionalProperties: false)"
            )));
        }
    }
    Ok(())
}

fn req_str<'a>(
    obj: &'a BTreeMap<String, Value>,
    key: &str,
) -> Result<&'a str, SourceManifestError> {
    obj.get(key)
        .ok_or_else(|| SourceManifestError::MalformedPayload(format!("missing {key}")))?
        .text()
        .ok_or_else(|| SourceManifestError::MalformedPayload(format!("{key} must be string")))
}

fn req_u64(
    obj: &BTreeMap<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<u64, SourceManifestError> {
    let val = obj
        .get(key)
        .ok_or_else(|| SourceManifestError::MalformedPayload(format!("missing {ctx}.{key}")))?;
    match val {
        Value::Number(raw) if !raw.starts_with('+') => raw.parse::<u64>().map_err(|_| {
            SourceManifestError::MalformedPayload(format!("{ctx}.{key} must be unsigned integer"))
        }),
        Value::Number(_) => Err(SourceManifestError::MalformedPayload(format!(
            "{ctx}.{key} must be canonical unsigned JSON integer"
        ))),
        _ => Err(SourceManifestError::MalformedPayload(format!(
            "{ctx}.{key} must be integer"
        ))),
    }
}

fn req_bool(
    obj: &BTreeMap<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<bool, SourceManifestError> {
    let val = obj
        .get(key)
        .ok_or_else(|| SourceManifestError::MalformedPayload(format!("missing {ctx}.{key}")))?;
    match val {
        Value::Bool(b) => Ok(*b),
        _ => Err(SourceManifestError::MalformedPayload(format!(
            "{ctx}.{key} must be boolean"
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
