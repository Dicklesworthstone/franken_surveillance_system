#![forbid(unsafe_code)]
//! Canonical machine contract owning `SCHEMA-RELEASE-STAGE-001`
//! (`fss.release_stage_verification.v1`).
//!
//! Realizes `schemas/release_stage_verification.v1.json` in dependency-free pure Rust
//! (`#![forbid(unsafe_code)]`, zero direct Serde, zero Tokio, zero ambient clocks or filesystem I/O):
//! - **Release stage custody (`GATE-120`):** binds immutable release `version`, exact `target`
//!   triple (wildcard-free, non-mutable), `sourceDateEpoch`, exact `fileCount == files.len()`,
//!   and non-empty unique clean relative POSIX `files[*]` (`path`, `bytes`, 64-hex `sha256`,
//!   `executable` bit).
//! - **Stage inventory & content digest preservation (`registries/SCHEMAS.md`,
//!   `SCHEMA-RELEASE-STAGE-001`):** `"stage inventory and content digests preserved exactly"` —
//!   rejects absolute paths, `..`/`.`/empty/`.git` segments, backslashes, leading/trailing
//!   whitespace, duplicate paths, mismatched `fileCount`, bidirectional zero-byte digest
//!   contradictions, leftover atomic-writer temp files (`.<name>.tmp.<suffix>` matching
//!   `scripts/qualification_receipt.py::ATOMIC_TEMP_NAME_RE`), and any content or executable-bit
//!   drift via [`ReleaseStageVerificationV1::verify_stage_equivalence`] and sans-IO
//!   [`ReleaseStageVerificationV1::verify_observed_stage_bytes`].
//! - **Live `STAGE_SHA256SUMS.txt` & cross-artifact custody bridge:** emits and cross-checks
//!   exact `STAGE_SHA256SUMS.txt` files emitted by `scripts/release_artifacts.py verify`, and
//!   bridges directly to [`ReleaseQualificationReceiptV1`] (`target` alignment) and
//!   [`SourceManifestV1`] (`version` + `sourceDateEpoch` alignment).
//! - **Effect separation (`INV-001`):** a stage verification receipt NEVER grants packaging,
//!   signing, publishing, or effect authority (`grants_effect_authority() == false`).
//! - **Versioned checksummed binary wire (`FSSRSV01`) + strict sorted-key canonical JSON:**
//!   exact 90-byte per-entry pre-allocation OOM guard, duplicate-key rejection,
//!   `additionalProperties: false`, secret-leakage guards, and registered digest domain
//!   `SCHEMA-DOMAIN-RELEASE-STAGE-VERIFICATION-001` (`fss.release_stage_verification.record.v1`).

use core::fmt::{self, Write as _};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use crate::canonical::{CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder};
use crate::contract::{ContractError, RecoveryClass};
use crate::digest::{ContentDigest, Sha256Hasher};
use crate::json_input::{self, Value};
use crate::release_qualification_receipt::ReleaseQualificationReceiptV1;
use crate::source_manifest::{EMPTY_FILE_SHA256_HEX, SourceManifestV1};

/// Eight-byte wire magic for canonical `ReleaseStageVerificationV1` binary frames.
pub const RELEASE_STAGE_VERIFICATION_WIRE_MAGIC: [u8; 8] = *b"FSSRSV01";

/// Binary wire format version for `ReleaseStageVerificationV1`.
pub const RELEASE_STAGE_VERIFICATION_FORMAT_VERSION: u32 = 1;

/// Maximum serialized wire size (32 MiB — accommodates large staged release trees).
pub const MAX_RELEASE_STAGE_VERIFICATION_WIRE_BYTES: usize = 32 * 1024 * 1024;

/// Maximum byte length for `version` (`512`).
pub const MAX_RELEASE_STAGE_VERSION_BYTES: usize = 512;

/// Maximum byte length for `target` (`512`).
pub const MAX_RELEASE_STAGE_TARGET_BYTES: usize = 512;

/// Maximum byte length for each clean relative POSIX `files[*].path` (`4096`).
pub const MAX_RELEASE_STAGE_PATH_BYTES: usize = 4096;

/// Maximum staged file entries in one `ReleaseStageVerificationV1`.
pub const MAX_RELEASE_STAGE_FILES: usize = 131_072;

/// Returns `true` when `segment` has the exact shape of a leftover atomic-writer temp file
/// `.<target>.tmp.<suffix>` defined by `scripts/qualification_receipt.py::ATOMIC_TEMP_NAME_RE`.
#[must_use]
pub fn is_atomic_temp_name(segment: &str) -> bool {
    let Some(rest) = segment.strip_prefix('.') else {
        return false;
    };
    let Some((target, suffix)) = rest.rsplit_once(".tmp.") else {
        return false;
    };
    !target.is_empty() && !suffix.is_empty() && !suffix.contains(['/', '\\'])
}

/// Typed errors emitted by [`ReleaseStageVerificationV1`] validation, wire/JSON decoding,
/// stage-inventory verification, `STAGE_SHA256SUMS.txt` verification, and cross-artifact bridges.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReleaseStageVerificationError {
    /// Wire header magic did not equal [`RELEASE_STAGE_VERIFICATION_WIRE_MAGIC`].
    BadMagic([u8; 8]),
    /// Wire format version is not supported (`!= 1`).
    UnsupportedVersion(u32),
    /// Wire buffer ended before declared payload/checksum completed.
    Truncated,
    /// Trailing bytes remained after declared wire frame or payload.
    TrailingBytes,
    /// SHA-256 wire frame checksum did not match.
    ChecksumMismatch,
    /// Encoded or incoming wire buffer exceeded [`MAX_RELEASE_STAGE_VERIFICATION_WIRE_BYTES`].
    Oversized {
        /// Maximum permitted byte length.
        limit: usize,
        /// Observed byte length.
        actual: usize,
    },
    /// Root schema identifier did not equal [`ReleaseStageVerificationV1::SCHEMA`].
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
    /// A leftover atomic-writer temp file (`.<target>.tmp.<suffix>`) appeared in stage inventory.
    LeftoverAtomicTempFile {
        /// Path containing the leftover atomic temp filename segment.
        path: String,
    },
    /// Staged file content, byte length, presence, or unexpected extra file drifted.
    StageDrift {
        /// Clean relative POSIX path where drift occurred.
        path: String,
        /// Exact deterministic drift explanation.
        detail: String,
    },
    /// Staged file executable permission bit (`S_IXUSR`) drifted.
    ExecutableBitDrift {
        /// Clean relative POSIX path whose executable bit drifted.
        path: String,
        /// Expected executable bit from stage verification receipt.
        expected: bool,
        /// Observed executable bit.
        observed: bool,
    },
    /// `STAGE_SHA256SUMS.txt` failed parsing or disagreed with `files[*]`.
    ChecksumListMismatch {
        /// Deterministic description of the checksum-list mismatch.
        detail: String,
    },
    /// Payload failed structural, path-cleanliness, hex-digest, uniqueness, or JSON validation.
    MalformedPayload(String),
    /// Embedded credential, auth header, PEM key, or secret parameter detected.
    SecretLeakage(String),
    /// Cross-artifact compatibility violation (e.g. target/version/epoch mismatch).
    CompatibilityViolation(String),
    /// Underlying canonical contract/codec error.
    Contract(ContractError),
}

impl ReleaseStageVerificationError {
    /// Registered stable error ID (`registries/ERRORS.md`).
    #[must_use]
    pub const fn error_id(&self) -> &'static str {
        match self {
            Self::BadMagic(_)
            | Self::Truncated
            | Self::TrailingBytes
            | Self::ChecksumMismatch
            | Self::StageDrift { .. }
            | Self::ExecutableBitDrift { .. }
            | Self::ChecksumListMismatch { .. } => "ERR-NEG-CHECKSUM-MISMATCH-001",
            Self::UnsupportedVersion(_) | Self::Oversized { .. } | Self::SchemaMismatch { .. } => {
                "ERR-SCHEMA-UNSUPPORTED-001"
            }
            Self::FileCountMismatch { .. }
            | Self::LeftoverAtomicTempFile { .. }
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
            Self::LeftoverAtomicTempFile { .. }
            | Self::StageDrift { .. }
            | Self::ExecutableBitDrift { .. }
            | Self::ChecksumListMismatch { .. }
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

impl fmt::Display for ReleaseStageVerificationError {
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
            Self::LeftoverAtomicTempFile { path } => write!(
                f,
                "{}: leftover atomic-writer temp file forbidden in stage: '{path}'",
                self.error_id()
            ),
            Self::StageDrift { path, detail } => {
                write!(f, "{}: stage drift at '{path}': {detail}", self.error_id())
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
            Self::ChecksumListMismatch { detail } => {
                write!(
                    f,
                    "{}: STAGE_SHA256SUMS mismatch: {detail}",
                    self.error_id()
                )
            }
            Self::MalformedPayload(msg) => write!(f, "{}: {msg}", self.error_id()),
            Self::SecretLeakage(msg) => write!(f, "{}: secret leakage: {msg}", self.error_id()),
            Self::CompatibilityViolation(msg) => write!(f, "{}: {msg}", self.error_id()),
            Self::Contract(err) => write!(f, "{}: contract error {err:?}", self.error_id()),
        }
    }
}

impl Error for ReleaseStageVerificationError {}

impl From<ContractError> for ReleaseStageVerificationError {
    fn from(value: ContractError) -> Self {
        Self::Contract(value)
    }
}

/// One staged release file entry in `files[*]`
/// (`schemas/release_stage_verification.v1.json#/properties/files/items`).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ReleaseStageFileV1 {
    /// Clean relative POSIX path (`1..=4096`, no traversal, no leftover atomic temp name).
    pub path: String,
    /// Exact byte length of the staged file (`>= 0`).
    pub bytes: u64,
    /// Exact 64-char lowercase hexadecimal SHA-256 digest of the file bytes.
    pub sha256: String,
    /// Exact POSIX executable permission bit (`S_IXUSR`) preserved in the stage directory.
    pub executable: bool,
}

impl ReleaseStageFileV1 {
    /// Validates clean relative POSIX path, absence of atomic-writer temp filenames, secret-free
    /// path, 64-hex non-zero SHA-256, and bidirectional empty-file digest consistency.
    pub fn validate(&self, idx: usize) -> Result<(), ReleaseStageVerificationError> {
        validate_clean_stage_posix_path(&self.path, idx)?;
        check_secret_free(&self.path, &format!("files[{idx}].path"))?;
        validate_lower_hex_exact(&self.sha256, 64, &format!("files[{idx}].sha256"))?;
        if self.bytes == 0 && self.sha256 != EMPTY_FILE_SHA256_HEX {
            return Err(ReleaseStageVerificationError::MalformedPayload(format!(
                "files[{idx}] has bytes=0 but sha256 '{}' != empty-file sha256 '{EMPTY_FILE_SHA256_HEX}'",
                self.sha256
            )));
        }
        if self.bytes > 0 && self.sha256 == EMPTY_FILE_SHA256_HEX {
            return Err(ReleaseStageVerificationError::MalformedPayload(format!(
                "files[{idx}] has bytes={} > 0 but sha256 equals empty-file sha256 '{EMPTY_FILE_SHA256_HEX}'",
                self.bytes
            )));
        }
        Ok(())
    }

    /// Parses `self.sha256` into a canonical [`ContentDigest`].
    pub fn content_digest(&self) -> Result<ContentDigest, ReleaseStageVerificationError> {
        let prefixed = format!("sha256:{}", self.sha256);
        ContentDigest::parse(&prefixed).map_err(|_| {
            ReleaseStageVerificationError::MalformedPayload(format!(
                "invalid sha256 '{}'",
                self.sha256
            ))
        })
    }
}

impl CanonicalEncode for ReleaseStageFileV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.path);
        encoder.u64(self.bytes);
        encoder.text(&self.sha256);
        encoder.bool(self.executable);
    }
}

/// Canonical machine contract owning `SCHEMA-RELEASE-STAGE-001`
/// (`fss.release_stage_verification.v1`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReleaseStageVerificationV1 {
    /// Immutable release version string (`1..=512`, no mutable alias or outer whitespace).
    pub version: String,
    /// Exact target triple (e.g. `aarch64-apple-darwin`, `x86_64-unknown-linux-gnu`; no wildcards).
    pub target: String,
    /// Deterministic `SOURCE_DATE_EPOCH` Unix timestamp in seconds (`>= 0`).
    pub source_date_epoch: u64,
    /// Declared count of staged files (`>= 1`, MUST equal `files.len()`).
    pub file_count: u64,
    /// Non-empty unique staged file inventory (`1..=131_072`).
    pub files: Vec<ReleaseStageFileV1>,
}

impl ReleaseStageVerificationV1 {
    /// Registered schema identity (`registries/SCHEMAS.md`, `SCHEMA-RELEASE-STAGE-001`).
    pub const SCHEMA: &'static str = "fss.release_stage_verification.v1";

    /// Registered canonical digest domain (`registries/DIGEST_DOMAINS.md`,
    /// `SCHEMA-DOMAIN-RELEASE-STAGE-VERIFICATION-001`).
    pub const DIGEST_DOMAIN: &'static str = "fss.release_stage_verification.record.v1";

    /// A stage verification receipt NEVER grants packaging, signing, publishing, or effect
    /// authority (`INV-001`).
    #[must_use]
    pub const fn grants_effect_authority(&self) -> bool {
        false
    }

    /// Sans-IO deterministic constructor building a canonically path-sorted
    /// [`ReleaseStageVerificationV1`] from caller-supplied `(relative_posix_path -> (bytes, exec))`.
    pub fn from_observed_stage_files(
        version: impl Into<String>,
        target: impl Into<String>,
        source_date_epoch: u64,
        observed: &BTreeMap<String, (&[u8], bool)>,
    ) -> Result<Self, ReleaseStageVerificationError> {
        if observed.is_empty() {
            return Err(ReleaseStageVerificationError::MalformedPayload(
                "cannot construct ReleaseStageVerificationV1 from 0 staged files".to_owned(),
            ));
        }
        if observed.len() > MAX_RELEASE_STAGE_FILES {
            return Err(ReleaseStageVerificationError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let mut files = Vec::with_capacity(observed.len());
        for (path, &(bytes, executable)) in observed {
            let mut hasher = Sha256Hasher::new();
            hasher.update(bytes);
            let digest_bytes = hasher.finalize()?;
            files.push(ReleaseStageFileV1 {
                path: path.clone(),
                bytes: bytes.len() as u64,
                sha256: lower_hex_32(&digest_bytes),
                executable,
            });
        }
        let receipt = Self {
            version: version.into(),
            target: target.into(),
            source_date_epoch,
            file_count: files.len() as u64,
            files,
        };
        receipt.validate()?;
        Ok(receipt)
    }

    /// Computes the deterministic canonical SHA-256 digest of this stage verification receipt
    /// under `SCHEMA-DOMAIN-RELEASE-STAGE-VERIFICATION-001` with prefix-free `"stage"` sub-tag.
    pub fn stage_digest(&self) -> Result<ContentDigest, ReleaseStageVerificationError> {
        self.validate()?;
        let mut enc = CanonicalEncoder::new();
        enc.text(Self::DIGEST_DOMAIN);
        enc.text("stage");
        self.encode_canonical(&mut enc);
        Ok(ContentDigest::sha256(&enc.finish()))
    }

    /// Computes an order-independent canonical SHA-256 digest over the sorted staged file
    /// inventory `(path, bytes, sha256, executable)` under
    /// `SCHEMA-DOMAIN-RELEASE-STAGE-VERIFICATION-001` with `"stage_inventory"` sub-tag.
    pub fn inventory_digest(&self) -> Result<ContentDigest, ReleaseStageVerificationError> {
        self.validate()?;
        let mut sorted: Vec<&ReleaseStageFileV1> = self.files.iter().collect();
        sorted.sort_by(|a, b| a.path.cmp(&b.path));
        let mut enc = CanonicalEncoder::new();
        enc.text(Self::DIGEST_DOMAIN);
        enc.text("stage_inventory");
        enc.u64(sorted.len() as u64);
        for f in sorted {
            f.encode_canonical(&mut enc);
        }
        Ok(ContentDigest::sha256(&enc.finish()))
    }

    /// Validates all schema bounds, target-triple precision, clean relative POSIX paths,
    /// atomic-temp-file prohibition, unique paths, exact `fileCount`, lowercase hex digests,
    /// secret-freeness, and mutable-alias prohibition.
    pub fn validate(&self) -> Result<(), ReleaseStageVerificationError> {
        check_nonempty_str(&self.version, MAX_RELEASE_STAGE_VERSION_BYTES, "version")?;
        if self.version != self.version.trim() {
            return Err(ReleaseStageVerificationError::MalformedPayload(
                "version must not have leading or trailing whitespace".to_owned(),
            ));
        }
        check_secret_free(&self.version, "version")?;
        reject_mutable_alias(&self.version, "version")?;

        check_nonempty_str(&self.target, MAX_RELEASE_STAGE_TARGET_BYTES, "target")?;
        if self.target != self.target.trim()
            || self.target.chars().any(char::is_whitespace)
            || self.target.contains(['*', '?', '/', '\\'])
        {
            return Err(ReleaseStageVerificationError::MalformedPayload(format!(
                "target '{}' must be an exact wildcard-free target triple without whitespace or slashes",
                self.target
            )));
        }
        check_secret_free(&self.target, "target")?;
        reject_mutable_alias(&self.target, "target")?;

        if self.files.is_empty() {
            return Err(ReleaseStageVerificationError::MalformedPayload(
                "files must contain at least 1 staged entry".to_owned(),
            ));
        }
        if self.files.len() > MAX_RELEASE_STAGE_FILES {
            return Err(ReleaseStageVerificationError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        if self.file_count != self.files.len() as u64 {
            return Err(ReleaseStageVerificationError::FileCountMismatch {
                declared: self.file_count,
                actual: self.files.len(),
            });
        }

        let mut seen_paths = BTreeSet::new();
        for (idx, file) in self.files.iter().enumerate() {
            file.validate(idx)?;
            if !seen_paths.insert(file.path.as_str()) {
                return Err(ReleaseStageVerificationError::MalformedPayload(format!(
                    "duplicate staged path '{}' in files",
                    file.path
                )));
            }
        }
        Ok(())
    }

    /// Enforces `SCHEMA-RELEASE-STAGE-001`'s compatibility rule:
    /// `"stage inventory and content digests preserved exactly"`.
    ///
    /// Fails closed on any `version`, `target`, or `sourceDateEpoch` change, missing staged file,
    /// unexpected extra file, byte/SHA-256 drift, or executable-bit drift.
    pub fn verify_stage_equivalence(
        &self,
        observed: &Self,
    ) -> Result<(), ReleaseStageVerificationError> {
        self.validate()?;
        observed.validate()?;

        if self.version != observed.version {
            return Err(ReleaseStageVerificationError::CompatibilityViolation(
                format!(
                    "version drifted (expected '{}', observed '{}')",
                    self.version, observed.version
                ),
            ));
        }
        if self.target != observed.target {
            return Err(ReleaseStageVerificationError::CompatibilityViolation(
                format!(
                    "target drifted (expected '{}', observed '{}')",
                    self.target, observed.target
                ),
            ));
        }
        if self.source_date_epoch != observed.source_date_epoch {
            return Err(ReleaseStageVerificationError::CompatibilityViolation(
                format!(
                    "sourceDateEpoch drifted (expected {}, observed {})",
                    self.source_date_epoch, observed.source_date_epoch
                ),
            ));
        }

        let expected_map: BTreeMap<&str, &ReleaseStageFileV1> =
            self.files.iter().map(|f| (f.path.as_str(), f)).collect();
        let observed_map: BTreeMap<&str, &ReleaseStageFileV1> = observed
            .files
            .iter()
            .map(|f| (f.path.as_str(), f))
            .collect();

        for (path, exp) in &expected_map {
            let Some(obs) = observed_map.get(path) else {
                return Err(ReleaseStageVerificationError::StageDrift {
                    path: (*path).to_owned(),
                    detail: "staged file missing from observed receipt".to_owned(),
                });
            };
            if exp.bytes != obs.bytes || exp.sha256 != obs.sha256 {
                return Err(ReleaseStageVerificationError::StageDrift {
                    path: (*path).to_owned(),
                    detail: format!(
                        "content drifted (expected {} bytes {}, observed {} bytes {})",
                        exp.bytes, exp.sha256, obs.bytes, obs.sha256
                    ),
                });
            }
            if exp.executable != obs.executable {
                return Err(ReleaseStageVerificationError::ExecutableBitDrift {
                    path: (*path).to_owned(),
                    expected: exp.executable,
                    observed: obs.executable,
                });
            }
        }

        for path in observed_map.keys() {
            if !expected_map.contains_key(path) {
                return Err(ReleaseStageVerificationError::StageDrift {
                    path: (*path).to_owned(),
                    detail: "unexpected extra file present in observed stage".to_owned(),
                });
            }
        }

        Ok(())
    }

    /// Sans-IO custody verifier: independently rehashes caller-supplied `(raw_bytes, executable)`
    /// observations against every staged file in this receipt, failing closed on leftover atomic
    /// temp files, missing files, unexpected extra files, byte/SHA-256 drift, or executable-bit
    /// drift.
    pub fn verify_observed_stage_bytes(
        &self,
        observed: &BTreeMap<String, (&[u8], bool)>,
    ) -> Result<(), ReleaseStageVerificationError> {
        self.validate()?;
        if observed.len() > MAX_RELEASE_STAGE_FILES {
            return Err(ReleaseStageVerificationError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }

        // Preflight any observed path for leftover atomic temp names before diffing.
        for path in observed.keys() {
            if path.split(['/', '\\']).any(is_atomic_temp_name) {
                return Err(ReleaseStageVerificationError::LeftoverAtomicTempFile {
                    path: path.clone(),
                });
            }
        }

        let expected_map: BTreeMap<&str, &ReleaseStageFileV1> =
            self.files.iter().map(|f| (f.path.as_str(), f)).collect();
        for (path, exp) in &expected_map {
            let Some(&(raw_bytes, obs_exec)) = observed.get(*path) else {
                return Err(ReleaseStageVerificationError::StageDrift {
                    path: (*path).to_owned(),
                    detail: "staged file missing from observed bytes".to_owned(),
                });
            };
            let obs_len = raw_bytes.len() as u64;
            if obs_len != exp.bytes {
                return Err(ReleaseStageVerificationError::StageDrift {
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
                return Err(ReleaseStageVerificationError::StageDrift {
                    path: (*path).to_owned(),
                    detail: format!(
                        "sha256 drifted (expected '{}', observed '{obs_hex}')",
                        exp.sha256
                    ),
                });
            }
            if obs_exec != exp.executable {
                return Err(ReleaseStageVerificationError::ExecutableBitDrift {
                    path: (*path).to_owned(),
                    expected: exp.executable,
                    observed: obs_exec,
                });
            }
        }

        for path in observed.keys() {
            if !expected_map.contains_key(path.as_str()) {
                return Err(ReleaseStageVerificationError::StageDrift {
                    path: path.clone(),
                    detail: "unexpected extra file present in observed stage".to_owned(),
                });
            }
        }

        Ok(())
    }

    /// Emits the exact deterministic `STAGE_SHA256SUMS.txt` representation matching
    /// `scripts/release_artifacts.py::write_checksum_file` (`<64-hex>  <path>\n`, sorted by path).
    pub fn to_stage_sha256sums_text(&self) -> Result<String, ReleaseStageVerificationError> {
        self.validate()?;
        let mut sorted: Vec<&ReleaseStageFileV1> = self.files.iter().collect();
        sorted.sort_by(|a, b| a.path.cmp(&b.path));
        let mut out = String::with_capacity(sorted.len().saturating_mul(96));
        for entry in sorted {
            let _ = writeln!(out, "{}  {}", entry.sha256, entry.path);
        }
        Ok(out)
    }

    /// Verifies that a `STAGE_SHA256SUMS.txt` document (such as the companion file emitted by
    /// `scripts/release_artifacts.py verify`) matches every entry in `self.files` with zero
    /// missing, duplicate, extra, malformed, or hash-drifted rows.
    pub fn verify_stage_sha256sums_text(
        &self,
        stage_sums_text: &str,
    ) -> Result<(), ReleaseStageVerificationError> {
        self.validate()?;
        if !stage_sums_text.ends_with('\n') || stage_sums_text.contains('\r') {
            return Err(ReleaseStageVerificationError::ChecksumListMismatch {
                detail:
                    "STAGE_SHA256SUMS.txt must use POSIX LF line endings with a trailing newline"
                        .to_owned(),
            });
        }
        let mut parsed: BTreeMap<&str, &str> = BTreeMap::new();
        for (line_idx, raw_line) in stage_sums_text.lines().enumerate() {
            if parsed.len() >= MAX_RELEASE_STAGE_FILES {
                return Err(ReleaseStageVerificationError::Contract(
                    ContractError::CountBoundExceeded,
                ));
            }
            let line_no = line_idx + 1;
            let Some((digest_hex, rel_path)) = raw_line.split_once("  ") else {
                return Err(ReleaseStageVerificationError::ChecksumListMismatch {
                    detail: format!(
                        "line {line_no} malformed: expected '<64-hex>  <relative-path>'"
                    ),
                });
            };
            validate_lower_hex_exact(
                digest_hex,
                64,
                &format!("STAGE_SHA256SUMS:{line_no}.sha256"),
            )
            .map_err(|_| ReleaseStageVerificationError::ChecksumListMismatch {
                detail: format!("line {line_no} contains invalid sha256 '{digest_hex}'"),
            })?;
            if rel_path.split(['/', '\\']).any(is_atomic_temp_name) {
                return Err(ReleaseStageVerificationError::LeftoverAtomicTempFile {
                    path: rel_path.to_owned(),
                });
            }
            if parsed.insert(rel_path, digest_hex).is_some() {
                return Err(ReleaseStageVerificationError::ChecksumListMismatch {
                    detail: format!("duplicate path '{rel_path}' at line {line_no}"),
                });
            }
        }

        let expected_map: BTreeMap<&str, &str> = self
            .files
            .iter()
            .map(|f| (f.path.as_str(), f.sha256.as_str()))
            .collect();
        for (path, exp_sha) in &expected_map {
            let Some(obs_sha) = parsed.get(path) else {
                return Err(ReleaseStageVerificationError::ChecksumListMismatch {
                    detail: format!("staged file '{path}' missing from STAGE_SHA256SUMS.txt"),
                });
            };
            if obs_sha != exp_sha {
                return Err(ReleaseStageVerificationError::ChecksumListMismatch {
                    detail: format!(
                        "sha256 mismatch for '{path}' (receipt '{exp_sha}', checksum list '{obs_sha}')"
                    ),
                });
            }
        }
        for path in parsed.keys() {
            if !expected_map.contains_key(path) {
                return Err(ReleaseStageVerificationError::ChecksumListMismatch {
                    detail: format!("unexpected extra path '{path}' in STAGE_SHA256SUMS.txt"),
                });
            }
        }
        Ok(())
    }

    /// Verifies exact `target` custody alignment between this `ReleaseStageVerificationV1` and a
    /// live [`ReleaseQualificationReceiptV1`] (`SCHEMA-RELEASE-RECEIPT-001`).
    pub fn verify_matches_qualification_receipt(
        &self,
        receipt: &ReleaseQualificationReceiptV1,
    ) -> Result<(), ReleaseStageVerificationError> {
        self.validate()?;
        receipt.validate().map_err(|err| {
            ReleaseStageVerificationError::CompatibilityViolation(format!(
                "qualification receipt invalid: {err}"
            ))
        })?;
        if self.target != receipt.target {
            return Err(ReleaseStageVerificationError::CompatibilityViolation(
                format!(
                    "stage verification target '{}' does not match qualification receipt target '{}'",
                    self.target, receipt.target
                ),
            ));
        }
        Ok(())
    }

    /// Verifies exact `version` and `sourceDateEpoch` release-context alignment between this
    /// `ReleaseStageVerificationV1` and a frozen [`SourceManifestV1`]
    /// (`SCHEMA-SOURCE-MANIFEST-001`).
    pub fn verify_matches_source_manifest(
        &self,
        source_manifest: &SourceManifestV1,
    ) -> Result<(), ReleaseStageVerificationError> {
        self.validate()?;
        source_manifest.validate().map_err(|err| {
            ReleaseStageVerificationError::CompatibilityViolation(format!(
                "source manifest invalid: {err}"
            ))
        })?;
        if self.version != source_manifest.version {
            return Err(ReleaseStageVerificationError::CompatibilityViolation(
                format!(
                    "stage verification version '{}' does not match source manifest version '{}'",
                    self.version, source_manifest.version
                ),
            ));
        }
        if self.source_date_epoch != source_manifest.source_date_epoch {
            return Err(ReleaseStageVerificationError::CompatibilityViolation(
                format!(
                    "stage verification sourceDateEpoch {} does not match source manifest sourceDateEpoch {}",
                    self.source_date_epoch, source_manifest.source_date_epoch
                ),
            ));
        }
        Ok(())
    }

    /// Encodes this stage verification receipt into its versioned checksummed `FSSRSV01` binary
    /// wire envelope.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ReleaseStageVerificationError> {
        self.validate()?;
        let payload = self.canonical_bytes();
        let total_len = 8 + 4 + 4 + payload.len() + 32;
        if total_len > MAX_RELEASE_STAGE_VERIFICATION_WIRE_BYTES {
            return Err(ReleaseStageVerificationError::Oversized {
                limit: MAX_RELEASE_STAGE_VERIFICATION_WIRE_BYTES,
                actual: total_len,
            });
        }
        let payload_len_u32 =
            u32::try_from(payload.len()).map_err(|_| ReleaseStageVerificationError::Oversized {
                limit: MAX_RELEASE_STAGE_VERIFICATION_WIRE_BYTES,
                actual: total_len,
            })?;
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&RELEASE_STAGE_VERIFICATION_WIRE_MAGIC);
        out.extend_from_slice(&RELEASE_STAGE_VERIFICATION_FORMAT_VERSION.to_be_bytes());
        out.extend_from_slice(&payload_len_u32.to_be_bytes());
        out.extend_from_slice(&payload);
        let checksum = wire_checksum(&out)?;
        out.extend_from_slice(&checksum);
        Ok(out)
    }

    /// Strictly decodes and verifies an `FSSRSV01` binary wire envelope, preserving typed
    /// `SchemaMismatch`, `UnsupportedVersion`, `FileCountMismatch`, `LeftoverAtomicTempFile`,
    /// `SecretLeakage`, and `Contract` diagnostics.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ReleaseStageVerificationError> {
        if bytes.len() > MAX_RELEASE_STAGE_VERIFICATION_WIRE_BYTES {
            return Err(ReleaseStageVerificationError::Oversized {
                limit: MAX_RELEASE_STAGE_VERIFICATION_WIRE_BYTES,
                actual: bytes.len(),
            });
        }
        if bytes.len() < 48 {
            return Err(ReleaseStageVerificationError::Truncated);
        }
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&bytes[0..8]);
        if magic != RELEASE_STAGE_VERIFICATION_WIRE_MAGIC {
            return Err(ReleaseStageVerificationError::BadMagic(magic));
        }
        let version = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if version != RELEASE_STAGE_VERIFICATION_FORMAT_VERSION {
            return Err(ReleaseStageVerificationError::UnsupportedVersion(version));
        }
        let declared_len =
            u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
        let expected_total = 16usize
            .checked_add(declared_len)
            .and_then(|n| n.checked_add(32))
            .ok_or(ReleaseStageVerificationError::Truncated)?;
        if bytes.len() < expected_total {
            return Err(ReleaseStageVerificationError::Truncated);
        }
        if bytes.len() > expected_total {
            return Err(ReleaseStageVerificationError::TrailingBytes);
        }
        let body_end = 16 + declared_len;
        let expected_checksum = wire_checksum(&bytes[..body_end])?;
        if bytes[body_end..] != expected_checksum {
            return Err(ReleaseStageVerificationError::ChecksumMismatch);
        }
        let mut decoder = CanonicalDecoder::new(&bytes[16..body_end]);
        let receipt = Self::decode_wire_payload(&mut decoder)?;
        if !decoder.is_empty() {
            return Err(ReleaseStageVerificationError::TrailingBytes);
        }
        receipt.validate()?;
        Ok(receipt)
    }

    fn decode_wire_payload(
        decoder: &mut CanonicalDecoder<'_>,
    ) -> Result<Self, ReleaseStageVerificationError> {
        let schema = decoder.text()?;
        if schema != Self::SCHEMA {
            return Err(ReleaseStageVerificationError::SchemaMismatch {
                expected: Self::SCHEMA,
                observed: schema.to_owned(),
            });
        }
        let version = decode_bounded_nonempty_str(decoder, MAX_RELEASE_STAGE_VERSION_BYTES)?;
        let target = decode_bounded_nonempty_str(decoder, MAX_RELEASE_STAGE_TARGET_BYTES)?;
        let source_date_epoch = decoder.u64()?;
        let file_count = decoder.u64()?;
        let actual_count =
            usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
        // Minimum encoded bytes per file entry:
        //   9 (path: u64 len + 1) + 8 (bytes) + 72 (sha256: u64 len + 64) + 1 (executable) = 90 bytes.
        if actual_count == 0
            || actual_count > MAX_RELEASE_STAGE_FILES
            || actual_count.saturating_mul(90) > decoder.remaining()
        {
            return Err(ReleaseStageVerificationError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let mut files = Vec::with_capacity(actual_count);
        for idx in 0..actual_count {
            let path = decode_bounded_nonempty_str(decoder, MAX_RELEASE_STAGE_PATH_BYTES)?;
            let bytes = decoder.u64()?;
            let sha256 = decode_bounded_nonempty_str(decoder, 64)?;
            let executable = decoder.bool()?;
            let entry = ReleaseStageFileV1 {
                path,
                bytes,
                sha256,
                executable,
            };
            entry.validate(idx)?;
            files.push(entry);
        }
        let receipt = Self {
            version,
            target,
            source_date_epoch,
            file_count,
            files,
        };
        receipt.validate()?;
        Ok(receipt)
    }

    /// Emits deterministic strictly-alphabetical compact JSON conforming to
    /// `schemas/release_stage_verification.v1.json`.
    pub fn to_canonical_json(&self) -> Result<String, ReleaseStageVerificationError> {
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
        push_key(&mut out, "sourceDateEpoch");
        let _ = write!(out, "{}", self.source_date_epoch);

        out.push(',');
        push_kv_str(&mut out, "target", &self.target);

        out.push(',');
        push_kv_str(&mut out, "version", &self.version);

        out.push('}');
        Ok(out)
    }

    /// Strictly parses JSON text conforming to `schemas/release_stage_verification.v1.json`
    /// (including `verification.json` emitted by `scripts/release_artifacts.py verify`).
    pub fn from_json(text: &str) -> Result<Self, ReleaseStageVerificationError> {
        let val = json_input::parse(text)
            .map_err(|e| ReleaseStageVerificationError::MalformedPayload(e.to_string()))?;
        Self::from_json_value(&val)
    }

    /// Strictly decodes a parsed [`json_input::Value`] conforming to
    /// `schemas/release_stage_verification.v1.json`.
    pub fn from_json_value(value: &Value) -> Result<Self, ReleaseStageVerificationError> {
        const ALLOWED: &[&str] = &[
            "schema",
            "version",
            "target",
            "sourceDateEpoch",
            "fileCount",
            "files",
        ];
        let obj = value.object().ok_or_else(|| {
            ReleaseStageVerificationError::MalformedPayload(
                "release_stage_verification root must be a JSON object".to_owned(),
            )
        })?;
        reject_unknown_keys(obj, ALLOWED, "release_stage_verification")?;

        let schema = req_str(obj, "schema")?;
        if schema != Self::SCHEMA {
            return Err(ReleaseStageVerificationError::SchemaMismatch {
                expected: Self::SCHEMA,
                observed: schema.to_owned(),
            });
        }
        let version = req_str(obj, "version")?.to_owned();
        let target = req_str(obj, "target")?.to_owned();
        let source_date_epoch = req_u64(obj, "sourceDateEpoch", "release_stage_verification")?;
        let file_count = req_u64(obj, "fileCount", "release_stage_verification")?;

        let files_arr = obj
            .get("files")
            .ok_or_else(|| {
                ReleaseStageVerificationError::MalformedPayload("missing files".to_owned())
            })?
            .array()
            .ok_or_else(|| {
                ReleaseStageVerificationError::MalformedPayload(
                    "files must be JSON array".to_owned(),
                )
            })?;
        if files_arr.is_empty() {
            return Err(ReleaseStageVerificationError::MalformedPayload(
                "files must contain at least 1 entry".to_owned(),
            ));
        }
        if files_arr.len() > MAX_RELEASE_STAGE_FILES {
            return Err(ReleaseStageVerificationError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let mut files = Vec::with_capacity(files_arr.len());
        for (idx, item) in files_arr.iter().enumerate() {
            files.push(parse_file_json(item, idx)?);
        }

        let receipt = Self {
            version,
            target,
            source_date_epoch,
            file_count,
            files,
        };
        receipt.validate()?;
        Ok(receipt)
    }
}

impl CanonicalEncode for ReleaseStageVerificationV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(Self::SCHEMA);
        encoder.text(&self.version);
        encoder.text(&self.target);
        encoder.u64(self.source_date_epoch);
        encoder.u64(self.file_count);
        encoder.u64(self.files.len() as u64);
        for file in &self.files {
            file.encode_canonical(encoder);
        }
    }
}

impl CanonicalDecode for ReleaseStageVerificationV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::decode_wire_payload(decoder).map_err(|err| match err {
            ReleaseStageVerificationError::Contract(ce) => ce,
            _ => ContractError::InvalidIdentifier,
        })
    }
}

fn wire_checksum(prefix: &[u8]) -> Result<[u8; 32], ContractError> {
    let mut hasher = Sha256Hasher::new();
    hasher.update(ReleaseStageVerificationV1::SCHEMA.as_bytes());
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

fn check_secret_free(val: &str, field: &str) -> Result<(), ReleaseStageVerificationError> {
    if has_secret_content(val) {
        return Err(ReleaseStageVerificationError::SecretLeakage(format!(
            "{field} contains embedded credentials or secret parameter"
        )));
    }
    Ok(())
}

fn check_nonempty_str(
    val: &str,
    max_len: usize,
    field: &str,
) -> Result<(), ReleaseStageVerificationError> {
    if val.trim().is_empty() || val.len() > max_len || has_forbidden_char(val) {
        return Err(ReleaseStageVerificationError::MalformedPayload(format!(
            "{field} must be 1..={max_len} non-whitespace bytes without forbidden chars"
        )));
    }
    Ok(())
}

fn reject_mutable_alias(val: &str, field: &str) -> Result<(), ReleaseStageVerificationError> {
    let trimmed = val.trim();
    if trimmed
        .split(['-', '_', ':', '/', '@', '.', '+'])
        .any(|seg| seg.eq_ignore_ascii_case("latest"))
    {
        return Err(ReleaseStageVerificationError::MalformedPayload(format!(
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
        return Err(ReleaseStageVerificationError::MalformedPayload(format!(
            "{field} must pin an exact immutable identity, not mutable alias '{val}'"
        )));
    }
    Ok(())
}

fn validate_lower_hex_exact(
    val: &str,
    len: usize,
    field: &str,
) -> Result<(), ReleaseStageVerificationError> {
    let bytes = val.as_bytes();
    if bytes.len() != len {
        return Err(ReleaseStageVerificationError::MalformedPayload(format!(
            "{field} must be {len} lowercase hex characters"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return Err(ReleaseStageVerificationError::MalformedPayload(format!(
            "{field} must contain only lowercase hex characters [0-9a-f]"
        )));
    }
    if bytes.iter().all(|&b| b == b'0') {
        return Err(ReleaseStageVerificationError::MalformedPayload(format!(
            "{field} must not be all-zero hex"
        )));
    }
    Ok(())
}

fn validate_clean_stage_posix_path(
    path: &str,
    idx: usize,
) -> Result<(), ReleaseStageVerificationError> {
    let field = format!("files[{idx}].path");
    check_nonempty_str(path, MAX_RELEASE_STAGE_PATH_BYTES, &field)?;
    if path != path.trim() {
        return Err(ReleaseStageVerificationError::MalformedPayload(format!(
            "{field} '{path}' must not have leading or trailing whitespace"
        )));
    }
    if path.starts_with('/') || path.ends_with('/') || path.contains('\\') {
        return Err(ReleaseStageVerificationError::MalformedPayload(format!(
            "{field} '{path}' must be a clean relative POSIX path without leading/trailing '/' or '\\'"
        )));
    }
    for segment in path.split('/') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || segment.eq_ignore_ascii_case(".git")
        {
            return Err(ReleaseStageVerificationError::MalformedPayload(format!(
                "{field} '{path}' contains forbidden path segment '{segment}'"
            )));
        }
        if is_atomic_temp_name(segment) {
            return Err(ReleaseStageVerificationError::LeftoverAtomicTempFile {
                path: path.to_owned(),
            });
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

fn write_file_json(out: &mut String, file: &ReleaseStageFileV1) {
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

fn parse_file_json(
    val: &Value,
    idx: usize,
) -> Result<ReleaseStageFileV1, ReleaseStageVerificationError> {
    const ALLOWED: &[&str] = &["path", "bytes", "sha256", "executable"];
    let ctx = format!("files[{idx}]");
    let obj = val.object().ok_or_else(|| {
        ReleaseStageVerificationError::MalformedPayload(format!("{ctx} must be JSON object"))
    })?;
    reject_unknown_keys(obj, ALLOWED, &ctx)?;
    let path = req_str(obj, "path")?.to_owned();
    let bytes = req_u64(obj, "bytes", &ctx)?;
    let sha256 = req_str(obj, "sha256")?.to_owned();
    let executable = req_bool(obj, "executable", &ctx)?;
    let entry = ReleaseStageFileV1 {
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
) -> Result<(), ReleaseStageVerificationError> {
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(ReleaseStageVerificationError::MalformedPayload(format!(
                "unknown property '{k}' in {context} (additionalProperties: false)"
            )));
        }
    }
    Ok(())
}

fn req_str<'a>(
    obj: &'a BTreeMap<String, Value>,
    key: &str,
) -> Result<&'a str, ReleaseStageVerificationError> {
    obj.get(key)
        .ok_or_else(|| ReleaseStageVerificationError::MalformedPayload(format!("missing {key}")))?
        .text()
        .ok_or_else(|| {
            ReleaseStageVerificationError::MalformedPayload(format!("{key} must be string"))
        })
}

fn req_u64(
    obj: &BTreeMap<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<u64, ReleaseStageVerificationError> {
    let val = obj.get(key).ok_or_else(|| {
        ReleaseStageVerificationError::MalformedPayload(format!("missing {ctx}.{key}"))
    })?;
    match val {
        Value::Number(raw) if !raw.starts_with('+') => raw.parse::<u64>().map_err(|_| {
            ReleaseStageVerificationError::MalformedPayload(format!(
                "{ctx}.{key} must be unsigned integer"
            ))
        }),
        Value::Number(_) => Err(ReleaseStageVerificationError::MalformedPayload(format!(
            "{ctx}.{key} must be canonical unsigned JSON integer"
        ))),
        _ => Err(ReleaseStageVerificationError::MalformedPayload(format!(
            "{ctx}.{key} must be integer"
        ))),
    }
}

fn req_bool(
    obj: &BTreeMap<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<bool, ReleaseStageVerificationError> {
    let val = obj.get(key).ok_or_else(|| {
        ReleaseStageVerificationError::MalformedPayload(format!("missing {ctx}.{key}"))
    })?;
    match val {
        Value::Bool(b) => Ok(*b),
        _ => Err(ReleaseStageVerificationError::MalformedPayload(format!(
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
