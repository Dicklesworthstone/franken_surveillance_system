#![forbid(unsafe_code)]
//! Canonical machine contract owning `SCHEMA-RELEASE-RECEIPT-001`
//! (`fss.release_qualification_receipt.v1`).
//!
//! Realizes `schemas/release_qualification_receipt.v1.json` in dependency-free pure Rust
//! (`#![forbid(unsafe_code)]`, zero direct Serde, zero Tokio, zero ambient clocks or authority):
//! - **Exact release custody (`INV-021`, `INV-023`):** binds `receiptId`, registered lane
//!   (`^QL-[A-Z0-9-]+$`), `sourceCommit`, `sourceTree`, `siblingClosureDigest`, nullable
//!   `cargoLockDigest`, pinned `toolchain`, `hostIdentity`, `target`, unique `features`,
//!   non-empty `commands` (`argv`, `status`, `outputDigest`), nullable `artifactManifestDigest`,
//!   ordered `startedAt`/`finishedAt` intervals, and four-valued `status` (`passed`, `failed`,
//!   `partial`, `interrupted`).
//! - **Pass truthfulness & non-collapse:** a receipt with ANY `failed` or `skipped` command can
//!   NEVER claim overall `status == passed`; skipped, partial, or interrupted runs never upgrade
//!   into a pass.
//! - **Aggregation compatibility rule (`registries/SCHEMAS.md`, `SCHEMA-RELEASE-RECEIPT-001`):**
//!   `"same source/sibling/toolchain identity required for aggregation"` — enforces exact
//!   [`ReleaseQualificationAggregationBasisV1`] equality (`sourceCommit`, `sourceTree`,
//!   `siblingClosureDigest`, `cargoLockDigest`, `toolchain`), unique `receiptId`, and non-conflicting
//!   `(laneId, target)` entries across aggregated lane receipts.
//! - **Live bridge to `fss-core::claim_evaluator` (`FSS-195`):** converts individual receipts and
//!   verified same-basis aggregates directly into [`ClaimEvidenceRecord`] values for
//!   [`crate::claim_evaluator::evaluate_public_claim`] without collapsing non-passing outcomes.
//! - **Effect separation (`INV-001`):** a qualification receipt NEVER grants publishing, signing,
//!   deployment, or effect authority (`grants_effect_authority() == false`).
//! - **Versioned checksummed binary wire (`FSSRQR01`) + strict sorted-key canonical JSON:**
//!   bounded pre-allocation decoding, duplicate-key rejection, `additionalProperties: false`,
//!   secret-leakage guards, and registered digest domain
//!   `SCHEMA-DOMAIN-RELEASE-QUALIFICATION-RECEIPT-001`
//!   (`fss.release_qualification_receipt.record.v1`).

use core::fmt::{self, Write as _};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use crate::canonical::{CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder};
use crate::claim_evaluator::{
    ClaimEvidenceRecord, ClaimReadinessLevel, ClaimScopeTuple, EvidenceReceiptStatus,
};
use crate::contract::{ContractError, RecoveryClass};
use crate::digest::{ContentDigest, Sha256Hasher};
use crate::json_input::{self, Value};
use crate::time::TimestampNs;

/// Eight-byte wire magic for canonical `ReleaseQualificationReceiptV1` binary frames.
pub const RELEASE_RECEIPT_WIRE_MAGIC: [u8; 8] = *b"FSSRQR01";

/// Binary wire format version for `ReleaseQualificationReceiptV1`.
pub const RELEASE_RECEIPT_FORMAT_VERSION: u32 = 1;

/// Maximum serialized wire size (2 MiB).
pub const MAX_RELEASE_RECEIPT_WIRE_BYTES: usize = 2 * 1024 * 1024;

/// Maximum byte length for short identifier/lane/toolchain/target/feature/clock-basis fields (`256`).
pub const MAX_RELEASE_RECEIPT_SHORT_BYTES: usize = 256;

/// Maximum byte length for each command `argv[*]` string (`4096`).
pub const MAX_RELEASE_RECEIPT_ARG_BYTES: usize = 4096;

/// Maximum byte length for `startedAt`/`finishedAt` `uncertaintyReason` (`1024`).
pub const MAX_RELEASE_RECEIPT_UNCERTAINTY_BYTES: usize = 1024;

/// Maximum entries in `features`.
pub const MAX_RELEASE_RECEIPT_FEATURES: usize = 256;

/// Maximum entries in `commands`.
pub const MAX_RELEASE_RECEIPT_COMMANDS: usize = 1024;

/// Maximum tokens per `commands[*].argv`.
pub const MAX_RELEASE_RECEIPT_COMMAND_ARGS: usize = 512;

/// Maximum receipts aggregated in one [`ReleaseQualificationAggregateV1`].
pub const MAX_RELEASE_RECEIPT_AGGREGATE_COUNT: usize = 256;

/// Typed errors emitted by [`ReleaseQualificationReceiptV1`] validation, decoding,
/// aggregation basis verification, and claim-evaluator bridging.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReleaseQualificationReceiptError {
    /// Wire header magic did not equal [`RELEASE_RECEIPT_WIRE_MAGIC`].
    BadMagic([u8; 8]),
    /// Wire format version is not supported (`!= 1`).
    UnsupportedVersion(u32),
    /// Wire buffer ended before declared payload/checksum completed.
    Truncated,
    /// Trailing bytes remained after declared wire frame or payload.
    TrailingBytes,
    /// SHA-256 wire frame checksum did not match.
    ChecksumMismatch,
    /// Encoded or incoming wire buffer exceeded [`MAX_RELEASE_RECEIPT_WIRE_BYTES`].
    Oversized {
        /// Maximum permitted byte length.
        limit: usize,
        /// Observed byte length.
        actual: usize,
    },
    /// Root schema identifier did not equal [`ReleaseQualificationReceiptV1::SCHEMA`].
    SchemaMismatch {
        /// Expected schema identifier.
        expected: &'static str,
        /// Observed schema identifier.
        observed: String,
    },
    /// Payload failed structural, pattern, ordering, uniqueness, or JSON schema validation.
    MalformedPayload(String),
    /// Embedded credential, auth header, PEM key, or secret CLI flag detected.
    SecretLeakage(String),
    /// Receipt claimed `status == passed` despite containing failed or skipped command(s).
    StatusContradiction(String),
    /// Two receipts disagreed on source/sibling/cargoLock/toolchain identity required for
    /// aggregation (`SCHEMA-RELEASE-RECEIPT-001`).
    AggregationBasisMismatch {
        /// First diverging basis coordinate name.
        field: &'static str,
        /// Expected basis value.
        expected: String,
        /// Observed diverging value.
        observed: String,
    },
    /// Compatibility, duplicate receipt, conflicting lane/target, or claim-bridge violation.
    CompatibilityViolation(String),
    /// Underlying canonical contract/codec error.
    Contract(ContractError),
}

impl ReleaseQualificationReceiptError {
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
            Self::AggregationBasisMismatch { .. } => {
                "ERR-CLAIM-PROOF-MODEL-GENERATION-MISMATCH-001"
            }
            Self::StatusContradiction(_) => "ERR-CLAIM-SLO-MEASUREMENT-NOT-PASSED-001",
            Self::SecretLeakage(_)
            | Self::CompatibilityViolation(_)
            | Self::MalformedPayload(_)
            | Self::Contract(_) => "ERR-REPLAY-DIVERGED-001",
        }
    }

    /// Deterministic recovery classification for callers and orchestration loops.
    #[must_use]
    pub const fn recovery_class(&self) -> RecoveryClass {
        match self {
            Self::AggregationBasisMismatch { .. } | Self::CompatibilityViolation(_) => {
                RecoveryClass::RebaseRequired
            }
            Self::BadMagic(_)
            | Self::UnsupportedVersion(_)
            | Self::Truncated
            | Self::TrailingBytes
            | Self::ChecksumMismatch
            | Self::Oversized { .. }
            | Self::SchemaMismatch { .. }
            | Self::MalformedPayload(_)
            | Self::SecretLeakage(_)
            | Self::StatusContradiction(_)
            | Self::Contract(_) => RecoveryClass::NeverUnchanged,
        }
    }
}

impl fmt::Display for ReleaseQualificationReceiptError {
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
            Self::MalformedPayload(msg) => write!(f, "{}: {msg}", self.error_id()),
            Self::SecretLeakage(msg) => write!(f, "{}: secret leakage: {msg}", self.error_id()),
            Self::StatusContradiction(msg) => {
                write!(f, "{}: status contradiction: {msg}", self.error_id())
            }
            Self::AggregationBasisMismatch {
                field,
                expected,
                observed,
            } => write!(
                f,
                "{}: aggregation basis mismatch on '{field}' (expected '{expected}', observed '{observed}')",
                self.error_id()
            ),
            Self::CompatibilityViolation(msg) => write!(f, "{}: {msg}", self.error_id()),
            Self::Contract(err) => write!(f, "{}: contract error {err:?}", self.error_id()),
        }
    }
}

impl Error for ReleaseQualificationReceiptError {}

impl From<ContractError> for ReleaseQualificationReceiptError {
    fn from(value: ContractError) -> Self {
        Self::Contract(value)
    }
}

/// Three-valued command outcome enum from
/// `schemas/release_qualification_receipt.v1.json#/properties/commands/items/properties/status`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ReleaseCommandStatusV1 {
    /// Command exited cleanly and passed all checks.
    Passed,
    /// Command failed or produced a malformed record.
    Failed,
    /// Command was skipped (never equivalent to pass).
    Skipped,
}

impl ReleaseCommandStatusV1 {
    /// Exact schema string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
        }
    }

    /// Parses a command status from its exact schema spelling.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        match token {
            "passed" => Some(Self::Passed),
            "failed" => Some(Self::Failed),
            "skipped" => Some(Self::Skipped),
            _ => None,
        }
    }
}

impl CanonicalEncode for ReleaseCommandStatusV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(self.as_str());
    }
}

impl CanonicalDecode for ReleaseCommandStatusV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::parse(decoder.text()?).ok_or(ContractError::InvalidIdentifier)
    }
}

/// Four-valued overall receipt outcome enum from
/// `schemas/release_qualification_receipt.v1.json#/properties/status`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ReleaseQualificationStatusV1 {
    /// All required commands in the lane passed without failure or skip.
    Passed,
    /// One or more commands failed (or a malformed command record occurred).
    Failed,
    /// Only a subset of required checks ran or some checks were skipped.
    Partial,
    /// Lane run was interrupted/cancelled before completion.
    Interrupted,
}

impl ReleaseQualificationStatusV1 {
    /// Exact schema string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Partial => "partial",
            Self::Interrupted => "interrupted",
        }
    }

    /// Parses an overall receipt status from its exact schema spelling.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        match token {
            "passed" => Some(Self::Passed),
            "failed" => Some(Self::Failed),
            "partial" => Some(Self::Partial),
            "interrupted" => Some(Self::Interrupted),
            _ => None,
        }
    }

    /// Projects non-collapsibly into [`EvidenceReceiptStatus`] for `claim_evaluator`.
    #[must_use]
    pub const fn to_claim_evidence_status(self) -> EvidenceReceiptStatus {
        match self {
            Self::Passed => EvidenceReceiptStatus::Passed,
            Self::Failed => EvidenceReceiptStatus::Failed,
            Self::Partial => EvidenceReceiptStatus::Partial,
            Self::Interrupted => EvidenceReceiptStatus::Interrupted,
        }
    }
}

impl CanonicalEncode for ReleaseQualificationStatusV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(self.as_str());
    }
}

impl CanonicalDecode for ReleaseQualificationStatusV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::parse(decoder.text()?).ok_or(ContractError::InvalidIdentifier)
    }
}

/// One executed command record in `commands[*]`
/// (`schemas/release_qualification_receipt.v1.json#/properties/commands/items`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReleaseQualificationCommandV1 {
    /// Non-empty command argv vector (`1..=512`, each `<= 4096` bytes; `argv[0]` non-whitespace).
    pub argv: Vec<String>,
    /// Three-valued command outcome (`passed`, `failed`, `skipped`).
    pub status: ReleaseCommandStatusV1,
    /// Output digest token (`^[a-z0-9][a-z0-9:+._-]{7,255}$`).
    pub output_digest: String,
}

impl ReleaseQualificationCommandV1 {
    /// Validates command bounds, secret-free argv tokens, and output digest pattern.
    pub fn validate(&self, idx: usize) -> Result<(), ReleaseQualificationReceiptError> {
        if self.argv.is_empty() {
            return Err(ReleaseQualificationReceiptError::MalformedPayload(format!(
                "commands[{idx}].argv must contain at least 1 token"
            )));
        }
        if self.argv.len() > MAX_RELEASE_RECEIPT_COMMAND_ARGS {
            return Err(ReleaseQualificationReceiptError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        for (aidx, arg) in self.argv.iter().enumerate() {
            let field = format!("commands[{idx}].argv[{aidx}]");
            if aidx == 0 {
                check_nonempty_str(arg, MAX_RELEASE_RECEIPT_ARG_BYTES, &field)?;
            } else if arg.len() > MAX_RELEASE_RECEIPT_ARG_BYTES || has_forbidden_char(arg) {
                return Err(ReleaseQualificationReceiptError::MalformedPayload(format!(
                    "{field} exceeds {MAX_RELEASE_RECEIPT_ARG_BYTES} bytes or contains forbidden chars"
                )));
            }
            check_secret_free(arg, &field)?;
        }
        validate_root_token(
            &self.output_digest,
            &format!("commands[{idx}].outputDigest"),
        )?;
        Ok(())
    }
}

impl CanonicalEncode for ReleaseQualificationCommandV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u64(self.argv.len() as u64);
        for arg in &self.argv {
            encoder.text(arg);
        }
        self.status.encode_canonical(encoder);
        encoder.text(&self.output_digest);
    }
}

/// Bounded interval timestamp for `startedAt` and `finishedAt`
/// (`schemas/release_qualification_receipt.v1.json`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReleaseQualificationTimestampV1 {
    /// Earliest nanosecond timestamp (`earliest_ns <= latest_ns`).
    pub earliest_ns: i128,
    /// Latest nanosecond timestamp (`earliest_ns <= latest_ns`).
    pub latest_ns: i128,
    /// Declared clock basis (`1..=256`, e.g. `host-realtime`, `ntp_synced`).
    pub clock_basis: String,
    /// Optional explicit reason explaining clock uncertainty (`<= 1024`).
    pub uncertainty_reason: Option<String>,
}

impl ReleaseQualificationTimestampV1 {
    /// Validates interval ordering, bounded non-empty `clock_basis`, and secret-free text.
    pub fn validate(&self, ctx: &str) -> Result<(), ReleaseQualificationReceiptError> {
        if self.earliest_ns > self.latest_ns {
            return Err(ReleaseQualificationReceiptError::MalformedPayload(format!(
                "{ctx}.earliestNs ({}) > {ctx}.latestNs ({})",
                self.earliest_ns, self.latest_ns
            )));
        }
        check_nonempty_str(
            &self.clock_basis,
            MAX_RELEASE_RECEIPT_SHORT_BYTES,
            &format!("{ctx}.clockBasis"),
        )?;
        check_secret_free(&self.clock_basis, &format!("{ctx}.clockBasis"))?;
        if let Some(reason) = &self.uncertainty_reason {
            if reason.len() > MAX_RELEASE_RECEIPT_UNCERTAINTY_BYTES || has_forbidden_char(reason) {
                return Err(ReleaseQualificationReceiptError::MalformedPayload(format!(
                    "{ctx}.uncertaintyReason exceeds limit or contains forbidden chars"
                )));
            }
            check_secret_free(reason, &format!("{ctx}.uncertaintyReason"))?;
        }
        Ok(())
    }
}

impl CanonicalEncode for ReleaseQualificationTimestampV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.i128(self.earliest_ns);
        encoder.i128(self.latest_ns);
        encoder.text(&self.clock_basis);
        encode_opt_text(encoder, self.uncertainty_reason.as_deref());
    }
}

/// Exact immutable build-basis identity required to agree across receipts before aggregation
/// (`SCHEMA-RELEASE-RECEIPT-001`: `"same source/sibling/toolchain identity required for aggregation"`).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ReleaseQualificationAggregationBasisV1 {
    /// Immutable source commit token (`git:<sha>`).
    pub source_commit: String,
    /// Immutable source tree token (`git-tree:<sha>`).
    pub source_tree: String,
    /// Exact sibling closure digest (`sha256:<hex>`).
    pub sibling_closure_digest: String,
    /// Exact Cargo.lock digest (`sha256:<hex>` or `None`).
    pub cargo_lock_digest: Option<String>,
    /// Pinned Rust toolchain channel (e.g. `nightly-2026-08-31`).
    pub toolchain: String,
}

impl ReleaseQualificationAggregationBasisV1 {
    /// Validates all basis fields.
    pub fn validate(&self) -> Result<(), ReleaseQualificationReceiptError> {
        validate_root_token(&self.source_commit, "sourceCommit")?;
        reject_mutable_alias(&self.source_commit, "sourceCommit")?;
        validate_root_token(&self.source_tree, "sourceTree")?;
        reject_mutable_alias(&self.source_tree, "sourceTree")?;
        validate_root_token(&self.sibling_closure_digest, "siblingClosureDigest")?;
        if let Some(lock) = &self.cargo_lock_digest {
            validate_root_token(lock, "cargoLockDigest")?;
        }
        check_nonempty_str(
            &self.toolchain,
            MAX_RELEASE_RECEIPT_SHORT_BYTES,
            "toolchain",
        )?;
        check_secret_free(&self.toolchain, "toolchain")?;
        reject_mutable_alias(&self.toolchain, "toolchain")?;
        Ok(())
    }

    /// Computes a domain-separated canonical SHA-256 digest of this aggregation basis under
    /// `SCHEMA-DOMAIN-RELEASE-QUALIFICATION-RECEIPT-001` with prefix-free `"aggregation_basis"` tag.
    pub fn basis_digest(&self) -> Result<ContentDigest, ReleaseQualificationReceiptError> {
        self.validate()?;
        let mut enc = CanonicalEncoder::new();
        enc.text(ReleaseQualificationReceiptV1::DIGEST_DOMAIN);
        enc.text("aggregation_basis");
        self.encode_canonical(&mut enc);
        Ok(ContentDigest::sha256(&enc.finish()))
    }
}

impl CanonicalEncode for ReleaseQualificationAggregationBasisV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.source_commit);
        encoder.text(&self.source_tree);
        encoder.text(&self.sibling_closure_digest);
        encode_opt_text(encoder, self.cargo_lock_digest.as_deref());
        encoder.text(&self.toolchain);
    }
}

/// Canonical machine contract owning `SCHEMA-RELEASE-RECEIPT-001`
/// (`fss.release_qualification_receipt.v1`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReleaseQualificationReceiptV1 {
    /// Stable unique receipt identifier (`1..=256`).
    pub receipt_id: String,
    /// Registered qualification lane ID (`^QL-[A-Z0-9-]+$`).
    pub lane_id: String,
    /// Immutable source commit (`^[a-z0-9][a-z0-9:+._-]{7,255}$`, e.g. `git:<sha>`).
    pub source_commit: String,
    /// Immutable source tree (`^[a-z0-9][a-z0-9:+._-]{7,255}$`, e.g. `git-tree:<sha>`).
    pub source_tree: String,
    /// Exact sibling closure digest (`^[a-z0-9][a-z0-9:+._-]{7,255}$`, e.g. `sha256:<hex>`).
    pub sibling_closure_digest: String,
    /// Optional `Cargo.lock` digest (`None` emitted as explicit JSON `null`).
    pub cargo_lock_digest: Option<String>,
    /// Pinned toolchain channel (`1..=256`, e.g. `nightly-2026-08-31`).
    pub toolchain: String,
    /// Host identity digest (`^[a-z0-9][a-z0-9:+._-]{7,255}$`).
    pub host_identity: String,
    /// Target triple or platform descriptor (`1..=256`).
    pub target: String,
    /// Unique enabled Cargo feature flags (`0..=256`, each `1..=256`).
    pub features: Vec<String>,
    /// Non-empty ordered list of executed lane commands (`1..=1024`).
    pub commands: Vec<ReleaseQualificationCommandV1>,
    /// Optional retained artifact manifest digest (`None` emitted as explicit JSON `null`).
    pub artifact_manifest_digest: Option<String>,
    /// Run start interval.
    pub started_at: ReleaseQualificationTimestampV1,
    /// Run completion interval (`finished_at >= started_at`).
    pub finished_at: ReleaseQualificationTimestampV1,
    /// Four-valued overall receipt outcome (`passed`, `failed`, `partial`, `interrupted`).
    pub status: ReleaseQualificationStatusV1,
}

impl ReleaseQualificationReceiptV1 {
    /// Registered schema identity (`registries/SCHEMAS.md`, `SCHEMA-RELEASE-RECEIPT-001`).
    pub const SCHEMA: &'static str = "fss.release_qualification_receipt.v1";

    /// Registered canonical digest domain (`registries/DIGEST_DOMAINS.md`,
    /// `SCHEMA-DOMAIN-RELEASE-QUALIFICATION-RECEIPT-001`).
    pub const DIGEST_DOMAIN: &'static str = "fss.release_qualification_receipt.record.v1";

    /// A qualification receipt NEVER grants publishing, signing, deployment, or effect authority
    /// (`INV-001`).
    #[must_use]
    pub const fn grants_effect_authority(&self) -> bool {
        false
    }

    /// Extracts the exact source/sibling/cargoLock/toolchain basis required to match across
    /// receipts during aggregation.
    #[must_use]
    pub fn aggregation_basis(&self) -> ReleaseQualificationAggregationBasisV1 {
        ReleaseQualificationAggregationBasisV1 {
            source_commit: self.source_commit.clone(),
            source_tree: self.source_tree.clone(),
            sibling_closure_digest: self.sibling_closure_digest.clone(),
            cargo_lock_digest: self.cargo_lock_digest.clone(),
            toolchain: self.toolchain.clone(),
        }
    }

    /// Computes the deterministic canonical SHA-256 digest of this receipt under
    /// `SCHEMA-DOMAIN-RELEASE-QUALIFICATION-RECEIPT-001` with prefix-free `"receipt"` sub-tag.
    pub fn receipt_digest(&self) -> Result<ContentDigest, ReleaseQualificationReceiptError> {
        self.validate()?;
        let mut enc = CanonicalEncoder::new();
        enc.text(Self::DIGEST_DOMAIN);
        enc.text("receipt");
        self.encode_canonical(&mut enc);
        Ok(ContentDigest::sha256(&enc.finish()))
    }

    /// Validates all field patterns, bounds, uniqueness, secret guards, temporal monotonicity,
    /// and pass truthfulness (no `failed` or `skipped` command inside a `passed` receipt).
    pub fn validate(&self) -> Result<(), ReleaseQualificationReceiptError> {
        check_nonempty_str(
            &self.receipt_id,
            MAX_RELEASE_RECEIPT_SHORT_BYTES,
            "receiptId",
        )?;
        check_secret_free(&self.receipt_id, "receiptId")?;
        validate_lane_id(&self.lane_id)?;
        self.aggregation_basis().validate()?;
        validate_root_token(&self.host_identity, "hostIdentity")?;
        check_nonempty_str(&self.target, MAX_RELEASE_RECEIPT_SHORT_BYTES, "target")?;
        check_secret_free(&self.target, "target")?;
        reject_mutable_alias(&self.target, "target")?;

        if self.features.len() > MAX_RELEASE_RECEIPT_FEATURES {
            return Err(ReleaseQualificationReceiptError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let mut seen_features = BTreeSet::new();
        for (idx, feat) in self.features.iter().enumerate() {
            let field = format!("features[{idx}]");
            check_nonempty_str(feat, MAX_RELEASE_RECEIPT_SHORT_BYTES, &field)?;
            check_secret_free(feat, &field)?;
            if !seen_features.insert(feat.as_str()) {
                return Err(ReleaseQualificationReceiptError::MalformedPayload(format!(
                    "duplicate feature '{feat}'"
                )));
            }
        }

        if self.commands.is_empty() {
            return Err(ReleaseQualificationReceiptError::MalformedPayload(
                "commands must contain at least 1 command record".to_owned(),
            ));
        }
        if self.commands.len() > MAX_RELEASE_RECEIPT_COMMANDS {
            return Err(ReleaseQualificationReceiptError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let mut any_failed = false;
        let mut any_skipped = false;
        for (idx, cmd) in self.commands.iter().enumerate() {
            cmd.validate(idx)?;
            match cmd.status {
                ReleaseCommandStatusV1::Passed => {}
                ReleaseCommandStatusV1::Failed => any_failed = true,
                ReleaseCommandStatusV1::Skipped => any_skipped = true,
            }
        }

        if self.status == ReleaseQualificationStatusV1::Passed && (any_failed || any_skipped) {
            return Err(ReleaseQualificationReceiptError::StatusContradiction(
                format!(
                    "receipt '{}' claims status 'passed' despite non-passing commands (any_failed={any_failed}, any_skipped={any_skipped})",
                    self.receipt_id
                ),
            ));
        }
        if self.status == ReleaseQualificationStatusV1::Partial && any_failed {
            return Err(ReleaseQualificationReceiptError::StatusContradiction(
                format!(
                    "receipt '{}' claims status 'partial' while concealing a failed command",
                    self.receipt_id
                ),
            ));
        }

        if let Some(manifest) = &self.artifact_manifest_digest {
            validate_root_token(manifest, "artifactManifestDigest")?;
        }

        self.started_at.validate("startedAt")?;
        self.finished_at.validate("finishedAt")?;
        if self.finished_at.earliest_ns < self.started_at.earliest_ns
            || self.finished_at.latest_ns < self.started_at.latest_ns
        {
            return Err(ReleaseQualificationReceiptError::MalformedPayload(format!(
                "finishedAt ([{}, {}]) precedes startedAt ([{}, {}])",
                self.finished_at.earliest_ns,
                self.finished_at.latest_ns,
                self.started_at.earliest_ns,
                self.started_at.latest_ns
            )));
        }

        Ok(())
    }

    /// Enforces `SCHEMA-RELEASE-RECEIPT-001`'s compatibility rule:
    /// `"same source/sibling/toolchain identity required for aggregation"`.
    pub fn verify_aggregatable_with(
        &self,
        other: &Self,
    ) -> Result<(), ReleaseQualificationReceiptError> {
        self.validate()?;
        other.validate()?;
        let a = self.aggregation_basis();
        let b = other.aggregation_basis();
        for (field, expected, observed) in [
            (
                "sourceCommit",
                a.source_commit.as_str(),
                b.source_commit.as_str(),
            ),
            ("sourceTree", a.source_tree.as_str(), b.source_tree.as_str()),
            (
                "siblingClosureDigest",
                a.sibling_closure_digest.as_str(),
                b.sibling_closure_digest.as_str(),
            ),
            ("toolchain", a.toolchain.as_str(), b.toolchain.as_str()),
        ] {
            if expected != observed {
                return Err(ReleaseQualificationReceiptError::AggregationBasisMismatch {
                    field,
                    expected: expected.to_owned(),
                    observed: observed.to_owned(),
                });
            }
        }
        if a.cargo_lock_digest != b.cargo_lock_digest {
            return Err(ReleaseQualificationReceiptError::AggregationBasisMismatch {
                field: "cargoLockDigest",
                expected: a.cargo_lock_digest.unwrap_or_else(|| "<null>".to_owned()),
                observed: b.cargo_lock_digest.unwrap_or_else(|| "<null>".to_owned()),
            });
        }
        Ok(())
    }

    /// Projects this canonical `ReleaseQualificationReceiptV1` into a [`ClaimEvidenceRecord`] for
    /// live evaluation by [`crate::claim_evaluator::evaluate_public_claim`] (`INV-021`, `FSS-195`).
    ///
    /// Preserves non-passing outcomes (`Failed`, `Partial`, `Interrupted`) without collapse,
    /// parses `siblingClosureDigest` as a canonical non-zero [`ContentDigest`], and rejects
    /// inverted expiry windows (`expires_at_ns <= finished_at.latest_ns`).
    pub fn to_claim_evidence_record(
        &self,
        supported_level: ClaimReadinessLevel,
        contract_basis_digest: ContentDigest,
        pinned_generations: Vec<String>,
        expires_at_ns: TimestampNs,
    ) -> Result<ClaimEvidenceRecord, ReleaseQualificationReceiptError> {
        self.validate()?;
        if contract_basis_digest.bytes().iter().all(|&b| b == 0) {
            return Err(ReleaseQualificationReceiptError::CompatibilityViolation(
                "contract_basis_digest must not be all-zero".to_owned(),
            ));
        }
        if self.receipt_id.bytes().any(|b| b.is_ascii_whitespace())
            || self.target.bytes().any(|b| b.is_ascii_whitespace())
            || self.toolchain.bytes().any(|b| b.is_ascii_whitespace())
        {
            return Err(ReleaseQualificationReceiptError::CompatibilityViolation(
                "receiptId, target, and toolchain must not contain whitespace for ClaimEvidenceRecord"
                    .to_owned(),
            ));
        }
        let sibling_digest =
            ContentDigest::parse(&self.sibling_closure_digest).map_err(|_| {
                ReleaseQualificationReceiptError::CompatibilityViolation(format!(
                    "siblingClosureDigest '{}' must be a canonical sha256/blake3 digest to bridge to ClaimScopeTuple",
                    self.sibling_closure_digest
                ))
            })?;
        if sibling_digest.bytes().iter().all(|&b| b == 0) {
            return Err(ReleaseQualificationReceiptError::CompatibilityViolation(
                "siblingClosureDigest must not be all-zero".to_owned(),
            ));
        }
        let issued_at_ns = TimestampNs(self.finished_at.latest_ns);
        if expires_at_ns.0 <= issued_at_ns.0 {
            return Err(ReleaseQualificationReceiptError::CompatibilityViolation(
                format!(
                    "expires_at_ns ({}) must be strictly greater than receipt finishedAt.latestNs ({})",
                    expires_at_ns.0, issued_at_ns.0
                ),
            ));
        }
        Ok(ClaimEvidenceRecord {
            receipt_id: self.receipt_id.clone(),
            lane_id: self.lane_id.clone(),
            receipt_digest: self.receipt_digest()?,
            scope: ClaimScopeTuple {
                target_triple: self.target.clone(),
                source_commit: self.source_commit.clone(),
                sibling_closure_digest: sibling_digest,
                toolchain: self.toolchain.clone(),
                contract_basis_digest,
                pinned_generations,
            },
            supported_level,
            status: self.status.to_claim_evidence_status(),
            issued_at_ns,
            expires_at_ns,
        })
    }

    /// Encodes this receipt into its versioned checksummed `FSSRQR01` binary wire envelope.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ReleaseQualificationReceiptError> {
        self.validate()?;
        let payload = self.canonical_bytes();
        let total_len = 8 + 4 + 4 + payload.len() + 32;
        if total_len > MAX_RELEASE_RECEIPT_WIRE_BYTES {
            return Err(ReleaseQualificationReceiptError::Oversized {
                limit: MAX_RELEASE_RECEIPT_WIRE_BYTES,
                actual: total_len,
            });
        }
        let payload_len_u32 = u32::try_from(payload.len()).map_err(|_| {
            ReleaseQualificationReceiptError::Oversized {
                limit: MAX_RELEASE_RECEIPT_WIRE_BYTES,
                actual: total_len,
            }
        })?;
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&RELEASE_RECEIPT_WIRE_MAGIC);
        out.extend_from_slice(&RELEASE_RECEIPT_FORMAT_VERSION.to_be_bytes());
        out.extend_from_slice(&payload_len_u32.to_be_bytes());
        out.extend_from_slice(&payload);
        let checksum = wire_checksum(&out)?;
        out.extend_from_slice(&checksum);
        Ok(out)
    }

    /// Strictly decodes and verifies an `FSSRQR01` binary wire envelope, preserving typed
    /// `SchemaMismatch`, `UnsupportedVersion`, `SecretLeakage`, `StatusContradiction`, and
    /// `Contract` diagnostics.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ReleaseQualificationReceiptError> {
        if bytes.len() > MAX_RELEASE_RECEIPT_WIRE_BYTES {
            return Err(ReleaseQualificationReceiptError::Oversized {
                limit: MAX_RELEASE_RECEIPT_WIRE_BYTES,
                actual: bytes.len(),
            });
        }
        if bytes.len() < 48 {
            return Err(ReleaseQualificationReceiptError::Truncated);
        }
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&bytes[0..8]);
        if magic != RELEASE_RECEIPT_WIRE_MAGIC {
            return Err(ReleaseQualificationReceiptError::BadMagic(magic));
        }
        let version = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if version != RELEASE_RECEIPT_FORMAT_VERSION {
            return Err(ReleaseQualificationReceiptError::UnsupportedVersion(
                version,
            ));
        }
        let declared_len =
            u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
        let expected_total = 16usize
            .checked_add(declared_len)
            .and_then(|n| n.checked_add(32))
            .ok_or(ReleaseQualificationReceiptError::Truncated)?;
        if bytes.len() < expected_total {
            return Err(ReleaseQualificationReceiptError::Truncated);
        }
        if bytes.len() > expected_total {
            return Err(ReleaseQualificationReceiptError::TrailingBytes);
        }
        let body_end = 16 + declared_len;
        let expected_checksum = wire_checksum(&bytes[..body_end])?;
        if bytes[body_end..] != expected_checksum {
            return Err(ReleaseQualificationReceiptError::ChecksumMismatch);
        }
        let mut decoder = CanonicalDecoder::new(&bytes[16..body_end]);
        let receipt = Self::decode_wire_payload(&mut decoder)?;
        if !decoder.is_empty() {
            return Err(ReleaseQualificationReceiptError::TrailingBytes);
        }
        receipt.validate()?;
        Ok(receipt)
    }

    fn decode_wire_payload(
        decoder: &mut CanonicalDecoder<'_>,
    ) -> Result<Self, ReleaseQualificationReceiptError> {
        let schema = decoder.text()?;
        if schema != Self::SCHEMA {
            return Err(ReleaseQualificationReceiptError::SchemaMismatch {
                expected: Self::SCHEMA,
                observed: schema.to_owned(),
            });
        }
        let receipt_id = decode_bounded_nonempty_str(decoder, MAX_RELEASE_RECEIPT_SHORT_BYTES)?;
        let lane_id = decode_bounded_nonempty_str(decoder, MAX_RELEASE_RECEIPT_SHORT_BYTES)?;
        let source_commit = decode_bounded_nonempty_str(decoder, MAX_RELEASE_RECEIPT_SHORT_BYTES)?;
        let source_tree = decode_bounded_nonempty_str(decoder, MAX_RELEASE_RECEIPT_SHORT_BYTES)?;
        let sibling_closure_digest =
            decode_bounded_nonempty_str(decoder, MAX_RELEASE_RECEIPT_SHORT_BYTES)?;
        let cargo_lock_digest =
            decode_opt_bounded_nonempty_str(decoder, MAX_RELEASE_RECEIPT_SHORT_BYTES)?;
        let toolchain = decode_bounded_nonempty_str(decoder, MAX_RELEASE_RECEIPT_SHORT_BYTES)?;
        let host_identity = decode_bounded_nonempty_str(decoder, MAX_RELEASE_RECEIPT_SHORT_BYTES)?;
        let target = decode_bounded_nonempty_str(decoder, MAX_RELEASE_RECEIPT_SHORT_BYTES)?;
        let features = decode_bounded_nonempty_str_vec(
            decoder,
            MAX_RELEASE_RECEIPT_FEATURES,
            MAX_RELEASE_RECEIPT_SHORT_BYTES,
        )?;

        let cmd_count =
            usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
        // Minimum encoded bytes per command:
        //   8 (argv len) + 5 (argv[0] text) + 10 (status len+6) + 12 (outputDigest len+8) = 35 bytes.
        if cmd_count == 0
            || cmd_count > MAX_RELEASE_RECEIPT_COMMANDS
            || cmd_count.saturating_mul(35) > decoder.remaining()
        {
            return Err(ReleaseQualificationReceiptError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let mut commands = Vec::with_capacity(cmd_count);
        for idx in 0..cmd_count {
            let arg_count =
                usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
            // Each argv string takes at least 4 bytes (u32 len).
            if arg_count == 0
                || arg_count > MAX_RELEASE_RECEIPT_COMMAND_ARGS
                || arg_count.saturating_mul(4) > decoder.remaining()
            {
                return Err(ReleaseQualificationReceiptError::Contract(
                    ContractError::CountBoundExceeded,
                ));
            }
            let mut argv = Vec::with_capacity(arg_count);
            for aidx in 0..arg_count {
                let s = decoder.text()?;
                if (aidx == 0 && s.trim().is_empty())
                    || s.len() > MAX_RELEASE_RECEIPT_ARG_BYTES
                    || has_forbidden_char(s)
                {
                    return Err(ReleaseQualificationReceiptError::Contract(
                        ContractError::InvalidIdentifier,
                    ));
                }
                argv.push(s.to_owned());
            }
            let cmd_status_raw = decoder.text()?;
            let cmd_status = ReleaseCommandStatusV1::parse(cmd_status_raw).ok_or_else(|| {
                ReleaseQualificationReceiptError::MalformedPayload(format!(
                    "commands[{idx}].status '{cmd_status_raw}' invalid"
                ))
            })?;
            let output_digest =
                decode_bounded_nonempty_str(decoder, MAX_RELEASE_RECEIPT_SHORT_BYTES)?;
            let cmd = ReleaseQualificationCommandV1 {
                argv,
                status: cmd_status,
                output_digest,
            };
            cmd.validate(idx)?;
            commands.push(cmd);
        }

        let artifact_manifest_digest =
            decode_opt_bounded_nonempty_str(decoder, MAX_RELEASE_RECEIPT_SHORT_BYTES)?;
        let started_at = decode_timestamp(decoder, "startedAt")?;
        let finished_at = decode_timestamp(decoder, "finishedAt")?;
        let status_raw = decoder.text()?;
        let status = ReleaseQualificationStatusV1::parse(status_raw).ok_or_else(|| {
            ReleaseQualificationReceiptError::MalformedPayload(format!(
                "invalid receipt status '{status_raw}'"
            ))
        })?;

        let receipt = Self {
            receipt_id,
            lane_id,
            source_commit,
            source_tree,
            sibling_closure_digest,
            cargo_lock_digest,
            toolchain,
            host_identity,
            target,
            features,
            commands,
            artifact_manifest_digest,
            started_at,
            finished_at,
            status,
        };
        receipt.validate()?;
        Ok(receipt)
    }

    /// Emits deterministic strictly-alphabetical compact JSON conforming to
    /// `schemas/release_qualification_receipt.v1.json`.
    pub fn to_canonical_json(&self) -> Result<String, ReleaseQualificationReceiptError> {
        self.validate()?;
        let cap = 1024usize
            .saturating_add(self.commands.len().saturating_mul(160))
            .min(64 * 1024);
        let mut out = String::with_capacity(cap);
        out.push('{');

        // Strictly alphabetical root key emission matching all 16 required properties:
        push_opt_str(
            &mut out,
            "artifactManifestDigest",
            self.artifact_manifest_digest.as_deref(),
        );

        out.push(',');
        push_opt_str(
            &mut out,
            "cargoLockDigest",
            self.cargo_lock_digest.as_deref(),
        );

        out.push(',');
        push_key(&mut out, "commands");
        out.push('[');
        for (idx, cmd) in self.commands.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            write_command_json(&mut out, cmd);
        }
        out.push(']');

        out.push(',');
        push_str_array(&mut out, "features", &self.features);

        out.push(',');
        push_key(&mut out, "finishedAt");
        write_timestamp_json(&mut out, &self.finished_at);

        out.push(',');
        push_kv_str(&mut out, "hostIdentity", &self.host_identity);

        out.push(',');
        push_kv_str(&mut out, "laneId", &self.lane_id);

        out.push(',');
        push_kv_str(&mut out, "receiptId", &self.receipt_id);

        out.push(',');
        push_kv_str(&mut out, "schema", Self::SCHEMA);

        out.push(',');
        push_kv_str(
            &mut out,
            "siblingClosureDigest",
            &self.sibling_closure_digest,
        );

        out.push(',');
        push_kv_str(&mut out, "sourceCommit", &self.source_commit);

        out.push(',');
        push_kv_str(&mut out, "sourceTree", &self.source_tree);

        out.push(',');
        push_key(&mut out, "startedAt");
        write_timestamp_json(&mut out, &self.started_at);

        out.push(',');
        push_kv_str(&mut out, "status", self.status.as_str());

        out.push(',');
        push_kv_str(&mut out, "target", &self.target);

        out.push(',');
        push_kv_str(&mut out, "toolchain", &self.toolchain);

        out.push('}');
        Ok(out)
    }

    /// Strictly parses JSON text conforming to `schemas/release_qualification_receipt.v1.json`
    /// (including receipts emitted by `scripts/qualification_receipt.py`).
    pub fn from_json(text: &str) -> Result<Self, ReleaseQualificationReceiptError> {
        let val = json_input::parse(text)
            .map_err(|e| ReleaseQualificationReceiptError::MalformedPayload(e.to_string()))?;
        Self::from_json_value(&val)
    }

    /// Strictly decodes a parsed [`json_input::Value`] conforming to
    /// `schemas/release_qualification_receipt.v1.json`.
    pub fn from_json_value(value: &Value) -> Result<Self, ReleaseQualificationReceiptError> {
        const ALLOWED: &[&str] = &[
            "schema",
            "receiptId",
            "laneId",
            "sourceCommit",
            "sourceTree",
            "siblingClosureDigest",
            "cargoLockDigest",
            "toolchain",
            "hostIdentity",
            "target",
            "features",
            "commands",
            "artifactManifestDigest",
            "startedAt",
            "finishedAt",
            "status",
        ];
        let obj = value.object().ok_or_else(|| {
            ReleaseQualificationReceiptError::MalformedPayload(
                "release_qualification_receipt root must be a JSON object".to_owned(),
            )
        })?;
        reject_unknown_keys(obj, ALLOWED, "release_qualification_receipt")?;

        let schema = req_str(obj, "schema")?;
        if schema != Self::SCHEMA {
            return Err(ReleaseQualificationReceiptError::SchemaMismatch {
                expected: Self::SCHEMA,
                observed: schema.to_owned(),
            });
        }

        let receipt_id = req_str(obj, "receiptId")?.to_owned();
        let lane_id = req_str(obj, "laneId")?.to_owned();
        let source_commit = req_str(obj, "sourceCommit")?.to_owned();
        let source_tree = req_str(obj, "sourceTree")?.to_owned();
        let sibling_closure_digest = req_str(obj, "siblingClosureDigest")?.to_owned();
        let cargo_lock_digest = req_nullable_str(obj, "cargoLockDigest")?;
        let toolchain = req_str(obj, "toolchain")?.to_owned();
        let host_identity = req_str(obj, "hostIdentity")?.to_owned();
        let target = req_str(obj, "target")?.to_owned();
        let features = req_str_array(obj, "features", MAX_RELEASE_RECEIPT_FEATURES)?;

        let commands_arr = obj
            .get("commands")
            .ok_or_else(|| {
                ReleaseQualificationReceiptError::MalformedPayload("missing commands".to_owned())
            })?
            .array()
            .ok_or_else(|| {
                ReleaseQualificationReceiptError::MalformedPayload(
                    "commands must be JSON array".to_owned(),
                )
            })?;
        if commands_arr.is_empty() {
            return Err(ReleaseQualificationReceiptError::MalformedPayload(
                "commands must contain at least 1 entry".to_owned(),
            ));
        }
        if commands_arr.len() > MAX_RELEASE_RECEIPT_COMMANDS {
            return Err(ReleaseQualificationReceiptError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let mut commands = Vec::with_capacity(commands_arr.len());
        for (idx, item) in commands_arr.iter().enumerate() {
            commands.push(parse_command_json(item, idx)?);
        }

        let artifact_manifest_digest = req_nullable_str(obj, "artifactManifestDigest")?;
        let started_at = parse_timestamp_json(
            obj.get("startedAt").ok_or_else(|| {
                ReleaseQualificationReceiptError::MalformedPayload("missing startedAt".to_owned())
            })?,
            "startedAt",
        )?;
        let finished_at = parse_timestamp_json(
            obj.get("finishedAt").ok_or_else(|| {
                ReleaseQualificationReceiptError::MalformedPayload("missing finishedAt".to_owned())
            })?,
            "finishedAt",
        )?;
        let status_raw = req_str(obj, "status")?;
        let status = ReleaseQualificationStatusV1::parse(status_raw).ok_or_else(|| {
            ReleaseQualificationReceiptError::MalformedPayload(format!(
                "invalid status '{status_raw}'"
            ))
        })?;

        let receipt = Self {
            receipt_id,
            lane_id,
            source_commit,
            source_tree,
            sibling_closure_digest,
            cargo_lock_digest,
            toolchain,
            host_identity,
            target,
            features,
            commands,
            artifact_manifest_digest,
            started_at,
            finished_at,
            status,
        };
        receipt.validate()?;
        Ok(receipt)
    }
}

impl CanonicalEncode for ReleaseQualificationReceiptV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(Self::SCHEMA);
        encoder.text(&self.receipt_id);
        encoder.text(&self.lane_id);
        encoder.text(&self.source_commit);
        encoder.text(&self.source_tree);
        encoder.text(&self.sibling_closure_digest);
        encode_opt_text(encoder, self.cargo_lock_digest.as_deref());
        encoder.text(&self.toolchain);
        encoder.text(&self.host_identity);
        encoder.text(&self.target);
        encoder.u64(self.features.len() as u64);
        for feat in &self.features {
            encoder.text(feat);
        }
        encoder.u64(self.commands.len() as u64);
        for cmd in &self.commands {
            cmd.encode_canonical(encoder);
        }
        encode_opt_text(encoder, self.artifact_manifest_digest.as_deref());
        self.started_at.encode_canonical(encoder);
        self.finished_at.encode_canonical(encoder);
        self.status.encode_canonical(encoder);
    }
}

impl CanonicalDecode for ReleaseQualificationReceiptV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::decode_wire_payload(decoder).map_err(|err| match err {
            ReleaseQualificationReceiptError::Contract(ce) => ce,
            _ => ContractError::InvalidIdentifier,
        })
    }
}

/// Verified same-basis aggregate of one or more [`ReleaseQualificationReceiptV1`] lane runs
/// (`SCHEMA-RELEASE-RECEIPT-001`: `"same source/sibling/toolchain identity required for aggregation"`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReleaseQualificationAggregateV1 {
    /// Exact shared source/sibling/cargoLock/toolchain basis verified identical across all receipts.
    pub basis: ReleaseQualificationAggregationBasisV1,
    /// Canonical basis digest (`basis.basis_digest()`).
    pub basis_digest: ContentDigest,
    /// Canonically ordered receipts (sorted by `(lane_id, target, receipt_id)`).
    pub receipts: Vec<ReleaseQualificationReceiptV1>,
    /// Distinct lanes covered by this aggregate.
    pub covered_lanes: BTreeSet<String>,
    /// Distinct targets covered by this aggregate.
    pub covered_targets: BTreeSet<String>,
    /// Receipt IDs whose status was NOT `passed` (never hidden).
    pub non_passing_receipt_ids: Vec<String>,
    /// Honest non-collapsed aggregate status (`Passed` ONLY iff every receipt passed).
    pub overall_status: ReleaseQualificationStatusV1,
    /// Deterministic canonical SHA-256 digest of this aggregate under
    /// `SCHEMA-DOMAIN-RELEASE-QUALIFICATION-RECEIPT-001` (`"aggregate"` sub-domain).
    pub aggregate_digest: ContentDigest,
}

impl ReleaseQualificationAggregateV1 {
    /// An aggregated release qualification summary NEVER grants publishing, signing, or effect
    /// authority (`INV-001`).
    #[must_use]
    pub const fn grants_effect_authority(&self) -> bool {
        false
    }

    /// Re-verifies that this aggregate's `receipts`, `basis`, `basis_digest`, `covered_lanes`,
    /// `covered_targets`, `non_passing_receipt_ids`, `overall_status`, and `aggregate_digest`
    /// match a fresh deterministic aggregation of `self.receipts`.
    pub fn verify_integrity(&self) -> Result<(), ReleaseQualificationReceiptError> {
        let rebuilt = aggregate_release_qualification_receipts(&self.receipts)?;
        if rebuilt != *self {
            return Err(ReleaseQualificationReceiptError::ChecksumMismatch);
        }
        Ok(())
    }

    /// Projects every receipt in this verified same-basis aggregate into [`ClaimEvidenceRecord`]s
    /// for live evaluation by [`crate::claim_evaluator::evaluate_public_claim`].
    pub fn to_claim_evidence_records(
        &self,
        supported_level: ClaimReadinessLevel,
        contract_basis_digest: ContentDigest,
        pinned_generations: &[String],
        expires_at_ns: TimestampNs,
    ) -> Result<Vec<ClaimEvidenceRecord>, ReleaseQualificationReceiptError> {
        self.verify_integrity()?;
        let mut records = Vec::with_capacity(self.receipts.len());
        for receipt in &self.receipts {
            records.push(receipt.to_claim_evidence_record(
                supported_level,
                contract_basis_digest,
                pinned_generations.to_vec(),
                expires_at_ns,
            )?);
        }
        Ok(records)
    }
}

/// Verifies and aggregates one or more [`ReleaseQualificationReceiptV1`] records, enforcing:
/// - non-empty bounded count (`1..=256`),
/// - every receipt passes `validate()`,
/// - unique `receiptId` and unique `(laneId, target)` across the aggregate (no cherry-picking
///   a passing receipt alongside a failing receipt for the same lane/target),
/// - identical sourceCommit, sourceTree, siblingClosureDigest, cargoLockDigest, and toolchain
///   across all receipts (`AggregationBasisMismatch` on any drift), and
/// - honest non-collapsed `overall_status` (`Passed` ONLY iff every receipt is `Passed`).
pub fn aggregate_release_qualification_receipts(
    receipts: &[ReleaseQualificationReceiptV1],
) -> Result<ReleaseQualificationAggregateV1, ReleaseQualificationReceiptError> {
    if receipts.is_empty() {
        return Err(ReleaseQualificationReceiptError::MalformedPayload(
            "cannot aggregate 0 release qualification receipts".to_owned(),
        ));
    }
    if receipts.len() > MAX_RELEASE_RECEIPT_AGGREGATE_COUNT {
        return Err(ReleaseQualificationReceiptError::Contract(
            ContractError::CountBoundExceeded,
        ));
    }

    let first = &receipts[0];
    first.validate()?;
    let basis = first.aggregation_basis();
    let basis_digest = basis.basis_digest()?;

    let mut seen_ids = BTreeSet::new();
    let mut seen_lane_target = BTreeSet::new();
    let mut covered_lanes = BTreeSet::new();
    let mut covered_targets = BTreeSet::new();

    for receipt in receipts {
        first.verify_aggregatable_with(receipt)?;
        if !seen_ids.insert(receipt.receipt_id.as_str()) {
            return Err(ReleaseQualificationReceiptError::CompatibilityViolation(
                format!(
                    "duplicate receiptId '{}' in aggregation set",
                    receipt.receipt_id
                ),
            ));
        }
        if !seen_lane_target.insert((receipt.lane_id.as_str(), receipt.target.as_str())) {
            return Err(ReleaseQualificationReceiptError::CompatibilityViolation(
                format!(
                    "duplicate (laneId, target) pair ('{}', '{}') in aggregation set",
                    receipt.lane_id, receipt.target
                ),
            ));
        }
        covered_lanes.insert(receipt.lane_id.clone());
        covered_targets.insert(receipt.target.clone());
    }

    let mut sorted = receipts.to_vec();
    sorted.sort_by(|a, b| {
        a.lane_id
            .cmp(&b.lane_id)
            .then_with(|| a.target.cmp(&b.target))
            .then_with(|| a.receipt_id.cmp(&b.receipt_id))
    });

    let mut any_failed = false;
    let mut any_interrupted = false;
    let mut any_partial = false;
    let mut non_passing_receipt_ids = Vec::new();
    let mut enc = CanonicalEncoder::new();
    enc.text(ReleaseQualificationReceiptV1::DIGEST_DOMAIN);
    enc.text("aggregate");
    basis.encode_canonical(&mut enc);
    enc.u64(sorted.len() as u64);

    for receipt in &sorted {
        match receipt.status {
            ReleaseQualificationStatusV1::Passed => {}
            ReleaseQualificationStatusV1::Failed => {
                any_failed = true;
                non_passing_receipt_ids.push(receipt.receipt_id.clone());
            }
            ReleaseQualificationStatusV1::Interrupted => {
                any_interrupted = true;
                non_passing_receipt_ids.push(receipt.receipt_id.clone());
            }
            ReleaseQualificationStatusV1::Partial => {
                any_partial = true;
                non_passing_receipt_ids.push(receipt.receipt_id.clone());
            }
        }
        enc.digest(receipt.receipt_digest()?);
    }

    let overall_status = if any_failed {
        ReleaseQualificationStatusV1::Failed
    } else if any_interrupted {
        ReleaseQualificationStatusV1::Interrupted
    } else if any_partial {
        ReleaseQualificationStatusV1::Partial
    } else {
        ReleaseQualificationStatusV1::Passed
    };
    overall_status.encode_canonical(&mut enc);
    let aggregate_digest = ContentDigest::sha256(&enc.finish());

    Ok(ReleaseQualificationAggregateV1 {
        basis,
        basis_digest,
        receipts: sorted,
        covered_lanes,
        covered_targets,
        non_passing_receipt_ids,
        overall_status,
        aggregate_digest,
    })
}

fn wire_checksum(prefix: &[u8]) -> Result<[u8; 32], ContractError> {
    let mut hasher = Sha256Hasher::new();
    hasher.update(ReleaseQualificationReceiptV1::SCHEMA.as_bytes());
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

fn check_secret_free(val: &str, field: &str) -> Result<(), ReleaseQualificationReceiptError> {
    if has_secret_content(val) {
        return Err(ReleaseQualificationReceiptError::SecretLeakage(format!(
            "{field} contains embedded credentials or secret parameter"
        )));
    }
    Ok(())
}

fn check_nonempty_str(
    val: &str,
    max_len: usize,
    field: &str,
) -> Result<(), ReleaseQualificationReceiptError> {
    if val.trim().is_empty() || val.len() > max_len || has_forbidden_char(val) {
        return Err(ReleaseQualificationReceiptError::MalformedPayload(format!(
            "{field} must be 1..={max_len} non-whitespace bytes without forbidden chars"
        )));
    }
    Ok(())
}

fn reject_mutable_alias(val: &str, field: &str) -> Result<(), ReleaseQualificationReceiptError> {
    let trimmed = val.trim();
    if trimmed
        .split(['-', '_', ':', '/', '@', '.', '+'])
        .any(|seg| seg.eq_ignore_ascii_case("latest"))
    {
        return Err(ReleaseQualificationReceiptError::MalformedPayload(format!(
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
        return Err(ReleaseQualificationReceiptError::MalformedPayload(format!(
            "{field} must pin an exact immutable identity, not mutable alias '{val}'"
        )));
    }
    Ok(())
}

fn validate_lane_id(val: &str) -> Result<(), ReleaseQualificationReceiptError> {
    let bytes = val.as_bytes();
    if bytes.len() < 4 || bytes.len() > MAX_RELEASE_RECEIPT_SHORT_BYTES || !val.starts_with("QL-") {
        return Err(ReleaseQualificationReceiptError::MalformedPayload(format!(
            "laneId '{val}' must match ^QL-[A-Z0-9-]+$"
        )));
    }
    for &b in &bytes[3..] {
        if !(b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-') {
            return Err(ReleaseQualificationReceiptError::MalformedPayload(format!(
                "laneId '{val}' contains disallowed character outside [A-Z0-9-]"
            )));
        }
    }
    Ok(())
}

fn validate_root_token(val: &str, field: &str) -> Result<(), ReleaseQualificationReceiptError> {
    let bytes = val.as_bytes();
    if bytes.len() < 8 || bytes.len() > 256 {
        return Err(ReleaseQualificationReceiptError::MalformedPayload(format!(
            "{field} must match ^[a-z0-9][a-z0-9:+._-]{{7,255}}$"
        )));
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(ReleaseQualificationReceiptError::MalformedPayload(format!(
            "{field} must start with [a-z0-9]"
        )));
    }
    for &b in &bytes[1..] {
        if !(b.is_ascii_lowercase()
            || b.is_ascii_digit()
            || matches!(b, b':' | b'+' | b'.' | b'_' | b'-'))
        {
            return Err(ReleaseQualificationReceiptError::MalformedPayload(format!(
                "{field} contains disallowed character outside [a-z0-9:+._-]"
            )));
        }
    }
    if val.starts_with("sha256:") || val.starts_with("blake3:") {
        let digest = ContentDigest::parse(val).map_err(|_| {
            ReleaseQualificationReceiptError::MalformedPayload(format!(
                "{field} uses digest prefix but is not a valid 64-hex digest"
            ))
        })?;
        if digest.bytes().iter().all(|&b| b == 0) {
            return Err(ReleaseQualificationReceiptError::MalformedPayload(format!(
                "{field} must not be the all-zero digest"
            )));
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

fn decode_bounded_nonempty_str_vec(
    decoder: &mut CanonicalDecoder<'_>,
    max_items: usize,
    max_item_len: usize,
) -> Result<Vec<String>, ContractError> {
    let count = usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
    if count > max_items || count.saturating_mul(5) > decoder.remaining() {
        return Err(ContractError::CountBoundExceeded);
    }
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        items.push(decode_bounded_nonempty_str(decoder, max_item_len)?);
    }
    Ok(items)
}

fn decode_timestamp(
    decoder: &mut CanonicalDecoder<'_>,
    ctx: &str,
) -> Result<ReleaseQualificationTimestampV1, ReleaseQualificationReceiptError> {
    let earliest_ns = decoder.i128()?;
    let latest_ns = decoder.i128()?;
    let clock_basis = decode_bounded_nonempty_str(decoder, MAX_RELEASE_RECEIPT_SHORT_BYTES)?;
    let uncertainty_reason =
        decode_opt_bounded_allow_empty_str(decoder, MAX_RELEASE_RECEIPT_UNCERTAINTY_BYTES)?;
    let ts = ReleaseQualificationTimestampV1 {
        earliest_ns,
        latest_ns,
        clock_basis,
        uncertainty_reason,
    };
    ts.validate(ctx)?;
    Ok(ts)
}

fn write_command_json(out: &mut String, cmd: &ReleaseQualificationCommandV1) {
    out.push('{');
    push_str_array(out, "argv", &cmd.argv);
    out.push(',');
    push_kv_str(out, "outputDigest", &cmd.output_digest);
    out.push(',');
    push_kv_str(out, "status", cmd.status.as_str());
    out.push('}');
}

fn write_timestamp_json(out: &mut String, ts: &ReleaseQualificationTimestampV1) {
    out.push('{');
    push_kv_str(out, "clockBasis", &ts.clock_basis);
    out.push(',');
    push_key(out, "earliestNs");
    let _ = write!(out, "{}", ts.earliest_ns);
    out.push(',');
    push_key(out, "latestNs");
    let _ = write!(out, "{}", ts.latest_ns);
    if let Some(reason) = &ts.uncertainty_reason {
        out.push(',');
        push_kv_str(out, "uncertaintyReason", reason);
    }
    out.push('}');
}

fn parse_command_json(
    val: &Value,
    idx: usize,
) -> Result<ReleaseQualificationCommandV1, ReleaseQualificationReceiptError> {
    const ALLOWED: &[&str] = &["argv", "status", "outputDigest"];
    let ctx = format!("commands[{idx}]");
    let obj = val.object().ok_or_else(|| {
        ReleaseQualificationReceiptError::MalformedPayload(format!("{ctx} must be JSON object"))
    })?;
    reject_unknown_keys(obj, ALLOWED, &ctx)?;
    let argv = req_str_array(obj, "argv", MAX_RELEASE_RECEIPT_COMMAND_ARGS)?;
    let status_raw = req_str(obj, "status")?;
    let status = ReleaseCommandStatusV1::parse(status_raw).ok_or_else(|| {
        ReleaseQualificationReceiptError::MalformedPayload(format!(
            "{ctx}.status '{status_raw}' invalid"
        ))
    })?;
    let output_digest = req_str(obj, "outputDigest")?.to_owned();
    let cmd = ReleaseQualificationCommandV1 {
        argv,
        status,
        output_digest,
    };
    cmd.validate(idx)?;
    Ok(cmd)
}

fn parse_timestamp_json(
    val: &Value,
    ctx: &str,
) -> Result<ReleaseQualificationTimestampV1, ReleaseQualificationReceiptError> {
    const ALLOWED: &[&str] = &["earliestNs", "latestNs", "clockBasis", "uncertaintyReason"];
    let obj = val.object().ok_or_else(|| {
        ReleaseQualificationReceiptError::MalformedPayload(format!("{ctx} must be JSON object"))
    })?;
    reject_unknown_keys(obj, ALLOWED, ctx)?;
    let earliest_ns = req_i128(obj, "earliestNs", ctx)?;
    let latest_ns = req_i128(obj, "latestNs", ctx)?;
    let clock_basis = req_str(obj, "clockBasis")?.to_owned();
    let uncertainty_reason = match obj.get("uncertaintyReason") {
        None => None,
        Some(Value::Text(s)) => Some(s.clone()),
        Some(_) => {
            return Err(ReleaseQualificationReceiptError::MalformedPayload(format!(
                "{ctx}.uncertaintyReason must be string when present"
            )));
        }
    };
    let ts = ReleaseQualificationTimestampV1 {
        earliest_ns,
        latest_ns,
        clock_basis,
        uncertainty_reason,
    };
    ts.validate(ctx)?;
    Ok(ts)
}

fn reject_unknown_keys(
    obj: &BTreeMap<String, Value>,
    allowed: &[&str],
    context: &str,
) -> Result<(), ReleaseQualificationReceiptError> {
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(ReleaseQualificationReceiptError::MalformedPayload(format!(
                "unknown property '{k}' in {context} (additionalProperties: false)"
            )));
        }
    }
    Ok(())
}

fn req_str<'a>(
    obj: &'a BTreeMap<String, Value>,
    key: &str,
) -> Result<&'a str, ReleaseQualificationReceiptError> {
    obj.get(key)
        .ok_or_else(|| {
            ReleaseQualificationReceiptError::MalformedPayload(format!("missing {key}"))
        })?
        .text()
        .ok_or_else(|| {
            ReleaseQualificationReceiptError::MalformedPayload(format!("{key} must be string"))
        })
}

fn req_nullable_str(
    obj: &BTreeMap<String, Value>,
    key: &str,
) -> Result<Option<String>, ReleaseQualificationReceiptError> {
    match obj.get(key) {
        None => Err(ReleaseQualificationReceiptError::MalformedPayload(format!(
            "missing required nullable field {key}"
        ))),
        Some(Value::Null) => Ok(None),
        Some(Value::Text(s)) => Ok(Some(s.clone())),
        Some(_) => Err(ReleaseQualificationReceiptError::MalformedPayload(format!(
            "{key} must be string or null"
        ))),
    }
}

fn req_str_array(
    obj: &BTreeMap<String, Value>,
    key: &str,
    max_items: usize,
) -> Result<Vec<String>, ReleaseQualificationReceiptError> {
    let arr = obj
        .get(key)
        .ok_or_else(|| {
            ReleaseQualificationReceiptError::MalformedPayload(format!("missing {key}"))
        })?
        .array()
        .ok_or_else(|| {
            ReleaseQualificationReceiptError::MalformedPayload(format!("{key} must be JSON array"))
        })?;
    if arr.len() > max_items {
        return Err(ReleaseQualificationReceiptError::Contract(
            ContractError::CountBoundExceeded,
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let s = item.text().ok_or_else(|| {
            ReleaseQualificationReceiptError::MalformedPayload(format!(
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
) -> Result<i128, ReleaseQualificationReceiptError> {
    let val = obj.get(key).ok_or_else(|| {
        ReleaseQualificationReceiptError::MalformedPayload(format!("missing {ctx}.{key}"))
    })?;
    match val {
        Value::Number(raw) if !raw.starts_with('+') => raw.parse::<i128>().map_err(|_| {
            ReleaseQualificationReceiptError::MalformedPayload(format!(
                "{ctx}.{key} must be integer"
            ))
        }),
        Value::Number(_) => Err(ReleaseQualificationReceiptError::MalformedPayload(format!(
            "{ctx}.{key} must be canonical JSON integer"
        ))),
        _ => Err(ReleaseQualificationReceiptError::MalformedPayload(format!(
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
