#![forbid(unsafe_code)]
//! First-party pure-Rust, zero-Serde canonical contract, versioned checksummed binary wire
//! envelope (`FSSTRR01`), strict sorted-key JSON codec, non-collapse lifecycle validator, and
//! compatibility verifier for `SCHEMA-TRANSFER-RECEIPT-001` (`fss.transfer_receipt.v1`).
//!
//! Semantic plane: `"authority"` (transfer evidence). An ATP transfer receipt records immutable
//! object-graph transfer progress, verification, publication, and retrievability evidence only;
//! delivery of bytes NEVER grants retention, indexing, activation, or effect authority
//! (`grants_effect_authority() == false`).
//!
//! Compatibility rule (`registries/SCHEMAS.md`, `SCHEMA-TRANSFER-RECEIPT-001`):
//! "path, repair, closure, publication, and retrievability states remain distinct".

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{self, Write as _};

use crate::canonical::{CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder};
use crate::contract::{ContractError, RecoveryClass};
use crate::digest::{ContentDigest, Sha256Hasher};
use crate::json_input::{self, Value};

/// Magic 8-byte header for canonical `TransferReceiptV1` binary wire envelopes.
pub const TRANSFER_RECEIPT_WIRE_MAGIC: [u8; 8] = *b"FSSTRR01";
/// Current format version for `TransferReceiptV1` binary wire envelopes.
pub const TRANSFER_RECEIPT_FORMAT_VERSION: u32 = 1;
/// Hard upper bound on serialized `TransferReceiptV1` binary wire bytes (1 MiB).
pub const MAX_TRANSFER_RECEIPT_WIRE_BYTES: usize = 1024 * 1024;
/// Maximum byte length of `transferId`, `pathId`, `paths[*]`, `obligationId`, `errorId`, and
/// `timestamps` keys (`schemas/transfer_receipt.v1.json`).
pub const MAX_TRANSFER_RECEIPT_128_BYTES: usize = 128;
/// Maximum byte length of `source`, `destination`, and `providerTuple`.
pub const MAX_TRANSFER_RECEIPT_256_BYTES: usize = 256;
/// Maximum byte length of `reconciliationObligation.reason`.
pub const MAX_TRANSFER_RECEIPT_512_BYTES: usize = 512;
/// Maximum path entries in `pathStates` and `paths` (`schemas/transfer_receipt.v1.json`).
pub const MAX_TRANSFER_RECEIPT_PATHS: usize = 64;
/// Maximum key/value entries in `timestamps`.
pub const MAX_TRANSFER_RECEIPT_TIMESTAMPS: usize = 64;

/// Typed error returned by `TransferReceiptV1` validation, wire/JSON codecs, and non-collapse
/// compatibility verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TransferReceiptError {
    /// Binary wire header magic did not match `FSSTRR01`.
    BadMagic([u8; 8]),
    /// Binary wire format version is unsupported.
    UnsupportedVersion(u32),
    /// Binary wire envelope was truncated before header, payload, or trailing checksum.
    Truncated,
    /// Trailing unconsumed bytes followed the declared payload.
    TrailingBytes,
    /// Wire envelope exceeded `MAX_TRANSFER_RECEIPT_WIRE_BYTES`.
    Oversized {
        /// Maximum permitted byte length.
        limit: usize,
        /// Observed byte length.
        actual: usize,
    },
    /// Trailing domain-separated SHA-256 wire checksum verification failed.
    ChecksumMismatch,
    /// JSON `schema` field did not equal `fss.transfer_receipt.v1`.
    SchemaMismatch {
        /// Expected canonical schema identity.
        expected: &'static str,
        /// Observed schema string.
        observed: String,
    },
    /// Non-collapse rule violation: e.g. claiming `root` verified before `closure`/`objects`/
    /// `manifest`, claiming `atp.path.closed` with `liveWork > 0`, or claiming archive
    /// `retrievability_verified`/`complete` without `proofOfRetrievability`.
    NonCollapseViolation(String),
    /// Structural JSON, enum, digest, uniqueness, or field bound violation.
    MalformedPayload(String),
    /// Compatibility rule violation across replay or progression.
    CompatibilityViolation(String),
    /// Underlying canonical/contract codec error.
    Contract(ContractError),
}

impl TransferReceiptError {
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
            Self::ChecksumMismatch => "ERR-NEG-CHECKSUM-MISMATCH-001",
            Self::NonCollapseViolation(_) => "ERR-PUBLICATION-PARTIAL-001",
            Self::MalformedPayload(_) | Self::CompatibilityViolation(_) | Self::Contract(_) => {
                "ERR-ARCHIVE-VERIFY-001"
            }
        }
    }

    /// Typed recovery classification for callers handling transfer receipt failures.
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
            | Self::NonCollapseViolation(_)
            | Self::MalformedPayload(_)
            | Self::Contract(_) => RecoveryClass::OperatorActionRequired,
        }
    }
}

impl fmt::Display for TransferReceiptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMagic(m) => write!(f, "invalid transfer receipt wire magic: {m:?}"),
            Self::UnsupportedVersion(v) => {
                write!(f, "unsupported transfer receipt wire version: {v}")
            }
            Self::Truncated => write!(f, "truncated transfer receipt wire envelope"),
            Self::TrailingBytes => write!(f, "trailing bytes in transfer receipt wire envelope"),
            Self::Oversized { limit, actual } => {
                write!(f, "transfer receipt wire {actual} exceeds {limit}")
            }
            Self::ChecksumMismatch => write!(f, "transfer receipt wire checksum mismatch"),
            Self::SchemaMismatch { expected, observed } => write!(
                f,
                "transfer receipt schema mismatch: expected {expected}, observed {observed}"
            ),
            Self::NonCollapseViolation(msg) => {
                write!(f, "transfer receipt non-collapse violation: {msg}")
            }
            Self::MalformedPayload(msg) => write!(f, "malformed transfer receipt: {msg}"),
            Self::CompatibilityViolation(msg) => {
                write!(f, "transfer receipt compatibility violation: {msg}")
            }
            Self::Contract(err) => write!(f, "contract error: {err}"),
        }
    }
}

impl Error for TransferReceiptError {}

impl From<ContractError> for TransferReceiptError {
    fn from(value: ContractError) -> Self {
        Self::Contract(value)
    }
}

/// Complete 18-variant top-level transfer receipt state enum from `schemas/transfer_receipt.v1.json`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum TransferReceiptStateV1 {
    /// Transfer planned.
    Planned,
    /// Transfer resources reserved.
    Reserved,
    /// Manifest digest verified.
    ManifestVerified,
    /// Fetching object bytes over transport paths.
    Fetching,
    /// Bytes staged locally.
    Staged,
    /// Child objects digest-verified.
    ObjectVerified,
    /// Full object graph closed.
    GraphClosed,
    /// Ready for root exposure / durability satisfied.
    ExposureReady,
    /// Immutable root published/committed.
    RootPublished,
    /// Replicas qualified across distinct failure domains.
    ReplicaQualified,
    /// Independent retrievability proof verified.
    RetrievabilityVerified,
    /// Transfer complete.
    Complete,
    /// Scheduled scrub verified.
    Scrubbed,
    /// Retired from active retention.
    Retired,
    /// Suspect or corrupt objects quarantined.
    Quarantined,
    /// Transfer cancelled cleanly.
    Cancelled,
    /// Transfer failed.
    Failed,
    /// Honest indeterminate state requiring reconciliation.
    Indeterminate,
}

impl TransferReceiptStateV1 {
    /// Exact schema string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Reserved => "reserved",
            Self::ManifestVerified => "manifest_verified",
            Self::Fetching => "fetching",
            Self::Staged => "staged",
            Self::ObjectVerified => "object_verified",
            Self::GraphClosed => "graph_closed",
            Self::ExposureReady => "exposure_ready",
            Self::RootPublished => "root_published",
            Self::ReplicaQualified => "replica_qualified",
            Self::RetrievabilityVerified => "retrievability_verified",
            Self::Complete => "complete",
            Self::Scrubbed => "scrubbed",
            Self::Retired => "retired",
            Self::Quarantined => "quarantined",
            Self::Cancelled => "cancelled",
            Self::Failed => "failed",
            Self::Indeterminate => "indeterminate",
        }
    }

    /// Parses a top-level state from its exact schema spelling.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        match token {
            "planned" => Some(Self::Planned),
            "reserved" => Some(Self::Reserved),
            "manifest_verified" => Some(Self::ManifestVerified),
            "fetching" => Some(Self::Fetching),
            "staged" => Some(Self::Staged),
            "object_verified" => Some(Self::ObjectVerified),
            "graph_closed" => Some(Self::GraphClosed),
            "exposure_ready" => Some(Self::ExposureReady),
            "root_published" => Some(Self::RootPublished),
            "replica_qualified" => Some(Self::ReplicaQualified),
            "retrievability_verified" => Some(Self::RetrievabilityVerified),
            "complete" => Some(Self::Complete),
            "scrubbed" => Some(Self::Scrubbed),
            "retired" => Some(Self::Retired),
            "quarantined" => Some(Self::Quarantined),
            "cancelled" => Some(Self::Cancelled),
            "failed" => Some(Self::Failed),
            "indeterminate" => Some(Self::Indeterminate),
            _ => None,
        }
    }

    /// Returns `true` for terminal states that cannot silently rewrite into another outcome.
    #[must_use]
    pub const fn is_terminal_or_quarantined(self) -> bool {
        matches!(
            self,
            Self::Retired
                | Self::Quarantined
                | Self::Cancelled
                | Self::Failed
                | Self::Indeterminate
        )
    }

    /// Monotonic rank along the forward transfer/publication ladder (`Planned..=Retired`), or
    /// `None` for off-ladder exception states (`Quarantined`, `Cancelled`, `Failed`, `Indeterminate`).
    #[must_use]
    pub const fn forward_stage_rank(self) -> Option<u8> {
        match self {
            Self::Planned => Some(0),
            Self::Reserved => Some(1),
            Self::ManifestVerified => Some(2),
            Self::Fetching => Some(3),
            Self::Staged => Some(4),
            Self::ObjectVerified => Some(5),
            Self::GraphClosed => Some(6),
            Self::ExposureReady => Some(7),
            Self::RootPublished => Some(8),
            Self::ReplicaQualified => Some(9),
            Self::RetrievabilityVerified => Some(10),
            Self::Complete => Some(11),
            Self::Scrubbed => Some(12),
            Self::Retired => Some(13),
            Self::Quarantined | Self::Cancelled | Self::Failed | Self::Indeterminate => None,
        }
    }
}

impl CanonicalEncode for TransferReceiptStateV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(self.as_str());
    }
}

impl CanonicalDecode for TransferReceiptStateV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::parse(decoder.text()?).ok_or(ContractError::InvalidIdentifier)
    }
}

/// Complete 14-variant semantic transfer layer enum (`atp.semantic.*`).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum TransferSemanticStateV1 {
    /// Proposed transfer.
    Proposed,
    /// Reserved transfer budget/quota.
    Reserved,
    /// Object graph offered.
    Offered,
    /// Receiving bytes.
    Receiving,
    /// All child objects verified.
    ChildrenVerified,
    /// Graph closure verified.
    GraphClosed,
    /// Durability across required failure domains satisfied.
    DurabilitySatisfied,
    /// Root committed.
    RootCommitted,
    /// Receipt sealed.
    ReceiptSealed,
    /// Rejected prior to commit.
    Rejected,
    /// Aborted / cancelled.
    Aborted,
    /// Quarantined on integrity violation.
    Quarantined,
    /// Indeterminate requiring reconciliation.
    Indeterminate,
    /// Superseded by a newer receipt.
    Superseded,
}

impl TransferSemanticStateV1 {
    /// Exact schema string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proposed => "atp.semantic.proposed",
            Self::Reserved => "atp.semantic.reserved",
            Self::Offered => "atp.semantic.offered",
            Self::Receiving => "atp.semantic.receiving",
            Self::ChildrenVerified => "atp.semantic.children_verified",
            Self::GraphClosed => "atp.semantic.graph_closed",
            Self::DurabilitySatisfied => "atp.semantic.durability_satisfied",
            Self::RootCommitted => "atp.semantic.root_committed",
            Self::ReceiptSealed => "atp.semantic.receipt_sealed",
            Self::Rejected => "atp.semantic.rejected",
            Self::Aborted => "atp.semantic.aborted",
            Self::Quarantined => "atp.semantic.quarantined",
            Self::Indeterminate => "atp.semantic.indeterminate",
            Self::Superseded => "atp.semantic.superseded",
        }
    }

    /// Parses a semantic state from its exact schema spelling.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        match token {
            "atp.semantic.proposed" => Some(Self::Proposed),
            "atp.semantic.reserved" => Some(Self::Reserved),
            "atp.semantic.offered" => Some(Self::Offered),
            "atp.semantic.receiving" => Some(Self::Receiving),
            "atp.semantic.children_verified" => Some(Self::ChildrenVerified),
            "atp.semantic.graph_closed" => Some(Self::GraphClosed),
            "atp.semantic.durability_satisfied" => Some(Self::DurabilitySatisfied),
            "atp.semantic.root_committed" => Some(Self::RootCommitted),
            "atp.semantic.receipt_sealed" => Some(Self::ReceiptSealed),
            "atp.semantic.rejected" => Some(Self::Rejected),
            "atp.semantic.aborted" => Some(Self::Aborted),
            "atp.semantic.quarantined" => Some(Self::Quarantined),
            "atp.semantic.indeterminate" => Some(Self::Indeterminate),
            "atp.semantic.superseded" => Some(Self::Superseded),
            _ => None,
        }
    }
}

impl CanonicalEncode for TransferSemanticStateV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(self.as_str());
    }
}

impl CanonicalDecode for TransferSemanticStateV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::parse(decoder.text()?).ok_or(ContractError::InvalidIdentifier)
    }
}

/// Complete 18-variant archive publication layer enum (`atp.archive.*`).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum TransferArchiveStateV1 {
    /// Archive transfer planned.
    Planned,
    /// Archive transfer reserved.
    Reserved,
    /// Archive manifest verified.
    ManifestVerified,
    /// Fetching archive chunks.
    Fetching,
    /// Staged at archive target.
    Staged,
    /// Archive objects verified.
    ObjectVerified,
    /// Archive graph closed.
    GraphClosed,
    /// Exposure ready.
    ExposureReady,
    /// Root published to archive.
    RootPublished,
    /// Replicas qualified.
    ReplicaQualified,
    /// Independent retrievability proof verified.
    RetrievabilityVerified,
    /// Archive publication complete.
    Complete,
    /// Scrub verified.
    Scrubbed,
    /// Retired from archive.
    Retired,
    /// Quarantined.
    Quarantined,
    /// Cancelled.
    Cancelled,
    /// Failed.
    Failed,
    /// Indeterminate.
    Indeterminate,
}

impl TransferArchiveStateV1 {
    /// Exact schema string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "atp.archive.planned",
            Self::Reserved => "atp.archive.reserved",
            Self::ManifestVerified => "atp.archive.manifest_verified",
            Self::Fetching => "atp.archive.fetching",
            Self::Staged => "atp.archive.staged",
            Self::ObjectVerified => "atp.archive.object_verified",
            Self::GraphClosed => "atp.archive.graph_closed",
            Self::ExposureReady => "atp.archive.exposure_ready",
            Self::RootPublished => "atp.archive.root_published",
            Self::ReplicaQualified => "atp.archive.replica_qualified",
            Self::RetrievabilityVerified => "atp.archive.retrievability_verified",
            Self::Complete => "atp.archive.complete",
            Self::Scrubbed => "atp.archive.scrubbed",
            Self::Retired => "atp.archive.retired",
            Self::Quarantined => "atp.archive.quarantined",
            Self::Cancelled => "atp.archive.cancelled",
            Self::Failed => "atp.archive.failed",
            Self::Indeterminate => "atp.archive.indeterminate",
        }
    }

    /// Parses an archive state from its exact schema spelling.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        match token {
            "atp.archive.planned" => Some(Self::Planned),
            "atp.archive.reserved" => Some(Self::Reserved),
            "atp.archive.manifest_verified" => Some(Self::ManifestVerified),
            "atp.archive.fetching" => Some(Self::Fetching),
            "atp.archive.staged" => Some(Self::Staged),
            "atp.archive.object_verified" => Some(Self::ObjectVerified),
            "atp.archive.graph_closed" => Some(Self::GraphClosed),
            "atp.archive.exposure_ready" => Some(Self::ExposureReady),
            "atp.archive.root_published" => Some(Self::RootPublished),
            "atp.archive.replica_qualified" => Some(Self::ReplicaQualified),
            "atp.archive.retrievability_verified" => Some(Self::RetrievabilityVerified),
            "atp.archive.complete" => Some(Self::Complete),
            "atp.archive.scrubbed" => Some(Self::Scrubbed),
            "atp.archive.retired" => Some(Self::Retired),
            "atp.archive.quarantined" => Some(Self::Quarantined),
            "atp.archive.cancelled" => Some(Self::Cancelled),
            "atp.archive.failed" => Some(Self::Failed),
            "atp.archive.indeterminate" => Some(Self::Indeterminate),
            _ => None,
        }
    }
}

impl CanonicalEncode for TransferArchiveStateV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(self.as_str());
    }
}

impl CanonicalDecode for TransferArchiveStateV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::parse(decoder.text()?).ok_or(ContractError::InvalidIdentifier)
    }
}

/// Complete 7-variant transport path lifecycle enum (`atp.path.*`).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum TransferPathStateV1 {
    /// Discovered path.
    Discover,
    /// Candidate path.
    Candidate,
    /// Probing path.
    Probing,
    /// Active path carrying traffic.
    Active,
    /// Suspect degraded path.
    Suspect,
    /// Draining live work prior to close.
    Draining,
    /// Closed path (MUST have `live_work == 0`).
    Closed,
}

impl TransferPathStateV1 {
    /// Exact schema string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Discover => "atp.path.discover",
            Self::Candidate => "atp.path.candidate",
            Self::Probing => "atp.path.probing",
            Self::Active => "atp.path.active",
            Self::Suspect => "atp.path.suspect",
            Self::Draining => "atp.path.draining",
            Self::Closed => "atp.path.closed",
        }
    }

    /// Parses a path state from its exact schema spelling.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        match token {
            "atp.path.discover" => Some(Self::Discover),
            "atp.path.candidate" => Some(Self::Candidate),
            "atp.path.probing" => Some(Self::Probing),
            "atp.path.active" => Some(Self::Active),
            "atp.path.suspect" => Some(Self::Suspect),
            "atp.path.draining" => Some(Self::Draining),
            "atp.path.closed" => Some(Self::Closed),
            _ => None,
        }
    }
}

impl CanonicalEncode for TransferPathStateV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(self.as_str());
    }
}

impl CanonicalDecode for TransferPathStateV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::parse(decoder.text()?).ok_or(ContractError::InvalidIdentifier)
    }
}

/// One transport path status entry (`schemas/transfer_receipt.v1.json#/properties/pathStates/items`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransferPathStateEntryV1 {
    /// Stable path identifier (`1..=128`).
    pub path_id: String,
    /// Current path lifecycle state (`atp.path.*`).
    pub state: TransferPathStateV1,
    /// Remaining live work on this path (MUST be `0` when `state == Closed`).
    pub live_work: u64,
}

impl TransferPathStateEntryV1 {
    /// Validates path ID bounds and enforces `Closed => live_work == 0`.
    pub fn validate(&self, idx: usize) -> Result<(), TransferReceiptError> {
        check_nonempty_str(
            &self.path_id,
            MAX_TRANSFER_RECEIPT_128_BYTES,
            &format!("pathStates[{idx}].pathId"),
        )?;
        if self.state == TransferPathStateV1::Closed && self.live_work > 0 {
            return Err(TransferReceiptError::NonCollapseViolation(format!(
                "path '{}' claims atp.path.closed while liveWork={}",
                self.path_id, self.live_work
            )));
        }
        Ok(())
    }
}

impl CanonicalEncode for TransferPathStateEntryV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.path_id);
        self.state.encode_canonical(encoder);
        encoder.u64(self.live_work);
    }
}

impl CanonicalDecode for TransferPathStateEntryV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let pid_str = decoder.text()?;
        if pid_str.trim().is_empty() || pid_str.len() > MAX_TRANSFER_RECEIPT_128_BYTES {
            return Err(ContractError::InvalidIdentifier);
        }
        let path_id = pid_str.to_owned();
        let state = TransferPathStateV1::decode_canonical(decoder)?;
        let live_work = decoder.u64()?;
        let entry = Self {
            path_id,
            state,
            live_work,
        };
        entry
            .validate(0)
            .map_err(|_| ContractError::InvalidIdentifier)?;
        Ok(entry)
    }
}

/// Non-collapsed transfer byte and object counters
/// (`schemas/transfer_receipt.v1.json#/properties/counters`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TransferCountersV1 {
    /// Bytes offered by the sender.
    pub offered_bytes: u64,
    /// Fresh bytes received over transport paths.
    pub received_bytes: u64,
    /// Bytes proven by canonical digest verification.
    pub verified_bytes: u64,
    /// Bytes bound into a committed transfer root.
    pub committed_bytes: u64,
    /// Bytes satisfied via content-addressed deduplication/reuse.
    pub reused_bytes: u64,
    /// Objects offered by the sender.
    pub offered_objects: u64,
    /// Objects proven by canonical digest verification.
    pub verified_objects: u64,
    /// Objects bound into a committed transfer root.
    pub committed_objects: u64,
}

impl TransferCountersV1 {
    /// Enforces non-collapse ordering: committed counts cannot exceed verified counts.
    pub fn validate(&self) -> Result<(), TransferReceiptError> {
        if self.committed_bytes > self.verified_bytes {
            return Err(TransferReceiptError::NonCollapseViolation(format!(
                "counters.committedBytes ({}) > verifiedBytes ({})",
                self.committed_bytes, self.verified_bytes
            )));
        }
        if self.committed_objects > self.verified_objects {
            return Err(TransferReceiptError::NonCollapseViolation(format!(
                "counters.committedObjects ({}) > verifiedObjects ({})",
                self.committed_objects, self.verified_objects
            )));
        }
        Ok(())
    }
}

impl CanonicalEncode for TransferCountersV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u64(self.offered_bytes);
        encoder.u64(self.received_bytes);
        encoder.u64(self.verified_bytes);
        encoder.u64(self.committed_bytes);
        encoder.u64(self.reused_bytes);
        encoder.u64(self.offered_objects);
        encoder.u64(self.verified_objects);
        encoder.u64(self.committed_objects);
    }
}

impl CanonicalDecode for TransferCountersV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let c = Self {
            offered_bytes: decoder.u64()?,
            received_bytes: decoder.u64()?,
            verified_bytes: decoder.u64()?,
            committed_bytes: decoder.u64()?,
            reused_bytes: decoder.u64()?,
            offered_objects: decoder.u64()?,
            verified_objects: decoder.u64()?,
            committed_objects: decoder.u64()?,
        };
        c.validate().map_err(|_| ContractError::InvalidIdentifier)?;
        Ok(c)
    }
}

/// Durable reconciliation obligation attached to an indeterminate transfer
/// (`schemas/transfer_receipt.v1.json#/properties/reconciliationObligation`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransferReconciliationObligationV1 {
    /// Stable obligation identifier (`1..=128`).
    pub obligation_id: String,
    /// Active publication fence bound to this obligation.
    pub fence: u64,
    /// Machine-readable reason (`1..=512`).
    pub reason: String,
}

impl TransferReconciliationObligationV1 {
    /// Validates obligation identifier and reason bounds.
    pub fn validate(&self) -> Result<(), TransferReceiptError> {
        check_nonempty_str(
            &self.obligation_id,
            MAX_TRANSFER_RECEIPT_128_BYTES,
            "reconciliationObligation.obligationId",
        )?;
        check_nonempty_str(
            &self.reason,
            MAX_TRANSFER_RECEIPT_512_BYTES,
            "reconciliationObligation.reason",
        )?;
        Ok(())
    }
}

impl CanonicalEncode for TransferReconciliationObligationV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.obligation_id);
        encoder.u64(self.fence);
        encoder.text(&self.reason);
    }
}

impl CanonicalDecode for TransferReconciliationObligationV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let ob_str = decoder.text()?;
        if ob_str.trim().is_empty() || ob_str.len() > MAX_TRANSFER_RECEIPT_128_BYTES {
            return Err(ContractError::InvalidIdentifier);
        }
        let obligation_id = ob_str.to_owned();
        let fence = decoder.u64()?;
        let reason_str = decoder.text()?;
        if reason_str.trim().is_empty() || reason_str.len() > MAX_TRANSFER_RECEIPT_512_BYTES {
            return Err(ContractError::InvalidIdentifier);
        }
        let ob = Self {
            obligation_id,
            fence,
            reason: reason_str.to_owned(),
        };
        ob.validate()
            .map_err(|_| ContractError::InvalidIdentifier)?;
        Ok(ob)
    }
}

/// Fountain/RaptorQ repair summary (`schemas/transfer_receipt.v1.json#/properties/repair`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TransferRepairV1 {
    /// Repair symbols consumed during reconstruction.
    pub symbols_used: Option<u64>,
    /// Independent post-repair verified content digest.
    pub post_repair_digest: Option<ContentDigest>,
}

impl CanonicalEncode for TransferRepairV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        match self.symbols_used {
            Some(n) => {
                encoder.bool(true);
                encoder.u64(n);
            }
            None => encoder.bool(false),
        }
        match self.post_repair_digest {
            Some(d) => {
                encoder.bool(true);
                d.encode_canonical(encoder);
            }
            None => encoder.bool(false),
        }
    }
}

impl CanonicalDecode for TransferRepairV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let symbols_used = if decoder.bool()? {
            Some(decoder.u64()?)
        } else {
            None
        };
        let post_repair_digest = if decoder.bool()? {
            Some(ContentDigest::decode_canonical(decoder)?)
        } else {
            None
        };
        Ok(Self {
            symbols_used,
            post_repair_digest,
        })
    }
}

/// Non-collapsed verification bitset (`schemas/transfer_receipt.v1.json#/properties/verification`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TransferVerificationV1 {
    /// Manifest verified.
    pub manifest: bool,
    /// All child objects digest-verified.
    pub objects: bool,
    /// Full object graph closure verified.
    pub closure: bool,
    /// Immutable root committed/published last.
    pub root: bool,
    /// Independent retrievability proof status (`None` for semantic-only transfers).
    pub retrievability: Option<bool>,
}

impl TransferVerificationV1 {
    /// Enforces root-last verification hierarchy: `manifest <- objects <- closure <- root <- retrievability`.
    pub fn validate(&self) -> Result<(), TransferReceiptError> {
        if self.objects && !self.manifest {
            return Err(TransferReceiptError::NonCollapseViolation(
                "verification.objects cannot be true when verification.manifest is false"
                    .to_owned(),
            ));
        }
        if self.closure && !self.objects {
            return Err(TransferReceiptError::NonCollapseViolation(
                "verification.closure cannot be true when verification.objects is false".to_owned(),
            ));
        }
        if self.root && !self.closure {
            return Err(TransferReceiptError::NonCollapseViolation(
                "verification.root cannot be true when verification.closure is false (root-last invariant)".to_owned(),
            ));
        }
        if self.retrievability == Some(true) && !self.root {
            return Err(TransferReceiptError::NonCollapseViolation(
                "verification.retrievability cannot be true when verification.root is false"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

impl CanonicalEncode for TransferVerificationV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.bool(self.manifest);
        encoder.bool(self.objects);
        encoder.bool(self.closure);
        encoder.bool(self.root);
        match self.retrievability {
            Some(b) => {
                encoder.bool(true);
                encoder.bool(b);
            }
            None => encoder.bool(false),
        }
    }
}

impl CanonicalDecode for TransferVerificationV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let manifest = decoder.bool()?;
        let objects = decoder.bool()?;
        let closure = decoder.bool()?;
        let root = decoder.bool()?;
        let retrievability = if decoder.bool()? {
            Some(decoder.bool()?)
        } else {
            None
        };
        let v = Self {
            manifest,
            objects,
            closure,
            root,
            retrievability,
        };
        v.validate().map_err(|_| ContractError::InvalidIdentifier)?;
        Ok(v)
    }
}

/// Canonical machine contract owning `SCHEMA-TRANSFER-RECEIPT-001` (`fss.transfer_receipt.v1`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransferReceiptV1 {
    /// Deterministic transfer identifier (`1..=128`).
    pub transfer_id: String,
    /// Immutable manifest root content digest.
    pub root_digest: ContentDigest,
    /// Top-level transfer state.
    pub state: TransferReceiptStateV1,
    /// Optional semantic transfer lifecycle state (`atp.semantic.*`).
    pub semantic_state: Option<TransferSemanticStateV1>,
    /// Optional archive publication lifecycle state (`atp.archive.*`).
    pub archive_state: Option<TransferArchiveStateV1>,
    /// Optional per-path lifecycle states and remaining live work (`0..=64`).
    pub path_states: Option<Vec<TransferPathStateEntryV1>>,
    /// Optional active publication fence.
    pub publication_fence: Option<u64>,
    /// Optional exact `ContractBasis` digest.
    pub contract_basis_digest: Option<ContentDigest>,
    /// Optional non-collapsed transfer counters.
    pub counters: Option<TransferCountersV1>,
    /// Optional published remote provider identity tuple (`1..=256`).
    pub provider_tuple: Option<String>,
    /// Optional verified proof-of-retrievability witness digest.
    pub proof_of_retrievability: Option<ContentDigest>,
    /// Optional durable reconciliation obligation (required when indeterminate if issued).
    pub reconciliation_obligation: Option<TransferReconciliationObligationV1>,
    /// Source node identity (`1..=256`).
    pub source: String,
    /// Destination node or archive identity (`1..=256`).
    pub destination: String,
    /// Verified byte count.
    pub bytes: u64,
    /// Verified object count.
    pub objects: u64,
    /// Optional list of unique transport path IDs (`0..=64`).
    pub paths: Option<Vec<String>>,
    /// Optional repair symbol and post-repair verification summary.
    pub repair: Option<TransferRepairV1>,
    /// Non-collapsed verification checklist (`manifest`, `objects`, `closure`, `root`, `retrievability`).
    pub verification: TransferVerificationV1,
    /// Ordered event timestamp ledger (`0..=64` named nanosecond timestamps).
    pub timestamps: BTreeMap<String, i128>,
    /// Optional append-only transfer journal head digest.
    pub journal_digest: Option<ContentDigest>,
    /// Optional registered error identity (`1..=128`).
    pub error_id: Option<String>,
}

impl TransferReceiptV1 {
    /// Registered schema identity (`registries/SCHEMAS.md`, `SCHEMA-TRANSFER-RECEIPT-001`).
    pub const SCHEMA: &'static str = "fss.transfer_receipt.v1";
    /// Registered canonical digest domain (`registries/DIGEST_DOMAINS.md`,
    /// `SCHEMA-DOMAIN-TRANSFER-RECEIPT-001`).
    pub const DIGEST_DOMAIN: &'static str = "fss.transfer_receipt.record.v1";

    /// Delivery of bytes and issuance of a transfer receipt NEVER grants retention, indexing,
    /// activation, or effect authority.
    #[must_use]
    pub const fn grants_effect_authority(&self) -> bool {
        false
    }

    /// Computes the deterministic canonical SHA-256 digest under
    /// `SCHEMA-DOMAIN-TRANSFER-RECEIPT-001` (`fss.transfer_receipt.record.v1`).
    pub fn receipt_digest(&self) -> Result<ContentDigest, TransferReceiptError> {
        self.validate()?;
        Ok(self.canonical_digest(Self::DIGEST_DOMAIN))
    }

    /// Validates every schema bound, uniqueness constraint, and non-collapse lifecycle invariant.
    pub fn validate(&self) -> Result<(), TransferReceiptError> {
        check_nonempty_str(
            &self.transfer_id,
            MAX_TRANSFER_RECEIPT_128_BYTES,
            "transferId",
        )?;
        check_nonempty_str(&self.source, MAX_TRANSFER_RECEIPT_256_BYTES, "source")?;
        check_nonempty_str(
            &self.destination,
            MAX_TRANSFER_RECEIPT_256_BYTES,
            "destination",
        )?;

        if let Some(ps) = &self.path_states {
            if ps.len() > MAX_TRANSFER_RECEIPT_PATHS {
                return Err(TransferReceiptError::Contract(
                    ContractError::CountBoundExceeded,
                ));
            }
            let mut seen = BTreeSet::new();
            for (idx, entry) in ps.iter().enumerate() {
                entry.validate(idx)?;
                if !seen.insert(entry.path_id.as_str()) {
                    return Err(TransferReceiptError::MalformedPayload(format!(
                        "duplicate pathId '{}' in pathStates",
                        entry.path_id
                    )));
                }
            }
        }

        if let Some(c) = &self.counters {
            c.validate()?;
        }

        if let Some(pt) = &self.provider_tuple {
            check_nonempty_str(pt, MAX_TRANSFER_RECEIPT_256_BYTES, "providerTuple")?;
        }

        if let Some(ob) = &self.reconciliation_obligation {
            ob.validate()?;
            if let Some(fence) = self.publication_fence
                && ob.fence != fence
            {
                return Err(TransferReceiptError::NonCollapseViolation(format!(
                    "reconciliationObligation.fence ({}) != publicationFence ({fence})",
                    ob.fence
                )));
            }
        }

        if let Some(paths) = &self.paths {
            if paths.len() > MAX_TRANSFER_RECEIPT_PATHS {
                return Err(TransferReceiptError::Contract(
                    ContractError::CountBoundExceeded,
                ));
            }
            let mut seen = BTreeSet::new();
            for (idx, p) in paths.iter().enumerate() {
                check_nonempty_str(p, MAX_TRANSFER_RECEIPT_128_BYTES, &format!("paths[{idx}]"))?;
                if !seen.insert(p.as_str()) {
                    return Err(TransferReceiptError::MalformedPayload(format!(
                        "duplicate path '{p}' in paths"
                    )));
                }
            }
        }

        self.verification.validate()?;

        if self.timestamps.len() > MAX_TRANSFER_RECEIPT_TIMESTAMPS {
            return Err(TransferReceiptError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        for k in self.timestamps.keys() {
            check_nonempty_str(
                k,
                MAX_TRANSFER_RECEIPT_128_BYTES,
                &format!("timestamps['{k}']"),
            )?;
        }

        if let Some(eid) = &self.error_id {
            check_nonempty_str(eid, MAX_TRANSFER_RECEIPT_128_BYTES, "errorId")?;
        }

        // Strict non-collapse checks between top-level / semantic / archive states and proof bits:
        let is_quarantined = self.state == TransferReceiptStateV1::Quarantined
            || self.semantic_state == Some(TransferSemanticStateV1::Quarantined)
            || self.archive_state == Some(TransferArchiveStateV1::Quarantined);

        if is_quarantined {
            if self.state != TransferReceiptStateV1::Quarantined {
                return Err(TransferReceiptError::NonCollapseViolation(format!(
                    "receipt with quarantined semantic/archive layer must report state 'quarantined', not '{}'",
                    self.state.as_str()
                )));
            }
            if self.verification.objects
                || self.verification.closure
                || self.verification.root
                || self.verification.retrievability == Some(true)
            {
                return Err(TransferReceiptError::NonCollapseViolation(
                    "quarantined transfer receipt cannot claim verified objects, closure, root, or retrievability".to_owned(),
                ));
            }
        } else {
            let claims_manifest_verified = self.state == TransferReceiptStateV1::ManifestVerified
                || self.archive_state == Some(TransferArchiveStateV1::ManifestVerified);
            if claims_manifest_verified && !self.verification.manifest {
                return Err(TransferReceiptError::NonCollapseViolation(format!(
                    "state '{}' claims manifest verification while verification.manifest is false",
                    self.state.as_str()
                )));
            }

            let claims_objects_verified = self.state == TransferReceiptStateV1::ObjectVerified
                || self.semantic_state == Some(TransferSemanticStateV1::ChildrenVerified)
                || self.archive_state == Some(TransferArchiveStateV1::ObjectVerified);
            if claims_objects_verified && !self.verification.objects {
                return Err(TransferReceiptError::NonCollapseViolation(format!(
                    "state '{}' claims object verification while verification.objects is false",
                    self.state.as_str()
                )));
            }

            let claims_graph_closed = matches!(
                self.state,
                TransferReceiptStateV1::GraphClosed | TransferReceiptStateV1::ExposureReady
            ) || matches!(
                self.semantic_state,
                Some(
                    TransferSemanticStateV1::GraphClosed
                        | TransferSemanticStateV1::DurabilitySatisfied
                )
            ) || matches!(
                self.archive_state,
                Some(TransferArchiveStateV1::GraphClosed | TransferArchiveStateV1::ExposureReady)
            );
            if claims_graph_closed && !self.verification.closure {
                return Err(TransferReceiptError::NonCollapseViolation(format!(
                    "state '{}' claims graph closure while verification.closure is false",
                    self.state.as_str()
                )));
            }

            let claims_root_published = matches!(
                self.state,
                TransferReceiptStateV1::RootPublished
                    | TransferReceiptStateV1::ReplicaQualified
                    | TransferReceiptStateV1::RetrievabilityVerified
                    | TransferReceiptStateV1::Complete
                    | TransferReceiptStateV1::Scrubbed
                    | TransferReceiptStateV1::Retired
            ) || matches!(
                self.semantic_state,
                Some(
                    TransferSemanticStateV1::RootCommitted
                        | TransferSemanticStateV1::ReceiptSealed
                        | TransferSemanticStateV1::Superseded
                )
            ) || matches!(
                self.archive_state,
                Some(
                    TransferArchiveStateV1::RootPublished
                        | TransferArchiveStateV1::ReplicaQualified
                        | TransferArchiveStateV1::RetrievabilityVerified
                        | TransferArchiveStateV1::Complete
                        | TransferArchiveStateV1::Scrubbed
                        | TransferArchiveStateV1::Retired
                )
            );
            if claims_root_published && !self.verification.root {
                return Err(TransferReceiptError::NonCollapseViolation(format!(
                    "state '{}' claims root publication/completion while verification.root is false",
                    self.state.as_str()
                )));
            }

            let claims_archive_retrievable =
                matches!(self.state, TransferReceiptStateV1::RetrievabilityVerified)
                    || matches!(
                        self.archive_state,
                        Some(
                            TransferArchiveStateV1::RetrievabilityVerified
                                | TransferArchiveStateV1::Complete
                                | TransferArchiveStateV1::Scrubbed
                        )
                    );
            if claims_archive_retrievable
                && (self.verification.retrievability != Some(true)
                    || self.proof_of_retrievability.is_none())
            {
                return Err(TransferReceiptError::NonCollapseViolation(
                    "archive retrievability_verified/complete requires verification.retrievability=true and proofOfRetrievability digest".to_owned(),
                ));
            }
        }

        if self.verification.retrievability == Some(true) && self.proof_of_retrievability.is_none()
        {
            return Err(TransferReceiptError::NonCollapseViolation(
                "verification.retrievability=true requires non-null proofOfRetrievability digest"
                    .to_owned(),
            ));
        }

        Ok(())
    }

    /// Enforces `SCHEMA-TRANSFER-RECEIPT-001`'s immutable replay rule:
    /// "path, repair, closure, publication, and retrievability states remain distinct".
    ///
    /// Two receipts for the same sealed observation MUST match across every distinct layer
    /// without collapsing or dropping path, repair, verification, publication, retrievability, or
    /// reconciliation-obligation fields.
    pub fn verify_preserved_distinctions(&self, prior: &Self) -> Result<(), TransferReceiptError> {
        self.validate()?;
        prior.validate()?;
        if self != prior {
            return Err(TransferReceiptError::CompatibilityViolation(
                "transfer receipt drifted across replay (path, repair, closure, publication, or retrievability state altered)".to_owned(),
            ));
        }
        Ok(())
    }

    /// Validates that `self` is a lawful forward progression from an earlier receipt `prior` for
    /// the same `(transfer_id, root_digest)` without downgrading fences, mutating pinned identity,
    /// silently rewriting terminal/indeterminate outcomes, or dropping reconciliation obligations.
    pub fn verify_monotonic_progression(&self, prior: &Self) -> Result<(), TransferReceiptError> {
        self.validate()?;
        prior.validate()?;
        if self.transfer_id != prior.transfer_id
            || self.root_digest != prior.root_digest
            || self.source != prior.source
            || self.destination != prior.destination
            || self.contract_basis_digest != prior.contract_basis_digest
        {
            return Err(TransferReceiptError::CompatibilityViolation(
                "transfer identity, rootDigest, endpoints, or contractBasisDigest drifted"
                    .to_owned(),
            ));
        }
        if let Some(pf) = prior.publication_fence {
            match self.publication_fence {
                Some(sf) if sf < pf => {
                    return Err(TransferReceiptError::CompatibilityViolation(format!(
                        "publicationFence regressed from {pf} to {sf}"
                    )));
                }
                None => {
                    return Err(TransferReceiptError::CompatibilityViolation(format!(
                        "publicationFence {pf} cannot be dropped across progression"
                    )));
                }
                Some(_) => {}
            }
        }
        if prior.state.is_terminal_or_quarantined() && self.state != prior.state {
            return Err(TransferReceiptError::CompatibilityViolation(format!(
                "terminal/quarantined state '{}' cannot silently transition to '{}'",
                prior.state.as_str(),
                self.state.as_str()
            )));
        }
        if let Some(prior_rank) = prior.state.forward_stage_rank() {
            if let Some(self_rank) = self.state.forward_stage_rank()
                && self_rank < prior_rank
            {
                return Err(TransferReceiptError::CompatibilityViolation(format!(
                    "transfer state regressed backward from '{}' to '{}'",
                    prior.state.as_str(),
                    self.state.as_str()
                )));
            }
            if prior_rank >= 8 && self.state == TransferReceiptStateV1::Cancelled {
                return Err(TransferReceiptError::CompatibilityViolation(format!(
                    "published/committed state '{}' cannot transition to 'cancelled'",
                    prior.state.as_str()
                )));
            }
        }
        if prior.state == TransferReceiptStateV1::Indeterminate
            && prior.reconciliation_obligation.is_some()
            && self.reconciliation_obligation != prior.reconciliation_obligation
        {
            return Err(TransferReceiptError::CompatibilityViolation(
                "indeterminate reconciliationObligation cannot be silently dropped or altered"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    /// Encodes this receipt into its versioned checksummed `FSSTRR01` binary wire envelope.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, TransferReceiptError> {
        self.validate()?;
        let payload = self.canonical_bytes();
        let total_len = 8 + 4 + 4 + payload.len() + 32;
        if total_len > MAX_TRANSFER_RECEIPT_WIRE_BYTES {
            return Err(TransferReceiptError::Oversized {
                limit: MAX_TRANSFER_RECEIPT_WIRE_BYTES,
                actual: total_len,
            });
        }
        let payload_len_u32 =
            u32::try_from(payload.len()).map_err(|_| TransferReceiptError::Oversized {
                limit: MAX_TRANSFER_RECEIPT_WIRE_BYTES,
                actual: total_len,
            })?;
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&TRANSFER_RECEIPT_WIRE_MAGIC);
        out.extend_from_slice(&TRANSFER_RECEIPT_FORMAT_VERSION.to_be_bytes());
        out.extend_from_slice(&payload_len_u32.to_be_bytes());
        out.extend_from_slice(&payload);
        let checksum = wire_checksum(&out)?;
        out.extend_from_slice(&checksum);
        Ok(out)
    }

    /// Strictly decodes and verifies an `FSSTRR01` binary wire envelope.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, TransferReceiptError> {
        if bytes.len() > MAX_TRANSFER_RECEIPT_WIRE_BYTES {
            return Err(TransferReceiptError::Oversized {
                limit: MAX_TRANSFER_RECEIPT_WIRE_BYTES,
                actual: bytes.len(),
            });
        }
        if bytes.len() < 48 {
            return Err(TransferReceiptError::Truncated);
        }
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&bytes[0..8]);
        if magic != TRANSFER_RECEIPT_WIRE_MAGIC {
            return Err(TransferReceiptError::BadMagic(magic));
        }
        let version = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if version != TRANSFER_RECEIPT_FORMAT_VERSION {
            return Err(TransferReceiptError::UnsupportedVersion(version));
        }
        let declared_len =
            u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
        let expected_total = 16usize
            .checked_add(declared_len)
            .and_then(|n| n.checked_add(32))
            .ok_or(TransferReceiptError::Truncated)?;
        if bytes.len() < expected_total {
            return Err(TransferReceiptError::Truncated);
        }
        if bytes.len() > expected_total {
            return Err(TransferReceiptError::TrailingBytes);
        }
        let body_end = 16 + declared_len;
        let expected_checksum = wire_checksum(&bytes[..body_end])?;
        if bytes[body_end..] != expected_checksum {
            return Err(TransferReceiptError::ChecksumMismatch);
        }
        let mut decoder = CanonicalDecoder::new(&bytes[16..body_end]);
        let receipt = Self::decode_wire_payload(&mut decoder)?;
        if !decoder.is_empty() {
            return Err(TransferReceiptError::TrailingBytes);
        }
        receipt.validate()?;
        Ok(receipt)
    }

    fn decode_wire_payload(
        decoder: &mut CanonicalDecoder<'_>,
    ) -> Result<Self, TransferReceiptError> {
        let schema = decoder.text()?;
        if schema != Self::SCHEMA {
            return Err(TransferReceiptError::SchemaMismatch {
                expected: Self::SCHEMA,
                observed: schema.to_owned(),
            });
        }
        let transfer_id = decode_bounded_str(decoder, MAX_TRANSFER_RECEIPT_128_BYTES)?;
        let root_digest = ContentDigest::decode_canonical(decoder)?;
        let state = TransferReceiptStateV1::decode_canonical(decoder)?;
        let semantic_state = if decoder.bool()? {
            Some(TransferSemanticStateV1::decode_canonical(decoder)?)
        } else {
            None
        };
        let archive_state = if decoder.bool()? {
            Some(TransferArchiveStateV1::decode_canonical(decoder)?)
        } else {
            None
        };
        let path_states = if decoder.bool()? {
            let count =
                usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
            if count > MAX_TRANSFER_RECEIPT_PATHS || count.saturating_mul(16) > decoder.remaining()
            {
                return Err(TransferReceiptError::Contract(
                    ContractError::CountBoundExceeded,
                ));
            }
            let mut out = Vec::with_capacity(count);
            for (idx, _) in (0..count).enumerate() {
                let path_id = decode_bounded_str(decoder, MAX_TRANSFER_RECEIPT_128_BYTES)?;
                let pstate = TransferPathStateV1::decode_canonical(decoder)?;
                let live_work = decoder.u64()?;
                let entry = TransferPathStateEntryV1 {
                    path_id,
                    state: pstate,
                    live_work,
                };
                entry.validate(idx)?;
                out.push(entry);
            }
            Some(out)
        } else {
            None
        };
        let publication_fence = if decoder.bool()? {
            Some(decoder.u64()?)
        } else {
            None
        };
        let contract_basis_digest = decode_opt_digest(decoder)?;
        let counters = if decoder.bool()? {
            let c = TransferCountersV1 {
                offered_bytes: decoder.u64()?,
                received_bytes: decoder.u64()?,
                verified_bytes: decoder.u64()?,
                committed_bytes: decoder.u64()?,
                reused_bytes: decoder.u64()?,
                offered_objects: decoder.u64()?,
                verified_objects: decoder.u64()?,
                committed_objects: decoder.u64()?,
            };
            c.validate()?;
            Some(c)
        } else {
            None
        };
        let provider_tuple = decode_opt_bounded_str(decoder, MAX_TRANSFER_RECEIPT_256_BYTES)?;
        let proof_of_retrievability = decode_opt_digest(decoder)?;
        let reconciliation_obligation = if decoder.bool()? {
            Some(TransferReconciliationObligationV1::decode_canonical(
                decoder,
            )?)
        } else {
            None
        };
        let source = decode_bounded_str(decoder, MAX_TRANSFER_RECEIPT_256_BYTES)?;
        let destination = decode_bounded_str(decoder, MAX_TRANSFER_RECEIPT_256_BYTES)?;
        let bytes = decoder.u64()?;
        let objects = decoder.u64()?;
        let paths = if decoder.bool()? {
            let count =
                usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
            if count > MAX_TRANSFER_RECEIPT_PATHS || count.saturating_mul(4) > decoder.remaining() {
                return Err(TransferReceiptError::Contract(
                    ContractError::CountBoundExceeded,
                ));
            }
            let mut out = Vec::with_capacity(count);
            for _ in 0..count {
                out.push(decode_bounded_str(decoder, MAX_TRANSFER_RECEIPT_128_BYTES)?);
            }
            Some(out)
        } else {
            None
        };
        let repair = if decoder.bool()? {
            Some(TransferRepairV1::decode_canonical(decoder)?)
        } else {
            None
        };
        let verification = {
            let manifest = decoder.bool()?;
            let objects_v = decoder.bool()?;
            let closure = decoder.bool()?;
            let root = decoder.bool()?;
            let retrievability = if decoder.bool()? {
                Some(decoder.bool()?)
            } else {
                None
            };
            let v = TransferVerificationV1 {
                manifest,
                objects: objects_v,
                closure,
                root,
                retrievability,
            };
            v.validate()?;
            v
        };

        let ts_count =
            usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
        if ts_count > MAX_TRANSFER_RECEIPT_TIMESTAMPS
            || ts_count.saturating_mul(20) > decoder.remaining()
        {
            return Err(TransferReceiptError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let mut timestamps = BTreeMap::new();
        let mut prev_k: Option<String> = None;
        for _ in 0..ts_count {
            let k = decode_bounded_str(decoder, MAX_TRANSFER_RECEIPT_128_BYTES)?;
            if prev_k.as_deref().is_some_and(|p| p >= k.as_str()) {
                return Err(TransferReceiptError::Contract(
                    ContractError::NonCanonicalOrdering,
                ));
            }
            let v = decoder.i128()?;
            prev_k = Some(k.clone());
            timestamps.insert(k, v);
        }

        let journal_digest = decode_opt_digest(decoder)?;
        let error_id = decode_opt_bounded_str(decoder, MAX_TRANSFER_RECEIPT_128_BYTES)?;

        let receipt = Self {
            transfer_id,
            root_digest,
            state,
            semantic_state,
            archive_state,
            path_states,
            publication_fence,
            contract_basis_digest,
            counters,
            provider_tuple,
            proof_of_retrievability,
            reconciliation_obligation,
            source,
            destination,
            bytes,
            objects,
            paths,
            repair,
            verification,
            timestamps,
            journal_digest,
            error_id,
        };
        receipt.validate()?;
        Ok(receipt)
    }

    /// Emits deterministic sorted-key compact JSON strictly conforming to
    /// `schemas/transfer_receipt.v1.json`.
    pub fn to_canonical_json(&self) -> Result<String, TransferReceiptError> {
        self.validate()?;
        let mut out = String::with_capacity(1024);
        out.push('{');
        let mut first = true;
        let mut sep = |buf: &mut String| {
            if !first {
                buf.push(',');
            }
            first = false;
        };

        // Strictly alphabetical root key emission matching `schemas/transfer_receipt.v1.json`:
        if let Some(a) = self.archive_state {
            sep(&mut out);
            push_kv_str(&mut out, "archiveState", a.as_str());
        }
        sep(&mut out);
        push_key(&mut out, "bytes");
        let _ = write!(out, "{}", self.bytes);

        sep(&mut out);
        push_opt_digest(&mut out, "contractBasisDigest", self.contract_basis_digest);

        if let Some(c) = &self.counters {
            sep(&mut out);
            push_key(&mut out, "counters");
            write_counters_json(&mut out, c);
        }

        sep(&mut out);
        push_kv_str(&mut out, "destination", &self.destination);

        sep(&mut out);
        push_opt_str(&mut out, "errorId", self.error_id.as_deref());

        sep(&mut out);
        push_opt_digest(&mut out, "journalDigest", self.journal_digest);

        sep(&mut out);
        push_key(&mut out, "objects");
        let _ = write!(out, "{}", self.objects);

        if let Some(ps) = &self.path_states {
            sep(&mut out);
            push_key(&mut out, "pathStates");
            out.push('[');
            for (idx, entry) in ps.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_path_state_json(&mut out, entry);
            }
            out.push(']');
        }

        if let Some(paths) = &self.paths {
            sep(&mut out);
            push_key(&mut out, "paths");
            write_str_slice(&mut out, paths);
        }

        sep(&mut out);
        push_opt_digest(
            &mut out,
            "proofOfRetrievability",
            self.proof_of_retrievability,
        );

        if let Some(pt) = &self.provider_tuple {
            sep(&mut out);
            push_kv_str(&mut out, "providerTuple", pt);
        }

        if let Some(fence) = self.publication_fence {
            sep(&mut out);
            push_key(&mut out, "publicationFence");
            let _ = write!(out, "{fence}");
        }

        sep(&mut out);
        push_key(&mut out, "reconciliationObligation");
        match &self.reconciliation_obligation {
            Some(ob) => write_obligation_json(&mut out, ob),
            None => out.push_str("null"),
        }

        if let Some(rep) = &self.repair {
            sep(&mut out);
            push_key(&mut out, "repair");
            write_repair_json(&mut out, rep);
        }

        sep(&mut out);
        push_kv_str(&mut out, "rootDigest", &self.root_digest.to_text());

        sep(&mut out);
        push_kv_str(&mut out, "schema", Self::SCHEMA);

        if let Some(sem) = self.semantic_state {
            sep(&mut out);
            push_kv_str(&mut out, "semanticState", sem.as_str());
        }

        sep(&mut out);
        push_kv_str(&mut out, "source", &self.source);

        sep(&mut out);
        push_kv_str(&mut out, "state", self.state.as_str());

        sep(&mut out);
        push_key(&mut out, "timestamps");
        out.push('{');
        for (idx, (k, v)) in self.timestamps.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_key(&mut out, k);
            let _ = write!(out, "{v}");
        }
        out.push('}');

        sep(&mut out);
        push_kv_str(&mut out, "transferId", &self.transfer_id);

        sep(&mut out);
        push_key(&mut out, "verification");
        write_verification_json(&mut out, &self.verification);

        out.push('}');
        Ok(out)
    }

    /// Strictly parses JSON text conforming to `schemas/transfer_receipt.v1.json`.
    pub fn from_json(text: &str) -> Result<Self, TransferReceiptError> {
        let val = json_input::parse(text)
            .map_err(|e| TransferReceiptError::MalformedPayload(e.to_string()))?;
        Self::from_json_value(&val)
    }

    /// Strictly decodes a parsed [`json_input::Value`] conforming to
    /// `schemas/transfer_receipt.v1.json`.
    pub fn from_json_value(value: &Value) -> Result<Self, TransferReceiptError> {
        const ALLOWED: &[&str] = &[
            "schema",
            "transferId",
            "rootDigest",
            "state",
            "semanticState",
            "archiveState",
            "pathStates",
            "publicationFence",
            "contractBasisDigest",
            "counters",
            "providerTuple",
            "proofOfRetrievability",
            "reconciliationObligation",
            "source",
            "destination",
            "bytes",
            "objects",
            "paths",
            "repair",
            "verification",
            "timestamps",
            "journalDigest",
            "errorId",
        ];
        let obj = value.object().ok_or_else(|| {
            TransferReceiptError::MalformedPayload(
                "transfer_receipt root must be a JSON object".to_owned(),
            )
        })?;
        reject_unknown_keys(obj, ALLOWED, "transfer_receipt")?;

        let schema = req_str(obj, "schema")?;
        if schema != Self::SCHEMA {
            return Err(TransferReceiptError::SchemaMismatch {
                expected: Self::SCHEMA,
                observed: schema.to_owned(),
            });
        }
        let transfer_id = req_str(obj, "transferId")?.to_owned();
        let root_digest = req_digest(obj, "rootDigest")?;
        let state_str = req_str(obj, "state")?;
        let state = TransferReceiptStateV1::parse(state_str).ok_or_else(|| {
            TransferReceiptError::MalformedPayload(format!("invalid state '{state_str}'"))
        })?;

        let semantic_state = match obj.get("semanticState") {
            None => None,
            Some(Value::Text(s)) => {
                let parsed = TransferSemanticStateV1::parse(s).ok_or_else(|| {
                    TransferReceiptError::MalformedPayload(format!("invalid semanticState '{s}'"))
                })?;
                Some(parsed)
            }
            Some(_) => {
                return Err(TransferReceiptError::MalformedPayload(
                    "semanticState must be string".to_owned(),
                ));
            }
        };

        let archive_state = match obj.get("archiveState") {
            None => None,
            Some(Value::Text(s)) => {
                let parsed = TransferArchiveStateV1::parse(s).ok_or_else(|| {
                    TransferReceiptError::MalformedPayload(format!("invalid archiveState '{s}'"))
                })?;
                Some(parsed)
            }
            Some(_) => {
                return Err(TransferReceiptError::MalformedPayload(
                    "archiveState must be string".to_owned(),
                ));
            }
        };

        let path_states = match obj.get("pathStates") {
            None => None,
            Some(Value::Array(arr)) => {
                if arr.len() > MAX_TRANSFER_RECEIPT_PATHS {
                    return Err(TransferReceiptError::Contract(
                        ContractError::CountBoundExceeded,
                    ));
                }
                let mut out = Vec::with_capacity(arr.len());
                for (idx, item) in arr.iter().enumerate() {
                    out.push(parse_path_state_json(item, idx)?);
                }
                Some(out)
            }
            Some(_) => {
                return Err(TransferReceiptError::MalformedPayload(
                    "pathStates must be array".to_owned(),
                ));
            }
        };

        let publication_fence = match obj.get("publicationFence") {
            None => None,
            Some(v) => Some(parse_json_u64(v, "publicationFence")?),
        };

        let contract_basis_digest = opt_nullable_digest(obj, "contractBasisDigest")?;

        let counters = match obj.get("counters") {
            None => None,
            Some(v) => Some(parse_counters_json(v)?),
        };

        let provider_tuple = match obj.get("providerTuple") {
            None => None,
            Some(Value::Text(s)) => Some(s.clone()),
            Some(_) => {
                return Err(TransferReceiptError::MalformedPayload(
                    "providerTuple must be string".to_owned(),
                ));
            }
        };

        let proof_of_retrievability = opt_nullable_digest(obj, "proofOfRetrievability")?;

        let reconciliation_obligation = match obj.get("reconciliationObligation") {
            None | Some(Value::Null) => None,
            Some(v) => Some(parse_obligation_json(v)?),
        };

        let source = req_str(obj, "source")?.to_owned();
        let destination = req_str(obj, "destination")?.to_owned();
        let bytes = req_u64(obj, "bytes", "transfer_receipt")?;
        let objects = req_u64(obj, "objects", "transfer_receipt")?;

        let paths = match obj.get("paths") {
            None => None,
            Some(Value::Array(arr)) => {
                if arr.len() > MAX_TRANSFER_RECEIPT_PATHS {
                    return Err(TransferReceiptError::Contract(
                        ContractError::CountBoundExceeded,
                    ));
                }
                let mut out = Vec::with_capacity(arr.len());
                for (idx, item) in arr.iter().enumerate() {
                    let s = item.text().ok_or_else(|| {
                        TransferReceiptError::MalformedPayload(format!(
                            "paths[{idx}] must be string"
                        ))
                    })?;
                    out.push(s.to_owned());
                }
                Some(out)
            }
            Some(_) => {
                return Err(TransferReceiptError::MalformedPayload(
                    "paths must be array".to_owned(),
                ));
            }
        };

        let repair = match obj.get("repair") {
            None => None,
            Some(v) => Some(parse_repair_json(v)?),
        };

        let verification = parse_verification_json(obj.get("verification").ok_or_else(|| {
            TransferReceiptError::MalformedPayload("missing verification".to_owned())
        })?)?;

        let ts_obj = obj
            .get("timestamps")
            .ok_or_else(|| TransferReceiptError::MalformedPayload("missing timestamps".to_owned()))?
            .object()
            .ok_or_else(|| {
                TransferReceiptError::MalformedPayload("timestamps must be JSON object".to_owned())
            })?;
        if ts_obj.len() > MAX_TRANSFER_RECEIPT_TIMESTAMPS {
            return Err(TransferReceiptError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let mut timestamps = BTreeMap::new();
        for (k, v) in ts_obj {
            let n = parse_json_i128(v, &format!("timestamps['{k}']"))?;
            timestamps.insert(k.clone(), n);
        }

        let journal_digest = opt_nullable_digest(obj, "journalDigest")?;
        let error_id = opt_nullable_str(obj, "errorId")?;

        let receipt = Self {
            transfer_id,
            root_digest,
            state,
            semantic_state,
            archive_state,
            path_states,
            publication_fence,
            contract_basis_digest,
            counters,
            provider_tuple,
            proof_of_retrievability,
            reconciliation_obligation,
            source,
            destination,
            bytes,
            objects,
            paths,
            repair,
            verification,
            timestamps,
            journal_digest,
            error_id,
        };
        receipt.validate()?;
        Ok(receipt)
    }
}

impl CanonicalEncode for TransferReceiptV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(Self::SCHEMA);
        encoder.text(&self.transfer_id);
        self.root_digest.encode_canonical(encoder);
        self.state.encode_canonical(encoder);
        match self.semantic_state {
            Some(s) => {
                encoder.bool(true);
                s.encode_canonical(encoder);
            }
            None => encoder.bool(false),
        }
        match self.archive_state {
            Some(a) => {
                encoder.bool(true);
                a.encode_canonical(encoder);
            }
            None => encoder.bool(false),
        }
        match &self.path_states {
            Some(ps) => {
                encoder.bool(true);
                encoder.u64(ps.len() as u64);
                for entry in ps {
                    entry.encode_canonical(encoder);
                }
            }
            None => encoder.bool(false),
        }
        match self.publication_fence {
            Some(f) => {
                encoder.bool(true);
                encoder.u64(f);
            }
            None => encoder.bool(false),
        }
        encode_opt_digest(encoder, self.contract_basis_digest);
        match &self.counters {
            Some(c) => {
                encoder.bool(true);
                c.encode_canonical(encoder);
            }
            None => encoder.bool(false),
        }
        encode_opt_text(encoder, self.provider_tuple.as_deref());
        encode_opt_digest(encoder, self.proof_of_retrievability);
        match &self.reconciliation_obligation {
            Some(ob) => {
                encoder.bool(true);
                ob.encode_canonical(encoder);
            }
            None => encoder.bool(false),
        }
        encoder.text(&self.source);
        encoder.text(&self.destination);
        encoder.u64(self.bytes);
        encoder.u64(self.objects);
        match &self.paths {
            Some(ps) => {
                encoder.bool(true);
                encoder.u64(ps.len() as u64);
                for p in ps {
                    encoder.text(p);
                }
            }
            None => encoder.bool(false),
        }
        match &self.repair {
            Some(r) => {
                encoder.bool(true);
                r.encode_canonical(encoder);
            }
            None => encoder.bool(false),
        }
        self.verification.encode_canonical(encoder);
        encoder.u64(self.timestamps.len() as u64);
        for (k, v) in &self.timestamps {
            encoder.text(k);
            encoder.i128(*v);
        }
        encode_opt_digest(encoder, self.journal_digest);
        encode_opt_text(encoder, self.error_id.as_deref());
    }
}

impl CanonicalDecode for TransferReceiptV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::decode_wire_payload(decoder).map_err(|err| match err {
            TransferReceiptError::Contract(ce) => ce,
            _ => ContractError::InvalidIdentifier,
        })
    }
}

fn wire_checksum(prefix: &[u8]) -> Result<[u8; 32], ContractError> {
    let mut hasher = Sha256Hasher::new();
    hasher.update(TransferReceiptV1::SCHEMA.as_bytes());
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

fn check_nonempty_str(val: &str, max_len: usize, field: &str) -> Result<(), TransferReceiptError> {
    if val.trim().is_empty() || val.len() > max_len || has_forbidden_char(val) {
        return Err(TransferReceiptError::MalformedPayload(format!(
            "{field} must be 1..={max_len} non-whitespace bytes without forbidden chars"
        )));
    }
    Ok(())
}

fn encode_opt_digest(encoder: &mut CanonicalEncoder, val: Option<ContentDigest>) {
    match val {
        Some(d) => {
            encoder.bool(true);
            d.encode_canonical(encoder);
        }
        None => encoder.bool(false),
    }
}

fn decode_opt_digest(
    decoder: &mut CanonicalDecoder<'_>,
) -> Result<Option<ContentDigest>, ContractError> {
    if decoder.bool()? {
        Ok(Some(ContentDigest::decode_canonical(decoder)?))
    } else {
        Ok(None)
    }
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

fn write_path_state_json(out: &mut String, entry: &TransferPathStateEntryV1) {
    out.push('{');
    push_key(out, "liveWork");
    let _ = write!(out, "{}", entry.live_work);
    out.push(',');
    push_kv_str(out, "pathId", &entry.path_id);
    out.push(',');
    push_kv_str(out, "state", entry.state.as_str());
    out.push('}');
}

fn write_counters_json(out: &mut String, c: &TransferCountersV1) {
    let _ = write!(
        out,
        "{{\"committedBytes\":{},\"committedObjects\":{},\"offeredBytes\":{},\"offeredObjects\":{},\"receivedBytes\":{},\"reusedBytes\":{},\"verifiedBytes\":{},\"verifiedObjects\":{}}}",
        c.committed_bytes,
        c.committed_objects,
        c.offered_bytes,
        c.offered_objects,
        c.received_bytes,
        c.reused_bytes,
        c.verified_bytes,
        c.verified_objects,
    );
}

fn write_obligation_json(out: &mut String, ob: &TransferReconciliationObligationV1) {
    out.push('{');
    push_key(out, "fence");
    let _ = write!(out, "{}", ob.fence);
    out.push(',');
    push_kv_str(out, "obligationId", &ob.obligation_id);
    out.push(',');
    push_kv_str(out, "reason", &ob.reason);
    out.push('}');
}

fn write_repair_json(out: &mut String, rep: &TransferRepairV1) {
    out.push('{');
    push_opt_digest(out, "postRepairDigest", rep.post_repair_digest);
    if let Some(n) = rep.symbols_used {
        out.push(',');
        push_key(out, "symbolsUsed");
        let _ = write!(out, "{n}");
    }
    out.push('}');
}

fn write_verification_json(out: &mut String, v: &TransferVerificationV1) {
    out.push('{');
    push_key(out, "closure");
    out.push_str(if v.closure { "true" } else { "false" });
    out.push(',');
    push_key(out, "manifest");
    out.push_str(if v.manifest { "true" } else { "false" });
    out.push(',');
    push_key(out, "objects");
    out.push_str(if v.objects { "true" } else { "false" });
    out.push(',');
    push_key(out, "retrievability");
    match v.retrievability {
        Some(true) => out.push_str("true"),
        Some(false) => out.push_str("false"),
        None => out.push_str("null"),
    }
    out.push(',');
    push_key(out, "root");
    out.push_str(if v.root { "true" } else { "false" });
    out.push('}');
}

fn parse_path_state_json(
    val: &Value,
    idx: usize,
) -> Result<TransferPathStateEntryV1, TransferReceiptError> {
    const ALLOWED: &[&str] = &["pathId", "state", "liveWork"];
    let ctx = format!("pathStates[{idx}]");
    let obj = val.object().ok_or_else(|| {
        TransferReceiptError::MalformedPayload(format!("{ctx} must be JSON object"))
    })?;
    reject_unknown_keys(obj, ALLOWED, &ctx)?;
    let path_id = req_str(obj, "pathId")?.to_owned();
    let state_str = req_str(obj, "state")?;
    let state = TransferPathStateV1::parse(state_str).ok_or_else(|| {
        TransferReceiptError::MalformedPayload(format!("{ctx}.state '{state_str}' invalid"))
    })?;
    let live_work = req_u64(obj, "liveWork", &ctx)?;
    let entry = TransferPathStateEntryV1 {
        path_id,
        state,
        live_work,
    };
    entry.validate(idx)?;
    Ok(entry)
}

fn parse_counters_json(val: &Value) -> Result<TransferCountersV1, TransferReceiptError> {
    const ALLOWED: &[&str] = &[
        "offeredBytes",
        "receivedBytes",
        "verifiedBytes",
        "committedBytes",
        "reusedBytes",
        "offeredObjects",
        "verifiedObjects",
        "committedObjects",
    ];
    let obj = val.object().ok_or_else(|| {
        TransferReceiptError::MalformedPayload("counters must be JSON object".to_owned())
    })?;
    reject_unknown_keys(obj, ALLOWED, "counters")?;
    let c = TransferCountersV1 {
        offered_bytes: req_u64(obj, "offeredBytes", "counters")?,
        received_bytes: req_u64(obj, "receivedBytes", "counters")?,
        verified_bytes: req_u64(obj, "verifiedBytes", "counters")?,
        committed_bytes: req_u64(obj, "committedBytes", "counters")?,
        reused_bytes: req_u64(obj, "reusedBytes", "counters")?,
        offered_objects: req_u64(obj, "offeredObjects", "counters")?,
        verified_objects: req_u64(obj, "verifiedObjects", "counters")?,
        committed_objects: req_u64(obj, "committedObjects", "counters")?,
    };
    c.validate()?;
    Ok(c)
}

fn parse_obligation_json(
    val: &Value,
) -> Result<TransferReconciliationObligationV1, TransferReceiptError> {
    const ALLOWED: &[&str] = &["obligationId", "fence", "reason"];
    let obj = val.object().ok_or_else(|| {
        TransferReceiptError::MalformedPayload(
            "reconciliationObligation must be JSON object or null".to_owned(),
        )
    })?;
    reject_unknown_keys(obj, ALLOWED, "reconciliationObligation")?;
    let ob = TransferReconciliationObligationV1 {
        obligation_id: req_str(obj, "obligationId")?.to_owned(),
        fence: req_u64(obj, "fence", "reconciliationObligation")?,
        reason: req_str(obj, "reason")?.to_owned(),
    };
    ob.validate()?;
    Ok(ob)
}

fn parse_repair_json(val: &Value) -> Result<TransferRepairV1, TransferReceiptError> {
    const ALLOWED: &[&str] = &["symbolsUsed", "postRepairDigest"];
    let obj = val.object().ok_or_else(|| {
        TransferReceiptError::MalformedPayload("repair must be JSON object".to_owned())
    })?;
    reject_unknown_keys(obj, ALLOWED, "repair")?;
    let symbols_used = match obj.get("symbolsUsed") {
        None => None,
        Some(v) => Some(parse_json_u64(v, "repair.symbolsUsed")?),
    };
    let post_repair_digest = opt_nullable_digest(obj, "postRepairDigest")?;
    Ok(TransferRepairV1 {
        symbols_used,
        post_repair_digest,
    })
}

fn parse_verification_json(val: &Value) -> Result<TransferVerificationV1, TransferReceiptError> {
    const ALLOWED: &[&str] = &["manifest", "objects", "closure", "root", "retrievability"];
    let obj = val.object().ok_or_else(|| {
        TransferReceiptError::MalformedPayload("verification must be JSON object".to_owned())
    })?;
    reject_unknown_keys(obj, ALLOWED, "verification")?;
    let manifest = req_bool(obj, "manifest", "verification")?;
    let objects = req_bool(obj, "objects", "verification")?;
    let closure = req_bool(obj, "closure", "verification")?;
    let root = req_bool(obj, "root", "verification")?;
    let retrievability = match obj.get("retrievability") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => {
            return Err(TransferReceiptError::MalformedPayload(
                "verification.retrievability must be boolean or null".to_owned(),
            ));
        }
    };
    let v = TransferVerificationV1 {
        manifest,
        objects,
        closure,
        root,
        retrievability,
    };
    v.validate()?;
    Ok(v)
}

fn reject_unknown_keys(
    obj: &BTreeMap<String, Value>,
    allowed: &[&str],
    context: &str,
) -> Result<(), TransferReceiptError> {
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(TransferReceiptError::MalformedPayload(format!(
                "unknown property '{k}' in {context} (additionalProperties: false)"
            )));
        }
    }
    Ok(())
}

fn req_str<'a>(
    obj: &'a BTreeMap<String, Value>,
    key: &str,
) -> Result<&'a str, TransferReceiptError> {
    obj.get(key)
        .ok_or_else(|| TransferReceiptError::MalformedPayload(format!("missing {key}")))?
        .text()
        .ok_or_else(|| TransferReceiptError::MalformedPayload(format!("{key} must be string")))
}

fn req_bool(
    obj: &BTreeMap<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<bool, TransferReceiptError> {
    obj.get(key)
        .ok_or_else(|| TransferReceiptError::MalformedPayload(format!("missing {ctx}.{key}")))?
        .boolean()
        .ok_or_else(|| {
            TransferReceiptError::MalformedPayload(format!("{ctx}.{key} must be boolean"))
        })
}

fn parse_digest(raw: &str, field: &str) -> Result<ContentDigest, TransferReceiptError> {
    ContentDigest::parse(raw).map_err(|_| {
        TransferReceiptError::MalformedPayload(format!(
            "{field} must be a canonical sha256/blake3:<64 lower-hex> digest"
        ))
    })
}

fn req_digest(
    obj: &BTreeMap<String, Value>,
    key: &str,
) -> Result<ContentDigest, TransferReceiptError> {
    parse_digest(req_str(obj, key)?, key)
}

fn opt_nullable_digest(
    obj: &BTreeMap<String, Value>,
    key: &str,
) -> Result<Option<ContentDigest>, TransferReceiptError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Text(s)) => Ok(Some(parse_digest(s, key)?)),
        Some(_) => Err(TransferReceiptError::MalformedPayload(format!(
            "{key} must be digest string or null"
        ))),
    }
}

fn opt_nullable_str(
    obj: &BTreeMap<String, Value>,
    key: &str,
) -> Result<Option<String>, TransferReceiptError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Text(s)) => Ok(Some(s.clone())),
        Some(_) => Err(TransferReceiptError::MalformedPayload(format!(
            "{key} must be string or null"
        ))),
    }
}

fn req_u64(
    obj: &BTreeMap<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<u64, TransferReceiptError> {
    let val = obj
        .get(key)
        .ok_or_else(|| TransferReceiptError::MalformedPayload(format!("missing {ctx}.{key}")))?;
    parse_json_u64(val, &format!("{ctx}.{key}"))
}

fn parse_json_u64(val: &Value, field: &str) -> Result<u64, TransferReceiptError> {
    match val {
        Value::Number(raw) if !raw.starts_with('+') => raw.parse::<u64>().map_err(|_| {
            TransferReceiptError::MalformedPayload(format!("{field} must be unsigned integer"))
        }),
        Value::Number(_) => Err(TransferReceiptError::MalformedPayload(format!(
            "{field} must be canonical unsigned JSON integer"
        ))),
        _ => Err(TransferReceiptError::MalformedPayload(format!(
            "{field} must be integer"
        ))),
    }
}

fn parse_json_i128(val: &Value, field: &str) -> Result<i128, TransferReceiptError> {
    match val {
        Value::Number(raw) if !raw.starts_with('+') => raw.parse::<i128>().map_err(|_| {
            TransferReceiptError::MalformedPayload(format!("{field} must be integer"))
        }),
        Value::Number(_) => Err(TransferReceiptError::MalformedPayload(format!(
            "{field} must be canonical JSON integer"
        ))),
        _ => Err(TransferReceiptError::MalformedPayload(format!(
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

fn push_opt_digest(out: &mut String, key: &str, val: Option<ContentDigest>) {
    push_key(out, key);
    match val {
        Some(d) => push_escaped_str(out, &d.to_text()),
        None => out.push_str("null"),
    }
}

fn push_opt_str(out: &mut String, key: &str, val: Option<&str>) {
    push_key(out, key);
    match val {
        Some(s) => push_escaped_str(out, s),
        None => out.push_str("null"),
    }
}

fn write_str_slice(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_escaped_str(out, item);
    }
    out.push(']');
}
