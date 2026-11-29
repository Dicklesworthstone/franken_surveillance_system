#![forbid(unsafe_code)]
//! Canonical Replay Bundle v1 Reader/Writer (FSS-019).
//!
//! A replay bundle is a versioned, content-addressed, self-verifying envelope that captures
//! all deterministic inputs required to reconstruct or verify an authority history:
//!
//! - A published manifest root or state root.
//! - Deployment lineage, seeds, and generation coordinates.
//! - An injected packet/delivery fault schedule.
//! - An ordered [`EvidenceDeltaBatch`] history.
//! - Verified object payloads for every referenced capsule, delta payload, witness, and child root.
//!
//! # Verification Guarantee
//!
//! [`ReplayBundleReader`] verifies every byte before exposing anything:
//! 1. Envelope magic and format version are checked.
//! 2. The 33-byte trailer checksum is verified against SHA-256 of all preceding bytes.
//! 3. All string lengths and collection sizes are bounded.
//! 4. Every batch is decoded, verified for canonical ordering, verified against its computed
//!    digest, and checked for anchor sequence continuity (`prior == prev.successor`).
//! 5. Every object payload is rehashed to match its declared [`ContentDigest`].
//! 6. **Manifest Closure**: every object digest referenced by any delta in the batch history
//!    (payload, witness, or child root) is proved to exist in the object catalog with the plane
//!    the reference requires, and a delta's payload object carries the delta's [`ObjectId`].
//! 7. **Exact object set**: the manifest root commits to exactly the bundle's object set. When it
//!    is the final state root, the committed set is the set of digests the batch history
//!    references, so every catalog object must be referenced. Otherwise it must name a
//!    [`Plane::Authority`] catalog object whose payload is exactly
//!    [`replay_object_set_manifest`] over every other catalog object. An extra, missing, or
//!    substituted object fails verification.
//!
//! Any corruption, truncation, missing dependency, or reordering causes an immediate typed
//! [`ReplayBundleError`]. Partial replays are strictly impossible.
//!
//! # Crash-safe writes
//!
//! [`ReplayBundleWriter`] performs every filesystem call of a write through one
//! [`fss_object::SpoolIo`] capability. [`ReplayBundleWriter::write_to_path`] uses
//! [`fss_object::HostSpoolIo`]; [`ReplayBundleWriter::write_to_path_with_io`] accepts any
//! capability, so a test can fail the rename or the parent-directory fsync with
//! `fss_object::FaultInjectingSpoolIo`. A write never replaces an existing file. A receipt is
//! returned only after the staged file is synced, renamed onto the target, and the parent
//! directory is synced. A failure before anything became visible returns
//! [`ReplayBundleError::Io`] with the target still absent; a failure after the bundle may have
//! become visible returns [`ReplayBundleError::Indeterminate`], never a receipt, and reports in
//! [`ReplayWriteRollback`] whether the visible, non-durable file was removed.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{self, Write as _};
use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::path::{Path, PathBuf};

use fss_core::{
    BatchId, ContentDigest, ContractError, DigestAlgorithm, EvidenceDeltaBatch, LedgerAnchor,
    ObjectId, Plane,
};
use fss_ledger::{
    BatchCodecError, CommitReceipt, LedgerOracle, OracleError, OracleLimits, decode_batch,
    encode_batch,
};
use fss_object::{
    HostSpoolIo, MAX_INTERRUPTED_ATTEMPTS, SpoolError, SpoolIo, StageReceipt, StagingSpool,
};

/// Registered digest domain for replay bundles.
pub const REPLAY_BUNDLE_DOMAIN: &str = "fss.replay_bundle.v1";

/// Format magic bytes: ASCII `FSSREP01`.
pub const REPLAY_BUNDLE_MAGIC: [u8; 8] = *b"FSSREP01";

/// Format version 1.
pub const REPLAY_BUNDLE_FORMAT_VERSION: u16 = 1;

/// Hard ceiling for batches in one replay bundle.
pub const MAX_REPLAY_BATCHES: usize = 1_024;

/// Hard ceiling for distinct objects in one replay bundle.
pub const MAX_REPLAY_OBJECTS: usize = 4_096;

/// Maximum payload size for one object (16 MB).
pub const MAX_REPLAY_OBJECT_BYTES: usize = 16 * 1024 * 1024;

/// Maximum total size of a serialized replay bundle (64 MB).
pub const MAX_REPLAY_TOTAL_BYTES: usize = 64 * 1024 * 1024;

/// Maximum UTF-8 length for text fields.
pub const MAX_REPLAY_TEXT_BYTES: usize = 4_096;

/// Maximum fault directives in the fault schedule.
pub const MAX_REPLAY_FAULT_DIRECTIVES: usize = 1_024;

/// Maximum reorder window in the fault schedule.
pub const MAX_REPLAY_FAULT_REORDER_WINDOW: usize = 256;

/// Length of the trailer checksum record: 1 byte algorithm tag + 32 bytes SHA-256.
pub const REPLAY_TRAILER_LEN: usize = 33;

/// Computes the canonical domain-separated digest for a replay bundle body.
#[must_use]
pub fn replay_bundle_digest(body: &[u8]) -> ContentDigest {
    let mut input = Vec::with_capacity(REPLAY_BUNDLE_DOMAIN.len() + 1 + body.len());
    input.extend_from_slice(REPLAY_BUNDLE_DOMAIN.as_bytes());
    input.push(0);
    input.extend_from_slice(body);
    ContentDigest::sha256(&input)
}

/// Canonical object-set listing that a manifest object's payload must equal.
///
/// The listing commits to every entry's digest, plane, and [`ObjectId`], sorted by digest and
/// then by `ObjectId`, so it is independent of catalog order. A [`Plane::Authority`] object whose
/// payload is this listing has a digest, the manifest root, that commits to exactly that object
/// set. Layout: the [`REPLAY_BUNDLE_DOMAIN`] bytes, a `0` byte, the ASCII tag `object_set`, a
/// big-endian `u64` entry count, then per entry the digest algorithm tag `1`, the 32 digest
/// bytes, the plane tag (`0` authority, `1` cognition, `2` effect), a big-endian `u64`
/// `ObjectId` byte length, and the `ObjectId` bytes.
#[must_use]
pub fn replay_object_set_manifest(objects: &[ReplayObject]) -> Vec<u8> {
    object_set_listing(objects.iter())
}

fn object_set_listing<'a>(objects: impl Iterator<Item = &'a ReplayObject>) -> Vec<u8> {
    let mut entries: Vec<&ReplayObject> = objects.collect();
    entries.sort_by(|left, right| {
        left.digest
            .cmp(&right.digest)
            .then_with(|| left.object_id.as_str().cmp(right.object_id.as_str()))
    });
    let mut out = Vec::new();
    out.extend_from_slice(REPLAY_BUNDLE_DOMAIN.as_bytes());
    out.push(0);
    out.extend_from_slice(b"object_set");
    out.extend_from_slice(&(entries.len() as u64).to_be_bytes());
    for entry in entries {
        out.push(1);
        out.extend_from_slice(&entry.digest.bytes());
        out.push(plane_tag(entry.plane));
        let id = entry.object_id.as_str().as_bytes();
        out.extend_from_slice(&(id.len() as u64).to_be_bytes());
        out.extend_from_slice(id);
    }
    out
}

const fn plane_tag(plane: Plane) -> u8 {
    match plane {
        Plane::Authority => 0,
        Plane::Cognition => 1,
        Plane::Effect => 2,
    }
}

/// Upper bound on distinct staging names tried when writing a replay bundle.
///
/// Each write owns its own attempt sequence `0..MAX_REPLAY_TEMP_ATTEMPTS`; no
/// process-global state participates in staging names. `create_new` guarantees that a name held
/// by a concurrent writer or left behind by an interrupted one is never opened, overwritten, or
/// removed by this call.
pub const MAX_REPLAY_TEMP_ATTEMPTS: u32 = 16;

/// Computes the deterministic staging path used by `attempt` while writing a replay bundle.
///
/// The name is `.tmp.replay.{digest-hex}.{pid}.{attempt}` in the target directory.
/// It is a pure function of its inputs and the current process id and never consults shared mutable state.
#[must_use]
pub fn replay_temp_path_for(target_path: &Path, digest: ContentDigest, attempt: u32) -> PathBuf {
    sibling_path(
        target_path,
        format!(
            ".tmp.replay.{}.{}.{attempt}",
            digest_hex(digest),
            std::process::id()
        ),
    )
}

fn digest_hex(digest: ContentDigest) -> String {
    let mut hex = String::with_capacity(64);
    for byte in digest.bytes() {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

fn sibling_path(target_path: &Path, file_name: String) -> PathBuf {
    let parent = target_path.parent().unwrap_or_else(|| Path::new("."));
    if parent.as_os_str().is_empty() {
        PathBuf::from(file_name)
    } else {
        parent.join(file_name)
    }
}

/// Creates a fresh staging file for atomic bundle publication with a bounded `create_new` retry.
///
/// A name that already exists belongs to someone else (a concurrent writer or an interrupted
/// earlier write) and is skipped, never opened or removed. When every bounded name is taken the
/// call fails with [`ReplayBundleError::ReplayTempExhausted`] before the target file is touched.
fn create_replay_temp(
    io: &dyn SpoolIo,
    target_path: &Path,
    digest: ContentDigest,
) -> Result<(PathBuf, File), ReplayBundleError> {
    for attempt in 0..MAX_REPLAY_TEMP_ATTEMPTS {
        let candidate = replay_temp_path_for(target_path, digest, attempt);
        match io.create_new(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(ReplayBundleError::Io {
                    operation: "create_temp_file",
                    kind: err.kind(),
                });
            }
        }
    }
    Err(ReplayBundleError::ReplayTempExhausted {
        directory: target_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf(),
        attempts: MAX_REPLAY_TEMP_ATTEMPTS,
    })
}

/// Directory whose fsync makes a rename onto `path` durable.
fn parent_directory(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Writes all of `bytes` through `io`, with the same bounded loop the local publisher uses.
///
/// A short write advances by the accepted bytes; an [`ErrorKind::Interrupted`] write is retried
/// at the same offset until the [`MAX_INTERRUPTED_ATTEMPTS`]-th consecutive interruption, which
/// is returned. Every iteration either advances by at least one byte or spends one attempt.
fn write_all_through(io: &dyn SpoolIo, file: &mut File, bytes: &[u8]) -> io::Result<()> {
    let mut written = 0_usize;
    let mut interrupted = 0_u32;
    while let Some(rest) = bytes.get(written..).filter(|rest| !rest.is_empty()) {
        match io.write(file, rest) {
            Ok(0) => {
                return Err(io::Error::new(
                    ErrorKind::WriteZero,
                    "failed to write whole buffer",
                ));
            }
            Ok(accepted) => {
                written = written.saturating_add(accepted.min(rest.len()));
                interrupted = 0;
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => {
                interrupted = interrupted.saturating_add(1);
                if interrupted >= MAX_INTERRUPTED_ATTEMPTS {
                    return Err(error);
                }
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Classifies a failed rename by whether the staged file left its name.
///
/// If the staged file is still present, the rename did not happen: it is removed and the target,
/// verified absent before staging, is untouched, so the outcome is a plain [`ReplayBundleError::Io`].
/// If it is gone, the rename may have moved it onto the target, so the target is rolled back and
/// the outcome is [`ReplayBundleError::Indeterminate`].
fn rollback_failed_rename(
    io: &dyn SpoolIo,
    temp_path: &Path,
    target: &Path,
    kind: ErrorKind,
) -> ReplayBundleError {
    match io.remove_file(temp_path) {
        Err(error) if error.kind() == ErrorKind::NotFound => ReplayBundleError::Indeterminate {
            path: target.to_path_buf(),
            operation: "rename_temp_file",
            kind,
            rollback: remove_visible_bundle(io, target),
        },
        _ => ReplayBundleError::Io {
            operation: "rename_temp_file",
            kind,
        },
    }
}

/// Removes a bundle that may be visible at `target` but is not durable.
fn remove_visible_bundle(io: &dyn SpoolIo, target: &Path) -> ReplayWriteRollback {
    match io.remove_file(target) {
        Err(error) if error.kind() != ErrorKind::NotFound => {
            ReplayWriteRollback::Failed(error.kind())
        }
        _ => ReplayWriteRollback::Removed,
    }
}

/// Configurable limits for validating replay bundles.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplayBundleLimits {
    /// Maximum batches allowed in one bundle.
    pub max_batches: usize,
    /// Maximum referenced objects allowed.
    pub max_objects: usize,
    /// Maximum payload bytes for one object.
    pub max_object_bytes: usize,
    /// Maximum total bundle bytes.
    pub max_total_bytes: usize,
    /// Maximum text bytes for string fields.
    pub max_text_bytes: usize,
    /// Maximum directives in fault schedule.
    pub max_fault_directives: usize,
    /// Maximum reorder window in fault schedule.
    pub max_fault_reorder_window: usize,
}

impl Default for ReplayBundleLimits {
    fn default() -> Self {
        Self {
            max_batches: MAX_REPLAY_BATCHES,
            max_objects: MAX_REPLAY_OBJECTS,
            max_object_bytes: MAX_REPLAY_OBJECT_BYTES,
            max_total_bytes: MAX_REPLAY_TOTAL_BYTES,
            max_text_bytes: MAX_REPLAY_TEXT_BYTES,
            max_fault_directives: MAX_REPLAY_FAULT_DIRECTIVES,
            max_fault_reorder_window: MAX_REPLAY_FAULT_REORDER_WINDOW,
        }
    }
}

/// Action to apply to a specific packet sequence in a replay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplayFaultAction {
    /// Deliver without modification.
    Pass,
    /// Drop the packet entirely.
    Drop,
    /// Delay packet delivery by a specified tick count.
    Delay {
        /// Ticks to delay.
        ticks: u32,
    },
    /// Duplicate the packet.
    Duplicate {
        /// Number of extra copies.
        copies: u8,
    },
    /// Corrupt the packet payload.
    Corrupt {
        /// Mutation tag indicating corruption type (e.g. 1 for bit flip).
        mutation_tag: u8,
    },
}

/// One scheduled fault directive at a specific source sequence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplayFaultDirective {
    /// Source sequence this directive targets.
    pub source_sequence: u64,
    /// Fault action to apply.
    pub action: ReplayFaultAction,
}

/// Injected fault schedule recorded in the replay bundle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplayFaultSchedule {
    /// Random seed used for stochastic decisions.
    pub seed: u64,
    /// Reorder window size.
    pub reorder_window: usize,
    /// Explicit ordered sequence of fault directives.
    pub directives: Vec<ReplayFaultDirective>,
}

impl ReplayFaultSchedule {
    /// Creates a deterministic fault schedule with no explicit directives.
    #[must_use]
    pub const fn empty(seed: u64, reorder_window: usize) -> Self {
        Self {
            seed,
            reorder_window,
            directives: Vec::new(),
        }
    }

    /// Creates a deterministic fault schedule with explicit directives.
    pub fn new(
        seed: u64,
        reorder_window: usize,
        directives: Vec<ReplayFaultDirective>,
    ) -> Result<Self, ReplayBundleError> {
        if reorder_window > MAX_REPLAY_FAULT_REORDER_WINDOW {
            return Err(ReplayBundleError::BoundExceeded("fault_reorder_window"));
        }
        if directives.len() > MAX_REPLAY_FAULT_DIRECTIVES {
            return Err(ReplayBundleError::BoundExceeded("fault_directives"));
        }
        Ok(Self {
            seed,
            reorder_window,
            directives,
        })
    }
}

/// Generation coordinates and seed metadata for the replay environment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplayMetadata {
    /// Deployment lineage for authority anchors.
    pub site_lineage: String,
    /// Simulation or execution seed.
    pub seed: u64,
    /// Schema registry generation.
    pub schema_generation: u64,
    /// Policy generation.
    pub policy_generation: u64,
    /// Model generation.
    pub model_generation: u64,
    /// Device registry generation.
    pub device_generation: u64,
}

impl ReplayMetadata {
    /// Validates metadata field bounds.
    pub fn validate(&self, limits: &ReplayBundleLimits) -> Result<(), ReplayBundleError> {
        if self.site_lineage.is_empty() || self.site_lineage.len() > limits.max_text_bytes {
            return Err(ReplayBundleError::BoundExceeded("site_lineage"));
        }
        Ok(())
    }
}

/// One verified immutable object payload in the replay bundle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplayObject {
    /// Logical object identity.
    pub object_id: ObjectId,
    /// Content digest of payload bytes.
    pub digest: ContentDigest,
    /// Owning architectural plane.
    pub plane: Plane,
    /// Raw object bytes.
    pub payload: Vec<u8>,
}

impl ReplayObject {
    /// Constructs a verified object entry, hashing the payload.
    pub fn new(object_id: ObjectId, plane: Plane, payload: Vec<u8>) -> Self {
        let digest = ContentDigest::sha256(&payload);
        Self {
            object_id,
            digest,
            plane,
            payload,
        }
    }

    /// Constructs an object entry from pre-hashed digest and payload, verifying match.
    pub fn with_digest(
        object_id: ObjectId,
        digest: ContentDigest,
        plane: Plane,
        payload: Vec<u8>,
    ) -> Result<Self, ReplayBundleError> {
        let computed = ContentDigest::sha256(&payload);
        if computed != digest {
            return Err(ReplayBundleError::ObjectDigestMismatch {
                object_id,
                expected: digest,
                computed,
            });
        }
        Ok(Self {
            object_id,
            digest,
            plane,
            payload,
        })
    }
}

/// Receipt returned after durable publication of a replay bundle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplayBundleReceipt {
    /// Content digest of the complete bundle body.
    pub bundle_digest: ContentDigest,
    /// Manifest root digest referenced by the bundle.
    pub manifest_root: ContentDigest,
    /// Number of batches recorded.
    pub batch_count: usize,
    /// Number of verified objects recorded.
    pub object_count: usize,
    /// Total bytes written.
    pub total_bytes: usize,
}

/// Outcome of rolling back a replay bundle write that may have become visible but is not durable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplayWriteRollback {
    /// The target path holds no file after the rollback.
    Removed,
    /// Removing the file at the target path failed with this kind; a visible, non-durable bundle
    /// may remain there and must be inspected before it is trusted or removed.
    Failed(ErrorKind),
}

/// Typed errors emitted during replay bundle encoding, decoding, or execution.
#[derive(Debug)]
pub enum ReplayBundleError {
    /// Unexpected end of file or buffer.
    UnexpectedEof,
    /// Invalid magic bytes.
    InvalidMagic([u8; 8]),
    /// Unsupported format version.
    UnsupportedVersion(u16),
    /// A bounded limit was exceeded.
    BoundExceeded(&'static str),
    /// String field is not valid UTF-8.
    InvalidUtf8,
    /// Invalid discriminator or enum tag.
    InvalidTag {
        /// Field name.
        field: &'static str,
        /// Invalid byte tag.
        tag: u8,
    },
    /// Extra unconsumed bytes remained before the trailer.
    TrailingBytes,
    /// Trailer checksum does not match computed SHA-256 over preceding bytes.
    ChecksumMismatch {
        /// Expected checksum from trailer.
        expected: ContentDigest,
        /// Computed SHA-256 over body.
        computed: ContentDigest,
    },
    /// A batch computed digest does not match its declared batch digest.
    BatchDigestMismatch {
        /// Batch identity.
        batch_id: BatchId,
        /// Declared digest.
        expected: ContentDigest,
        /// Computed digest.
        computed: ContentDigest,
    },
    /// Batch sequence is discontinuous.
    BatchDiscontinuousAnchor {
        /// Sequence number of the disconnected batch.
        sequence: u64,
        /// Expected basis anchor.
        expected: Box<LedgerAnchor>,
        /// Actual basis anchor found.
        actual: Box<LedgerAnchor>,
    },
    /// Batch deltas or children are not in canonical order.
    BatchNonCanonicalOrder(BatchId),
    /// Batch successor sequence does not advance by exactly one.
    BatchSequenceInvalid {
        /// Expected successor sequence.
        expected: u64,
        /// Actual successor sequence.
        actual: u64,
    },
    /// Batch site lineage does not match bundle metadata.
    BatchLineageMismatch {
        /// Expected site lineage.
        expected: String,
        /// Actual site lineage.
        actual: String,
    },
    /// An object payload does not match its declared content digest.
    ObjectDigestMismatch {
        /// Object identity.
        object_id: ObjectId,
        /// Expected digest.
        expected: ContentDigest,
        /// Computed digest.
        computed: ContentDigest,
    },
    /// Duplicate object digest in object catalog.
    DuplicateObject(ContentDigest),
    /// An object referenced by a delta or batch child is missing from the bundle.
    BrokenManifestClosure {
        /// Missing object digest.
        missing_digest: ContentDigest,
    },
    /// The bundle contains zero batches.
    EmptyBundle,
    /// Filesystem or I/O failure.
    Io {
        /// Operation being performed.
        operation: &'static str,
        /// I/O error kind.
        kind: ErrorKind,
    },
    /// Core contract violation.
    Contract(ContractError),
    /// Ledger oracle replay failure.
    Oracle(OracleError),
    /// Staging spool failure.
    Spool(SpoolError),
    /// Batch codec failure.
    BatchCodec(BatchCodecError),
    /// Every bounded staging name for atomic bundle write already exists.
    ReplayTempExhausted {
        /// Directory in which staging was attempted.
        directory: PathBuf,
        /// Number of distinct staging names tried.
        attempts: u32,
    },
    /// Invalid domain tag in envelope header.
    InvalidDomain(String),
    /// Declared manifest root is not a valid state root or manifest object.
    InvalidManifestRoot(ContentDigest),
    /// Replayed state root does not match declared manifest root.
    ManifestRootMismatch {
        /// Expected manifest root.
        expected: ContentDigest,
        /// Actual replayed state root.
        actual: ContentDigest,
    },
    /// Object plane does not match referenced delta plane.
    ObjectPlaneMismatch {
        /// Object digest.
        digest: ContentDigest,
        /// Expected plane.
        expected: Plane,
        /// Actual plane found.
        actual: Plane,
    },
    /// A delta's payload object carries a different [`ObjectId`] than the delta names.
    ObjectIdMismatch {
        /// Payload object digest.
        digest: ContentDigest,
        /// `ObjectId` named by the delta.
        expected: ObjectId,
        /// `ObjectId` carried by the catalog object.
        actual: ObjectId,
    },
    /// A catalog object is not committed to by the manifest root.
    UnreferencedObject {
        /// Digest of the uncommitted object.
        digest: ContentDigest,
    },
    /// The manifest object's payload is not the canonical listing of the carried object set.
    ManifestObjectSetMismatch {
        /// Declared manifest root, the manifest object's digest.
        manifest_root: ContentDigest,
        /// Digest of the canonical listing of the object set the bundle actually carries.
        carried_set: ContentDigest,
    },
    /// The write target already exists; a replay bundle is never written over an existing file.
    TargetExists {
        /// Target path.
        path: PathBuf,
    },
    /// The rename or the parent-directory fsync failed after the bundle may have become visible.
    ///
    /// The bundle is never durable in this outcome. `rollback` reports whether the file at
    /// `path` was removed; whether a crash would preserve the directory entry is unknown.
    Indeterminate {
        /// Target path at which the bundle may have become visible.
        path: PathBuf,
        /// Operation that failed.
        operation: &'static str,
        /// Error kind of the failed operation.
        kind: ErrorKind,
        /// Outcome of removing the visible, non-durable file.
        rollback: ReplayWriteRollback,
    },
}

impl fmt::Display for ReplayBundleError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof => formatter.write_str("replay bundle unexpected EOF"),
            Self::InvalidMagic(bytes) => {
                write!(formatter, "replay bundle invalid magic: {bytes:?}")
            }
            Self::UnsupportedVersion(version) => {
                write!(formatter, "replay bundle unsupported version {version}")
            }
            Self::BoundExceeded(field) => {
                write!(formatter, "replay bundle bound exceeded: {field}")
            }
            Self::InvalidUtf8 => formatter.write_str("replay bundle invalid UTF-8 string"),
            Self::InvalidTag { field, tag } => {
                write!(
                    formatter,
                    "replay bundle invalid tag {tag} for field {field}"
                )
            }
            Self::TrailingBytes => formatter.write_str("replay bundle has trailing bytes"),
            Self::ChecksumMismatch { expected, computed } => {
                write!(
                    formatter,
                    "replay bundle checksum mismatch: expected {expected}, computed {computed}"
                )
            }
            Self::BatchDigestMismatch {
                batch_id,
                expected,
                computed,
            } => {
                write!(
                    formatter,
                    "batch {batch_id} digest mismatch: declared {expected}, computed {computed}"
                )
            }
            Self::BatchDiscontinuousAnchor {
                sequence,
                expected,
                actual,
            } => {
                write!(
                    formatter,
                    "batch sequence {sequence} discontinuous: expected basis {expected:?}, got {actual:?}"
                )
            }
            Self::BatchNonCanonicalOrder(id) => {
                write!(formatter, "batch {id} entries are not canonically ordered")
            }
            Self::BatchSequenceInvalid { expected, actual } => {
                write!(
                    formatter,
                    "batch sequence invalid: expected {expected}, got {actual}"
                )
            }
            Self::BatchLineageMismatch { expected, actual } => {
                write!(
                    formatter,
                    "batch lineage mismatch: expected {expected}, got {actual}"
                )
            }
            Self::ObjectDigestMismatch {
                object_id,
                expected,
                computed,
            } => {
                write!(
                    formatter,
                    "object {object_id} digest mismatch: declared {expected}, computed {computed}"
                )
            }
            Self::DuplicateObject(digest) => {
                write!(formatter, "duplicate object digest in catalog: {digest}")
            }
            Self::BrokenManifestClosure { missing_digest } => {
                write!(
                    formatter,
                    "broken manifest closure: referenced object {missing_digest} is missing from bundle"
                )
            }
            Self::EmptyBundle => formatter.write_str("replay bundle contains zero batches"),
            Self::Io { operation, kind } => {
                write!(
                    formatter,
                    "replay bundle I/O error during {operation}: {kind:?}"
                )
            }
            Self::Contract(error) => write!(formatter, "replay bundle contract error: {error}"),
            Self::Oracle(error) => write!(formatter, "replay oracle error: {error}"),
            Self::Spool(error) => write!(formatter, "replay spool error: {error}"),
            Self::BatchCodec(error) => write!(formatter, "replay batch codec error: {error}"),
            Self::ReplayTempExhausted {
                directory,
                attempts,
            } => write!(
                formatter,
                "could not stage replay bundle in {}: all {attempts} bounded staging names already exist; inspect stale *.tmp.* files from interrupted writes",
                directory.display()
            ),
            Self::InvalidDomain(domain) => {
                write!(formatter, "replay bundle invalid domain tag: {domain}")
            }
            Self::InvalidManifestRoot(root) => {
                write!(
                    formatter,
                    "declared manifest root is not a valid state root or manifest object: {root}"
                )
            }
            Self::ManifestRootMismatch { expected, actual } => {
                write!(
                    formatter,
                    "replayed state root does not match declared manifest root: expected {expected}, got {actual}"
                )
            }
            Self::ObjectPlaneMismatch {
                digest,
                expected,
                actual,
            } => {
                write!(
                    formatter,
                    "object {digest} plane mismatch: expected {expected:?}, got {actual:?}"
                )
            }
            Self::ObjectIdMismatch {
                digest,
                expected,
                actual,
            } => write!(
                formatter,
                "object {digest} identity mismatch: delta names {expected}, catalog carries {actual}"
            ),
            Self::UnreferencedObject { digest } => write!(
                formatter,
                "object {digest} is not committed to by the manifest root"
            ),
            Self::ManifestObjectSetMismatch {
                manifest_root,
                carried_set,
            } => write!(
                formatter,
                "manifest object {manifest_root} does not commit to the carried object set (canonical listing digest {carried_set})"
            ),
            Self::TargetExists { path } => write!(
                formatter,
                "refusing to write replay bundle over existing file {}",
                path.display()
            ),
            Self::Indeterminate {
                path,
                operation,
                kind,
                rollback,
            } => write!(
                formatter,
                "replay bundle at {} is not durable: {operation} failed with {kind:?}; rollback: {rollback:?}",
                path.display()
            ),
        }
    }
}

impl Error for ReplayBundleError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Contract(error) => Some(error),
            Self::Oracle(error) => Some(error),
            Self::Spool(error) => Some(error),
            Self::BatchCodec(error) => Some(error),
            _ => None,
        }
    }
}

impl From<ContractError> for ReplayBundleError {
    fn from(error: ContractError) -> Self {
        Self::Contract(error)
    }
}

impl From<OracleError> for ReplayBundleError {
    fn from(error: OracleError) -> Self {
        Self::Oracle(error)
    }
}

impl From<SpoolError> for ReplayBundleError {
    fn from(error: SpoolError) -> Self {
        Self::Spool(error)
    }
}

impl From<BatchCodecError> for ReplayBundleError {
    fn from(error: BatchCodecError) -> Self {
        Self::BatchCodec(error)
    }
}

/// A validated, self-verifying replay bundle containing complete causal history.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplayBundle {
    manifest_root: ContentDigest,
    metadata: ReplayMetadata,
    fault_schedule: ReplayFaultSchedule,
    batches: Vec<EvidenceDeltaBatch>,
    objects: Vec<ReplayObject>,
    objects_by_digest: BTreeMap<ContentDigest, usize>,
}

impl ReplayBundle {
    /// Constructs and validates a new `ReplayBundle`.
    ///
    /// Validates all bounds, batch sequence continuity, object digests, and manifest closure.
    pub fn new(
        manifest_root: ContentDigest,
        metadata: ReplayMetadata,
        fault_schedule: ReplayFaultSchedule,
        batches: Vec<EvidenceDeltaBatch>,
        objects: Vec<ReplayObject>,
    ) -> Result<Self, ReplayBundleError> {
        Self::new_with_limits(
            manifest_root,
            metadata,
            fault_schedule,
            batches,
            objects,
            &ReplayBundleLimits::default(),
        )
    }

    /// Constructs and validates a new `ReplayBundle` with explicit limits.
    pub fn new_with_limits(
        manifest_root: ContentDigest,
        metadata: ReplayMetadata,
        fault_schedule: ReplayFaultSchedule,
        batches: Vec<EvidenceDeltaBatch>,
        objects: Vec<ReplayObject>,
        limits: &ReplayBundleLimits,
    ) -> Result<Self, ReplayBundleError> {
        metadata.validate(limits)?;
        if manifest_root.is_laboratory() {
            return Err(ReplayBundleError::InvalidManifestRoot(manifest_root));
        }

        if fault_schedule.reorder_window > limits.max_fault_reorder_window {
            return Err(ReplayBundleError::BoundExceeded("fault_reorder_window"));
        }
        if fault_schedule.directives.len() > limits.max_fault_directives {
            return Err(ReplayBundleError::BoundExceeded("fault_directives"));
        }

        if batches.is_empty() {
            return Err(ReplayBundleError::EmptyBundle);
        }
        if batches.len() > limits.max_batches {
            return Err(ReplayBundleError::BoundExceeded("batches"));
        }
        if objects.len() > limits.max_objects {
            return Err(ReplayBundleError::BoundExceeded("objects"));
        }

        // Validate batch sequence continuity and forbid laboratory digests (INV-032)
        for (idx, batch) in batches.iter().enumerate() {
            if batch.basis_anchor.state_root.is_laboratory()
                || batch.new_anchor.state_root.is_laboratory()
                || batch.batch_digest.is_laboratory()
                || batch.children.iter().any(|c| c.is_laboratory())
                || batch.deltas.iter().any(|d| {
                    d.payload_digest.is_laboratory()
                        || d.witness_digest.is_some_and(ContentDigest::is_laboratory)
                })
            {
                return Err(ReplayBundleError::Contract(ContractError::InvalidDigest));
            }
            if !batch.is_canonically_ordered() {
                return Err(ReplayBundleError::BatchNonCanonicalOrder(
                    batch.batch_id.clone(),
                ));
            }
            if batch.computed_digest() != batch.batch_digest {
                return Err(ReplayBundleError::BatchDigestMismatch {
                    batch_id: batch.batch_id.clone(),
                    expected: batch.batch_digest,
                    computed: batch.computed_digest(),
                });
            }
            if batch.basis_anchor.site_lineage != metadata.site_lineage {
                return Err(ReplayBundleError::BatchLineageMismatch {
                    expected: metadata.site_lineage.clone(),
                    actual: batch.basis_anchor.site_lineage.clone(),
                });
            }
            if batch.new_anchor.site_lineage != metadata.site_lineage {
                return Err(ReplayBundleError::BatchLineageMismatch {
                    expected: metadata.site_lineage.clone(),
                    actual: batch.new_anchor.site_lineage.clone(),
                });
            }
            let expected_seq = batch.basis_anchor.commit_sequence.checked_add(1).ok_or(
                ReplayBundleError::BatchSequenceInvalid {
                    expected: u64::MAX,
                    actual: batch.new_anchor.commit_sequence,
                },
            )?;
            if batch.new_anchor.commit_sequence != expected_seq {
                return Err(ReplayBundleError::BatchSequenceInvalid {
                    expected: expected_seq,
                    actual: batch.new_anchor.commit_sequence,
                });
            }
            if idx > 0 {
                let prev_anchor = &batches[idx - 1].new_anchor;
                if &batch.basis_anchor != prev_anchor {
                    return Err(ReplayBundleError::BatchDiscontinuousAnchor {
                        sequence: batch.new_anchor.commit_sequence,
                        expected: Box::new(prev_anchor.clone()),
                        actual: Box::new(batch.basis_anchor.clone()),
                    });
                }
            }
        }

        // Validate objects, hashing payloads, and index by digest
        let mut objects_by_digest = BTreeMap::new();
        for (idx, obj) in objects.iter().enumerate() {
            if obj.digest.is_laboratory() {
                return Err(ReplayBundleError::Contract(ContractError::InvalidDigest));
            }
            if obj.payload.len() > limits.max_object_bytes {
                return Err(ReplayBundleError::BoundExceeded("object_payload"));
            }
            let computed = ContentDigest::sha256(&obj.payload);
            if computed != obj.digest {
                return Err(ReplayBundleError::ObjectDigestMismatch {
                    object_id: obj.object_id.clone(),
                    expected: obj.digest,
                    computed,
                });
            }
            if objects_by_digest.insert(obj.digest, idx).is_some() {
                return Err(ReplayBundleError::DuplicateObject(obj.digest));
            }
        }

        // Verify Manifest Closure: every digest referenced in batches must exist in objects with
        // matching plane, and a delta's payload object must carry the delta's ObjectId.
        let mut referenced = BTreeSet::new();
        for batch in &batches {
            for delta in &batch.deltas {
                let payload_idx = objects_by_digest.get(&delta.payload_digest).ok_or(
                    ReplayBundleError::BrokenManifestClosure {
                        missing_digest: delta.payload_digest,
                    },
                )?;
                let payload_obj = &objects[*payload_idx];
                if payload_obj.plane != delta.plane {
                    return Err(ReplayBundleError::ObjectPlaneMismatch {
                        digest: delta.payload_digest,
                        expected: delta.plane,
                        actual: payload_obj.plane,
                    });
                }
                if payload_obj.object_id != delta.object_id {
                    return Err(ReplayBundleError::ObjectIdMismatch {
                        digest: delta.payload_digest,
                        expected: delta.object_id.clone(),
                        actual: payload_obj.object_id.clone(),
                    });
                }
                referenced.insert(delta.payload_digest);

                if let Some(witness) = delta.witness_digest {
                    let witness_idx = objects_by_digest.get(&witness).ok_or(
                        ReplayBundleError::BrokenManifestClosure {
                            missing_digest: witness,
                        },
                    )?;
                    let witness_obj = &objects[*witness_idx];
                    if witness_obj.plane != delta.plane {
                        return Err(ReplayBundleError::ObjectPlaneMismatch {
                            digest: witness,
                            expected: delta.plane,
                            actual: witness_obj.plane,
                        });
                    }
                    referenced.insert(witness);
                }
            }
            for child in &batch.children {
                let child_idx = objects_by_digest.get(child).ok_or(
                    ReplayBundleError::BrokenManifestClosure {
                        missing_digest: *child,
                    },
                )?;
                let child_obj = &objects[*child_idx];
                if child_obj.plane != Plane::Authority {
                    return Err(ReplayBundleError::ObjectPlaneMismatch {
                        digest: *child,
                        expected: Plane::Authority,
                        actual: child_obj.plane,
                    });
                }
                referenced.insert(*child);
            }
        }

        // Verify manifest root: it must commit to exactly the carried object set, either as the
        // final batch's state root or as an Authority manifest object listing the set.
        let final_state_root = batches
            .last()
            .map(|b| b.new_anchor.state_root)
            .ok_or(ReplayBundleError::EmptyBundle)?;
        if manifest_root == final_state_root {
            // The final state root commits to the batch history, and the batch history commits
            // to exactly the referenced digests: every catalog object must be one of them.
            if let Some(orphan) = objects.iter().find(|obj| !referenced.contains(&obj.digest)) {
                return Err(ReplayBundleError::UnreferencedObject {
                    digest: orphan.digest,
                });
            }
        } else {
            // The manifest root names an Authority object whose payload is the canonical listing
            // of every other catalog object; its digest therefore commits to exactly that set.
            let root_idx = objects_by_digest.get(&manifest_root).ok_or(
                ReplayBundleError::BrokenManifestClosure {
                    missing_digest: manifest_root,
                },
            )?;
            let root_obj = &objects[*root_idx];
            if root_obj.plane != Plane::Authority {
                return Err(ReplayBundleError::InvalidManifestRoot(manifest_root));
            }
            let carried =
                object_set_listing(objects.iter().filter(|obj| obj.digest != manifest_root));
            if root_obj.payload != carried {
                return Err(ReplayBundleError::ManifestObjectSetMismatch {
                    manifest_root,
                    carried_set: ContentDigest::sha256(&carried),
                });
            }
        }

        Ok(Self {
            manifest_root,
            metadata,
            fault_schedule,
            batches,
            objects,
            objects_by_digest,
        })
    }

    /// Manifest root digest.
    #[must_use]
    pub const fn manifest_root(&self) -> ContentDigest {
        self.manifest_root
    }

    /// Replay environment metadata.
    #[must_use]
    pub const fn metadata(&self) -> &ReplayMetadata {
        &self.metadata
    }

    /// Deployment lineage.
    #[must_use]
    pub fn site_lineage(&self) -> &str {
        &self.metadata.site_lineage
    }

    /// Fault schedule.
    #[must_use]
    pub const fn fault_schedule(&self) -> &ReplayFaultSchedule {
        &self.fault_schedule
    }

    /// Ordered batches in canonical sequence.
    #[must_use]
    pub fn batches(&self) -> &[EvidenceDeltaBatch] {
        &self.batches
    }

    /// Verified immutable objects in the catalog.
    #[must_use]
    pub fn objects(&self) -> &[ReplayObject] {
        &self.objects
    }

    /// Retrieves an object entry by its content digest.
    #[must_use]
    pub fn object_by_digest(&self, digest: &ContentDigest) -> Option<&ReplayObject> {
        let idx = self.objects_by_digest.get(digest)?;
        self.objects.get(*idx)
    }

    /// Evaluates the fault schedule directives against the canonical batch sequence,
    /// returning the perturbed batch sequence for replay execution.
    #[must_use]
    pub fn scheduled_batches(&self) -> Vec<EvidenceDeltaBatch> {
        if self.fault_schedule.directives.is_empty() {
            return self.batches.clone();
        }

        let mut directives_by_seq: BTreeMap<u64, &ReplayFaultDirective> = BTreeMap::new();
        for dir in &self.fault_schedule.directives {
            directives_by_seq.insert(dir.source_sequence, dir);
        }

        let mut result = Vec::new();
        let mut delayed: Vec<(usize, EvidenceDeltaBatch)> = Vec::new();

        for batch in &self.batches {
            let seq = batch.new_anchor.commit_sequence;

            let mut i = 0;
            while i < delayed.len() {
                if delayed[i].0 <= result.len() {
                    let (_, delayed_batch) = delayed.remove(i);
                    result.push(delayed_batch);
                } else {
                    i += 1;
                }
            }

            match directives_by_seq.get(&seq).map(|d| d.action) {
                Some(ReplayFaultAction::Drop) => {
                    // Omit batch from replay
                }
                Some(ReplayFaultAction::Duplicate { copies }) => {
                    result.push(batch.clone());
                    for _ in 0..copies {
                        result.push(batch.clone());
                    }
                }
                Some(ReplayFaultAction::Corrupt { mutation_tag }) => {
                    let mut corrupted = batch.clone();
                    corrupted.batch_digest = ContentDigest::sha256(&[mutation_tag]);
                    result.push(corrupted);
                }
                Some(ReplayFaultAction::Delay { ticks }) => {
                    let max_shift = self.fault_schedule.reorder_window.max(1);
                    let shift = (ticks as usize).clamp(1, max_shift);
                    let release_at = result.len() + shift;
                    delayed.push((release_at, batch.clone()));
                }
                Some(ReplayFaultAction::Pass) | None => {
                    result.push(batch.clone());
                }
            }
        }

        delayed.sort_by_key(|(rel, _)| *rel);
        for (_, delayed_batch) in delayed {
            result.push(delayed_batch);
        }

        result
    }

    /// Canonical domain-separated digest over the canonical serialized body (excluding trailer).
    pub fn digest(&self) -> Result<ContentDigest, ReplayBundleError> {
        self.digest_with_limits(&ReplayBundleLimits::default())
    }

    /// Canonical domain-separated digest over the canonical serialized body with explicit limits (excluding trailer).
    pub fn digest_with_limits(
        &self,
        limits: &ReplayBundleLimits,
    ) -> Result<ContentDigest, ReplayBundleError> {
        let body = ReplayBundleWriter::to_body_bytes(self, limits)?;
        Ok(replay_bundle_digest(&body))
    }

    /// Replays the scheduled batch history through a [`LedgerOracle`].
    ///
    /// The oracle's head anchor must match the basis anchor of the first scheduled batch.
    /// Returns the receipt for the final committed batch.
    pub fn replay_through_oracle(
        &self,
        oracle: &mut LedgerOracle,
    ) -> Result<CommitReceipt, ReplayBundleError> {
        let scheduled = self.scheduled_batches();
        let first_batch = scheduled.first().ok_or(ReplayBundleError::EmptyBundle)?;
        if oracle.head_anchor() != &first_batch.basis_anchor {
            return Err(ReplayBundleError::BatchDiscontinuousAnchor {
                sequence: first_batch.basis_anchor.commit_sequence,
                expected: Box::new(oracle.head_anchor().clone()),
                actual: Box::new(first_batch.basis_anchor.clone()),
            });
        }

        let mut last_receipt = None;
        for batch in scheduled {
            let staged = oracle.stage(batch)?;
            let receipt = oracle.commit(staged)?;
            last_receipt = Some(receipt);
        }

        let receipt = last_receipt.ok_or(ReplayBundleError::EmptyBundle)?;

        let final_state_root = self
            .batches
            .last()
            .map(|b| b.new_anchor.state_root)
            .ok_or(ReplayBundleError::EmptyBundle)?;
        if self.manifest_root == final_state_root && receipt.anchor.state_root != self.manifest_root
        {
            return Err(ReplayBundleError::ManifestRootMismatch {
                expected: self.manifest_root,
                actual: receipt.anchor.state_root,
            });
        }

        Ok(receipt)
    }

    /// Creates a fresh [`LedgerOracle`] at genesis, replays the scheduled batch history
    /// through [`Self::replay_through_oracle`], and returns the resulting oracle.
    ///
    /// The first batch must start at genesis (`commit_sequence == 0`). For historical
    /// windows starting at sequence N > 0, use [`Self::replay_through_oracle`] with an
    /// oracle already advanced to the bundle's basis anchor.
    pub fn replay(&self) -> Result<LedgerOracle, ReplayBundleError> {
        let limits = OracleLimits::new(MAX_REPLAY_BATCHES + 1, MAX_REPLAY_OBJECTS + 1)?;
        let mut oracle = LedgerOracle::new(&self.metadata.site_lineage, limits)?;
        self.replay_through_oracle(&mut oracle)?;
        Ok(oracle)
    }

    /// Stages and verifies all referenced object payloads into an explicit [`StagingSpool`].
    pub fn spool_objects(
        &self,
        spool: &mut StagingSpool,
    ) -> Result<Vec<StageReceipt>, ReplayBundleError> {
        let mut receipts = Vec::with_capacity(self.objects.len());
        for obj in &self.objects {
            let receipt = spool.stage_bytes(&obj.payload)?;
            spool.verify(receipt.digest)?;
            receipts.push(receipt);
        }
        Ok(receipts)
    }
}

/// Serializes replay bundles into the canonical v1 binary format and writes them crash-safely.
pub struct ReplayBundleWriter;

impl ReplayBundleWriter {
    /// Encodes a replay bundle into binary bytes.
    pub fn to_bytes(bundle: &ReplayBundle) -> Result<Vec<u8>, ReplayBundleError> {
        Self::to_bytes_with_limits(bundle, &ReplayBundleLimits::default())
    }

    /// Encodes a replay bundle with explicit limits.
    pub fn to_bytes_with_limits(
        bundle: &ReplayBundle,
        limits: &ReplayBundleLimits,
    ) -> Result<Vec<u8>, ReplayBundleError> {
        let body = Self::to_body_bytes(bundle, limits)?;
        let body_digest = replay_bundle_digest(&body);

        let mut out = body;
        // Trailer: algorithm tag 1 (SHA-256) + 32 bytes digest
        out.push(1);
        out.extend_from_slice(&body_digest.bytes());

        if out.len() > limits.max_total_bytes {
            return Err(ReplayBundleError::BoundExceeded("total_bytes"));
        }

        Ok(out)
    }

    /// Writes a replay bundle atomically and crash-safely to a file path.
    ///
    /// Uses the host filesystem through [`Self::write_to_path_with_io`]; see it for the durable,
    /// error, and indeterminate outcomes.
    pub fn write_to_path(
        path: &Path,
        bundle: &ReplayBundle,
    ) -> Result<ReplayBundleReceipt, ReplayBundleError> {
        Self::write_to_path_with_limits(path, bundle, &ReplayBundleLimits::default())
    }

    /// Writes a replay bundle atomically with explicit limits through the host filesystem.
    pub fn write_to_path_with_limits(
        path: &Path,
        bundle: &ReplayBundle,
        limits: &ReplayBundleLimits,
    ) -> Result<ReplayBundleReceipt, ReplayBundleError> {
        Self::write_to_path_with_io(path, bundle, limits, &HostSpoolIo)
    }

    /// Writes a replay bundle atomically, performing every filesystem call through `io`.
    ///
    /// The target must not exist. The bytes are staged in a fresh sibling file (`create_new`,
    /// bounded names), the staged file is fsynced, renamed onto the target, and the parent
    /// directory is fsynced. The receipt is returned only after all of these succeed; no other
    /// outcome is durable.
    ///
    /// # Errors
    ///
    /// - [`ReplayBundleError::TargetExists`]: `path` already exists; nothing is written.
    /// - [`ReplayBundleError::Io`]: staging, or a rename that did not move the staged file,
    ///   failed. The staged file is removed and `path` is still absent.
    /// - [`ReplayBundleError::Indeterminate`]: the rename reported failure after the staged file
    ///   left its name, or the parent-directory fsync failed after the rename. The file at `path`
    ///   is removed as rollback and [`ReplayWriteRollback`] reports whether that succeeded.
    pub fn write_to_path_with_io(
        path: &Path,
        bundle: &ReplayBundle,
        limits: &ReplayBundleLimits,
        io: &dyn SpoolIo,
    ) -> Result<ReplayBundleReceipt, ReplayBundleError> {
        let bytes = Self::to_bytes_with_limits(bundle, limits)?;
        let body_len = bytes.len() - REPLAY_TRAILER_LEN;
        let bundle_digest = replay_bundle_digest(&bytes[..body_len]);

        // A bundle is immutable: never replace an existing file. This also makes the rollback
        // below exact, because any file at `path` after the rename can only be this write's.
        match io.symlink_metadata(path) {
            Ok(_) => {
                return Err(ReplayBundleError::TargetExists {
                    path: path.to_path_buf(),
                });
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => {
                return Err(ReplayBundleError::Io {
                    operation: "inspect_target",
                    kind: error.kind(),
                });
            }
        }

        let (temp_path, mut file) = create_replay_temp(io, path, bundle_digest)?;
        let staged = write_all_through(io, &mut file, &bytes)
            .map_err(|error| ReplayBundleError::Io {
                operation: "write_temp_file",
                kind: error.kind(),
            })
            .and_then(|()| {
                io.sync_file(&file).map_err(|error| ReplayBundleError::Io {
                    operation: "sync_temp_file",
                    kind: error.kind(),
                })
            });
        drop(file);
        if let Err(error) = staged {
            // Nothing is visible yet; the staged file was created by this call.
            let _ = io.remove_file(&temp_path);
            return Err(error);
        }

        if let Err(error) = io.rename(&temp_path, path) {
            return Err(rollback_failed_rename(io, &temp_path, path, error.kind()));
        }

        if let Err(error) = io.sync_directory(parent_directory(path)) {
            return Err(ReplayBundleError::Indeterminate {
                path: path.to_path_buf(),
                operation: "sync_parent_dir",
                kind: error.kind(),
                rollback: remove_visible_bundle(io, path),
            });
        }

        Ok(ReplayBundleReceipt {
            bundle_digest,
            manifest_root: bundle.manifest_root,
            batch_count: bundle.batches.len(),
            object_count: bundle.objects.len(),
            total_bytes: bytes.len(),
        })
    }

    fn to_body_bytes(
        bundle: &ReplayBundle,
        limits: &ReplayBundleLimits,
    ) -> Result<Vec<u8>, ReplayBundleError> {
        if bundle.batches.is_empty() {
            return Err(ReplayBundleError::EmptyBundle);
        }
        if bundle.batches.len() > limits.max_batches {
            return Err(ReplayBundleError::BoundExceeded("batches"));
        }
        if bundle.objects.len() > limits.max_objects {
            return Err(ReplayBundleError::BoundExceeded("objects"));
        }
        if bundle.fault_schedule.directives.len() > limits.max_fault_directives {
            return Err(ReplayBundleError::BoundExceeded("fault_directives"));
        }
        if bundle.fault_schedule.reorder_window > limits.max_fault_reorder_window {
            return Err(ReplayBundleError::BoundExceeded("fault_reorder_window"));
        }

        let mut out = Vec::new();

        // Magic and version
        out.extend_from_slice(&REPLAY_BUNDLE_MAGIC);
        out.extend_from_slice(&REPLAY_BUNDLE_FORMAT_VERSION.to_be_bytes());

        // Domain tag
        encode_text(&mut out, REPLAY_BUNDLE_DOMAIN, limits)?;

        // Manifest root digest (1 byte algorithm tag 1 for SHA-256 + 32 bytes)
        out.push(1);
        out.extend_from_slice(&bundle.manifest_root.bytes());

        // Metadata
        encode_text(&mut out, &bundle.metadata.site_lineage, limits)?;
        out.extend_from_slice(&bundle.metadata.seed.to_be_bytes());
        out.extend_from_slice(&bundle.metadata.schema_generation.to_be_bytes());
        out.extend_from_slice(&bundle.metadata.policy_generation.to_be_bytes());
        out.extend_from_slice(&bundle.metadata.model_generation.to_be_bytes());
        out.extend_from_slice(&bundle.metadata.device_generation.to_be_bytes());

        // Fault schedule
        out.extend_from_slice(&bundle.fault_schedule.seed.to_be_bytes());
        out.extend_from_slice(&(bundle.fault_schedule.reorder_window as u32).to_be_bytes());
        out.extend_from_slice(&(bundle.fault_schedule.directives.len() as u32).to_be_bytes());
        for directive in &bundle.fault_schedule.directives {
            out.extend_from_slice(&directive.source_sequence.to_be_bytes());
            match directive.action {
                ReplayFaultAction::Pass => out.push(0),
                ReplayFaultAction::Drop => out.push(1),
                ReplayFaultAction::Delay { ticks } => {
                    out.push(2);
                    out.extend_from_slice(&ticks.to_be_bytes());
                }
                ReplayFaultAction::Duplicate { copies } => {
                    out.push(3);
                    out.push(copies);
                }
                ReplayFaultAction::Corrupt { mutation_tag } => {
                    out.push(4);
                    out.push(mutation_tag);
                }
            }
        }

        // Batches
        out.extend_from_slice(&(bundle.batches.len() as u32).to_be_bytes());
        for batch in &bundle.batches {
            let encoded = encode_batch(batch)?;
            out.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
            out.extend_from_slice(&encoded);
        }

        // Objects
        out.extend_from_slice(&(bundle.objects.len() as u32).to_be_bytes());
        for obj in &bundle.objects {
            encode_text(&mut out, obj.object_id.as_str(), limits)?;
            out.push(1); // algorithm SHA-256
            out.extend_from_slice(&obj.digest.bytes());
            out.push(match obj.plane {
                Plane::Authority => 0,
                Plane::Cognition => 1,
                Plane::Effect => 2,
            });
            if obj.payload.len() > limits.max_object_bytes {
                return Err(ReplayBundleError::BoundExceeded("object_payload"));
            }
            out.extend_from_slice(&(obj.payload.len() as u32).to_be_bytes());
            out.extend_from_slice(&obj.payload);
        }

        Ok(out)
    }
}

/// Reads and verifies replay bundles from binary bytes or file paths.
pub struct ReplayBundleReader;

impl ReplayBundleReader {
    /// Reads and verifies a replay bundle from a byte slice with default limits.
    pub fn from_bytes(bytes: &[u8]) -> Result<ReplayBundle, ReplayBundleError> {
        Self::from_bytes_with_limits(bytes, &ReplayBundleLimits::default())
    }

    /// Reads and verifies a replay bundle from a byte slice with explicit limits.
    pub fn from_bytes_with_limits(
        bytes: &[u8],
        limits: &ReplayBundleLimits,
    ) -> Result<ReplayBundle, ReplayBundleError> {
        if bytes.len() > limits.max_total_bytes {
            return Err(ReplayBundleError::BoundExceeded("total_bytes"));
        }
        if bytes.len() < REPLAY_TRAILER_LEN + 8 + 2 + 4 + REPLAY_BUNDLE_DOMAIN.len() + 33 {
            return Err(ReplayBundleError::UnexpectedEof);
        }

        // Trailer verification
        let body_len = bytes.len() - REPLAY_TRAILER_LEN;
        let body = &bytes[..body_len];
        let trailer = &bytes[body_len..];

        let trailer_alg = trailer[0];
        if trailer_alg != 1 {
            return Err(ReplayBundleError::InvalidTag {
                field: "trailer_algorithm",
                tag: trailer_alg,
            });
        }
        let mut expected_bytes = [0_u8; 32];
        expected_bytes.copy_from_slice(&trailer[1..33]);
        let expected_digest = ContentDigest::new(DigestAlgorithm::Sha256, expected_bytes);
        let computed_digest = replay_bundle_digest(body);

        if computed_digest != expected_digest {
            return Err(ReplayBundleError::ChecksumMismatch {
                expected: expected_digest,
                computed: computed_digest,
            });
        }

        let mut cursor = 0;

        // Magic
        let magic = read_exact_array::<8>(body, &mut cursor)?;
        if magic != REPLAY_BUNDLE_MAGIC {
            return Err(ReplayBundleError::InvalidMagic(magic));
        }

        // Version
        let version = read_u16(body, &mut cursor)?;
        if version != REPLAY_BUNDLE_FORMAT_VERSION {
            return Err(ReplayBundleError::UnsupportedVersion(version));
        }

        // Domain tag
        let domain = read_text(body, &mut cursor, limits)?;
        if domain != REPLAY_BUNDLE_DOMAIN {
            return Err(ReplayBundleError::InvalidDomain(domain));
        }

        // Manifest root digest
        let root_alg = read_u8(body, &mut cursor)?;
        if root_alg != 1 {
            return Err(ReplayBundleError::InvalidTag {
                field: "manifest_root_algorithm",
                tag: root_alg,
            });
        }
        let root_bytes = read_exact_array::<32>(body, &mut cursor)?;
        let manifest_root = ContentDigest::new(DigestAlgorithm::Sha256, root_bytes);

        // Metadata
        let site_lineage = read_text(body, &mut cursor, limits)?;
        let seed = read_u64(body, &mut cursor)?;
        let schema_generation = read_u64(body, &mut cursor)?;
        let policy_generation = read_u64(body, &mut cursor)?;
        let model_generation = read_u64(body, &mut cursor)?;
        let device_generation = read_u64(body, &mut cursor)?;

        let metadata = ReplayMetadata {
            site_lineage,
            seed,
            schema_generation,
            policy_generation,
            model_generation,
            device_generation,
        };

        // Fault schedule
        let fault_seed = read_u64(body, &mut cursor)?;
        let reorder_window = read_u32(body, &mut cursor)? as usize;
        if reorder_window > limits.max_fault_reorder_window {
            return Err(ReplayBundleError::BoundExceeded("fault_reorder_window"));
        }
        let directive_count = read_u32(body, &mut cursor)? as usize;
        if directive_count > limits.max_fault_directives {
            return Err(ReplayBundleError::BoundExceeded("fault_directives"));
        }
        let mut directives =
            Vec::with_capacity(directive_count.min(body.len().saturating_sub(cursor) / 9));
        for _ in 0..directive_count {
            let source_sequence = read_u64(body, &mut cursor)?;
            let action_tag = read_u8(body, &mut cursor)?;
            let action = match action_tag {
                0 => ReplayFaultAction::Pass,
                1 => ReplayFaultAction::Drop,
                2 => {
                    let ticks = read_u32(body, &mut cursor)?;
                    ReplayFaultAction::Delay { ticks }
                }
                3 => {
                    let copies = read_u8(body, &mut cursor)?;
                    ReplayFaultAction::Duplicate { copies }
                }
                4 => {
                    let mutation_tag = read_u8(body, &mut cursor)?;
                    ReplayFaultAction::Corrupt { mutation_tag }
                }
                other => {
                    return Err(ReplayBundleError::InvalidTag {
                        field: "fault_action",
                        tag: other,
                    });
                }
            };
            directives.push(ReplayFaultDirective {
                source_sequence,
                action,
            });
        }
        let fault_schedule = ReplayFaultSchedule {
            seed: fault_seed,
            reorder_window,
            directives,
        };

        // Batches
        let batch_count = read_u32(body, &mut cursor)? as usize;
        if batch_count == 0 {
            return Err(ReplayBundleError::EmptyBundle);
        }
        if batch_count > limits.max_batches {
            return Err(ReplayBundleError::BoundExceeded("batches"));
        }
        let mut batches =
            Vec::with_capacity(batch_count.min(body.len().saturating_sub(cursor) / 4));
        for _ in 0..batch_count {
            let batch_bytes_len = read_u32(body, &mut cursor)? as usize;
            let batch_bytes = read_slice(body, &mut cursor, batch_bytes_len)?;
            let batch = decode_batch(batch_bytes)?;
            batches.push(batch);
        }

        // Objects
        let object_count = read_u32(body, &mut cursor)? as usize;
        if object_count > limits.max_objects {
            return Err(ReplayBundleError::BoundExceeded("objects"));
        }
        let mut objects =
            Vec::with_capacity(object_count.min(body.len().saturating_sub(cursor) / 43));
        for _ in 0..object_count {
            let object_id_str = read_text(body, &mut cursor, limits)?;
            let object_id = ObjectId::parse(object_id_str)?;
            let digest_alg = read_u8(body, &mut cursor)?;
            if digest_alg != 1 {
                return Err(ReplayBundleError::InvalidTag {
                    field: "object_digest_algorithm",
                    tag: digest_alg,
                });
            }
            let digest_bytes = read_exact_array::<32>(body, &mut cursor)?;
            let digest = ContentDigest::new(DigestAlgorithm::Sha256, digest_bytes);
            let plane_tag = read_u8(body, &mut cursor)?;
            let plane = match plane_tag {
                0 => Plane::Authority,
                1 => Plane::Cognition,
                2 => Plane::Effect,
                other => {
                    return Err(ReplayBundleError::InvalidTag {
                        field: "plane",
                        tag: other,
                    });
                }
            };
            let payload_len = read_u32(body, &mut cursor)? as usize;
            if payload_len > limits.max_object_bytes {
                return Err(ReplayBundleError::BoundExceeded("object_payload"));
            }
            let payload = read_slice(body, &mut cursor, payload_len)?.to_vec();
            objects.push(ReplayObject {
                object_id,
                digest,
                plane,
                payload,
            });
        }

        if cursor != body.len() {
            return Err(ReplayBundleError::TrailingBytes);
        }

        ReplayBundle::new_with_limits(
            manifest_root,
            metadata,
            fault_schedule,
            batches,
            objects,
            limits,
        )
    }

    /// Reads and verifies a replay bundle directly from a file path.
    pub fn read_from_path(path: &Path) -> Result<ReplayBundle, ReplayBundleError> {
        Self::read_from_path_with_limits(path, &ReplayBundleLimits::default())
    }

    /// Reads and verifies a replay bundle directly from a file path with explicit limits.
    pub fn read_from_path_with_limits(
        path: &Path,
        limits: &ReplayBundleLimits,
    ) -> Result<ReplayBundle, ReplayBundleError> {
        let link_meta = std::fs::symlink_metadata(path).map_err(|e| ReplayBundleError::Io {
            operation: "file_metadata",
            kind: e.kind(),
        })?;
        if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
            return Err(ReplayBundleError::Io {
                operation: "file_metadata",
                kind: std::io::ErrorKind::InvalidInput,
            });
        }
        let file = File::open(path).map_err(|e| ReplayBundleError::Io {
            operation: "open_file",
            kind: e.kind(),
        })?;
        let metadata = file.metadata().map_err(|e| ReplayBundleError::Io {
            operation: "file_metadata",
            kind: e.kind(),
        })?;
        if !metadata.file_type().is_file() {
            return Err(ReplayBundleError::Io {
                operation: "file_metadata",
                kind: std::io::ErrorKind::InvalidInput,
            });
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if link_meta.dev() != metadata.dev() || link_meta.ino() != metadata.ino() {
                return Err(ReplayBundleError::Io {
                    operation: "file_metadata",
                    kind: std::io::ErrorKind::InvalidInput,
                });
            }
        }
        if metadata.len() > limits.max_total_bytes as u64 {
            return Err(ReplayBundleError::BoundExceeded("total_bytes"));
        }
        let file_len = usize::try_from(metadata.len())
            .map_err(|_| ReplayBundleError::BoundExceeded("total_bytes"))?;
        let mut bytes = Vec::with_capacity(file_len.min(64 * 1024));
        let read_cap = (limits.max_total_bytes as u64).saturating_add(1);
        file.take(read_cap)
            .read_to_end(&mut bytes)
            .map_err(|e| ReplayBundleError::Io {
                operation: "read_file",
                kind: e.kind(),
            })?;
        if bytes.len() > limits.max_total_bytes {
            return Err(ReplayBundleError::BoundExceeded("total_bytes"));
        }
        Self::from_bytes_with_limits(&bytes, limits)
    }
}

fn encode_text(
    out: &mut Vec<u8>,
    text: &str,
    limits: &ReplayBundleLimits,
) -> Result<(), ReplayBundleError> {
    if text.len() > limits.max_text_bytes {
        return Err(ReplayBundleError::BoundExceeded("text"));
    }
    out.extend_from_slice(&(text.len() as u32).to_be_bytes());
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

fn read_u8(buf: &[u8], cursor: &mut usize) -> Result<u8, ReplayBundleError> {
    let end = cursor
        .checked_add(1)
        .filter(|&end| end <= buf.len())
        .ok_or(ReplayBundleError::UnexpectedEof)?;
    let val = buf[*cursor];
    *cursor = end;
    Ok(val)
}

fn read_u16(buf: &[u8], cursor: &mut usize) -> Result<u16, ReplayBundleError> {
    let end = cursor
        .checked_add(2)
        .filter(|&end| end <= buf.len())
        .ok_or(ReplayBundleError::UnexpectedEof)?;
    let val = u16::from_be_bytes([buf[*cursor], buf[*cursor + 1]]);
    *cursor = end;
    Ok(val)
}

fn read_u32(buf: &[u8], cursor: &mut usize) -> Result<u32, ReplayBundleError> {
    let end = cursor
        .checked_add(4)
        .filter(|&end| end <= buf.len())
        .ok_or(ReplayBundleError::UnexpectedEof)?;
    let val = u32::from_be_bytes([
        buf[*cursor],
        buf[*cursor + 1],
        buf[*cursor + 2],
        buf[*cursor + 3],
    ]);
    *cursor = end;
    Ok(val)
}

fn read_u64(buf: &[u8], cursor: &mut usize) -> Result<u64, ReplayBundleError> {
    let end = cursor
        .checked_add(8)
        .filter(|&end| end <= buf.len())
        .ok_or(ReplayBundleError::UnexpectedEof)?;
    let mut bytes = [0_u8; 8];
    bytes.copy_from_slice(&buf[*cursor..end]);
    let val = u64::from_be_bytes(bytes);
    *cursor = end;
    Ok(val)
}

fn read_exact_array<const N: usize>(
    buf: &[u8],
    cursor: &mut usize,
) -> Result<[u8; N], ReplayBundleError> {
    let end = cursor
        .checked_add(N)
        .filter(|&end| end <= buf.len())
        .ok_or(ReplayBundleError::UnexpectedEof)?;
    let mut arr = [0_u8; N];
    arr.copy_from_slice(&buf[*cursor..end]);
    *cursor = end;
    Ok(arr)
}

fn read_slice<'a>(
    buf: &'a [u8],
    cursor: &mut usize,
    len: usize,
) -> Result<&'a [u8], ReplayBundleError> {
    let end = cursor
        .checked_add(len)
        .filter(|&end| end <= buf.len())
        .ok_or(ReplayBundleError::UnexpectedEof)?;
    let slice = &buf[*cursor..end];
    *cursor = end;
    Ok(slice)
}

fn read_text(
    buf: &[u8],
    cursor: &mut usize,
    limits: &ReplayBundleLimits,
) -> Result<String, ReplayBundleError> {
    let len = read_u32(buf, cursor)? as usize;
    if len > limits.max_text_bytes {
        return Err(ReplayBundleError::BoundExceeded("text"));
    }
    let slice = read_slice(buf, cursor, len)?;
    String::from_utf8(slice.to_vec()).map_err(|_| ReplayBundleError::InvalidUtf8)
}

#[cfg(test)]
mod regression_tests {
    use super::*;
    use fss_core::{CaptureInterval, EvidenceDelta, ReferenceLedger, TimestampNs};

    #[test]
    fn replay_bundle_refuses_laboratory_digests_without_stripping_quarantine_tag()
    -> Result<(), Box<dyn std::error::Error>> {
        let lineage = "site:replay-lab-guard";
        let payload = b"authority-payload".to_vec();
        let obj_id = ObjectId::parse("object:replay-lab:1")?;
        let obj = ReplayObject::new(obj_id.clone(), Plane::Authority, payload);
        let delta = EvidenceDelta {
            delta_id: "delta:1".to_owned(),
            family: "test_family".to_owned(),
            object_id: obj_id,
            prior_generation: None,
            new_generation: 1,
            validity: CaptureInterval::new(TimestampNs(10), TimestampNs(20))?,
            plane: Plane::Authority,
            payload_digest: obj.digest,
            witness_digest: None,
            operation_id: None,
        };
        let ledger = ReferenceLedger::new(lineage);
        let batch = ledger.prepare_batch(BatchId::parse("batch:replay-lab:1")?, vec![delta], [])?;
        let meta = ReplayMetadata {
            site_lineage: lineage.to_owned(),
            seed: 1,
            schema_generation: 1,
            policy_generation: 1,
            model_generation: 1,
            device_generation: 1,
        };
        let lab_root = batch.new_anchor.state_root.with_laboratory(true);
        let res = ReplayBundle::new(
            lab_root,
            meta.clone(),
            ReplayFaultSchedule::empty(1, 0),
            vec![batch.clone()],
            vec![obj.clone()],
        );
        assert!(matches!(
            res,
            Err(ReplayBundleError::InvalidManifestRoot(_))
        ));

        let mut lab_obj = obj;
        lab_obj.digest = lab_obj.digest.with_laboratory(true);
        let res_obj = ReplayBundle::new(
            batch.new_anchor.state_root,
            meta,
            ReplayFaultSchedule::empty(1, 0),
            vec![batch],
            vec![lab_obj],
        );
        assert!(matches!(
            res_obj,
            Err(ReplayBundleError::Contract(ContractError::InvalidDigest))
        ));
        Ok(())
    }
}
