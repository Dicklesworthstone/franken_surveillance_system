//! Content-addressed on-disk staging spool (FSS-017).
//!
//! # Layout
//!
//! ```text
//! <root>/LOCK                         exclusive owner lock, held for the spool's lifetime
//! <root>/objects/<64 hex>             one enveloped object per SHA-256 payload digest
//! <root>/staging/<64 hex>.<n>.tmp     in-flight writes, never readable as objects
//! <root>/verified/<64 hex>            empty durable verification hold for one object
//! ```
//!
//! # Verification holds
//!
//! [`StagingSpool::verify`] places a durable, empty hold file named by the object digest before it
//! reports [`SpoolObjectState::Verified`], and nothing removes it. `Verified` itself stays a
//! per-session state. Ordinary opens admit every object as `Staged` again; the explicit
//! [`StagingSpool::open_with_verified_recovery`] constructor instead retains this open's fresh
//! digest checks for objects whose durable holds have been confirmed. A hold alone is never proof of
//! intact bytes. A held object may back a publication decision, so
//! [`StagingSpool::discard_staged`] refuses it in every later session.
//! A hold whose object is gone is indexed as [`CorruptionKind::Vanished`]. A spool written before
//! holds existed has no `verified/` directory: nothing on disk says which of its objects were
//! verified, so the first open records a hold for every admitted object (building the directory
//! as `verified.tmp` and renaming it into place), and none of them can be discarded.
//!
//! # Publication lattice
//!
//! The spool owns only the first rungs of the staged → verified → visible → durable → replicated
//! → protected → retrievable lattice. [`SpoolObjectState::Staged`] means the exact bytes were
//! digest-checked on ingest, read back, renamed into place, and their directories fsynced.
//! [`SpoolObjectState::Verified`] additionally requires a fresh session-local rehash and durable
//! verification hold. Neither state is visible or durable in the publication sense: no root names
//! the object, and nothing here emits a [`crate::PublicationReceipt`]. Root-last publication
//! (FSS-018) consumes the spool only through [`VerifiedObjectCatalog`], which refuses anything not
//! verified and rechecks its current bytes.
//!
//! # Crash semantics
//!
//! Ingest is write → fsync → read-back → rename → fsync directories → index. A crash before the
//! rename leaves only a staging file. On reopen every staging file is classified as
//! [`OrphanedStaging`] and never admitted, even if its bytes happen to be a complete, valid
//! envelope. A crash after the rename leaves a complete object that reopen re-verifies and admits
//! as `Staged` by ordinary opens. Every object file is rehashed on open; corrupt ones are indexed
//! as [`SpoolObjectState::Corrupt`] and refuse every read. Unrecognized entries are reported as
//! [`ForeignEntry`] and never read, admitted, or deleted.
//!
//! # I/O authority
//!
//! Every filesystem call goes through the explicit [`SpoolIo`] capability the spool was opened
//! with, scoped by the root path. [`StagingSpool::open`] uses [`HostSpoolIo`];
//! [`StagingSpool::open_with_io`] accepts any capability, including the deterministic
//! [`FaultInjectingSpoolIo`]. A failed step before the rename never admits an object: the
//! staging file is removed or, if removal fails, charged and listed as an orphan. A failed or
//! ambiguous step at or after the rename is reported as [`SpoolError::StageIndeterminate`]
//! whenever the object name may be occupied.

mod capability;
mod error;
mod format;
mod read_budget;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, TryLockError};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use fss_core::{ContentDigest, DigestAlgorithm};

use crate::{ObjectError, VerifiedObjectCatalog};

pub use capability::{
    FaultInjectingSpoolIo, HostSpoolIo, RecordingSpoolIo, SpoolFaultPlan, SpoolIo, SpoolIoCall,
    SpoolLock,
};
pub use error::{CorruptionKind, SpoolError, SpoolIoOperation, SpoolLimitViolation, StagePhase};
pub use format::{
    SPOOL_OBJECT_FORMAT_VERSION, SPOOL_OBJECT_HEADER_LEN, SPOOL_OBJECT_MAGIC, encode_spool_object,
};
pub use read_budget::SpoolReadBudgetUsage;

/// Directory under the spool root holding enveloped objects.
pub const SPOOL_OBJECTS_DIR: &str = "objects";
/// Directory under the spool root holding in-flight staging files.
pub const SPOOL_STAGING_DIR: &str = "staging";
/// Lock file under the spool root.
pub const SPOOL_LOCK_FILE: &str = "LOCK";
/// Directory under the spool root holding durable verification holds.
pub const SPOOL_HOLDS_DIR: &str = "verified";
/// Directory under the spool root in which holds are recorded for a spool written before holds
/// existed, renamed onto [`SPOOL_HOLDS_DIR`] once complete.
pub const SPOOL_HOLDS_MIGRATION_DIR: &str = "verified.tmp";
/// Upper bound on distinct staging names tried for one digest.
pub const MAX_STAGING_NAME_ATTEMPTS: u32 = 16;
/// Consecutive [`io::ErrorKind::Interrupted`] write attempts at one buffer offset after which a
/// write loop gives up and returns a typed error instead of retrying.
///
/// `std::io::Write::write_all` retries `EINTR` without limit; the workspace forbids unbounded
/// retry, so the spool's staging write and the local publisher's record write retry an
/// interrupted attempt at most `MAX_INTERRUPTED_ATTEMPTS - 1` times at the same offset. A write
/// that accepts at least one byte resets the count, so a burst of signals during a long write is
/// absorbed at every offset while total work stays bounded by
/// `buffer_len * MAX_INTERRUPTED_ATTEMPTS` calls.
///
/// Eight is a deliberately small margin. An interrupted write has transferred nothing, so a
/// retry is always safe, and a single signal (for example `SIGCHLD` or a profiling timer)
/// interrupts at most one attempt; several coinciding signals are still absorbed. Eight
/// consecutive interruptions at the same offset mean the process is under a sustained signal
/// storm, and failing typed then is more useful to an operator than spinning.
pub const MAX_INTERRUPTED_ATTEMPTS: u32 = 8;

const STAGING_SUFFIX: &str = ".tmp";
const ROOT_SCAN_BOUND: usize = 64;
const DIGEST_HEX_LEN: usize = 64;

/// Resource bounds for one on-disk spool.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpoolLimits {
    /// Maximum indexed objects, including objects found corrupt on open.
    pub max_objects: usize,
    /// Maximum charged bytes: object payloads, corrupt entries, and orphaned staging files.
    pub max_total_bytes: u64,
    /// Maximum payload bytes for one object; at most [`crate::MAX_OBJECT_BYTES`].
    pub max_object_bytes: usize,
    /// Maximum entries listed from the objects, staging, or holds directory on open.
    pub max_scan_entries: usize,
}

impl SpoolLimits {
    /// Creates explicit spool bounds. They are validated by [`StagingSpool::open`].
    #[must_use]
    pub const fn new(
        max_objects: usize,
        max_total_bytes: u64,
        max_object_bytes: usize,
        max_scan_entries: usize,
    ) -> Self {
        Self {
            max_objects,
            max_total_bytes,
            max_object_bytes,
            max_scan_entries,
        }
    }

    /// Checks that the bounds are mutually consistent.
    pub fn validate(self) -> Result<Self, SpoolError> {
        if self.max_object_bytes > crate::MAX_OBJECT_BYTES {
            return Err(SpoolError::InvalidLimits(
                SpoolLimitViolation::ObjectBoundAboveFormatMaximum {
                    requested: self.max_object_bytes,
                    maximum: crate::MAX_OBJECT_BYTES,
                },
            ));
        }
        if self.max_scan_entries < self.max_objects {
            return Err(SpoolError::InvalidLimits(
                SpoolLimitViolation::ScanBoundBelowObjectBound {
                    max_scan_entries: self.max_scan_entries,
                    max_objects: self.max_objects,
                },
            ));
        }
        Ok(self)
    }
}

impl Default for SpoolLimits {
    fn default() -> Self {
        Self {
            max_objects: 65_536,
            max_total_bytes: 512 * 1024 * 1024,
            max_object_bytes: crate::MAX_OBJECT_BYTES,
            max_scan_entries: 131_072,
        }
    }
}

/// Local custody state of one indexed spool object. None of these states is published.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SpoolObjectState {
    /// Bytes were digest-checked on ingest (or rehashed on reopen) and are in place on disk.
    Staged,
    /// Exact bytes were rehashed in this spool session and the durable verification hold is
    /// in place. Ordinary opens require an explicit `verify`; `open_with_verified_recovery`
    /// may reuse its own fresh recovery scan, never a previous session's byte verdict.
    Verified,
    /// The bytes under this name cannot be trusted; every read fails closed.
    Corrupt(CorruptionKind),
}

/// Whether one `stage` call wrote new bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StageOutcome {
    /// New bytes were written and indexed as `Staged`.
    NewlyStaged,
    /// Identical bytes were already indexed; nothing was written and no quota was charged.
    AlreadyPresent,
}

/// Receipt for one successful `stage` call. It is not a publication receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StageReceipt {
    /// Content digest of the payload.
    pub digest: ContentDigest,
    /// Payload length in bytes.
    pub payload_len: u64,
    /// Whether this call wrote new bytes.
    pub outcome: StageOutcome,
    /// Object state after the call.
    pub state: SpoolObjectState,
}

/// Staging file left behind by an interrupted ingest. Never a valid object.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrphanedStaging {
    /// Path relative to the spool root.
    pub path: PathBuf,
    /// On-disk size charged against the byte quota until discarded.
    pub bytes: u64,
    /// Digest named by the staging file name. Untrusted and never verified.
    pub claimed_digest: ContentDigest,
}

/// Why an entry found on open is outside the spool's contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForeignReason {
    /// An entry in the spool root other than the objects, staging, and lock entries.
    UnexpectedRootEntry,
    /// A name that does not follow the object or staging naming grammar.
    UnrecognizedName,
    /// A staging name held by a directory, symlink, or other non-regular file.
    NotRegularFile,
}

/// Entry found on open that the spool will never read, admit, or delete.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForeignEntry {
    /// Path relative to the spool root.
    pub path: PathBuf,
    /// Classification.
    pub reason: ForeignReason,
}

/// Object found corrupt on open.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CorruptObject {
    /// Digest claimed by the object file name.
    pub digest: ContentDigest,
    /// Classified corruption.
    pub kind: CorruptionKind,
}

/// Deterministic classification of every spool entry observed on open, sorted by name.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SpoolRecoveryReport {
    /// Objects rehashed successfully by the recovery scan. The current state is available
    /// through [`StagingSpool::state`]; verified recovery can promote already-held objects.
    pub admitted: Vec<ContentDigest>,
    /// Objects whose bytes failed verification.
    pub corrupt: Vec<CorruptObject>,
    /// Staging files left by interrupted ingests.
    pub orphaned_staging: Vec<OrphanedStaging>,
    /// Entries outside the spool contract.
    pub foreign: Vec<ForeignEntry>,
}

impl SpoolRecoveryReport {
    /// True when every observed entry was a valid admitted object.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.corrupt.is_empty() && self.orphaned_staging.is_empty() && self.foreign.is_empty()
    }
}

/// Result of inspecting a spool without taking locks or creating directories.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SpoolInspection {
    /// Deterministic recovery report embedded from classification.
    pub report: SpoolRecoveryReport,
    /// Whether the spool predates the holds directory and requires migration.
    pub holds_migration_pending: bool,
    /// Whether any required directory (objects or staging) is missing.
    pub missing_layout: bool,
    /// Whether the recovered index or occupied bytes exceeds the configured bounds.
    pub over_capacity: bool,
}

impl SpoolInspection {
    /// True if the spool is completely clean with no pending migration, missing layout, or capacity violation.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.report.is_clean()
            && !self.holds_migration_pending
            && !self.missing_layout
            && !self.over_capacity
    }
}

/// What the shared classifier found in a spool root, before the open builds its index.
#[derive(Clone, Debug, Default)]
struct SpoolClassification {
    report: SpoolRecoveryReport,
    index: BTreeMap<ContentDigest, IndexedObject>,
    orphans: BTreeMap<OsString, OrphanedStaging>,
    index_bytes: u64,
    orphan_bytes: u64,
}

/// Receipt for discarding orphaned staging files.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DiscardReceipt {
    /// Number of orphaned staging files removed.
    pub removed: usize,
    /// Quota bytes released.
    pub released_bytes: u64,
}

/// Outcome of [`StagingSpool::remove_for_deletion`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeletionRemoval {
    /// The object and any hold were unlinked and the removal fsynced.
    Removed {
        /// Quota bytes released.
        released_bytes: u64,
    },
    /// The object was not indexed; nothing was touched.
    AlreadyAbsent,
}

/// Whether an object carries a durable verification hold.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Hold {
    /// No hold exists on disk.
    None,
    /// A hold may exist on disk but was not confirmed durable.
    Unconfirmed,
    /// A hold is durable on disk.
    Durable,
}

#[derive(Clone, Copy, Debug)]
struct IndexedObject {
    state: SpoolObjectState,
    /// Bytes this entry contributes to `index_bytes`, released exactly when it is discarded.
    charged: u64,
    /// Durable verification hold; any hold that is not `None` refuses discard.
    hold: Hold,
}

/// Why an object removal did not complete.
enum RemovalFailure {
    /// The entry is still present or was never touched; nothing changed.
    Settled(SpoolError),
    /// Whether the removal took effect is unknown.
    Indeterminate(SpoolError),
}

/// A failed read of one indexed object, keeping the observed length of a corrupt file.
enum ReadOutcome {
    Corrupt { kind: CorruptionKind, file_len: u64 },
    Spool(SpoolError),
}

enum ReadFailure {
    Corrupt {
        kind: CorruptionKind,
        file_len: u64,
    },
    Io {
        operation: SpoolIoOperation,
        kind: io::ErrorKind,
    },
}

/// Exclusive owner of one on-disk content-addressed staging spool.
#[derive(Debug)]
pub struct StagingSpool {
    io: Arc<dyn SpoolIo>,
    root: PathBuf,
    objects_dir: PathBuf,
    staging_dir: PathBuf,
    holds_dir: PathBuf,
    limits: SpoolLimits,
    index: BTreeMap<ContentDigest, IndexedObject>,
    orphans: BTreeMap<OsString, OrphanedStaging>,
    index_bytes: u64,
    orphan_bytes: u64,
    recovery: SpoolRecoveryReport,
    injected_crash: Option<StagePhase>,
    poisoned: bool,
    read_budget: read_budget::ReadBudget,
    // Keep ownership until every other spool field has been dropped.
    _lock: SpoolLock,
}

impl StagingSpool {
    /// Opens or creates a spool, takes its exclusive lock, and classifies every entry.
    ///
    /// Every object file is rehashed. Corrupt objects are indexed as `Corrupt`, staging files as
    /// orphans, and unrecognized entries as foreign; see [`Self::recovery_report`]. Any I/O
    /// failure while classifying fails the open rather than admitting an unverified entry.
    pub fn open(root: impl AsRef<Path>, limits: SpoolLimits) -> Result<Self, SpoolError> {
        Self::open_with_io(root, limits, Arc::new(HostSpoolIo))
    }

    /// Opens or creates a spool whose every filesystem call goes through `io`.
    ///
    /// Otherwise identical to [`Self::open`], which passes [`HostSpoolIo`].
    pub fn open_with_io(
        root: impl AsRef<Path>,
        limits: SpoolLimits,
        io: Arc<dyn SpoolIo>,
    ) -> Result<Self, SpoolError> {
        let limits = limits.validate()?;
        let root = root.as_ref().to_path_buf();
        io.create_dir_all(&root)
            .map_err(|error| io_error(SpoolIoOperation::CreateDirectory, &root, &error))?;
        let root_metadata = io
            .metadata(&root)
            .map_err(|error| io_error(SpoolIoOperation::Inspect, &root, &error))?;
        if !root_metadata.is_dir() {
            return Err(SpoolError::InvalidLayout { path: root });
        }
        let lock = acquire_lock(&io, &root)?;
        let objects_dir = root.join(SPOOL_OBJECTS_DIR);
        let staging_dir = root.join(SPOOL_STAGING_DIR);
        let holds_dir = root.join(SPOOL_HOLDS_DIR);
        let fresh = ensure_subdirectory(io.as_ref(), &objects_dir)?;
        ensure_subdirectory(io.as_ref(), &staging_dir)?;
        // A spool whose objects directory this open created cannot hold unheld verified objects,
        // so its holds directory is created directly. Any other spool without one predates holds.
        let legacy = if fresh {
            ensure_subdirectory(io.as_ref(), &holds_dir)?;
            false
        } else {
            match io.symlink_metadata(&holds_dir) {
                Ok(metadata) if metadata.file_type().is_dir() => false,
                Ok(_) => return Err(SpoolError::InvalidLayout { path: holds_dir }),
                Err(error) if error.kind() == io::ErrorKind::NotFound => true,
                Err(error) => {
                    return Err(io_error(SpoolIoOperation::Inspect, &holds_dir, &error));
                }
            }
        };
        io.sync_directory(&root)
            .map_err(|error| io_error(SpoolIoOperation::SyncDirectory, &root, &error))?;

        let layout = SpoolLayout {
            staging: true,
            objects: true,
            legacy,
        };
        let mut classification = classify_contents(io.as_ref(), &root, &limits, layout)?;
        if legacy {
            migrate_holds(
                io.as_ref(),
                &root,
                &holds_dir,
                &classification.report.admitted,
            )?;
        }
        let holds = scan_directory(io.as_ref(), &holds_dir, limits.max_scan_entries)?;
        apply_holds(
            &mut classification,
            holds
                .into_iter()
                .map(|(name, file_type)| (name, file_type.is_file()))
                .collect(),
        );

        let spool = Self {
            io,
            root,
            objects_dir,
            staging_dir,
            holds_dir,
            limits,
            index: classification.index,
            orphans: classification.orphans,
            index_bytes: classification.index_bytes,
            orphan_bytes: classification.orphan_bytes,
            recovery: classification.report,
            injected_crash: None,
            poisoned: false,
            read_budget: read_budget::ReadBudget::default(),
            _lock: lock,
        };
        spool.check_recovered_capacity()?;
        Ok(spool)
    }

    /// Opens with fresh recovery checks retained for already-held objects.
    ///
    /// Every object is still read and rehashed by [`Self::open_with_io`], under the same
    /// exclusive lock, I/O capability and resource bounds. Only an intact object with a
    /// confirmed durable hold (including a completed legacy migration) is promoted to
    /// `Verified`. Unheld objects remain `Staged`; corrupt or vanished objects remain
    /// `Corrupt`. No old on-disk byte verdict is trusted.
    ///
    /// This constructor lets immediate root recovery consume the scan once rather than
    /// rehashing a shared media object for every referencing root. Later byte checks never
    /// trust this earlier verdict: [`Self::read`], [`Self::verify`] and
    /// [`VerifiedObjectCatalog::require_verified`] continue to re-read and rehash bytes.
    /// Ordinary [`Self::open`] and [`Self::open_with_io`] retain their original semantics.
    pub fn open_with_verified_recovery(
        root: impl AsRef<Path>,
        limits: SpoolLimits,
        io: Arc<dyn SpoolIo>,
    ) -> Result<Self, SpoolError> {
        let mut spool = Self::open_with_io(root, limits, io)?;
        for entry in spool.index.values_mut() {
            if entry.state == SpoolObjectState::Staged && entry.hold == Hold::Durable {
                entry.state = SpoolObjectState::Verified;
            }
        }
        Ok(spool)
    }

    /// Restricts session-local verification eligibility to the supplied object set.
    ///
    /// This only demotes `Verified` entries outside `retained` to `Staged`. It never
    /// promotes an object, clears corruption, removes a durable hold, changes quota,
    /// revives a poisoned owner or performs I/O. A demoted held object remains protected
    /// from staged discard and needs an ordinary fresh `verify` before publication.
    ///
    /// An opening owner can use this after consuming fresh recovery checks to ensure
    /// unrelated, unpublished objects do not acquire verification eligibility merely
    /// because the spool scanned them. Work is bounded by the spool's indexed objects.
    pub fn retain_verification(&mut self, retained: &BTreeSet<ContentDigest>) {
        for (digest, entry) in &mut self.index {
            if entry.state == SpoolObjectState::Verified && !retained.contains(digest) {
                entry.state = SpoolObjectState::Staged;
            }
        }
    }

    /// Spool root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Configured bounds.
    #[must_use]
    pub const fn limits(&self) -> SpoolLimits {
        self.limits
    }

    /// Lowers the per-object payload bound for every later stage and read; never raises it.
    ///
    /// Returns the effective bound. Reads cap allocation at this bound before reading, so an
    /// indexed object longer than it is refused as [`SpoolError::Corrupt`] instead of loaded.
    /// The owner's lock, index, and recovery report are unchanged.
    pub fn tighten_max_object_bytes(&mut self, maximum: usize) -> usize {
        self.limits.max_object_bytes = self.limits.max_object_bytes.min(maximum);
        self.limits.max_object_bytes
    }

    /// Installs or tightens one cumulative allowance for this owner's indexed object reads.
    ///
    /// The first call starts accounting after opening recovery. Later calls take the minimum
    /// of the existing absolute cap and the supplied cap; they never reset consumed work or
    /// add a new allowance. A cap below already consumed work is installed and returns an error.
    /// Every indexed read, including verification and source/metadata/provenance reads, consumes
    /// the same allowance. Failed admitted reads remain charged. Directory/metadata/open
    /// syscalls, opening recovery and non-indexed staging writes are not counted.
    ///
    /// Byte reservations include the stored envelope header and one trailing-byte probe. The
    /// owner refuses excess work before accessing the object file and never widens its existing
    /// per-object bound. The cap lasts until this owner is dropped; it cannot be removed.
    pub fn tighten_read_budget(
        &mut self,
        bytes: u64,
        read_attempts: u64,
    ) -> Result<SpoolReadBudgetUsage, SpoolError> {
        self.require_live()?;
        self.read_budget.tighten(bytes, read_attempts)
    }

    /// Cumulative indexed-read reservations and remaining allowance for this open owner.
    #[must_use]
    pub fn read_budget_usage(&self) -> SpoolReadBudgetUsage {
        self.read_budget.usage()
    }

    /// Classification of every entry observed when this instance opened.
    #[must_use]
    pub const fn recovery_report(&self) -> &SpoolRecoveryReport {
        &self.recovery
    }

    /// Orphaned staging files still held, in name order, including staging files a failed ingest
    /// in this session could not remove.
    pub fn orphaned_staging(&self) -> impl Iterator<Item = &OrphanedStaging> {
        self.orphans.values()
    }

    /// Number of indexed objects, including corrupt ones.
    #[must_use]
    pub fn object_count(&self) -> usize {
        self.index.len()
    }

    /// Digests of every indexed object, including corrupt ones, in ascending digest order.
    pub fn digests(&self) -> impl Iterator<Item = ContentDigest> + '_ {
        self.index.keys().copied()
    }

    /// Bytes charged against the quota: indexed objects plus orphaned staging files.
    pub fn occupied_bytes(&self) -> Result<u64, SpoolError> {
        self.index_bytes
            .checked_add(self.orphan_bytes)
            .ok_or(SpoolError::AccountingOverflow)
    }

    /// Local state of one object, if indexed.
    #[must_use]
    pub fn state(&self, digest: ContentDigest) -> Option<SpoolObjectState> {
        self.index.get(&digest).map(|entry| entry.state)
    }

    /// Payload length recorded when an indexed object was staged or recovered.
    ///
    /// This is a bound for a subsequent read, not proof that the file remains
    /// unchanged. A read must still enforce that bound and verify the digest.
    pub fn indexed_payload_len(&self, digest: ContentDigest) -> Result<u64, SpoolError> {
        self.require_live()?;
        let entry = self.index.get(&digest).ok_or(SpoolError::Missing(digest))?;
        if let SpoolObjectState::Corrupt(kind) = entry.state {
            return Err(SpoolError::Corrupt { digest, kind });
        }
        Ok(entry.charged)
    }

    /// Path an object with this digest occupies, whether or not it is present.
    #[must_use]
    pub fn object_path(&self, digest: ContentDigest) -> PathBuf {
        self.objects_dir.join(digest_hex(digest))
    }

    /// Stages `payload` under the digest the caller declares for it.
    ///
    /// The payload must hash to `declared`. Restaging identical bytes is idempotent: it re-reads
    /// and rehashes the stored object, writes nothing, and charges no quota. Restaging under a
    /// digest whose stored bytes are corrupt fails with [`SpoolError::Corrupt`] and never
    /// overwrites them.
    ///
    /// A failure before the rename admits nothing; a staging file that cannot be removed is
    /// charged and listed in [`Self::orphaned_staging`]. A failure at or after the rename that may
    /// leave the object in place returns [`SpoolError::StageIndeterminate`], charges the bytes
    /// when the object name is observed occupied, and poisons this instance.
    pub fn stage(
        &mut self,
        declared: ContentDigest,
        payload: &[u8],
    ) -> Result<StageReceipt, SpoolError> {
        self.require_live()?;
        if declared.algorithm() != DigestAlgorithm::Sha256 {
            return Err(SpoolError::UnsupportedAlgorithm(declared.algorithm()));
        }
        if payload.len() > self.limits.max_object_bytes {
            return Err(SpoolError::ObjectTooLarge {
                length: payload.len(),
                maximum: self.limits.max_object_bytes,
            });
        }
        let computed = ContentDigest::sha256(payload);
        if computed != declared {
            return Err(SpoolError::DigestMismatch { declared, computed });
        }
        let payload_len = payload.len() as u64;
        if self.index.contains_key(&declared) {
            return self.restage_existing(declared, payload);
        }

        if self.index.len() >= self.limits.max_objects {
            return Err(SpoolError::ObjectCountLimit {
                current: self.index.len(),
                maximum: self.limits.max_objects,
            });
        }
        let current = self.occupied_bytes()?;
        let quota_error = SpoolError::ByteQuotaExceeded {
            current,
            requested: payload_len,
            maximum: self.limits.max_total_bytes,
        };
        let next_total = current
            .checked_add(payload_len)
            .ok_or_else(|| quota_error.clone())?;
        if next_total > self.limits.max_total_bytes {
            return Err(quota_error);
        }
        let next_index_bytes = self
            .index_bytes
            .checked_add(payload_len)
            .ok_or(SpoolError::AccountingOverflow)?;

        let target = self.object_path(declared);
        match self.io.symlink_metadata(&target) {
            Ok(_) => return Err(SpoolError::UnindexedEntry { path: target }),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(io_error(SpoolIoOperation::Inspect, &target, &error)),
        }

        let encoded = encode_spool_object(declared, payload)?;
        let (staging_name, staging_path, mut file) = self.create_staging_file(declared)?;
        let write_result = self.write_staging(&mut file, &staging_path, &encoded);
        drop(file);
        if let Err(error) = write_result {
            self.abandon_staging(declared, staging_name, &staging_path);
            return Err(error);
        }
        self.crash_point(StagePhase::AfterStagingWrite)?;

        match read_object_file(
            self.io.as_ref(),
            &staging_path,
            declared,
            self.limits.max_object_bytes,
        ) {
            Ok(read_back) if read_back == payload => {}
            Ok(_) => {
                self.abandon_staging(declared, staging_name, &staging_path);
                return Err(SpoolError::DigestCollision(declared));
            }
            Err(ReadFailure::Corrupt { kind, .. }) => {
                self.abandon_staging(declared, staging_name, &staging_path);
                return Err(SpoolError::IngestReadback {
                    digest: declared,
                    kind,
                });
            }
            Err(ReadFailure::Io { operation, kind }) => {
                self.abandon_staging(declared, staging_name, &staging_path);
                return Err(SpoolError::Io {
                    operation,
                    path: staging_path,
                    kind,
                });
            }
        }

        if let Err(error) = self.io.rename(&staging_path, &target) {
            match self.io.symlink_metadata(&target) {
                Err(probe) if probe.kind() == io::ErrorKind::NotFound => {
                    self.abandon_staging(declared, staging_name, &staging_path);
                    return Err(io_error(SpoolIoOperation::Rename, &target, &error));
                }
                // The object name is occupied or unobservable after a rename that reported
                // failure: the rename may have taken effect, so the outcome is indeterminate.
                observed => {
                    if observed.is_ok() {
                        // Charged but not indexed; a reopen admits it with exactly this charge.
                        self.index_bytes = next_index_bytes;
                    }
                    return Err(self.indeterminate(declared, SpoolIoOperation::Rename, &error));
                }
            }
        }
        self.crash_point(StagePhase::AfterRename)?;

        if let Err(error) = self
            .io
            .sync_directory(&self.objects_dir)
            .and_then(|()| self.io.sync_directory(&self.staging_dir))
        {
            // The rename completed, so the bytes occupy the object name. Charged but not
            // indexed; a reopen admits them with exactly this charge.
            self.index_bytes = next_index_bytes;
            return Err(self.indeterminate(declared, SpoolIoOperation::SyncDirectory, &error));
        }

        self.index.insert(
            declared,
            IndexedObject {
                state: SpoolObjectState::Staged,
                charged: payload_len,
                hold: Hold::None,
            },
        );
        self.index_bytes = next_index_bytes;
        Ok(StageReceipt {
            digest: declared,
            payload_len,
            outcome: StageOutcome::NewlyStaged,
            state: SpoolObjectState::Staged,
        })
    }

    /// Stages `payload` under its computed SHA-256 digest.
    pub fn stage_bytes(&mut self, payload: &[u8]) -> Result<StageReceipt, SpoolError> {
        self.stage(ContentDigest::sha256(payload), payload)
    }

    /// Re-reads and rehashes one object from disk, places its durable verification hold, and
    /// marks it `Verified`.
    ///
    /// A verification failure marks the object `Corrupt` for the rest of this session. If the
    /// bytes verify but the hold cannot be confirmed durable, the object stays `Staged` and
    /// [`SpoolError::HoldIndeterminate`] is returned; the object is then treated as held, and a
    /// later `verify` retries the hold.
    pub fn verify(&mut self, digest: ContentDigest) -> Result<SpoolObjectState, SpoolError> {
        self.verify_and_read(digest).map(|(state, _)| state)
    }

    /// Re-reads and rehashes one object from disk, places its durable verification hold, marks it
    /// `Verified`, and returns the verified payload bytes alongside its state.
    pub fn verify_and_read(
        &mut self,
        digest: ContentDigest,
    ) -> Result<(SpoolObjectState, Vec<u8>), SpoolError> {
        self.require_live()?;
        let payload = self.load_indexed_recording(digest)?;
        let entry = *self.index.get(&digest).ok_or(SpoolError::Missing(digest))?;
        if entry.hold != Hold::Durable {
            let confirmed = self.place_hold(digest);
            if let Some(entry) = self.index.get_mut(&digest) {
                entry.hold = if confirmed.is_ok() {
                    Hold::Durable
                } else {
                    Hold::Unconfirmed
                };
            }
            confirmed?;
        }
        if let Some(entry) = self.index.get_mut(&digest) {
            entry.state = SpoolObjectState::Verified;
        }
        let state = self.state(digest).ok_or(SpoolError::Missing(digest))?;
        Ok((state, payload))
    }

    /// Returns exact payload bytes after re-reading and rehashing them from disk.
    ///
    /// This never returns bytes that fail verification, whatever the recorded state. Reading
    /// does not change state; call [`Self::verify`] to promote an object to `Verified`.
    pub fn read(&self, digest: ContentDigest) -> Result<Vec<u8>, SpoolError> {
        self.require_live()?;
        self.load_indexed(digest)
    }

    /// Reads a known object with a caller's additional payload ceiling checked before allocation.
    /// This never widens the owner's existing bound or changes index/recovery state. A smaller
    /// per-read allowance may refuse an otherwise valid object; ordinary later reads remain valid.
    pub fn read_bounded(
        &self,
        digest: ContentDigest,
        maximum_payload_bytes: usize,
    ) -> Result<Vec<u8>, SpoolError> {
        self.read_bounded_preserving(digest, maximum_payload_bytes, 0, 0)
    }

    /// Reads while leaving explicit headroom in the owner's cumulative indexed-read cap.
    ///
    /// Each admission atomically charges only if the corresponding headroom will remain.
    /// An effect owner can reserve capacity for retaining its outcome before source validation
    /// or network I/O spends the shared cap. The headroom is not charged, refunded, or a new
    /// allowance: later ordinary reads consume the original cap. Failed admitted reads remain
    /// spent, including an attempt whose byte admission fails. Install a finite cap with
    /// `Self::tighten_read_budget` first; without one, indexed-read accounting stays inactive.
    pub fn read_bounded_preserving(
        &self,
        digest: ContentDigest,
        maximum_payload_bytes: usize,
        reserved_bytes: u64,
        reserved_read_attempts: u64,
    ) -> Result<Vec<u8>, SpoolError> {
        self.require_live()?;
        self.load_indexed_classified_bounded(
            digest,
            maximum_payload_bytes,
            reserved_bytes,
            reserved_read_attempts,
        )
        .map_err(|outcome| match outcome {
            ReadOutcome::Spool(error) => error,
            ReadOutcome::Corrupt { kind, .. } => SpoolError::Corrupt { digest, kind },
        })
    }

    /// Removes exactly the orphaned staging files classified on open.
    ///
    /// Foreign entries and anything not classified as an orphan are never touched. An orphan
    /// whose file type changed since open fails closed with [`SpoolError::InvalidLayout`].
    ///
    /// Every removal released from the quota is fsynced before this returns, including when a
    /// later orphan fails: a settled failure leaves the remaining orphans charged and listed. A
    /// removal whose effect cannot be observed, or a failed staging-directory fsync after
    /// removals, returns [`SpoolError::DiscardIndeterminate`] and poisons this instance, so a
    /// retry can never report an empty success for removals that may not be durable.
    pub fn discard_orphaned_staging(&mut self) -> Result<DiscardReceipt, SpoolError> {
        self.require_live()?;
        let names: Vec<OsString> = self.orphans.keys().cloned().collect();
        let mut receipt = DiscardReceipt {
            removed: 0,
            released_bytes: 0,
        };
        let mut failure = None;
        for name in names {
            let path = self.staging_dir.join(&name);
            match self.remove_orphan_file(&path) {
                Ok(()) => {}
                Err(RemovalFailure::Settled(error)) => {
                    failure = Some(error);
                    break;
                }
                Err(RemovalFailure::Indeterminate(error)) => {
                    self.poisoned = true;
                    return Err(error);
                }
            }
            if let Some(orphan) = self.orphans.remove(&name) {
                let released = self
                    .orphan_bytes
                    .checked_sub(orphan.bytes)
                    .and_then(|left| {
                        receipt
                            .released_bytes
                            .checked_add(orphan.bytes)
                            .map(|total| (left, total))
                    });
                let Some((left, total)) = released else {
                    self.poisoned = true;
                    return Err(SpoolError::AccountingOverflow);
                };
                self.orphan_bytes = left;
                receipt.released_bytes = total;
                receipt.removed += 1;
            }
        }
        if (failure.is_none() || receipt.removed > 0)
            && let Err(error) = self.io.sync_directory(&self.staging_dir)
        {
            self.poisoned = true;
            return Err(SpoolError::DiscardIndeterminate {
                path: self.staging_dir.clone(),
                operation: SpoolIoOperation::SyncDirectory,
                kind: error.kind(),
            });
        }
        match failure {
            Some(error) => Err(error),
            None => Ok(receipt),
        }
    }

    /// Removes one orphaned staging file, classifying a failure as settled or indeterminate.
    fn remove_orphan_file(&self, path: &Path) -> Result<(), RemovalFailure> {
        match self.io.symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_file() => {}
            Ok(_) => {
                return Err(RemovalFailure::Settled(SpoolError::InvalidLayout {
                    path: path.to_path_buf(),
                }));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(RemovalFailure::Settled(io_error(
                    SpoolIoOperation::Inspect,
                    path,
                    &error,
                )));
            }
        }
        self.remove_confirmed(path, SpoolIoOperation::RemoveStaging)
    }

    /// Removes `path`. A reported failure counts as a removal only if the name is then observed
    /// free, as a settled failure only if it is observed still present, and otherwise as
    /// indeterminate.
    fn remove_confirmed(
        &self,
        path: &Path,
        operation: SpoolIoOperation,
    ) -> Result<(), RemovalFailure> {
        let error = match self.io.remove_file(path) {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => error,
        };
        match self.io.symlink_metadata(path) {
            Err(probe) if probe.kind() == io::ErrorKind::NotFound => Ok(()),
            Ok(_) => Err(RemovalFailure::Settled(io_error(operation, path, &error))),
            Err(probe) => Err(RemovalFailure::Indeterminate(
                SpoolError::DiscardIndeterminate {
                    path: path.to_path_buf(),
                    operation,
                    kind: probe.kind(),
                },
            )),
        }
    }

    /// Removes one `Staged` object and releases exactly the quota it was charged.
    ///
    /// This is the rollback step for a caller whose multi-object ingest failed part way: it
    /// removes one object that caller staged and never verified. A `Verified` object may already
    /// back a publication decision and a `Corrupt` one is evidence of tampering, so both are
    /// refused with [`SpoolError::NotDiscardable`] and left untouched. An object that carries a
    /// verification hold (it was verified in an earlier session, or its spool predates holds) is
    /// refused with [`SpoolError::VerificationHeld`] for the same reason.
    ///
    /// If the removal fails while the object name is still occupied, the object stays indexed and
    /// charged and [`SpoolError::Io`] with [`SpoolIoOperation::RemoveObject`] is returned. If the
    /// removal's effect cannot be observed, [`SpoolError::DiscardIndeterminate`] is returned. If
    /// the removal succeeds but the directory fsync fails, a crash could restore the object and a
    /// reopen would admit it as `Staged` again; that outcome is [`SpoolError::DiscardNotDurable`].
    /// Both uncertain outcomes poison this instance, which must be reopened to reconcile.
    pub fn discard_staged(&mut self, digest: ContentDigest) -> Result<u64, SpoolError> {
        self.require_live()?;
        let entry = *self.index.get(&digest).ok_or(SpoolError::Missing(digest))?;
        if entry.state != SpoolObjectState::Staged {
            return Err(SpoolError::NotDiscardable {
                digest,
                state: entry.state,
            });
        }
        if entry.hold != Hold::None {
            return Err(SpoolError::VerificationHeld { digest });
        }
        let next_index_bytes = self
            .index_bytes
            .checked_sub(entry.charged)
            .ok_or(SpoolError::AccountingOverflow)?;
        let path = self.object_path(digest);
        match self.remove_confirmed(&path, SpoolIoOperation::RemoveObject) {
            Ok(()) => {}
            Err(RemovalFailure::Settled(error)) => return Err(error),
            Err(RemovalFailure::Indeterminate(error)) => {
                self.poisoned = true;
                return Err(error);
            }
        }
        self.index.remove(&digest);
        self.index_bytes = next_index_bytes;
        if let Err(error) = self.io.sync_directory(&self.objects_dir) {
            self.poisoned = true;
            return Err(SpoolError::DiscardNotDurable {
                digest,
                kind: error.kind(),
            });
        }
        Ok(entry.charged)
    }

    /// Unlinks one object and its verification hold for a deletion whose authority the caller has
    /// already made durable, and releases exactly the quota it was charged.
    ///
    /// This is the only removal of a `Verified`, held or `Corrupt` object, and it is not a
    /// rollback: the caller (the deletion-closure owner) must hold a durable deletion record
    /// before calling it. Local custody is all it touches: the bytes are unlinked from this
    /// filesystem, which is not cryptographic erasure and says nothing about filesystem recovery,
    /// snapshots or backups.
    ///
    /// The hold is removed (and its directory fsynced) before the object, so an interruption
    /// between the two leaves an unheld object that a reopen admits as `Staged` and a retry
    /// removes; it never leaves a hold without its object, which a reopen would report as a
    /// vanished (tampered) object. An object that is not indexed returns
    /// [`DeletionRemoval::AlreadyAbsent`] without touching the disk, so a retry is idempotent.
    /// An unobservable removal or a failed directory fsync poisons this instance, exactly as
    /// [`Self::discard_staged`] does.
    pub fn remove_for_deletion(
        &mut self,
        digest: ContentDigest,
    ) -> Result<DeletionRemoval, SpoolError> {
        self.require_live()?;
        let Some(entry) = self.index.get(&digest).copied() else {
            return Ok(DeletionRemoval::AlreadyAbsent);
        };
        let next_index_bytes = self
            .index_bytes
            .checked_sub(entry.charged)
            .ok_or(SpoolError::AccountingOverflow)?;
        let hold = self.holds_dir.join(digest_hex(digest));
        let hold_present = match self.io.symlink_metadata(&hold) {
            Ok(_) => true,
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => return Err(io_error(SpoolIoOperation::Inspect, &hold, &error)),
        };
        if hold_present {
            match self.remove_confirmed(&hold, SpoolIoOperation::RemoveHold) {
                Ok(()) => {}
                Err(RemovalFailure::Settled(error)) => return Err(error),
                Err(RemovalFailure::Indeterminate(error)) => {
                    self.poisoned = true;
                    return Err(error);
                }
            }
            if let Err(error) = self.io.sync_directory(&self.holds_dir) {
                self.poisoned = true;
                return Err(SpoolError::DiscardIndeterminate {
                    path: self.holds_dir.clone(),
                    operation: SpoolIoOperation::SyncDirectory,
                    kind: error.kind(),
                });
            }
            if let Some(indexed) = self.index.get_mut(&digest) {
                indexed.hold = Hold::None;
                if indexed.state == SpoolObjectState::Verified {
                    indexed.state = SpoolObjectState::Staged;
                }
            }
        }
        let path = self.object_path(digest);
        match self.remove_confirmed(&path, SpoolIoOperation::RemoveObject) {
            Ok(()) => {}
            Err(RemovalFailure::Settled(error)) => return Err(error),
            Err(RemovalFailure::Indeterminate(error)) => {
                self.poisoned = true;
                return Err(error);
            }
        }
        self.index.remove(&digest);
        self.index_bytes = next_index_bytes;
        if let Err(error) = self.io.sync_directory(&self.objects_dir) {
            self.poisoned = true;
            return Err(SpoolError::DiscardNotDurable {
                digest,
                kind: error.kind(),
            });
        }
        Ok(DeletionRemoval::Removed {
            released_bytes: entry.charged,
        })
    }

    /// Whether any directory entry still occupies the object or hold name of `digest`.
    ///
    /// A deletion proof observes the filesystem directly rather than trusting this instance's
    /// index: `true` means a name is still present (or cannot be inspected).
    #[must_use]
    pub fn name_present(&self, digest: ContentDigest) -> bool {
        let object = self.object_path(digest);
        let hold = self.holds_dir.join(digest_hex(digest));
        [object, hold].iter().any(|path| {
            !matches!(
                self.io.symlink_metadata(path),
                Err(error) if error.kind() == io::ErrorKind::NotFound
            )
        })
    }

    /// Creates and fsyncs the durable verification hold for one object.
    ///
    /// An existing hold is kept: holds are only ever added. Any failure is
    /// [`SpoolError::HoldIndeterminate`], because the hold file may exist whatever was reported.
    fn place_hold(&self, digest: ContentDigest) -> Result<(), SpoolError> {
        let path = self.holds_dir.join(digest_hex(digest));
        let unconfirmed = |error: io::Error| SpoolError::HoldIndeterminate {
            digest,
            kind: error.kind(),
        };
        match self.io.create_new(&path) {
            Ok(file) => self.io.sync_file(&file).map_err(unconfirmed)?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(unconfirmed(error)),
        }
        self.io.sync_directory(&self.holds_dir).map_err(unconfirmed)
    }

    /// Fails closed when what recovery found exceeds the configured bounds.
    fn check_recovered_capacity(&self) -> Result<(), SpoolError> {
        let occupied_bytes = self.occupied_bytes()?;
        match recovered_capacity_violation(self.index.len(), occupied_bytes, &self.limits) {
            Some(violation) => Err(violation),
            None => Ok(()),
        }
    }

    /// Arms a one-shot crash point for the next `stage` call.
    ///
    /// When it fires, the call returns [`SpoolError::InjectedCrash`], leaves the disk exactly as
    /// a process death at that point would, and poisons this instance.
    #[doc(hidden)]
    pub fn inject_crash_after(&mut self, phase: StagePhase) {
        self.injected_crash = Some(phase);
    }

    fn require_live(&self) -> Result<(), SpoolError> {
        if self.poisoned {
            return Err(SpoolError::Poisoned);
        }
        Ok(())
    }

    fn crash_point(&mut self, phase: StagePhase) -> Result<(), SpoolError> {
        if self.injected_crash == Some(phase) {
            self.injected_crash = None;
            self.poisoned = true;
            return Err(SpoolError::InjectedCrash { phase });
        }
        Ok(())
    }

    /// Writes the whole envelope, resuming after partial writes, then fsyncs the file.
    ///
    /// A write that accepts zero bytes is a [`SpoolError::ShortWrite`]. An
    /// [`io::ErrorKind::Interrupted`] write transferred nothing, so it is retried at the same
    /// offset; the [`MAX_INTERRUPTED_ATTEMPTS`]-th consecutive interruption at one offset is
    /// returned as [`SpoolError::Io`] with [`SpoolIoOperation::WriteStaging`]. Any other error is
    /// returned at once. The loop is bounded: every iteration either advances by at least one byte
    /// or spends one of the interrupted attempts allowed at the current offset.
    fn write_staging(
        &self,
        file: &mut File,
        path: &Path,
        encoded: &[u8],
    ) -> Result<(), SpoolError> {
        let mut written = 0_usize;
        let mut interrupted = 0_u32;
        while let Some(rest) = encoded.get(written..).filter(|rest| !rest.is_empty()) {
            match self.io.write(file, rest) {
                Ok(0) => {
                    return Err(SpoolError::ShortWrite {
                        path: path.to_path_buf(),
                        written: written as u64,
                        expected: encoded.len() as u64,
                    });
                }
                // A capability claiming more than it was offered is clamped; read-back
                // verification still rejects bytes that did not land.
                Ok(accepted) => {
                    written = written.saturating_add(accepted.min(rest.len()));
                    interrupted = 0;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                    interrupted = interrupted.saturating_add(1);
                    if interrupted >= MAX_INTERRUPTED_ATTEMPTS {
                        return Err(io_error(SpoolIoOperation::WriteStaging, path, &error));
                    }
                }
                Err(error) => {
                    return Err(io_error(SpoolIoOperation::WriteStaging, path, &error));
                }
            }
        }
        self.io
            .sync_file(file)
            .map_err(|error| io_error(SpoolIoOperation::SyncStaging, path, &error))
    }

    /// Removes a staging file whose ingest failed before rename.
    ///
    /// A file that cannot be removed stays on disk, so it is charged and listed exactly as a
    /// reopen would classify it. If even its size cannot be observed, accounting can no longer be
    /// exact and this instance is poisoned.
    fn abandon_staging(&mut self, digest: ContentDigest, name: OsString, path: &Path) {
        match self.io.remove_file(path) {
            Ok(()) => return,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return,
            Err(_) => {}
        }
        let bytes = match self.io.symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_file() => metadata.len(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return,
            Ok(_) | Err(_) => {
                self.poisoned = true;
                return;
            }
        };
        let Some(orphan_bytes) = self.orphan_bytes.checked_add(bytes) else {
            self.poisoned = true;
            return;
        };
        self.orphan_bytes = orphan_bytes;
        let orphan = OrphanedStaging {
            path: Path::new(SPOOL_STAGING_DIR).join(&name),
            bytes,
            claimed_digest: digest,
        };
        self.orphans.insert(name, orphan);
    }

    /// Poisons this instance after an ingest whose outcome cannot be determined.
    fn indeterminate(
        &mut self,
        digest: ContentDigest,
        operation: SpoolIoOperation,
        error: &io::Error,
    ) -> SpoolError {
        self.poisoned = true;
        SpoolError::StageIndeterminate {
            digest,
            operation,
            kind: error.kind(),
        }
    }

    fn restage_existing(
        &mut self,
        digest: ContentDigest,
        payload: &[u8],
    ) -> Result<StageReceipt, SpoolError> {
        let stored = self.load_indexed_recording(digest)?;
        if stored != payload {
            return Err(SpoolError::DigestCollision(digest));
        }
        Ok(StageReceipt {
            digest,
            payload_len: payload.len() as u64,
            outcome: StageOutcome::AlreadyPresent,
            state: self.state(digest).ok_or(SpoolError::Missing(digest))?,
        })
    }

    /// Loads one indexed object and records corruption it reveals for the rest of the session.
    ///
    /// A newly corrupt object is recharged at the file length observed on disk, exactly as a
    /// reopen would charge it, so accounting never drifts across reopen.
    fn load_indexed_recording(&mut self, digest: ContentDigest) -> Result<Vec<u8>, SpoolError> {
        let (kind, file_len) = match self.load_indexed_classified(digest) {
            Ok(payload) => return Ok(payload),
            Err(ReadOutcome::Spool(error)) => return Err(error),
            Err(ReadOutcome::Corrupt { kind, file_len }) => (kind, file_len),
        };
        if let Some(entry) = self.index.get(&digest).copied() {
            let recharged = self
                .index_bytes
                .checked_sub(entry.charged)
                .and_then(|rest| rest.checked_add(file_len));
            let Some(recharged) = recharged else {
                self.poisoned = true;
                return Err(SpoolError::AccountingOverflow);
            };
            self.index_bytes = recharged;
            self.index.insert(
                digest,
                IndexedObject {
                    state: SpoolObjectState::Corrupt(kind),
                    charged: file_len,
                    hold: entry.hold,
                },
            );
        }
        Err(SpoolError::Corrupt { digest, kind })
    }

    fn load_indexed(&self, digest: ContentDigest) -> Result<Vec<u8>, SpoolError> {
        self.load_indexed_classified(digest)
            .map_err(|outcome| match outcome {
                ReadOutcome::Spool(error) => error,
                ReadOutcome::Corrupt { kind, .. } => SpoolError::Corrupt { digest, kind },
            })
    }

    fn load_indexed_classified(&self, digest: ContentDigest) -> Result<Vec<u8>, ReadOutcome> {
        self.load_indexed_classified_bounded(digest, self.limits.max_object_bytes, 0, 0)
    }

    fn load_indexed_classified_bounded(
        &self,
        digest: ContentDigest,
        maximum_payload_bytes: usize,
        reserved_bytes: u64,
        reserved_read_attempts: u64,
    ) -> Result<Vec<u8>, ReadOutcome> {
        self.read_budget
            .attempt_preserving(reserved_read_attempts)
            .map_err(ReadOutcome::Spool)?;
        let entry = self
            .index
            .get(&digest)
            .ok_or(ReadOutcome::Spool(SpoolError::Missing(digest)))?;
        if let SpoolObjectState::Corrupt(kind) = entry.state {
            return Err(ReadOutcome::Spool(SpoolError::Corrupt { digest, kind }));
        }
        let path = self.object_path(digest);
        let maximum = self.limits.max_object_bytes.min(maximum_payload_bytes);
        let maximum = if self.read_budget.is_capped() {
            // A non-corrupt index entry holds the exact payload length admitted at staging or
            // recovery. A later oversized replacement cannot make this read consume more than
            // that envelope plus its single trailing-byte probe.
            let maximum = (maximum as u64).min(entry.charged) as usize;
            let reserved = (SPOOL_OBJECT_HEADER_LEN as u64)
                .checked_add(maximum as u64)
                .and_then(|n| n.checked_add(1))
                .ok_or(ReadOutcome::Spool(SpoolError::AccountingOverflow))?;
            self.read_budget
                .reserve_bytes_preserving(reserved, reserved_bytes)
                .map_err(ReadOutcome::Spool)?;
            maximum
        } else {
            maximum
        };
        read_object_file(self.io.as_ref(), &path, digest, maximum).map_err(
            |failure| match failure {
                ReadFailure::Corrupt { kind, file_len } => ReadOutcome::Corrupt { kind, file_len },
                ReadFailure::Io { operation, kind } => ReadOutcome::Spool(SpoolError::Io {
                    operation,
                    path,
                    kind,
                }),
            },
        )
    }

    fn create_staging_file(
        &mut self,
        digest: ContentDigest,
    ) -> Result<(OsString, PathBuf, File), SpoolError> {
        for attempt in 0..MAX_STAGING_NAME_ATTEMPTS {
            let name = OsString::from(staging_file_name(digest, attempt));
            let candidate = self.staging_dir.join(&name);
            match self.io.create_new(&candidate) {
                Ok(file) => return Ok((name, candidate, file)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => {
                    // The create may have taken effect before failing; never leave the name
                    // untracked. Under the exclusive lock nothing else creates staging files.
                    self.abandon_staging(digest, name, &candidate);
                    return Err(io_error(
                        SpoolIoOperation::CreateStaging,
                        &candidate,
                        &error,
                    ));
                }
            }
        }
        Err(SpoolError::StagingNamesExhausted {
            digest,
            attempts: MAX_STAGING_NAME_ATTEMPTS,
        })
    }
}

/// Records a hold for every admitted object of a spool written before holds existed.
///
/// The holds are built in [`SPOOL_HOLDS_MIGRATION_DIR`] and renamed onto
/// [`SPOOL_HOLDS_DIR`] only once complete and fsynced, so a crash part way leaves the spool
/// still without holds and the next open resumes. Any failure fails the open.
fn migrate_holds(
    io: &dyn SpoolIo,
    root: &Path,
    holds_dir: &Path,
    admitted: &[ContentDigest],
) -> Result<(), SpoolError> {
    let staging = root.join(SPOOL_HOLDS_MIGRATION_DIR);
    ensure_subdirectory(io, &staging)?;
    let migrate_error = |path: &Path, error: &io::Error| SpoolError::Io {
        operation: SpoolIoOperation::MigrateHolds,
        path: path.to_path_buf(),
        kind: error.kind(),
    };
    for digest in admitted {
        let path = staging.join(digest_hex(*digest));
        match io.create_new(&path) {
            Ok(file) => io
                .sync_file(&file)
                .map_err(|error| migrate_error(&path, &error))?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(migrate_error(&path, &error)),
        }
    }
    io.sync_directory(&staging)
        .map_err(|error| migrate_error(&staging, &error))?;
    io.rename(&staging, holds_dir)
        .map_err(|error| migrate_error(holds_dir, &error))?;
    io.sync_directory(root)
        .map_err(|error| migrate_error(root, &error))
}

/// Which spool directories exist when the contents are classified.
///
/// [`StagingSpool::open_with_io`] creates `objects/` and `staging/` first, so it always classifies
/// both; [`inspect_with_io`] never creates anything and skips a missing one, which is exactly what
/// open would find in the empty directory it creates.
#[derive(Clone, Copy, Debug)]
struct SpoolLayout {
    staging: bool,
    objects: bool,
    /// The spool predates holds; `holds-migration/` is then a known root entry.
    legacy: bool,
}

/// Lists, stats, and reads the spool root, `staging/`, and `objects/`. Never creates, locks,
/// renames, removes, or fsyncs anything.
///
/// This is the one classifier shared by [`StagingSpool::open_with_io`] and [`inspect_with_io`]; it
/// makes exactly the calls, in exactly the order, that the open made before inspection existed.
fn classify_contents(
    io: &dyn SpoolIo,
    root: &Path,
    limits: &SpoolLimits,
    layout: SpoolLayout,
) -> Result<SpoolClassification, SpoolError> {
    let mut classified = SpoolClassification::default();
    for (name, _) in scan_directory(io, root, ROOT_SCAN_BOUND)? {
        if name == SPOOL_OBJECTS_DIR
            || name == SPOOL_STAGING_DIR
            || name == SPOOL_LOCK_FILE
            || name == SPOOL_HOLDS_DIR
            || (layout.legacy && name == SPOOL_HOLDS_MIGRATION_DIR)
        {
            continue;
        }
        classified.report.foreign.push(ForeignEntry {
            path: PathBuf::from(&name),
            reason: ForeignReason::UnexpectedRootEntry,
        });
    }

    if layout.staging {
        let staging_dir = root.join(SPOOL_STAGING_DIR);
        for (name, file_type) in scan_directory(io, &staging_dir, limits.max_scan_entries)? {
            let relative = Path::new(SPOOL_STAGING_DIR).join(&name);
            let Some(claimed_digest) = parse_staging_name(&name) else {
                classified.report.foreign.push(ForeignEntry {
                    path: relative,
                    reason: ForeignReason::UnrecognizedName,
                });
                continue;
            };
            if !file_type.is_file() {
                classified.report.foreign.push(ForeignEntry {
                    path: relative,
                    reason: ForeignReason::NotRegularFile,
                });
                continue;
            }
            let path = staging_dir.join(&name);
            let bytes = io
                .symlink_metadata(&path)
                .map_err(|error| io_error(SpoolIoOperation::Inspect, &path, &error))?
                .len();
            classified.orphan_bytes = classified
                .orphan_bytes
                .checked_add(bytes)
                .ok_or(SpoolError::AccountingOverflow)?;
            let orphan = OrphanedStaging {
                path: relative,
                bytes,
                claimed_digest,
            };
            classified.report.orphaned_staging.push(orphan.clone());
            classified.orphans.insert(name, orphan);
        }
    }

    if layout.objects {
        let objects_dir = root.join(SPOOL_OBJECTS_DIR);
        for (name, file_type) in scan_directory(io, &objects_dir, limits.max_scan_entries)? {
            let Some(digest) = parse_object_name(&name) else {
                classified.report.foreign.push(ForeignEntry {
                    path: Path::new(SPOOL_OBJECTS_DIR).join(&name),
                    reason: ForeignReason::UnrecognizedName,
                });
                continue;
            };
            let (state, charged_bytes) = if file_type.is_file() {
                let path = objects_dir.join(&name);
                match read_object_file(io, &path, digest, limits.max_object_bytes) {
                    Ok(payload) => {
                        classified.report.admitted.push(digest);
                        (SpoolObjectState::Staged, payload.len() as u64)
                    }
                    Err(ReadFailure::Corrupt { kind, file_len }) => {
                        (SpoolObjectState::Corrupt(kind), file_len)
                    }
                    Err(ReadFailure::Io { operation, kind }) => {
                        return Err(SpoolError::Io {
                            operation,
                            path,
                            kind,
                        });
                    }
                }
            } else {
                (SpoolObjectState::Corrupt(CorruptionKind::NotRegularFile), 0)
            };
            if let SpoolObjectState::Corrupt(kind) = state {
                classified
                    .report
                    .corrupt
                    .push(CorruptObject { digest, kind });
            }
            classified.index_bytes = classified
                .index_bytes
                .checked_add(charged_bytes)
                .ok_or(SpoolError::AccountingOverflow)?;
            classified.index.insert(
                digest,
                IndexedObject {
                    state,
                    charged: charged_bytes,
                    hold: Hold::None,
                },
            );
        }
    }
    Ok(classified)
}

/// Applies every durable hold, given as `(name, is_regular_file)` in ascending name order. A hold
/// whose object is not indexed is indexed as vanished.
fn apply_holds(classified: &mut SpoolClassification, entries: Vec<(OsString, bool)>) {
    for (name, is_file) in entries {
        let relative = Path::new(SPOOL_HOLDS_DIR).join(&name);
        let Some(digest) = parse_object_name(&name) else {
            classified.report.foreign.push(ForeignEntry {
                path: relative,
                reason: ForeignReason::UnrecognizedName,
            });
            continue;
        };
        // A validly named hold of the wrong file type still protects its object.
        if !is_file {
            classified.report.foreign.push(ForeignEntry {
                path: relative,
                reason: ForeignReason::NotRegularFile,
            });
        }
        if let Some(entry) = classified.index.get_mut(&digest) {
            entry.hold = Hold::Durable;
            continue;
        }
        let kind = CorruptionKind::Vanished;
        classified
            .report
            .corrupt
            .push(CorruptObject { digest, kind });
        classified.index.insert(
            digest,
            IndexedObject {
                state: SpoolObjectState::Corrupt(kind),
                charged: 0,
                hold: Hold::Durable,
            },
        );
    }
    classified
        .report
        .corrupt
        .sort_by_key(|corrupt| corrupt.digest);
}

/// The holds directory that [`migrate_holds`] would leave for a legacy spool, computed without
/// writing: every entry an interrupted migration already created, plus one hold file per admitted
/// object (the migration tolerates names that already exist, whatever their type).
fn synthesized_migration_holds(
    io: &dyn SpoolIo,
    root: &Path,
    holds_dir: &Path,
    admitted: &[ContentDigest],
    bound: usize,
) -> Result<Vec<(OsString, bool)>, SpoolError> {
    let over_bound = || SpoolError::EntryLimit {
        directory: holds_dir.to_path_buf(),
        maximum: bound,
    };
    let staging = root.join(SPOOL_HOLDS_MIGRATION_DIR);
    let mut entries: BTreeMap<OsString, bool> = BTreeMap::new();
    if directory_present(io, &staging)? {
        let listed = match scan_directory(io, &staging, bound) {
            Ok(listed) => listed,
            Err(SpoolError::EntryLimit { .. }) => return Err(over_bound()),
            Err(error) => return Err(error),
        };
        for (name, file_type) in listed {
            entries.insert(name, file_type.is_file());
        }
    }
    for digest in admitted {
        entries
            .entry(OsString::from(digest_hex(*digest)))
            .or_insert(true);
    }
    // The open lists the renamed holds directory with the same bound.
    if entries.len() > bound {
        return Err(over_bound());
    }
    Ok(entries.into_iter().collect())
}

/// Whether `path` is a directory, without following a symlink. Absent is `false`; any other file
/// type is [`SpoolError::InvalidLayout`], the class the open reports for the same path.
fn directory_present(io: &dyn SpoolIo, path: &Path) -> Result<bool, SpoolError> {
    match io.symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_dir() => Ok(true),
        Ok(_) => Err(SpoolError::InvalidLayout {
            path: path.to_path_buf(),
        }),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(io_error(SpoolIoOperation::Inspect, path, &error)),
    }
}

/// The recovered-capacity violation for `objects` indexed entries occupying `occupied_bytes`.
fn recovered_capacity_violation(
    objects: usize,
    occupied_bytes: u64,
    limits: &SpoolLimits,
) -> Option<SpoolError> {
    (objects > limits.max_objects || occupied_bytes > limits.max_total_bytes).then_some(
        SpoolError::RecoveredOverCapacity {
            objects,
            max_objects: limits.max_objects,
            occupied_bytes,
            max_total_bytes: limits.max_total_bytes,
        },
    )
}

/// Inspects an on-disk spool root without taking locks, creating directories, or repairing state.
///
/// See [`inspect_with_io`].
pub fn inspect(
    root: impl AsRef<Path>,
    limits: &SpoolLimits,
) -> Result<SpoolInspection, SpoolError> {
    inspect_with_io(root.as_ref(), limits, &HostSpoolIo)
}

/// Inspects an on-disk spool root through the given I/O capability.
///
/// Only lists, stats, and reads: it never creates, locks, renames, removes, or fsyncs, and never
/// follows a symlink out of the root. The embedded [`SpoolRecoveryReport`] is the one
/// [`StagingSpool::open_with_io`] would produce for the same bytes, because both run the same
/// classifier. The differences are reported, never repaired:
/// - a missing root, `objects/`, or `staging/` is `missing_layout` (open would create it empty);
/// - a spool without `holds/` is `holds_migration_pending`, with the holds the migration would
///   write synthesized so the report still equals open's;
/// - a recovered index over the configured bounds is `over_capacity` (open fails with
///   [`SpoolError::RecoveredOverCapacity`]).
///
/// A directory listing over its bound is the same [`SpoolError::EntryLimit`] the open returns.
pub fn inspect_with_io(
    root: &Path,
    limits: &SpoolLimits,
    io: &dyn SpoolIo,
) -> Result<SpoolInspection, SpoolError> {
    let limits = limits.validate()?;
    if !directory_present(io, root)? {
        return Ok(SpoolInspection {
            missing_layout: true,
            ..SpoolInspection::default()
        });
    }
    let objects = directory_present(io, &root.join(SPOOL_OBJECTS_DIR))?;
    let staging = directory_present(io, &root.join(SPOOL_STAGING_DIR))?;
    let holds_dir = root.join(SPOOL_HOLDS_DIR);
    let holds = directory_present(io, &holds_dir)?;
    // Open creates a missing objects directory together with an empty holds directory; any other
    // spool without holds predates them and open migrates it.
    let legacy = objects && !holds;
    let layout = SpoolLayout {
        staging,
        objects,
        legacy,
    };
    let mut classified = classify_contents(io, root, &limits, layout)?;
    let hold_entries = if legacy {
        synthesized_migration_holds(
            io,
            root,
            &holds_dir,
            &classified.report.admitted,
            limits.max_scan_entries,
        )?
    } else if holds {
        scan_directory(io, &holds_dir, limits.max_scan_entries)?
            .into_iter()
            .map(|(name, file_type)| (name, file_type.is_file()))
            .collect()
    } else {
        Vec::new()
    };
    apply_holds(&mut classified, hold_entries);
    let occupied_bytes = classified
        .index_bytes
        .checked_add(classified.orphan_bytes)
        .ok_or(SpoolError::AccountingOverflow)?;
    let over_capacity =
        recovered_capacity_violation(classified.index.len(), occupied_bytes, &limits).is_some();
    Ok(SpoolInspection {
        report: classified.report,
        holds_migration_pending: legacy,
        missing_layout: !objects || !staging,
        over_capacity,
    })
}

/// Reads one object's payload from a spool root and rehashes it, without taking the lock,
/// placing a hold, or changing anything on disk.
///
/// A payload longer than `max_payload`, bytes that do not rehash to `digest`, or an object that is
/// not a regular file is [`SpoolError::Corrupt`]; a missing `objects/` directory is
/// [`SpoolError::Missing`]. Symlinks are never followed.
pub fn read_verified_payload(
    root: impl AsRef<Path>,
    digest: ContentDigest,
    max_payload: usize,
    io: &dyn SpoolIo,
) -> Result<Vec<u8>, SpoolError> {
    if max_payload > crate::MAX_OBJECT_BYTES {
        return Err(SpoolError::InvalidLimits(
            SpoolLimitViolation::ObjectBoundAboveFormatMaximum {
                requested: max_payload,
                maximum: crate::MAX_OBJECT_BYTES,
            },
        ));
    }
    let objects_dir = root.as_ref().join(SPOOL_OBJECTS_DIR);
    if !directory_present(io, &objects_dir)? {
        return Err(SpoolError::Missing(digest));
    }
    let path = objects_dir.join(digest_hex(digest));
    match read_object_file(io, &path, digest, max_payload) {
        Ok(payload) => Ok(payload),
        Err(ReadFailure::Corrupt { kind, .. }) => Err(SpoolError::Corrupt { digest, kind }),
        Err(ReadFailure::Io { operation, kind }) => Err(SpoolError::Io {
            operation,
            path,
            kind,
        }),
    }
}

impl VerifiedObjectCatalog for StagingSpool {
    /// Requires an object verified in this session whose on-disk bytes still rehash correctly.
    ///
    /// `Staged` objects fail with [`ObjectError::NotVerified`]. An I/O failure or poisoned
    /// instance fails with [`ObjectError::Unavailable`] rather than a guessed verdict.
    fn require_verified(&self, digest: ContentDigest) -> Result<(), ObjectError> {
        if self.poisoned {
            return Err(ObjectError::Unavailable(digest));
        }
        let entry = self
            .index
            .get(&digest)
            .ok_or(ObjectError::Missing(digest))?;
        match entry.state {
            SpoolObjectState::Staged => return Err(ObjectError::NotVerified(digest)),
            SpoolObjectState::Corrupt(_) => return Err(ObjectError::Corrupt(digest)),
            SpoolObjectState::Verified => {}
        }
        match self.load_indexed(digest) {
            Ok(_) => Ok(()),
            Err(SpoolError::Corrupt { .. }) => Err(ObjectError::Corrupt(digest)),
            Err(SpoolError::Missing(_)) => Err(ObjectError::Missing(digest)),
            Err(_) => Err(ObjectError::Unavailable(digest)),
        }
    }
}

fn io_error(operation: SpoolIoOperation, path: &Path, error: &io::Error) -> SpoolError {
    SpoolError::Io {
        operation,
        path: path.to_path_buf(),
        kind: error.kind(),
    }
}

fn acquire_lock(io: &Arc<dyn SpoolIo>, root: &Path) -> Result<SpoolLock, SpoolError> {
    let path = root.join(SPOOL_LOCK_FILE);
    match io.symlink_metadata(&path) {
        Ok(metadata) if !metadata.file_type().is_file() => {
            return Err(SpoolError::InvalidLayout { path });
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(io_error(SpoolIoOperation::Inspect, &path, &error)),
    }
    let file = io
        .open_lock(&path)
        .map_err(|error| io_error(SpoolIoOperation::OpenLock, &path, &error))?;
    match SpoolLock::try_acquire(file, Arc::clone(io)) {
        Ok(lock) => Ok(lock),
        Err(TryLockError::WouldBlock) => Err(SpoolError::Locked { path }),
        Err(TryLockError::Error(error)) => Err(io_error(SpoolIoOperation::Lock, &path, &error)),
    }
}

/// Creates `path` if missing and checks it is a real directory. Returns whether it was created.
fn ensure_subdirectory(io: &dyn SpoolIo, path: &Path) -> Result<bool, SpoolError> {
    let created = match io.create_dir(path) {
        Ok(()) => true,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => false,
        Err(error) => return Err(io_error(SpoolIoOperation::CreateDirectory, path, &error)),
    };
    let metadata = io
        .symlink_metadata(path)
        .map_err(|error| io_error(SpoolIoOperation::Inspect, path, &error))?;
    if !metadata.file_type().is_dir() {
        return Err(SpoolError::InvalidLayout {
            path: path.to_path_buf(),
        });
    }
    Ok(created)
}

fn scan_directory(
    io: &dyn SpoolIo,
    dir: &Path,
    bound: usize,
) -> Result<Vec<(OsString, fs::FileType)>, SpoolError> {
    let mut entries = io
        .read_dir(dir)
        .map_err(|error| io_error(SpoolIoOperation::ScanDirectory, dir, &error))?;
    let mut found = Vec::new();
    while let Some(entry) = io.next_dir_entry(&mut entries) {
        let entry =
            entry.map_err(|error| io_error(SpoolIoOperation::ScanDirectory, dir, &error))?;
        if found.len() >= bound {
            return Err(SpoolError::EntryLimit {
                directory: dir.to_path_buf(),
                maximum: bound,
            });
        }
        let file_type = io
            .entry_file_type(&entry)
            .map_err(|error| io_error(SpoolIoOperation::Inspect, &entry.path(), &error))?;
        found.push((entry.file_name(), file_type));
    }
    found.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(found)
}

fn read_object_file(
    io: &dyn SpoolIo,
    path: &Path,
    expected: ContentDigest,
    max_payload: usize,
) -> Result<Vec<u8>, ReadFailure> {
    let metadata = match io.symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(ReadFailure::Corrupt {
                kind: CorruptionKind::Vanished,
                file_len: 0,
            });
        }
        Err(error) => {
            return Err(ReadFailure::Io {
                operation: SpoolIoOperation::Inspect,
                kind: error.kind(),
            });
        }
    };
    if !metadata.file_type().is_file() {
        return Err(ReadFailure::Corrupt {
            kind: CorruptionKind::NotRegularFile,
            file_len: 0,
        });
    }
    let mut file = match io.open_read(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(ReadFailure::Corrupt {
                kind: CorruptionKind::Vanished,
                file_len: 0,
            });
        }
        Err(error) => {
            return Err(ReadFailure::Io {
                operation: SpoolIoOperation::ReadObject,
                kind: error.kind(),
            });
        }
    };
    let file_len = metadata.len();
    let bound = (SPOOL_OBJECT_HEADER_LEN as u64)
        .saturating_add(max_payload as u64)
        .saturating_add(1);
    let mut raw = io
        .read_bounded(&mut file, bound)
        .map_err(|error| ReadFailure::Io {
            operation: SpoolIoOperation::ReadObject,
            kind: error.kind(),
        })?;
    if let Err(kind) = format::verify_object_bytes(expected, &raw, max_payload) {
        return Err(ReadFailure::Corrupt { kind, file_len });
    }
    raw.drain(..SPOOL_OBJECT_HEADER_LEN);
    Ok(raw)
}

fn digest_hex(digest: ContentDigest) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(DIGEST_HEX_LEN);
    for byte in digest.bytes() {
        hex.push(char::from(HEX[usize::from(byte >> 4)]));
        hex.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    hex
}

fn staging_file_name(digest: ContentDigest, attempt: u32) -> String {
    format!("{}.{attempt}{STAGING_SUFFIX}", digest_hex(digest))
}

fn parse_object_name(name: &OsStr) -> Option<ContentDigest> {
    let text = name.to_str()?;
    if text.len() != DIGEST_HEX_LEN {
        return None;
    }
    ContentDigest::parse(format!("sha256:{text}")).ok()
}

fn parse_staging_name(name: &OsStr) -> Option<ContentDigest> {
    let text = name.to_str()?;
    let (hex, attempt) = text.strip_suffix(STAGING_SUFFIX)?.rsplit_once('.')?;
    let parsed: u32 = attempt.parse().ok()?;
    if parsed >= MAX_STAGING_NAME_ATTEMPTS || parsed.to_string() != attempt {
        return None;
    }
    parse_object_name(OsStr::new(hex))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_verified_payload_refuses_usize_max_without_overflow() {
        let io = capability::HostSpoolIo;
        let digest = ContentDigest::sha256(b"overflow-guard");
        let err = read_verified_payload(Path::new("."), digest, usize::MAX, &io);
        assert!(matches!(
            err,
            Err(SpoolError::InvalidLimits(
                SpoolLimitViolation::ObjectBoundAboveFormatMaximum { .. }
            ))
        ));
    }
}
