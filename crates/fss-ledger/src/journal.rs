//! Writable two-phase journal publication with explicit ambiguous-append reconciliation.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use fss_core::{ContentDigest, DigestAlgorithm, sha256};

use crate::MAX_RECORD_PAYLOAD_BYTES;
use crate::error::{AppendPhase, ExternalMutationKind, JournalError};
use crate::format::{
    COMMIT_MAGIC, FORMAT_VERSION, HEADER_LEN, RECORD_MAGIC, TRAILER_LEN, record_root,
};
use crate::recovery::{JournalRecord, RecoveryReport, recover_bytes};

/// Explicit policy for a validated incomplete final record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IncompleteTailPolicy {
    /// Refuse to open or reconcile a journal that ends with an incomplete record.
    Reject,
    /// Truncate exactly the incomplete suffix after validating every committed record.
    Truncate,
}

/// Result of reconciling one previously indeterminate append.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AppendReconciliation {
    /// The exact pending record is committed and synchronized.
    Committed(JournalRecord),
    /// The pending record never committed and any incomplete suffix is gone.
    NotCommitted {
        /// Sequence that remains available for a safe retry.
        sequence: u64,
    },
}

#[derive(Clone, Debug)]
struct PendingAppend {
    record: JournalRecord,
    previous_root: [u8; 32],
    base_committed_len: u64,
    expected_end: u64,
    next_sequence: u64,
}

/// Writable crash-classifying reference journal.
///
/// One `Journal` handle is the sole writer for its path. [`Journal::open_exclusive`] enforces
/// cooperating cross-process writer ownership; [`Journal::open`] requires external coordination.
/// The handle checks for external changes before every append. Any I/O failure after append bytes
/// may have been written moves this handle into a reconciliation-required state.
#[derive(Debug)]
pub struct Journal {
    path: PathBuf,
    file: File,
    next_sequence: u64,
    last_root: [u8; 32],
    committed_len: u64,
    pending: Option<PendingAppend>,
    fail_after: Option<AppendPhase>,
}

impl Journal {
    /// Upper bound on one successful committed-tail check, including the
    /// check made immediately before an append.
    pub const TAIL_READ_BYTES: usize = TRAILER_LEN;

    /// Opens or creates a journal after verifying its complete prefix.
    ///
    /// `Truncate` removes only a suffix already classified as incomplete. Corruption is never
    /// repaired or skipped. All validation that can fail happens before truncation.
    pub fn open(
        path: impl AsRef<Path>,
        tail_policy: IncompleteTailPolicy,
    ) -> Result<Self, JournalError> {
        Self::open_inner(path, tail_policy, false, None).map(|(journal, _)| journal)
    }

    /// Opens or creates a journal while exclusively owning its actual file until this handle drops.
    ///
    /// A nonblocking lock is acquired before recovery reads or any admitted tail truncation.
    /// Contention returns an I/O error with kind `WouldBlock`; it never waits or modifies history.
    /// Recovery, append and reconciliation use the same locked handle, including on platforms
    /// where the lock prevents other handles in this process from accessing the byte range.
    /// Use [`Journal::verify`] to read this owner's history while the lock is held.
    pub fn open_exclusive(
        path: impl AsRef<Path>,
        tail_policy: IncompleteTailPolicy,
    ) -> Result<Self, JournalError> {
        Self::open_inner(path, tail_policy, true, None).map(|(journal, _)| journal)
    }

    /// Reopen a journal while its caller holds the external store lock.
    /// Read at most the previously admitted length, compare every byte and
    /// require a complete history. Never create, truncate or repair the file.
    /// The owner must independently verify the returned root before appending.
    pub fn open_existing_exact(
        path: impl AsRef<Path>,
        expected: &[u8],
    ) -> Result<(Self, RecoveryReport), JournalError> {
        Self::open_inner(path, IncompleteTailPolicy::Reject, false, Some(expected))
    }

    /// Opens only an existing regular file, exclusively locks its physical identity, and
    /// returns the completely verified history under a strict read bound.
    ///
    /// Unlike a deployment initializer this never creates missing custody, repairs a tail,
    /// or follows an admitted symlink. The opened descriptor must match the regular file
    /// inspected before the open and the path inspected after locking. Platforms without
    /// physical file identity refuse this pinned operation. Reads consume at most
    /// `maximum_bytes + 1`, including growth racing metadata; oversize history is refused.
    /// The returned report was recovered through the same descriptor the writer retains.
    pub fn open_existing_exclusive_bounded(
        path: impl AsRef<Path>,
        maximum_bytes: usize,
    ) -> Result<(Self, RecoveryReport), JournalError> {
        let path = path.as_ref().to_path_buf();
        let maximum = u64::try_from(maximum_bytes).map_err(|_| JournalError::LengthOverflow)?;
        let ceiling = maximum.checked_add(1).ok_or(JournalError::LengthOverflow)?;
        let metadata = std::fs::symlink_metadata(&path)?;
        if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "existing pinned journal must be a regular non-symlink file",
            )
            .into());
        }
        if metadata.len() > maximum {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "existing journal exceeds its complete-history read budget",
            )
            .into());
        }
        let expected_pin =
            crate::store_pin::store_pin_of(crate::store_pin::STORE_ROLE_EFFECT_JOURNAL, &metadata)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::Unsupported,
                        "existing pinned journal has no physical file identity",
                    )
                })?;
        let mut file = OpenOptions::new().read(true).write(true).open(&path)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "existing journal already has an exclusive owner",
                )
                .into());
            }
            Err(TryLockError::Error(error)) => return Err(error.into()),
        }
        let opened = file.metadata()?;
        let current = std::fs::symlink_metadata(&path)?;
        for identity in [&opened, &current] {
            if !identity.file_type().is_file()
                || identity.file_type().is_symlink()
                || crate::store_pin::store_pin_of(
                    crate::store_pin::STORE_ROLE_EFFECT_JOURNAL,
                    identity,
                ) != Some(expected_pin)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "existing journal identity changed during open",
                )
                .into());
            }
            if identity.len() > maximum {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "existing journal exceeds its complete-history read budget",
                )
                .into());
            }
        }
        let mut bytes = Vec::with_capacity(
            usize::try_from(opened.len()).map_err(|_| JournalError::LengthOverflow)?,
        );
        (&mut file).take(ceiling).read_to_end(&mut bytes)?;
        if bytes.len() > maximum_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "existing journal grew beyond its complete-history read budget",
            )
            .into());
        }
        let recovery = recover_bytes(&bytes)?;
        if let Some(offset) = recovery.incomplete_tail {
            return Err(JournalError::IncompleteTail { offset });
        }
        let next_sequence = recovery.records.last().map_or(Ok(1_u64), |record| {
            record
                .sequence
                .checked_add(1)
                .ok_or(JournalError::SequenceExhausted)
        })?;
        file.seek(SeekFrom::Start(recovery.committed_len))?;
        let journal = Self {
            path,
            file,
            next_sequence,
            last_root: recovery.last_root.bytes(),
            committed_len: recovery.committed_len,
            pending: None,
            fail_after: None,
        };
        Ok((journal, recovery))
    }

    fn open_inner(
        path: impl AsRef<Path>,
        tail_policy: IncompleteTailPolicy,
        exclusive: bool,
        expected: Option<&[u8]>,
    ) -> Result<(Self, RecoveryReport), JournalError> {
        let path = path.as_ref().to_path_buf();
        let existing_meta = match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "journal path must be a regular file",
                    )
                    .into());
                }
                Some(meta)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound && expected.is_none() => None,
            Err(err) => return Err(err.into()),
        };
        let mut file = if existing_meta.is_some() {
            OpenOptions::new().read(true).write(true).open(&path)?
        } else {
            OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .open(&path)?
        };
        let fd_meta = file.metadata()?;
        if !fd_meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "journal handle must be a regular file",
            )
            .into());
        }
        #[cfg(unix)]
        if let Some(ref link_meta) = existing_meta {
            use std::os::unix::fs::MetadataExt;
            if link_meta.dev() != fd_meta.dev() || link_meta.ino() != fd_meta.ino() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "journal path changed while opening",
                )
                .into());
            }
        }
        if exclusive {
            match file.try_lock() {
                Ok(()) => {}
                Err(TryLockError::WouldBlock) => {
                    return Err(JournalError::Io(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "journal is already in use; retry the same operation after its owner finishes",
                    )));
                }
                Err(TryLockError::Error(error)) => return Err(JournalError::Io(error)),
            }
        }
        if existing_meta.is_none() {
            file.sync_all()?;
            let parent = path
                .parent()
                .filter(|dir| !dir.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            File::open(parent)?.sync_all()?;
        }
        file.seek(SeekFrom::Start(0))?;
        let recovery = if let Some(prefix) = expected {
            let expected_len =
                u64::try_from(prefix.len()).map_err(|_| JournalError::LengthOverflow)?;
            let check_length = |observed_len| {
                if observed_len != expected_len {
                    return Err(JournalError::ExternalMutation {
                        expected_len,
                        observed_len,
                        kind: ExternalMutationKind::LengthDivergence,
                    });
                }
                Ok(())
            };
            check_length(fd_meta.len())?;
            let mut buffer = [0_u8; 8192];
            for chunk in prefix.chunks(buffer.len()) {
                let actual = &mut buffer[..chunk.len()];
                file.read_exact(actual)?;
                if actual != chunk {
                    return Err(JournalError::ExternalMutation {
                        expected_len,
                        observed_len: expected_len,
                        kind: ExternalMutationKind::ContentDivergence,
                    });
                }
            }
            check_length(file.metadata()?.len())?;
            recover_bytes(prefix)?
        } else {
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)?;
            recover_bytes(&bytes)?
        };
        let next_sequence = recovery.records.last().map_or(Ok(1_u64), |record| {
            record
                .sequence
                .checked_add(1)
                .ok_or(JournalError::SequenceExhausted)
        })?;
        if let Some(offset) = recovery.incomplete_tail {
            match tail_policy {
                IncompleteTailPolicy::Reject => {
                    return Err(JournalError::IncompleteTail { offset });
                }
                IncompleteTailPolicy::Truncate => {
                    file.set_len(recovery.committed_len)?;
                    file.sync_all()?;
                }
            }
        }
        file.seek(SeekFrom::Start(recovery.committed_len))?;
        let journal = Self {
            path,
            file,
            next_sequence,
            last_root: recovery.last_root.bytes(),
            committed_len: recovery.committed_len,
            pending: None,
            fail_after: None,
        };
        Ok((journal, recovery))
    }

    /// Path backing this journal.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Store pin of the file this handle opened, in `role` (fss-1s6ac): taken from the open file
    /// descriptor, so it names the file the handle reads and writes even if its path is later
    /// reused. `None` when the platform reports no file identity.
    #[must_use]
    pub fn store_pin(&self, role: &str) -> Option<ContentDigest> {
        self.file
            .metadata()
            .ok()
            .and_then(|metadata| crate::store_pin::store_pin_of(role, &metadata))
    }

    /// Root of the latest reconciled committed record.
    #[must_use]
    pub const fn last_root(&self) -> ContentDigest {
        ContentDigest::new(DigestAlgorithm::Sha256, self.last_root)
    }

    /// Reconciled byte length of the committed journal prefix.
    #[must_use]
    pub const fn committed_len(&self) -> u64 {
        self.committed_len
    }

    /// Sequence requiring reconciliation, if an append outcome is unresolved.
    #[must_use]
    pub fn pending_sequence(&self) -> Option<u64> {
        self.pending.as_ref().map(|pending| pending.record.sequence)
    }

    /// Appends and durably commits one record.
    ///
    /// Every fallible semantic check and allocation happens before I/O. The record body is
    /// synchronized before the commit trailer. Any I/O error after writing begins returns
    /// `AppendIndeterminate` and blocks append/verify until `reconcile_pending` classifies the
    /// exact attempted record as committed or not committed.
    ///
    /// # Crash & Mutation Guarantees
    ///
    /// `append()` performs an O(1) integrity check on the *last committed record's trailer*
    /// (`COMMIT_MAGIC` and `last_root`), ensuring no concurrent truncation or tail-record mutation
    /// has occurred since this handle was opened. Full historical integrity across all records
    /// is verified via [`DurableLedger::verify_storage`].
    pub fn append(&mut self, kind: u16, payload: &[u8]) -> Result<JournalRecord, JournalError> {
        if let Some(pending) = &self.pending {
            return Err(JournalError::ReconciliationRequired {
                sequence: pending.record.sequence,
            });
        }
        if payload.len() > MAX_RECORD_PAYLOAD_BYTES {
            return Err(JournalError::PayloadTooLarge {
                length: payload.len(),
                maximum: MAX_RECORD_PAYLOAD_BYTES,
            });
        }
        check_committed_tail(&mut self.file, self.committed_len, &self.last_root)?;

        let sequence = self.next_sequence;
        let next_sequence = sequence
            .checked_add(1)
            .ok_or(JournalError::SequenceExhausted)?;
        let payload_copy = payload.to_vec();
        let payload_len =
            u32::try_from(payload.len()).map_err(|_| JournalError::PayloadTooLarge {
                length: payload.len(),
                maximum: MAX_RECORD_PAYLOAD_BYTES,
            })?;
        let payload_digest = sha256(payload);
        let root = record_root(sequence, kind, payload_len, self.last_root, payload_digest);

        let mut body = Vec::with_capacity(HEADER_LEN + payload.len());
        body.extend_from_slice(&RECORD_MAGIC);
        body.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
        body.extend_from_slice(&sequence.to_be_bytes());
        body.extend_from_slice(&kind.to_be_bytes());
        body.extend_from_slice(&payload_len.to_be_bytes());
        body.extend_from_slice(&self.last_root);
        body.extend_from_slice(&payload_digest);
        body.extend_from_slice(payload);

        let mut trailer = Vec::with_capacity(TRAILER_LEN);
        trailer.extend_from_slice(&COMMIT_MAGIC);
        trailer.extend_from_slice(&root);

        let encoded_len =
            body.len()
                .checked_add(trailer.len())
                .ok_or(JournalError::PayloadTooLarge {
                    length: payload.len(),
                    maximum: MAX_RECORD_PAYLOAD_BYTES,
                })?;
        let encoded_len =
            u64::try_from(encoded_len).map_err(|_| JournalError::PayloadTooLarge {
                length: payload.len(),
                maximum: MAX_RECORD_PAYLOAD_BYTES,
            })?;
        let expected_end = self
            .committed_len
            .checked_add(encoded_len)
            .ok_or(JournalError::LengthOverflow)?;
        let record = JournalRecord {
            sequence,
            kind,
            payload: payload_copy,
            payload_digest: ContentDigest::new(DigestAlgorithm::Sha256, payload_digest),
            root: ContentDigest::new(DigestAlgorithm::Sha256, root),
        };
        let pending = PendingAppend {
            record: record.clone(),
            previous_root: self.last_root,
            base_committed_len: self.committed_len,
            expected_end,
            next_sequence,
        };

        self.file.seek(SeekFrom::Start(self.committed_len))?;
        self.pending = Some(pending.clone());

        if let Err(source) = self.file.write_all(&body) {
            return Err(self.indeterminate(AppendPhase::BodyWrite, source));
        }
        if let Err(source) = self.maybe_fail(AppendPhase::BodyWrite) {
            return Err(self.indeterminate(AppendPhase::BodyWrite, source));
        }
        if let Err(source) = self.file.sync_data() {
            return Err(self.indeterminate(AppendPhase::BodySync, source));
        }
        if let Err(source) = self.maybe_fail(AppendPhase::BodySync) {
            return Err(self.indeterminate(AppendPhase::BodySync, source));
        }
        if let Err(source) = self.file.write_all(&trailer) {
            return Err(self.indeterminate(AppendPhase::CommitWrite, source));
        }
        if let Err(source) = self.maybe_fail(AppendPhase::CommitWrite) {
            return Err(self.indeterminate(AppendPhase::CommitWrite, source));
        }
        if let Err(source) = self.file.sync_all() {
            return Err(self.indeterminate(AppendPhase::CommitSync, source));
        }
        if let Err(source) = self.maybe_fail(AppendPhase::CommitSync) {
            return Err(self.indeterminate(AppendPhase::CommitSync, source));
        }

        Ok(self.commit_pending(pending))
    }

    /// Reconciles the exact unresolved append retained by this handle.
    ///
    /// A fully present expected record is synchronized again and committed exactly once. A proven
    /// incomplete suffix is either rejected or truncated according to `tail_policy`. Any divergent
    /// complete history is refused as external mutation rather than guessed or overwritten.
    pub fn reconcile_pending(
        &mut self,
        tail_policy: IncompleteTailPolicy,
    ) -> Result<AppendReconciliation, JournalError> {
        let pending = self.pending.clone().ok_or(JournalError::NoPendingAppend)?;

        if let Err(source) = self.file.seek(SeekFrom::Start(0)) {
            return Err(self.indeterminate(AppendPhase::ReconcileRead, source));
        }
        let mut bytes = Vec::new();
        if let Err(source) = self.file.read_to_end(&mut bytes) {
            return Err(self.indeterminate(AppendPhase::ReconcileRead, source));
        }
        if let Err(source) = self.maybe_fail(AppendPhase::ReconcileRead) {
            return Err(self.indeterminate(AppendPhase::ReconcileRead, source));
        }
        let report = recover_bytes(&bytes)?;

        let committed_match = report.committed_len == pending.expected_end
            && report.last_root == pending.record.root
            && report
                .records
                .last()
                .is_some_and(|record| record == &pending.record);
        if committed_match {
            if let Some(offset) = report.incomplete_tail {
                if tail_policy == IncompleteTailPolicy::Reject {
                    return Err(JournalError::IncompleteTail { offset });
                }
                if let Err(source) = self.file.set_len(pending.expected_end) {
                    return Err(self.indeterminate(AppendPhase::ReconcileTruncate, source));
                }
                if let Err(source) = self.maybe_fail(AppendPhase::ReconcileTruncate) {
                    return Err(self.indeterminate(AppendPhase::ReconcileTruncate, source));
                }
                if let Err(source) = self.file.sync_all() {
                    return Err(self.indeterminate(AppendPhase::ReconcileSync, source));
                }
                if let Err(source) = self.maybe_fail(AppendPhase::ReconcileSync) {
                    return Err(self.indeterminate(AppendPhase::ReconcileSync, source));
                }
                if let Err(source) = self.file.seek(SeekFrom::Start(pending.expected_end)) {
                    return Err(self.indeterminate(AppendPhase::ReconcileSeek, source));
                }
                if let Err(source) = self.maybe_fail(AppendPhase::ReconcileSeek) {
                    return Err(self.indeterminate(AppendPhase::ReconcileSeek, source));
                }
                let record = self.commit_pending(pending);
                return Ok(AppendReconciliation::Committed(record));
            }
            if bytes.len() as u64 == pending.expected_end {
                if let Err(source) = self.file.sync_all() {
                    return Err(self.indeterminate(AppendPhase::ReconcileSync, source));
                }
                if let Err(source) = self.maybe_fail(AppendPhase::ReconcileSync) {
                    return Err(self.indeterminate(AppendPhase::ReconcileSync, source));
                }
                let record = self.commit_pending(pending);
                return Ok(AppendReconciliation::Committed(record));
            }
        }

        let previous_prefix = report.last_root.bytes() == pending.previous_root
            && report.committed_len == pending.base_committed_len;
        if previous_prefix {
            if let Some(offset) = report.incomplete_tail {
                if tail_policy == IncompleteTailPolicy::Reject {
                    return Err(JournalError::IncompleteTail { offset });
                }
                if let Err(source) = self.file.set_len(pending.base_committed_len) {
                    return Err(self.indeterminate(AppendPhase::ReconcileTruncate, source));
                }
                if let Err(source) = self.maybe_fail(AppendPhase::ReconcileTruncate) {
                    return Err(self.indeterminate(AppendPhase::ReconcileTruncate, source));
                }
                if let Err(source) = self.file.sync_all() {
                    return Err(self.indeterminate(AppendPhase::ReconcileSync, source));
                }
                if let Err(source) = self.maybe_fail(AppendPhase::ReconcileSync) {
                    return Err(self.indeterminate(AppendPhase::ReconcileSync, source));
                }
                if let Err(source) = self.file.seek(SeekFrom::Start(pending.base_committed_len)) {
                    return Err(self.indeterminate(AppendPhase::ReconcileSeek, source));
                }
                if let Err(source) = self.maybe_fail(AppendPhase::ReconcileSeek) {
                    return Err(self.indeterminate(AppendPhase::ReconcileSeek, source));
                }
                self.pending = None;
                return Ok(AppendReconciliation::NotCommitted {
                    sequence: pending.record.sequence,
                });
            }
            if bytes.len() as u64 == pending.base_committed_len {
                self.pending = None;
                return Ok(AppendReconciliation::NotCommitted {
                    sequence: pending.record.sequence,
                });
            }
        }

        let kind = if bytes.len() as u64 != pending.expected_end {
            ExternalMutationKind::LengthDivergence
        } else {
            ExternalMutationKind::ContentDivergence
        };
        Err(JournalError::ExternalMutation {
            expected_len: pending.expected_end,
            observed_len: bytes.len() as u64,
            kind,
        })
    }

    /// Bounded, non-mutating proof that the durable path still ends exactly at this handle's
    /// reconciled commit trailer.
    ///
    /// The path is opened afresh, so a removed or replaced path is observed instead of being read
    /// through the descriptor this handle retains. The check compares the on-disk length with the
    /// reconciled committed length and then reads only the final commit trailer: at most
    /// `TRAILER_LEN` (40) bytes whatever the journal size, so it never re-reads history. Any
    /// appended, torn, or corrupt suffix, a truncation, a replaced final record, a missing path, an
    /// unresolved append, or an I/O failure is an error; nothing is repaired or skipped. Full
    /// historical verification remains [`Journal::verify`].
    pub fn verify_committed_tail(&self) -> Result<(), JournalError> {
        if let Some(pending) = &self.pending {
            return Err(JournalError::ReconciliationRequired {
                sequence: pending.record.sequence,
            });
        }
        let link_meta = fs::symlink_metadata(&self.path)?;
        if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "journal path must be a regular file",
            )
            .into());
        }
        let mut file = OpenOptions::new().read(true).open(&self.path)?;
        let fd_meta = file.metadata()?;
        if !fd_meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "journal handle must be a regular file",
            )
            .into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if link_meta.dev() != fd_meta.dev() || link_meta.ino() != fd_meta.ino() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "journal path changed while verifying",
                )
                .into());
            }
        }
        check_committed_tail(&mut file, self.committed_len, &self.last_root)
    }

    /// Re-reads durable bytes and proves they match this handle's reconciled root and length.
    pub fn verify(&mut self) -> Result<RecoveryReport, JournalError> {
        if let Some(pending) = &self.pending {
            return Err(JournalError::ReconciliationRequired {
                sequence: pending.record.sequence,
            });
        }
        self.file.sync_all()?;
        self.file.seek(SeekFrom::Start(0))?;
        let mut bytes = Vec::new();
        self.file.read_to_end(&mut bytes)?;
        let report = recover_bytes(&bytes)?;
        if let Some(offset) = report.incomplete_tail {
            return Err(JournalError::IncompleteTail { offset });
        }
        if report.last_root.bytes() != self.last_root || report.committed_len != self.committed_len
        {
            let kind = if report.committed_len != self.committed_len {
                ExternalMutationKind::LengthDivergence
            } else {
                ExternalMutationKind::ContentDivergence
            };
            return Err(JournalError::ExternalMutation {
                expected_len: self.committed_len,
                observed_len: report.committed_len,
                kind,
            });
        }
        self.file.seek(SeekFrom::Start(self.committed_len))?;
        Ok(report)
    }

    fn commit_pending(&mut self, pending: PendingAppend) -> JournalRecord {
        self.next_sequence = pending.next_sequence;
        self.last_root = pending.record.root.bytes();
        self.committed_len = pending.expected_end;
        self.pending = None;
        pending.record
    }

    fn indeterminate(&self, phase: AppendPhase, source: io::Error) -> JournalError {
        let sequence = self
            .pending
            .as_ref()
            .map_or(self.next_sequence, |pending| pending.record.sequence);
        JournalError::AppendIndeterminate {
            sequence,
            phase,
            source,
        }
    }

    fn maybe_fail(&mut self, phase: AppendPhase) -> io::Result<()> {
        if self.fail_after == Some(phase) {
            self.fail_after = None;
            Err(io::Error::other(format!(
                "injected failure after {phase:?}"
            )))
        } else {
            Ok(())
        }
    }

    /// Injects a failure after the specified phase during testing.
    #[doc(hidden)]
    pub fn fail_after_phase(&mut self, phase: AppendPhase) {
        self.fail_after = Some(phase);
    }

    /// Sets the committed length for testing boundary conditions.
    #[doc(hidden)]
    pub fn set_committed_len_for_test(&mut self, len: u64) {
        self.committed_len = len;
    }

    /// Validates whether an append of the given payload length fits within 64-bit length bounds.
    #[doc(hidden)]
    pub fn check_append_capacity_for_test(&self, payload_len: usize) -> Result<u64, JournalError> {
        let encoded_len = u64::try_from(
            HEADER_LEN
                .checked_add(payload_len)
                .and_then(|l| l.checked_add(TRAILER_LEN))
                .ok_or(JournalError::PayloadTooLarge {
                    length: payload_len,
                    maximum: MAX_RECORD_PAYLOAD_BYTES,
                })?,
        )
        .map_err(|_| JournalError::PayloadTooLarge {
            length: payload_len,
            maximum: MAX_RECORD_PAYLOAD_BYTES,
        })?;
        self.committed_len
            .checked_add(encoded_len)
            .ok_or(JournalError::LengthOverflow)
    }
}

/// O(1) check that `file` ends exactly at `committed_len` with the commit trailer naming
/// `last_root`. Reads at most `TRAILER_LEN` bytes.
fn check_committed_tail(
    file: &mut File,
    committed_len: u64,
    last_root: &[u8; 32],
) -> Result<(), JournalError> {
    let observed_len = file.metadata()?.len();
    if observed_len != committed_len {
        return Err(JournalError::ExternalMutation {
            expected_len: committed_len,
            observed_len,
            kind: ExternalMutationKind::LengthDivergence,
        });
    }
    if committed_len > 0 {
        if committed_len < TRAILER_LEN as u64 {
            return Err(JournalError::ExternalMutation {
                expected_len: committed_len,
                observed_len,
                kind: ExternalMutationKind::ContentDivergence,
            });
        }
        let trailer_offset = committed_len - TRAILER_LEN as u64;
        let mut trailer_buf = [0_u8; TRAILER_LEN];
        file.seek(SeekFrom::Start(trailer_offset))?;
        file.read_exact(&mut trailer_buf)?;
        if trailer_buf[..8] != COMMIT_MAGIC || trailer_buf[8..40] != last_root[..] {
            return Err(JournalError::ExternalMutation {
                expected_len: committed_len,
                observed_len,
                kind: ExternalMutationKind::ContentDivergence,
            });
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod unix_symlink_tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn open_and_inspect_reject_symlink_journal_paths() -> Result<(), Box<dyn std::error::Error>> {
        let base =
            std::env::temp_dir().join(format!("fss-journal-symlink-test-{}", std::process::id()));
        let target = base.with_extension("target.jrn");
        let link = base.with_extension("link.jrn");
        let _ = fs::remove_file(&link);
        let _ = fs::remove_file(&target);

        let mut real = Journal::open(&target, IncompleteTailPolicy::Reject)?;
        real.append(1, b"hello")?;
        real.verify_committed_tail()?;

        // Replacing the live journal path with a symlink to a copy must be refused by verify_committed_tail.
        let copy = base.with_extension("copy.jrn");
        let _ = fs::remove_file(&copy);
        fs::copy(&target, &copy)?;
        fs::remove_file(&target)?;
        symlink(&copy, &target)?;
        let verify_res = real.verify_committed_tail();
        assert!(matches!(
            verify_res,
            Err(JournalError::Io(ref err)) if err.kind() == io::ErrorKind::InvalidInput
        ));
        fs::remove_file(&target)?;
        fs::rename(&copy, &target)?;
        drop(real);

        symlink(&target, &link)?;

        let open_res = Journal::open(&link, IncompleteTailPolicy::Reject);
        assert!(matches!(
            open_res,
            Err(JournalError::Io(ref err)) if err.kind() == io::ErrorKind::InvalidInput
        ));
        let inspect_res = crate::inspect(&link);
        assert!(matches!(
            inspect_res,
            Err(JournalError::Io(ref err)) if err.kind() == io::ErrorKind::InvalidInput
        ));

        let _ = fs::remove_file(&link);
        let _ = fs::remove_file(&target);
        Ok(())
    }
}
