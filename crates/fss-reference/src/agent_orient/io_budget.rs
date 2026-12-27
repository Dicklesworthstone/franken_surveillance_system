#![forbid(unsafe_code)]
//! Bounded, cancellable read-only file/object I/O primitives for [`super::reader`].

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use fss_core::ContentDigest;
use fss_pack::{
    PACK_RECORD_HEADER_LEN, PACK_RECORD_MAGIC, PACK_RECORD_OVERHEAD_LEN, PACK_RECORD_TRAILER_LEN,
    PackId, decode_record_header, verify_record_slice,
};

use super::types::{DeploymentReadError, corrupt};

/// Read-only in-memory location cache of objects inside `<objects>/packs/*.fssp`, built
/// strictly without acquiring `<root>/LOCK` or modifying any file.
#[derive(Clone, Debug, Default)]
pub(super) struct ReadonlyPackCatalog {
    locations: BTreeMap<ContentDigest, (PathBuf, u64, u64)>,
}

impl ReadonlyPackCatalog {
    pub(super) fn scan(objects_dir: &Path, reader: &mut Reader<'_>) -> io::Result<Self> {
        let mut locations = BTreeMap::new();
        let packs_dir = objects_dir.join("packs");
        for dir in [objects_dir, &packs_dir] {
            reader.admit()?;
            match fs::symlink_metadata(dir) {
                Ok(meta) if meta.file_type().is_dir() => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
                _ => return Err(io::Error::other("invalid pack directory")),
            }
        }
        reader.admit()?;
        let mut paths = Vec::new();
        for entry in fs::read_dir(&packs_dir)? {
            reader.admit()?;
            if let Some(budget) = &reader.budget {
                budget.reserve_read(0)?;
            }
            let path = entry?.path();
            if path.extension().is_some_and(|ext| ext == "fssp") {
                paths.push(path);
            }
        }
        paths.sort();

        for (idx, path) in paths.into_iter().enumerate() {
            reader.admit()?;
            let pack_id = PackId::new(0, u64::try_from(idx).unwrap_or(0));
            let meta = fs::symlink_metadata(&path)?;
            if !meta.file_type().is_file() {
                return Err(io::Error::other("invalid pack file"));
            }
            let file_len = meta.len();
            reader.admit()?;
            let mut file = File::open(&path)?;
            reader.files_read += 1;
            let mut offset = 0_u64;
            while offset.saturating_add(PACK_RECORD_HEADER_LEN as u64) <= file_len {
                reader.admit()?;
                if let Some(budget) = &reader.budget {
                    budget.reserve_read(PACK_RECORD_HEADER_LEN)?;
                }
                let mut hdr_bytes = [0_u8; PACK_RECORD_HEADER_LEN];
                file.read_exact(&mut hdr_bytes)?;
                reader.bytes_read += PACK_RECORD_HEADER_LEN as u64;
                if hdr_bytes[0..4] != PACK_RECORD_MAGIC {
                    break;
                }
                let Ok(hdr) = decode_record_header(pack_id, offset, &hdr_bytes) else {
                    break;
                };
                let rest_len = hdr
                    .payload_len
                    .saturating_add(PACK_RECORD_TRAILER_LEN as u64);
                let next_offset = offset
                    .saturating_add(PACK_RECORD_HEADER_LEN as u64)
                    .saturating_add(rest_len);
                if next_offset > file_len {
                    break;
                }
                locations
                    .entry(hdr.digest())
                    .or_insert_with(|| (path.clone(), offset, next_offset - offset));
                reader.admit()?;
                file.seek(SeekFrom::Start(next_offset))?;
                offset = next_offset;
            }
        }
        reader.admit()?;
        Ok(Self { locations })
    }

    /// A location costs one complete record, even after the catalog has read
    /// its header. The caller's per-object limit applies to the payload only.
    pub(super) fn read_verified_record(
        &self,
        digest: ContentDigest,
        max_bytes: usize,
        budget: Option<&MetadataReadBudget>,
    ) -> Result<Option<(u16, Vec<u8>)>, DeploymentReadError> {
        let Some((path, offset, record_len)) = self.locations.get(&digest) else {
            return Ok(None);
        };
        let length = usize::try_from(*record_len)
            .map_err(|_| corrupt("native pack record exceeds addressable length"))?;
        let payload = length
            .checked_sub(PACK_RECORD_OVERHEAD_LEN)
            .ok_or_else(|| corrupt("native pack record has incomplete framing"))?;
        if payload > max_bytes {
            if let Some(budget) = budget {
                budget.exhaust();
            }
            return Err(corrupt(format!(
                "pack object {digest} exceeds max read bound {max_bytes}"
            )));
        }
        if let Some(budget) = budget {
            budget
                .reserve_read(length)
                .map_err(|_| corrupt("metadata read budget exhausted"))?;
        }
        Self::read_record_at(path, *offset, length, digest)
            .map(Some)
            .inspect_err(|_| {
                if let Some(budget) = budget {
                    budget.fail();
                }
            })
    }

    fn read_record_at(
        path: &Path,
        offset: u64,
        length: usize,
        digest: ContentDigest,
    ) -> Result<(u16, Vec<u8>), DeploymentReadError> {
        let metadata = fs::symlink_metadata(path)
            .map_err(|err| corrupt(format!("packfile for {digest} unavailable: {err}")))?;
        let directory_is_regular = path.parent().is_some_and(|parent| {
            fs::symlink_metadata(parent).is_ok_and(|meta| meta.file_type().is_dir())
        });
        if !metadata.file_type().is_file()
            || !directory_is_regular
            || offset
                .checked_add(length as u64)
                .is_none_or(|end| end > metadata.len())
        {
            return Err(corrupt(
                "native pack location is no longer a regular complete record",
            ));
        }
        let mut file = File::open(path)
            .map_err(|err| corrupt(format!("packfile for {digest} unreadable: {err}")))?;
        file.seek(SeekFrom::Start(offset))
            .map_err(|err| corrupt(format!("packfile seek for {digest} failed: {err}")))?;
        let mut rec = vec![0_u8; length];
        file.read_exact(&mut rec)
            .map_err(|err| corrupt(format!("packfile read for {digest} failed: {err}")))?;
        let (hdr, payload) = verify_record_slice(PackId::new(0, 0), offset, &rec, None)
            .map_err(|err| corrupt(format!("pack object {digest} verification failed: {err}")))?;
        if hdr.digest() != digest {
            return Err(corrupt(format!("pack object digest mismatch for {digest}")));
        }
        Ok((hdr.object_kind, payload.to_vec()))
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum ReadState {
    #[default]
    Active,
    Failed,
    Exhausted,
    Cancelled,
}

/// Shared, non-replenishing payload-read allowance for synchronous metadata queries.
/// Charges payload reads and native epoch and pack header scans. Includes admitted
/// attempts on failure and excludes filesystem metadata syscalls.
#[derive(Clone, Debug)]
pub struct MetadataReadBudget {
    state: std::sync::Arc<std::sync::Mutex<(u64, u64, ReadState)>>,
    max_bytes: u64,
    max_objects: u64,
}

impl Default for MetadataReadBudget {
    fn default() -> Self {
        Self::new(256 * 1024 * 1024, 65_536)
    }
}

impl MetadataReadBudget {
    pub(crate) fn new(max_bytes: usize, max_objects: usize) -> Self {
        Self {
            state: Default::default(),
            max_bytes: max_bytes as u64,
            max_objects: max_objects as u64,
        }
    }
    pub(crate) fn matches_limits(&self, bytes: usize, objects: usize) -> bool {
        self.max_bytes == bytes as u64 && self.max_objects == objects as u64
    }
    pub(crate) fn allowance(&self, maximum: usize) -> io::Result<usize> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("metadata read budget poisoned"))?;
        let (bytes, objects, status) = *state;
        if status != ReadState::Active {
            return Err(io::Error::other("previous metadata read failed"));
        }
        if objects >= self.max_objects || bytes > self.max_bytes {
            state.2 = ReadState::Exhausted;
            return Err(io::Error::other("metadata read budget exhausted"));
        }
        // A zero-byte allowance can still verify an absent or empty payload, such as the
        // final effect journal. The bounded reader must reject any positive-length input;
        // this attempt still consumes an object read and never replenishes byte authority.
        state.1 += 1;
        Ok(maximum.min((self.max_bytes - bytes) as usize))
    }
    pub(crate) fn charge(&self, length: usize) -> io::Result<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("metadata read budget poisoned"))?;
        let bytes = state.0.checked_add(length as u64);
        let objects = state.1;
        let Some(bytes) = bytes.filter(|&n| n <= self.max_bytes && objects <= self.max_objects)
        else {
            if state.2 == ReadState::Active {
                state.2 = ReadState::Exhausted;
            }
            return Err(io::Error::other("metadata read budget exhausted"));
        };
        *state = (bytes, objects, state.2);
        Ok(())
    }
    /// Debit one known-size metadata read before allocating or touching the
    /// payload. Zero-byte probes also cost an attempt. Failed reads never refund
    /// either allowance. The caller still owns cancellation and the file limit.
    pub fn reserve_read(&self, length: usize) -> io::Result<()> {
        self.allowance(length)?;
        self.charge(length)?;
        self.ensure_valid()
    }

    /// Apply the same file-length admission, precharge and cancellation checks
    /// used by the deployment metadata reader to a session-owned file.
    pub(crate) fn read_file(
        &self,
        path: &Path,
        limit: usize,
        cancelled: &dyn Fn() -> bool,
    ) -> io::Result<Option<Vec<u8>>> {
        let mut reader = Reader {
            files_read: 0,
            bytes_read: 0,
            budget: Some(self.clone()),
            cancelled: Some(cancelled),
            pack_catalog: None,
        };
        let result = reader.read_file(path, limit);
        if result.is_err() {
            self.fail();
        }
        result
    }

    /// Split off a prepaid allowance for mandatory verification or settlement.
    /// The parent cannot reuse the reservation and the child cannot increase it.
    pub(crate) fn reserve_portion(&self, bytes: u64, objects: u64) -> io::Result<Self> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("metadata read budget poisoned"))?;
        if state.2 != ReadState::Active || objects == 0 {
            return Err(io::Error::other("no active metadata read allowance"));
        }
        if bytes > self.max_bytes - state.0 || objects > self.max_objects - state.1 {
            state.2 = ReadState::Exhausted;
            return Err(io::Error::other("metadata read budget exhausted"));
        }
        state.0 += bytes;
        state.1 += objects;
        Ok(Self {
            state: Default::default(),
            max_bytes: bytes,
            max_objects: objects,
        })
    }

    /// Debited bytes and read attempts, including probes for absent payloads.
    /// Every clone observes the same non-replenishing totals.
    #[must_use]
    pub fn consumed(&self) -> (u64, u64) {
        self.state
            .lock()
            .map_or((self.max_bytes, self.max_objects), |state| {
                (state.0, state.1)
            })
    }
    pub(crate) fn fail(&self) {
        self.stop(ReadState::Failed);
    }
    /// Keep the decision made at admission. A second poll while unwinding
    /// can lose a one-shot request or newly expire an unrelated failed read.
    pub(crate) fn observe_cancellation(&self, requested: bool) -> bool {
        if requested {
            self.stop(ReadState::Cancelled);
        }
        requested
    }
    pub(crate) fn was_cancelled(&self) -> bool {
        self.state
            .lock()
            .is_ok_and(|state| state.2 == ReadState::Cancelled)
    }
    fn stop(&self, reason: ReadState) {
        if let Ok(mut state) = self.state.lock()
            && state.2 == ReadState::Active
        {
            state.2 = reason;
        }
    }
    pub(crate) fn exhaust(&self) {
        self.stop(ReadState::Exhausted);
    }
    pub(crate) fn exhausted(&self) -> bool {
        self.state
            .lock()
            .is_ok_and(|state| state.2 == ReadState::Exhausted)
    }
    pub(crate) fn ensure_valid(&self) -> io::Result<()> {
        let state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("metadata read budget poisoned"))?;
        if state.2 != ReadState::Active {
            Err(io::Error::other("previous metadata read failed"))
        } else {
            Ok(())
        }
    }
}

/// Admission wrapper for the ordinary, unmetered ledger inspection path. It preserves the
/// native inspector's absent-file, invalid-layout, bound, and replay classifications.
pub(super) struct CancellableHistoryJournal<'a> {
    pub(super) cancelled: &'a (dyn Fn() -> bool + Sync),
}

impl CancellableHistoryJournal<'_> {
    fn admitted<T>(&self, read: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        if (self.cancelled)() {
            return Err(io::Error::other("retained read authority cancelled"));
        }
        let result = read();
        if (self.cancelled)() {
            return Err(io::Error::other("retained read authority cancelled"));
        }
        result
    }
}

impl fss_ledger::JournalReadIo for CancellableHistoryJournal<'_> {
    fn symlink_metadata(&self, path: &Path) -> io::Result<fss_ledger::JournalFileMetadata> {
        self.admitted(|| {
            fss_ledger::JournalReadIo::symlink_metadata(&fss_ledger::HostJournalReadIo, path)
        })
    }

    fn read_bounded(&self, path: &Path, maximum: usize) -> io::Result<Vec<u8>> {
        self.admitted(|| {
            fss_ledger::JournalReadIo::read_bounded(&fss_ledger::HostJournalReadIo, path, maximum)
        })
    }
}

pub(super) struct Reader<'a> {
    pub(super) files_read: u64,
    pub(super) bytes_read: u64,
    pub(super) budget: Option<MetadataReadBudget>,
    pub(super) cancelled: Option<&'a dyn Fn() -> bool>,
    pub(super) pack_catalog: Option<&'a ReadonlyPackCatalog>,
}

impl Reader<'_> {
    pub(super) fn admit(&self) -> io::Result<()> {
        if self.cancelled.is_some_and(|cancelled| cancelled()) {
            if let Some(budget) = &self.budget {
                budget.observe_cancellation(true);
            }
            return Err(io::Error::other("retained read authority cancelled"));
        }
        Ok(())
    }

    /// Include every header and record in the caller's cumulative grant before
    /// the native scanner allocates a tail. Prefix positions exclude headers.
    pub(super) fn read_epochs(
        &mut self,
        ledger_dir: &Path,
        site: &str,
        max_bytes: usize,
    ) -> Result<crate::migration::basis::ReplayedEpochs, DeploymentReadError> {
        use std::cell::Cell;

        use crate::migration::basis::ReplayedEpochs;
        use fss_ledger::{
            EPOCH_HEADER_LEN, EPOCH_RECORD_HEADER_LEN, EpochLedgerError, ReceiptProofBudget,
        };

        // One partial final record may be shorter than its framing. Retain it
        // as a tail rather than letting it escape the byte limit.
        let limits = ReceiptProofBudget {
            max_bytes: max_bytes as u64,
            max_epochs: (max_bytes / EPOCH_HEADER_LEN) as u64 + 1,
            max_records: (max_bytes / EPOCH_RECORD_HEADER_LEN) as u64 + 1,
        };
        let bytes = Cell::new(0);
        let inspected = ReplayedEpochs::read_bounded(ledger_dir, site, limits, &|cost| {
            self.admit()?;
            if let Some(budget) = &self.budget {
                budget.ensure_valid()?;
                if cost.epochs_scanned != 0 {
                    budget.allowance(0)?;
                }
                if cost.bytes_read != 0 {
                    budget.charge(cost.bytes_read as usize)?;
                }
            }
            bytes.set(bytes.get() + cost.bytes_read);
            Ok(())
        })
        .map_err(|error| match error {
            EpochLedgerError::ReceiptProofLimitExceeded { .. } => DeploymentReadError::Unreadable {
                reason: "v2 epoch ledger exceeds the journal limit".to_owned(),
            },
            EpochLedgerError::Io(_) => DeploymentReadError::Unreadable {
                reason: "v2 epoch read unavailable or over budget".to_owned(),
            },
            _ => corrupt(format!("v2 epoch ledger replay failed: {error}")),
        })?;
        self.files_read += inspected.epochs_verified();
        self.bytes_read += bytes.get();
        Ok(inspected)
    }

    /// Reads at most `max` bytes from a regular, non-symlink file; `Ok(None)` when absent.
    pub(super) fn read_file(&mut self, path: &Path, max: usize) -> io::Result<Option<Vec<u8>>> {
        self.admit()?;
        let requested = max;
        let max = match &self.budget {
            Some(budget) => budget.allowance(max)?,
            None => max,
        };
        let metadata = fs::symlink_metadata(path);
        self.admit()?;
        let meta = match metadata {
            Ok(meta) => meta,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if !meta.file_type().is_file() {
            return Err(io::Error::other("not a regular file"));
        }
        if meta.len() > max as u64 {
            if let Some(budget) = &self.budget
                && max < requested
            {
                budget.exhaust();
            }
            return Err(io::Error::other("file exceeds its read bound"));
        }
        self.admit()?;
        let mut file = File::open(path)?;
        self.admit()?;
        let length = meta.len() as usize;
        if file.metadata()?.len() != meta.len() {
            return Err(io::Error::other("file size changed during admission"));
        }
        if let Some(budget) = &self.budget {
            // allowance() already charged this attempt. Admit the payload
            // before allocating it and retain that debit on cancellation.
            budget.charge(length)?;
            budget.ensure_valid()?;
        }
        self.admit()?;
        let mut bytes = vec![0; length];
        for chunk in bytes.chunks_mut(64 * 1024) {
            file.read_exact(chunk)?;
            self.admit()?;
        }
        if file.metadata()?.len() != meta.len() {
            return Err(io::Error::other("file size changed during read"));
        }
        self.admit()?;
        self.files_read += 1;
        self.bytes_read += bytes.len() as u64;
        Ok(Some(bytes))
    }

    pub(super) fn read_object(
        &mut self,
        objects: &Path,
        digest: ContentDigest,
        max: usize,
    ) -> Result<Vec<u8>, DeploymentReadError> {
        self.admit()
            .map_err(|_| corrupt("retained read authority cancelled"))?;
        if let Some(catalog) = self.pack_catalog
            && let Some((_, bytes)) =
                catalog.read_verified_record(digest, max, self.budget.as_ref())?
        {
            self.admit()
                .map_err(|_| corrupt("retained read authority cancelled"))?;
            self.files_read += 1;
            self.bytes_read += (bytes.len() + PACK_RECORD_OVERHEAD_LEN) as u64;
            return Ok(bytes);
        }
        let requested_max = max;
        let max = match &self.budget {
            Some(budget) => budget
                .allowance(max)
                .map_err(|_| corrupt("metadata read budget exhausted"))?,
            None => max,
        };
        let bytes = {
            let result = fss_publication::read_verified(objects, digest, max);
            self.admit()
                .map_err(|_| corrupt("retained read authority cancelled"))?;
            result.map_err(|error| {
                if let Some(budget) = &self.budget {
                    if is_spool_size_limit(&error) {
                        budget.exhaust();
                    } else {
                        budget.fail();
                    }
                }
                if max < requested_max && is_spool_size_limit(&error) {
                    DeploymentReadError::Corrupt {
                        reason: format!(
                            "spool object {digest} exceeds metadata read budget ({max} bytes remaining): {error}"
                        ),
                    }
                } else {
                    DeploymentReadError::Corrupt {
                        reason: format!("spool object {digest} is unavailable or corrupt: {error}"),
                    }
                }
            })?
        };
        if let Some(budget) = &self.budget {
            budget
                .charge(bytes.len())
                .map_err(|_| corrupt("metadata read budget exhausted"))?;
        }
        self.files_read += 1;
        self.bytes_read += bytes.len() as u64;
        Ok(bytes)
    }
}

pub(crate) fn is_spool_size_limit(error: &fss_publication::LocalPublicationError) -> bool {
    matches!(
        error,
        fss_publication::LocalPublicationError::Spool(
            fss_object::SpoolError::Corrupt {
                kind: fss_object::CorruptionKind::DeclaredLengthExceedsLimit { .. },
                ..
            } | fss_object::SpoolError::ObjectTooLarge { .. }
                | fss_object::SpoolError::ReadBudgetExceeded { .. }
        )
    )
}

#[cfg(test)]
mod read_stop_tests {
    use super::MetadataReadBudget;

    #[test]
    fn prepaid_attempts_share_both_limits_with_the_canonical_reader() -> std::io::Result<()> {
        let budget = MetadataReadBudget::new(12, 4);
        let other = budget.clone();
        budget.reserve_read(8)?;
        assert_eq!(other.allowance(5)?, 4);
        other.charge(4)?;
        budget.reserve_read(0)?;
        assert_eq!(other.consumed(), (12, 3));
        assert!(other.reserve_read(1).is_err());
        assert!(budget.reserve_read(0).is_err());
        assert!(budget.exhausted());
        assert_eq!(budget.consumed(), (12, 4));

        let files = MetadataReadBudget::new(16, 1);
        files.reserve_read(0)?;
        assert!(files.reserve_read(1).is_err());
        assert_eq!(files.consumed(), (0, 1));
        Ok(())
    }

    #[test]
    fn preserve_the_first_stop_across_shared_reads() -> std::io::Result<()> {
        let bytes = MetadataReadBudget::new(8, 3);
        let observer = bytes.clone();
        assert_eq!(bytes.allowance(9)?, 8);
        bytes.charge(8)?;
        // An empty file can still fit at the boundary.
        assert_eq!(bytes.allowance(1)?, 0);
        assert!(!observer.exhausted());
        assert!(bytes.charge(1).is_err());
        bytes.fail();
        assert!(observer.exhausted());
        assert_eq!(observer.consumed(), (8, 2));
        assert!(observer.ensure_valid().is_err());

        let objects = MetadataReadBudget::new(8, 1);
        objects.allowance(1)?;
        assert!(objects.allowance(1).is_err());
        assert!(objects.exhausted());
        objects.observe_cancellation(true);
        assert!(!objects.was_cancelled());
        let cancelled = MetadataReadBudget::new(8, 1);
        let sibling = cancelled.clone();
        assert!(!cancelled.observe_cancellation(false));
        assert!(cancelled.observe_cancellation(true));
        cancelled.fail();
        cancelled.exhaust();
        assert!(sibling.was_cancelled());
        assert!(!sibling.exhausted());
        assert!(sibling.allowance(1).is_err());
        assert_eq!(sibling.consumed(), (0, 0));
        let failed = MetadataReadBudget::new(8, 1);
        failed.fail();
        failed.observe_cancellation(true);
        assert!(!failed.was_cancelled());
        failed.exhaust();
        assert!(failed.allowance(1).is_err());
        assert!(!failed.exhausted());
        Ok(())
    }
}
