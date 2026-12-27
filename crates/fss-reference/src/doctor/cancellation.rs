#![forbid(unsafe_code)]
//! Request-owned cancellation at the read-only doctor's capability boundaries.

use std::fmt;
use std::fs::{DirEntry, File, FileType, Metadata, ReadDir, TryLockError};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use fss_ledger::{JournalFileMetadata, JournalReadIo};
use fss_object::SpoolIo;
use fss_publication::LockTableSource;

#[cfg(test)]
use super::inspect_deployment_with;
use super::{DoctorIo, DoctorLimits, DoctorReport, EpochInspector, inspect_with_epochs};

/// Inspects a deployment through the host's read-only capabilities until cancellation.
///
/// Cancellation is sticky for this request and returns None, never a healthy, missing, or
/// corrupt deployment report. Each capability call is admitted before it starts and checked
/// again after it completes; an already-running bounded host call cannot be preempted.
#[must_use]
pub fn inspect_deployment_cancellable(
    root: &Path,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> Option<DoctorReport> {
    inspect_deployment_with_cancellation(root, DoctorIo::host(), DoctorLimits::default(), cancelled)
}

/// Inspects a deployment through explicit read-only capabilities with request cancellation.
///
/// The ordinary doctor and its report identities are unchanged while the request is live.
/// Once cancellation is observed, no further call reaches any wrapped capability and the
/// partial report is discarded. Mutating and locking methods are refused even while live.
#[must_use]
pub fn inspect_deployment_with_cancellation(
    root: &Path,
    io: DoctorIo<'_>,
    limits: DoctorLimits,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> Option<DoctorReport> {
    inspect_cancellable_with_epochs(root, io, limits, cancelled, None)
}

pub(crate) fn inspect_cancellable_with_epochs(
    root: &Path,
    io: DoctorIo<'_>,
    limits: DoctorLimits,
    cancelled: &(dyn Fn() -> bool + Sync),
    epochs: Option<&mut dyn EpochInspector>,
) -> Option<DoctorReport> {
    let admission = ReadAdmission {
        cancelled,
        observed: AtomicBool::new(false),
    };
    admission.check().ok()?;
    let fs = CancellableSpool {
        inner: io.fs,
        admission: &admission,
        budget: None,
    };
    let files = CancellableJournal {
        inner: io.files,
        admission: &admission,
    };
    let lock_table = CancellableLockTable {
        inner: io.lock_table,
        admission: &admission,
    };
    let report = inspect_with_epochs(
        root,
        DoctorIo {
            fs: &fs,
            files: &files,
            lock_table: &lock_table,
        },
        limits,
        epochs,
    );
    admission.check().ok()?;
    Some(report)
}

struct ReadAdmission<'a> {
    cancelled: &'a (dyn Fn() -> bool + Sync),
    observed: AtomicBool,
}

impl fmt::Debug for ReadAdmission<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadAdmission")
            .field("cancelled", &self.observed.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl ReadAdmission<'_> {
    fn check(&self) -> io::Result<()> {
        if self.observed.load(Ordering::Acquire) || (self.cancelled)() {
            self.observed.store(true, Ordering::Release);
            Err(io::Error::other("deployment read authority cancelled"))
        } else {
            Ok(())
        }
    }

    fn call<T>(&self, operation: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        self.check()?;
        let result = operation();
        self.check()?;
        result
    }
}

fn mutation_refused() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "read-only doctor cannot mutate or acquire locks",
    )
}

#[derive(Debug)]
struct CancellableSpool<'a> {
    inner: &'a dyn SpoolIo,
    admission: &'a ReadAdmission<'a>,
    budget: Option<&'a crate::agent_orient::MetadataReadBudget>,
}

/// Use the same read-only classifier as doctor for a metered inventory.
/// Only successful classification is evidence. A cancelled or failed
/// read cannot be reinterpreted as an empty or smaller closure.
pub(crate) fn inspect_publication(
    root: &Path,
    limits: fss_publication::LocalPublicationLimits,
    budget: &crate::agent_orient::MetadataReadBudget,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> Option<fss_publication::LocalInspection> {
    let admission = ReadAdmission {
        cancelled,
        observed: AtomicBool::new(false),
    };
    admission.check().ok()?;
    let io = CancellableSpool {
        inner: &fss_object::HostSpoolIo,
        admission: &admission,
        budget: Some(budget),
    };
    let inventory = fss_publication::inspect_with_io(
        &io,
        root,
        limits,
        None,
        fss_publication::WriterDetectionOptions::default(),
    )
    .ok()?;
    admission.check().ok()?;
    budget.ensure_valid().ok()?;
    Some(inventory)
}

impl SpoolIo for CancellableSpool<'_> {
    fn create_dir_all(&self, _: &Path) -> io::Result<()> {
        Err(mutation_refused())
    }

    fn metadata(&self, path: &Path) -> io::Result<Metadata> {
        self.admission.call(|| self.inner.metadata(path))
    }

    fn symlink_metadata(&self, path: &Path) -> io::Result<Metadata> {
        self.admission.call(|| self.inner.symlink_metadata(path))
    }

    fn open_lock(&self, _: &Path) -> io::Result<File> {
        Err(mutation_refused())
    }

    fn try_lock(&self, _: &File) -> Result<(), TryLockError> {
        Err(TryLockError::Error(mutation_refused()))
    }

    fn try_lock_shared(&self, file: &File) -> Result<(), TryLockError> {
        #[cfg(target_os = "linux")]
        {
            let _ = file;
            Err(TryLockError::Error(mutation_refused()))
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.admission.check().map_err(TryLockError::Error)?;
            let result = self.inner.try_lock_shared(file);
            self.admission.check().map_err(TryLockError::Error)?;
            result
        }
    }

    fn unlock(&self, _: &File) -> io::Result<()> {
        Err(mutation_refused())
    }

    fn create_dir(&self, _: &Path) -> io::Result<()> {
        Err(mutation_refused())
    }

    fn read_dir(&self, path: &Path) -> io::Result<ReadDir> {
        self.admission.call(|| self.inner.read_dir(path))
    }

    fn next_dir_entry(&self, entries: &mut ReadDir) -> Option<io::Result<DirEntry>> {
        if let Err(error) = self.admission.check() {
            return Some(Err(error));
        }
        let result = self.inner.next_dir_entry(entries);
        match self.admission.check() {
            Ok(()) => result,
            Err(error) => Some(Err(error)),
        }
    }

    fn entry_file_type(&self, entry: &DirEntry) -> io::Result<FileType> {
        self.admission.call(|| self.inner.entry_file_type(entry))
    }

    fn create_new(&self, _: &Path) -> io::Result<File> {
        Err(mutation_refused())
    }

    fn write(&self, _: &mut File, _: &[u8]) -> io::Result<usize> {
        Err(mutation_refused())
    }

    fn sync_file(&self, _: &File) -> io::Result<()> {
        Err(mutation_refused())
    }

    fn open_read(&self, path: &Path) -> io::Result<File> {
        self.admission.call(|| self.inner.open_read(path))
    }

    fn read_bounded(&self, file: &mut File, limit: u64) -> io::Result<Vec<u8>> {
        use std::io::Seek;
        let Some(budget) = self.budget else {
            return self.admission.call(|| self.inner.read_bounded(file, limit));
        };
        let available = self.admission.call(|| {
            Ok(file
                .metadata()?
                .len()
                .saturating_sub(file.stream_position()?)
                .min(limit))
        })?;
        let total = usize::try_from(available).map_err(|_| io::Error::other("inspection size"))?;
        budget.reserve_read(total)?;
        let mut result = Vec::new();
        while result.len() < total {
            let chunk = (total - result.len()).min(64 * 1024);
            let bytes = self
                .admission
                .call(|| self.inner.read_bounded(file, chunk as u64))?;
            if bytes.len() != chunk {
                budget.fail();
                return Err(io::Error::other("short inspection read"));
            }
            result.extend_from_slice(&bytes);
        }
        Ok(result)
    }

    fn rename(&self, _: &Path, _: &Path) -> io::Result<()> {
        Err(mutation_refused())
    }

    fn remove_file(&self, _: &Path) -> io::Result<()> {
        Err(mutation_refused())
    }

    fn sync_directory(&self, _: &Path) -> io::Result<()> {
        Err(mutation_refused())
    }

    fn hard_link(&self, _: &Path, _: &Path) -> io::Result<()> {
        Err(mutation_refused())
    }
}

struct CancellableJournal<'a> {
    inner: &'a dyn JournalReadIo,
    admission: &'a ReadAdmission<'a>,
}

impl JournalReadIo for CancellableJournal<'_> {
    fn symlink_metadata(&self, path: &Path) -> io::Result<JournalFileMetadata> {
        self.admission.call(|| self.inner.symlink_metadata(path))
    }

    fn read_bounded(&self, path: &Path, maximum: usize) -> io::Result<Vec<u8>> {
        self.admission
            .call(|| self.inner.read_bounded(path, maximum))
    }
}

#[derive(Debug)]
struct CancellableLockTable<'a> {
    inner: &'a dyn LockTableSource,
    admission: &'a ReadAdmission<'a>,
}

impl LockTableSource for CancellableLockTable<'_> {
    fn read_lock_table(&self, maximum: usize) -> io::Result<String> {
        self.admission.call(|| self.inner.read_lock_table(maximum))
    }

    fn supports_shared_probe_fallback(&self) -> bool {
        self.inner.supports_shared_probe_fallback()
    }

    fn resolve_btrfs_superblock_dev(&self, path: &Path) -> Option<(u32, u32)> {
        self.admission.check().ok()?;
        let dev = self.inner.resolve_btrfs_superblock_dev(path);
        self.admission.check().ok()?;
        dev
    }
}

#[cfg(test)]
mod tests;
