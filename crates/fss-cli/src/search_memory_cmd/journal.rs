#![forbid(unsafe_code)]
//! One bounded advisory journal. A mutation holds the same exclusive handle
//! through replay, conflict resolution, append, sync and readback. Never
//! truncate a bad tail or claim that advisory data verifies deployment truth.

mod history;
mod record;
#[cfg(test)]
mod tests;

use super::OperationalMemoryNote as Note;
use crate::RequestControl;
use fss_core::ContentDigest;
use fss_object::{HostSpoolIo, SpoolIo};
use fss_search::memory::{MAX_SNAPSHOT_WIRE_BYTES, validate_memory_text};
pub(super) use history::History;
pub(super) use record::{Origin, identity};
use std::fs::{File, Metadata, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const SITE: &str = "site:local-cli";
const BLOCK: usize = 64 * 1024;
const INTERRUPTS: usize = 8;

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(super) enum Fault {
    Read,
    Limit,
    Conflict,
    Missing,
    Cancelled,
    Invalid,
    Clock,
    Locked,
    LockedAfterCreation,
    Destination,
    Partial,
}

type Result<T> = std::result::Result<T, Fault>;

pub(super) struct Receipt {
    pub note: Note,
    pub source: &'static str,
    pub head: ContentDigest,
    pub legacy_rows: usize,
    pub already_recorded: bool,
}

#[derive(Clone, Copy)]
pub(super) enum Mutation<'a> {
    Note(&'a Note, Origin),
    Invert { id: &'a str, reason: &'a str },
}

impl Mutation<'_> {
    fn id(&self) -> &str {
        match self {
            Self::Note(note, _) => &note.memory_id,
            Self::Invert { id, .. } => id,
        }
    }

    fn validate(self) -> Result<bool> {
        match self {
            Self::Note(note, _) => {
                record::validate(note)?;
                Ok(!note.inverted_antipattern)
            }
            Self::Invert { id, reason } => {
                for text in [id, reason] {
                    validate_memory_text(text).map_err(|_| Fault::Invalid)?;
                }
                Ok(false)
            }
        }
    }
}

pub(super) fn check(control: &RequestControl<'_>) -> Result<()> {
    if control.is_cancelled() {
        Err(Fault::Cancelled)
    } else {
        Ok(())
    }
}

fn named(io: &dyn SpoolIo, path: &Path, fault: Fault) -> Result<Option<Metadata>> {
    match io.symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(fault),
    }
}

fn regular(meta: &Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 {
            return false;
        }
    }
    meta.file_type().is_file()
}

enum Access<'a> {
    Read,
    Invert,
    Store(&'a mut bool),
}

/// Use only the three fixed components under the authorized root. An
/// inversion never initializes missing state. Private mode also survives a
/// permissive parent umask on Unix.
fn locate(io: &dyn SpoolIo, root: &Path, access: &mut Access<'_>) -> Result<Option<PathBuf>> {
    if root.as_os_str().is_empty() || root.as_os_str().as_encoded_bytes().len() > 4096 {
        return Err(Fault::Invalid);
    }
    let fault = if matches!(access, Access::Store(_)) {
        Fault::Destination
    } else {
        Fault::Read
    };
    let mut dir = root.to_owned();
    for child in [None, Some("agent"), Some("memory")] {
        if let Some(name) = child {
            dir.push(name);
        }
        if named(io, &dir, fault)?.is_none() {
            let Access::Store(initialized) = access else {
                return Ok(None);
            };
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&dir) {
                Ok(()) => {
                    **initialized = true;
                    let parent = dir
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or(Path::new("."));
                    io.sync_directory(parent).map_err(|_| Fault::Partial)?;
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => (),
                Err(_) => return Err(fault),
            }
        }
        if !named(io, &dir, fault)?.is_some_and(|m| m.file_type().is_dir()) {
            return Err(fault);
        }
    }
    Ok(Some(dir.join("operational_memory.jsonl")))
}

/// The descriptor owns both the append and the file-scoped, nonblocking
/// lease. No separate lock file, global coordinator or recovery writer.
struct Held<'a> {
    path: PathBuf,
    file: File,
    io: &'a dyn SpoolIo,
}

impl<'a> Held<'a> {
    fn open(io: &'a dyn SpoolIo, root: &Path, mut access: Access<'_>) -> Result<Option<Self>> {
        let Some(path) = locate(io, root, &mut access)? else {
            return Ok(None);
        };
        let write = !matches!(access, Access::Read);
        let mut options = OpenOptions::new();
        options.read(true).append(write);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
            // Match the Linux file-export owner's nonblocking, no-follow flags.
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            options.custom_flags(0o4_000 | 0o400_000);
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            options.custom_flags(0o4_000 | 0o100_000);
        }
        let error = if write {
            Fault::Destination
        } else {
            Fault::Read
        };
        let file = match named(io, &path, Fault::Read)? {
            Some(meta) if regular(&meta) => options.open(&path).map_err(|_| error)?,
            Some(_) => return Err(Fault::Read),
            None => {
                let Access::Store(initialized) = access else {
                    return Ok(None);
                };
                match options.create_new(true).open(&path) {
                    Ok(file) => {
                        *initialized = true;
                        file
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        if !named(io, &path, Fault::Read)?.is_some_and(|m| regular(&m)) {
                            return Err(Fault::Read);
                        }
                        options.create_new(false).open(&path).map_err(|_| error)?
                    }
                    Err(_) => return Err(error),
                }
            }
        };
        let lease = if write {
            io.try_lock(&file)
        } else {
            io.try_lock_shared(&file)
        };
        lease.map_err(|error| match error {
            TryLockError::WouldBlock => Fault::Locked,
            TryLockError::Error(_) => Fault::Read,
        })?;
        let held = Self { file, path, io };
        held.length()?;
        Ok(Some(held))
    }

    fn length(&self) -> Result<usize> {
        let named = self
            .io
            .symlink_metadata(&self.path)
            .map_err(|_| Fault::Read)?;
        let held = self.file.metadata().map_err(|_| Fault::Read)?;
        if !regular(&named) || !regular(&held) || named.len() != held.len() {
            return Err(Fault::Read);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if named.ino() != held.ino() || named.dev() != held.dev() {
                return Err(Fault::Read);
            }
        }
        if held.len() > MAX_SNAPSHOT_WIRE_BYTES as u64 {
            return Err(Fault::Limit);
        }
        Ok(held.len() as usize)
    }

    fn replay(&mut self, control: &RequestControl<'_>) -> Result<History> {
        let size = self.length()?;
        let mut bytes = vec![0; size];
        for block in bytes.chunks_mut(BLOCK) {
            check(control)?;
            read_block(&mut self.file, block)?;
        }
        if self.length()? != size {
            return Err(Fault::Read);
        }
        let result = History::replay(&bytes, control)?;
        if self.length()? != size {
            return Err(Fault::Read);
        }
        Ok(result)
    }

    fn commit(&mut self, position: usize, row: Option<&str>) -> Result<()> {
        if self.length()? != position {
            return Err(Fault::Read);
        }
        // Cancellation ends immediately before the first append. A started
        // write finishes its bounded readback or reports reconciliation.
        let bytes = row.unwrap_or_default().as_bytes();
        let mut remaining = bytes;
        let mut interruptions = 0;
        while !remaining.is_empty() {
            match self.io.write(&mut self.file, remaining) {
                Ok(n) if n > 0 && n <= remaining.len() => remaining = &remaining[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted && interruptions < INTERRUPTS => {
                    interruptions += 1;
                }
                _ => return Err(Fault::Partial),
            }
        }
        // Sync even an exact replay. This can be the first successful
        // acknowledgement after a previous process lost its receipt.
        self.io.sync_file(&self.file).map_err(|_| Fault::Partial)?;
        self.io
            .sync_directory(self.path.parent().ok_or(Fault::Partial)?)
            .map_err(|_| Fault::Partial)?;
        if self.length().map_err(|_| Fault::Partial)? != position + bytes.len() {
            return Err(Fault::Partial);
        }
        if row.is_some() {
            self.file
                .seek(SeekFrom::Start(position as u64))
                .map_err(|_| Fault::Partial)?;
            let mut check_bytes = vec![0; bytes.len()];
            read_block(&mut self.file, &mut check_bytes).map_err(|_| Fault::Partial)?;
            if bytes != check_bytes
                || self.length().map_err(|_| Fault::Partial)? != position + bytes.len()
            {
                return Err(Fault::Partial);
            }
        }
        Ok(())
    }
}

fn read_block(file: &mut File, mut buffer: &mut [u8]) -> Result<()> {
    let mut interruptions = 0;
    while !buffer.is_empty() {
        match file.read(buffer) {
            Ok(n) if n > 0 && n <= buffer.len() => buffer = &mut buffer[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted && interruptions < INTERRUPTS => {
                interruptions += 1;
            }
            _ => return Err(Fault::Read),
        }
    }
    Ok(())
}

pub(super) fn inspect(root: &Path, control: &RequestControl<'_>) -> Result<History> {
    check(control)?;
    match Held::open(&HostSpoolIo, root, Access::Read)? {
        Some(mut held) => held.replay(control),
        None => Ok(History::default()),
    }
}

pub(super) fn apply(
    root: &Path,
    command: Mutation<'_>,
    control: &RequestControl<'_>,
) -> Result<Receipt> {
    check(control)?;
    let create = command.validate()?;
    check(control)?;
    let mut initialized = false;
    let access = if create {
        Access::Store(&mut initialized)
    } else {
        Access::Invert
    };
    // Setup can create durable state even when there is no row to reconcile.
    // Preserve a pre-existing journal's specific read or conflict refusal.
    append(root, command, control, access).map_err(|error| match (initialized, error) {
        (false, _) => error,
        (true, Fault::Locked) => Fault::LockedAfterCreation,
        (true, _) => Fault::Partial,
    })
}

fn append(
    root: &Path,
    command: Mutation<'_>,
    control: &RequestControl<'_>,
    access: Access<'_>,
) -> Result<Receipt> {
    let mut held = Held::open(&HostSpoolIo, root, access)?.ok_or(Fault::Missing)?;
    let history = held.replay(control)?;
    let (receipt, row) = history.plan(command)?;
    check(control)?;
    held.commit(history.bytes, row.as_deref())?;
    Ok(receipt)
}
