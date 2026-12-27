//! Read-only writer detection for deployment roots.
//!
//! The default check reads the host lock table (`/proc/locks` on Linux) through an injected
//! [`LockTableSource`] and matches its `FLOCK` entries against the inodes of the deployment's lock
//! files, without taking a lock or modifying the filesystem. An opt-in shared try-lock probe is the
//! alternative where no lock table is available; while it is held a starting writer's exclusive
//! try-lock fails, so it is never the default.
//!
//! Unknown is never flattened: a missing lock table, an unreadable or unparseable one, a device
//! mismatch, or a lock file replaced during the check is [`WriterState::Unknown`] with its reason;
//! a deployment without any lock file is [`WriterState::NoLockFile`]; a caller that holds the lock
//! itself gets [`WriterState::NotProbed`], because its own lock would read as a writer.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

use fss_object::SpoolIo;

/// Maximum bytes read from `/proc/locks` (1 MiB cap).
pub const MAX_LOCK_TABLE_BYTES: usize = 1024 * 1024;

/// How a held lock was observed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WriterLockBasis {
    /// Observed through `/proc/locks` inspection.
    ProcLocks,
    /// Observed through a shared non-blocking try-lock probe.
    SharedTryLock,
}

impl fmt::Display for WriterLockBasis {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProcLocks => write!(f, "proc_locks"),
            Self::SharedTryLock => write!(f, "shared_try_lock"),
        }
    }
}

/// Reason why lock table inspection could not determine writer state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnknownLockReason {
    /// The `/proc/locks` table does not exist or this platform is unsupported.
    NoLockTable,
    /// The lock table could not be read or opened.
    Unreadable,
    /// The lock table contents could not be parsed.
    ParseError,
    /// The lock table size exceeded [`MAX_LOCK_TABLE_BYTES`].
    OverBudget,
    /// Inode matched but filesystem device did not match.
    DeviceMismatch,
    /// Lock file changed inode or device during inspection.
    LockFileReplaced,
    /// Lock file is not a regular file.
    InvalidLayout,
}

impl fmt::Display for UnknownLockReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoLockTable => write!(f, "no_lock_table"),
            Self::Unreadable => write!(f, "unreadable"),
            Self::ParseError => write!(f, "parse_error"),
            Self::OverBudget => write!(f, "over_budget"),
            Self::DeviceMismatch => write!(f, "device_mismatch"),
            Self::LockFileReplaced => write!(f, "lock_file_replaced"),
            Self::InvalidLayout => write!(f, "invalid_layout"),
        }
    }
}

/// State of writer locks on a deployment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WriterState {
    /// A writer was observed holding an exclusive lock.
    Held {
        /// Verification basis of the observation.
        basis: WriterLockBasis,
        /// PID of the holder from `/proc/locks` (advisory hint).
        pid_hint: Option<u32>,
    },
    /// A shared (read) lock is held by a reader or concurrent inspector.
    SharedHolder {
        /// Verification basis of the observation.
        basis: WriterLockBasis,
        /// PID of the holder from `/proc/locks` (advisory hint).
        pid_hint: Option<u32>,
    },
    /// No writer lock was observed in `/proc/locks` (never reports "none").
    NotObserved {
        /// Observation basis.
        basis: &'static str,
        /// Namespace scope of the observation.
        scope: &'static str,
    },
    /// Shared try-lock probe succeeded, confirming no exclusive holder.
    NotHeld {
        /// Verification basis.
        basis: &'static str,
    },
    /// A lock file was probed or checked, but no lock file was found.
    NoLockFile {
        /// Verification basis.
        basis: &'static str,
    },
    /// A lock path is not a regular file (invalid filesystem layout).
    InvalidLayout {
        /// Verification basis.
        basis: &'static str,
    },
    /// Lock state could not be reliably determined.
    Unknown {
        /// Reason for indeterminate state.
        reason: UnknownLockReason,
    },
    /// No writer probe was requested or executed.
    NotProbed,
}

impl WriterState {
    /// Standard `NotObserved` state from `/proc/locks` scan.
    #[must_use]
    pub const fn not_observed() -> Self {
        Self::NotObserved {
            basis: "proc_locks",
            scope: "this_host_this_pid_namespace",
        }
    }

    /// Standard `NotHeld` state from opt-in shared try-lock probe.
    #[must_use]
    pub const fn not_held() -> Self {
        Self::NotHeld {
            basis: "shared_try_lock",
        }
    }

    /// Standard `NoLockFile` state when lock file is missing.
    #[must_use]
    pub const fn no_lock_file() -> Self {
        Self::NoLockFile {
            basis: "shared_try_lock",
        }
    }

    /// Standard `SharedHolder` state when a shared lock is held.
    #[must_use]
    pub const fn shared_holder(basis: WriterLockBasis, pid_hint: Option<u32>) -> Self {
        Self::SharedHolder { basis, pid_hint }
    }

    /// Standard `InvalidLayout` state when lock file is not regular.
    #[must_use]
    pub const fn invalid_layout(basis: &'static str) -> Self {
        Self::InvalidLayout { basis }
    }

    /// Returns whether a writer lock is held.
    #[must_use]
    pub fn is_held(&self) -> bool {
        matches!(self, Self::Held { .. })
    }

    /// True only when a check that actually ran saw no writer: `NotObserved` from the lock table
    /// or `NotHeld` from the probe. Every other state, including `Unknown`, `SharedHolder`,
    /// `NoLockFile`, and `NotProbed`, is not clear.
    #[must_use]
    pub fn is_clear(&self) -> bool {
        matches!(self, Self::NotObserved { .. } | Self::NotHeld { .. })
    }

    /// True when a snapshot taken alongside this state may already be stale: a writer or a
    /// shared holder was observed, or the state could not be determined.
    #[must_use]
    pub fn possibly_stale(&self) -> bool {
        matches!(
            self,
            Self::Held { .. }
                | Self::SharedHolder { .. }
                | Self::Unknown { .. }
                | Self::InvalidLayout { .. }
        )
    }
}

/// Source capability for reading the system lock table (`/proc/locks`).
pub trait LockTableSource: fmt::Debug + Send + Sync {
    /// Reads up to `max_bytes` of lock table data.
    fn read_lock_table(&self, max_bytes: usize) -> io::Result<String>;

    /// Whether this source represents the host's native lock table on a platform without
    /// `/proc/locks`, allowing [`detect_writers`] to fall back to a non-mutating shared
    /// non-blocking try-lock probe across existing regular lock files.
    ///
    /// Custom and test sources return `false` by default so injected lock tables and
    /// simulated missing-table failures remain exact.
    fn supports_shared_probe_fallback(&self) -> bool {
        false
    }

    /// Resolves the Linux Btrfs superblock `(major, minor)` device numbers for `path` when
    /// `stat(2)` reports a subvolume anonymous device (`major == 0`) while `/proc/locks` reports
    /// `inode->i_sb->s_dev`.
    ///
    /// Custom and test sources return `None` by default so injected lock tables and
    /// [`UnknownLockReason::DeviceMismatch`] tests remain exact.
    fn resolve_btrfs_superblock_dev(&self, _path: &Path) -> Option<(u32, u32)> {
        None
    }
}

/// Unescapes standard octal escapes (`\040`, `\011`, `\012`, `\134`) in `/proc/self/mountinfo` paths.
fn unescape_mountinfo_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let oct = &raw[i + 1..i + 4];
            if oct.bytes().all(|b| (b'0'..=b'7').contains(&b))
                && let Ok(val) = u8::from_str_radix(oct, 8)
            {
                out.push(char::from(val));
                i += 4;
                continue;
            }
        }
        if let Some(ch) = raw[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// Parses `/proc/self/mountinfo` and returns the `(major, minor)` superblock device of the
/// deepest mount containing `canonical_path` iff that mount's filesystem type is `btrfs`.
fn parse_btrfs_superblock_from_mountinfo(
    mountinfo: &str,
    canonical_path: &Path,
) -> Option<(u32, u32)> {
    let mut best: Option<(usize, bool, (u32, u32))> = None;
    for line in mountinfo.lines() {
        let Some((lhs, rhs)) = line.split_once(" - ") else {
            continue;
        };
        let mut lhs_fields = lhs.split_whitespace();
        let _mount_id = lhs_fields.next()?;
        let _parent_id = lhs_fields.next()?;
        let Some(dev_str) = lhs_fields.next() else {
            continue;
        };
        let _root = lhs_fields.next()?;
        let Some(mount_point_raw) = lhs_fields.next() else {
            continue;
        };
        let Some(fstype) = rhs.split_whitespace().next() else {
            continue;
        };
        let mount_point_str = unescape_mountinfo_path(mount_point_raw);
        let mount_point = Path::new(&mount_point_str);
        if !canonical_path.starts_with(mount_point) {
            continue;
        }
        let depth = mount_point_str.len();
        let is_btrfs = fstype == "btrfs";
        let dev = if is_btrfs {
            let Some((maj_s, min_s)) = dev_str.split_once(':') else {
                continue;
            };
            let (Ok(maj), Ok(min)) = (maj_s.parse::<u32>(), min_s.parse::<u32>()) else {
                continue;
            };
            (maj, min)
        } else {
            (0, 0)
        };
        if best.is_none_or(|(best_depth, _, _)| depth >= best_depth) {
            best = Some((depth, is_btrfs, dev));
        }
    }
    match best {
        Some((_, true, dev)) => Some(dev),
        _ => None,
    }
}

/// Host filesystem `/proc/locks` reader.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostLockTableSource;

impl LockTableSource for HostLockTableSource {
    fn read_lock_table(&self, max_bytes: usize) -> io::Result<String> {
        #[cfg(target_os = "linux")]
        {
            use std::io::Read;
            let mut file = fs::File::open("/proc/locks")?;
            let mut buf = Vec::new();
            let cap = (max_bytes as u64).saturating_add(1);
            Read::by_ref(&mut file).take(cap).read_to_end(&mut buf)?;
            if buf.len() > max_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    "lock table exceeded limit",
                ));
            }
            String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = max_bytes;
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                "proc locks not supported on this platform",
            ))
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn supports_shared_probe_fallback(&self) -> bool {
        true
    }

    #[cfg(target_os = "linux")]
    fn resolve_btrfs_superblock_dev(&self, path: &Path) -> Option<(u32, u32)> {
        use std::io::Read;
        let canonical = fs::canonicalize(path).ok()?;
        let mut file = fs::File::open("/proc/self/mountinfo").ok()?;
        let mut buf = Vec::new();
        let cap = (MAX_LOCK_TABLE_BYTES as u64).saturating_add(1);
        Read::by_ref(&mut file)
            .take(cap)
            .read_to_end(&mut buf)
            .ok()?;
        if buf.len() > MAX_LOCK_TABLE_BYTES {
            return None;
        }
        let mountinfo = String::from_utf8(buf).ok()?;
        parse_btrfs_superblock_from_mountinfo(&mountinfo, &canonical)
    }
}

/// In-memory lock table source for testing.
#[derive(Clone, Debug)]
pub struct StringLockTableSource(pub String);

impl LockTableSource for StringLockTableSource {
    fn read_lock_table(&self, max_bytes: usize) -> io::Result<String> {
        if self.0.len() > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "lock table exceeded limit",
            ));
        }
        Ok(self.0.clone())
    }
}

/// Decodes Linux `st_dev` into `(major, minor)` device numbers.
#[must_use]
pub fn decode_st_dev(dev: u64) -> (u32, u32) {
    let major = (((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff)) as u32;
    let minor = ((dev & 0xff) | ((dev >> 12) & !0xff)) as u32;
    (major, minor)
}

#[derive(Debug)]
struct ProcLockEntry {
    is_waiter: bool,
    lock_type: String,
    mode: String,
    pid: Option<u32>,
    major: u32,
    minor: u32,
    ino: u64,
}

fn parse_proc_locks_line(line: &str) -> Option<ProcLockEntry> {
    let mut tokens = line.split_whitespace();
    let _ordinal = tokens.next()?;
    let mut next_token = tokens.next()?;
    let mut is_waiter = false;
    if next_token == "->" {
        is_waiter = true;
        next_token = tokens.next()?;
    }
    let lock_type = next_token.to_string();
    let _advisory = tokens.next()?;
    let mode = tokens.next()?.to_string();
    let pid_token = tokens.next()?;
    let pid = pid_token.parse::<u32>().ok();
    let dev_ino = tokens.next()?;
    let mut parts = dev_ino.split(':');
    let maj_str = parts.next()?;
    let min_str = parts.next()?;
    let ino_str = parts.next()?;
    let major = u32::from_str_radix(maj_str, 16).ok()?;
    let minor = u32::from_str_radix(min_str, 16).ok()?;
    let ino = ino_str.parse::<u64>().ok()?;
    Some(ProcLockEntry {
        is_waiter,
        lock_type,
        mode,
        pid,
        major,
        minor,
        ino,
    })
}

/// Options controlling writer detection.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WriterDetectionOptions {
    /// Whether to perform an opt-in shared try-lock probe.
    pub probe_shared_lock: bool,
    /// Whether the calling process already holds the publication lock.
    pub self_holds_lock: bool,
}

/// Checks writer state across candidate lock paths on a deployment root.
///
/// A caller that holds the publication lock itself (`self_holds_lock`) gets
/// [`WriterState::NotProbed`] on both paths: flock conflicts across open file descriptions even
/// inside one process, so its own lock would read as a concurrent writer. With the default
/// options the host lock table is read through `lock_table_source` (default
/// [`HostLockTableSource`]); only `probe_shared_lock` takes a (shared, immediately released) lock,
/// on the first path.
pub fn detect_writers(
    io: &dyn SpoolIo,
    lock_paths: &[PathBuf],
    lock_table_source: Option<&dyn LockTableSource>,
    options: WriterDetectionOptions,
) -> WriterState {
    if options.self_holds_lock {
        return WriterState::NotProbed;
    }
    if options.probe_shared_lock {
        if let Some(first_lock) = lock_paths.first() {
            return probe_shared_lock(io, first_lock);
        }
        return WriterState::NotProbed;
    }

    let default_source = HostLockTableSource;
    let source = lock_table_source.unwrap_or(&default_source);
    if source.supports_shared_probe_fallback() {
        return probe_shared_locks(io, lock_paths);
    }

    #[cfg(unix)]
    {
        detect_writers_lock_table(io, lock_paths, source)
    }

    #[cfg(not(unix))]
    {
        let _ = (io, lock_paths, source);
        WriterState::Unknown {
            reason: UnknownLockReason::NoLockTable,
        }
    }
}

#[cfg(unix)]
fn detect_writers_lock_table(
    io: &dyn SpoolIo,
    lock_paths: &[PathBuf],
    source: &dyn LockTableSource,
) -> WriterState {
    let mut target_stats = Vec::new();
    for path in lock_paths {
        match io.symlink_metadata(path) {
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    return WriterState::invalid_layout("non_regular_lock_file");
                }
                let dev = meta.dev();
                let ino = meta.ino();
                let (maj, min) = decode_st_dev(dev);
                let btrfs_sb = if maj == 0 {
                    source.resolve_btrfs_superblock_dev(path)
                } else {
                    None
                };
                target_stats.push((path.clone(), dev, maj, min, btrfs_sb, ino));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => {
                return WriterState::Unknown {
                    reason: UnknownLockReason::Unreadable,
                };
            }
        }
    }

    // Lock files persist after a writer exits, and every writer creates its lock file before
    // locking it, so a deployment without any lock file has no lock to observe.
    if target_stats.is_empty() {
        return WriterState::NoLockFile {
            basis: "proc_locks",
        };
    }

    let table_content = match source.read_lock_table(MAX_LOCK_TABLE_BYTES) {
        Ok(content) => content,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return WriterState::Unknown {
                reason: UnknownLockReason::NoLockTable,
            };
        }
        Err(error) if error.kind() == io::ErrorKind::OutOfMemory => {
            return WriterState::Unknown {
                reason: UnknownLockReason::OverBudget,
            };
        }
        Err(_) => {
            return WriterState::Unknown {
                reason: UnknownLockReason::Unreadable,
            };
        }
    };

    let mut held_entry = None;
    let mut shared_entry = None;
    let mut device_mismatch = false;

    for line in table_content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(entry) = parse_proc_locks_line(line) else {
            return WriterState::Unknown {
                reason: UnknownLockReason::ParseError,
            };
        };
        for (_, _, target_maj, target_min, btrfs_sb, target_ino) in &target_stats {
            if entry.ino == *target_ino {
                let dev_matches = (entry.major == *target_maj && entry.minor == *target_min)
                    || *btrfs_sb == Some((entry.major, entry.minor));
                if !dev_matches {
                    device_mismatch = true;
                } else if !entry.is_waiter && entry.lock_type == "FLOCK" {
                    if entry.mode == "WRITE" {
                        held_entry = Some(entry.pid);
                        break;
                    } else if entry.mode == "READ" {
                        shared_entry = Some(entry.pid);
                    }
                }
            }
        }
        if held_entry.is_some() {
            break;
        }
    }

    // Re-stat lock files to confirm they were not replaced during table read
    for (path, orig_dev, _, _, _, orig_ino) in &target_stats {
        match io.symlink_metadata(path) {
            Ok(re_meta) => {
                if re_meta.dev() != *orig_dev || re_meta.ino() != *orig_ino {
                    return WriterState::Unknown {
                        reason: UnknownLockReason::LockFileReplaced,
                    };
                }
            }
            Err(_) => {
                return WriterState::Unknown {
                    reason: UnknownLockReason::LockFileReplaced,
                };
            }
        }
    }

    if let Some(pid_hint) = held_entry {
        return WriterState::Held {
            basis: WriterLockBasis::ProcLocks,
            pid_hint,
        };
    }

    if let Some(pid_hint) = shared_entry {
        return WriterState::SharedHolder {
            basis: WriterLockBasis::ProcLocks,
            pid_hint,
        };
    }

    if device_mismatch {
        return WriterState::Unknown {
            reason: UnknownLockReason::DeviceMismatch,
        };
    }

    WriterState::not_observed()
}

/// Probes all candidate lock paths using non-blocking shared `flock` attempts without creating
/// missing files. Used on platforms without `/proc/locks` (such as macOS/BSD).
fn probe_shared_locks(io: &dyn SpoolIo, lock_paths: &[PathBuf]) -> WriterState {
    #[cfg(unix)]
    let mut targets: Vec<(&Path, u64, u64)> = Vec::new();
    #[cfg(not(unix))]
    let mut targets: Vec<&Path> = Vec::new();

    for path in lock_paths {
        match io.symlink_metadata(path) {
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    return WriterState::invalid_layout("non_regular_lock_file");
                }
                #[cfg(unix)]
                targets.push((path.as_path(), meta.dev(), meta.ino()));
                #[cfg(not(unix))]
                targets.push(path.as_path());
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => {
                return WriterState::Unknown {
                    reason: UnknownLockReason::Unreadable,
                };
            }
        }
    }

    if targets.is_empty() {
        return WriterState::no_lock_file();
    }

    for target in &targets {
        #[cfg(unix)]
        let (path, orig_dev, orig_ino) = *target;
        #[cfg(not(unix))]
        let path = *target;

        let file = match io.open_read(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return WriterState::Unknown {
                    reason: UnknownLockReason::LockFileReplaced,
                };
            }
            Err(_) => {
                return WriterState::Unknown {
                    reason: UnknownLockReason::Unreadable,
                };
            }
        };

        let probe_result = io.try_lock_shared(&file);
        drop(file);

        match probe_result {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => {
                return WriterState::Held {
                    basis: WriterLockBasis::SharedTryLock,
                    pid_hint: None,
                };
            }
            Err(fs::TryLockError::Error(_)) => {
                return WriterState::Unknown {
                    reason: UnknownLockReason::Unreadable,
                };
            }
        }

        #[cfg(unix)]
        match io.symlink_metadata(path) {
            Ok(re_meta) if re_meta.dev() == orig_dev && re_meta.ino() == orig_ino => {}
            _ => {
                return WriterState::Unknown {
                    reason: UnknownLockReason::LockFileReplaced,
                };
            }
        }
    }

    WriterState::not_held()
}

/// Opt-in probe using a shared non-blocking try-lock on `<root>/LOCK`.
pub fn probe_shared_lock(io: &dyn SpoolIo, lock_path: &Path) -> WriterState {
    match io.symlink_metadata(lock_path) {
        Ok(meta) if !meta.file_type().is_file() => {
            return WriterState::invalid_layout("non_regular_lock_file");
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return WriterState::no_lock_file();
        }
        Err(_) => {
            return WriterState::Unknown {
                reason: UnknownLockReason::Unreadable,
            };
        }
    }

    let file = match io.open_read(lock_path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return WriterState::no_lock_file();
        }
        Err(_) => {
            return WriterState::Unknown {
                reason: UnknownLockReason::Unreadable,
            };
        }
    };

    match io.try_lock_shared(&file) {
        Ok(()) => WriterState::not_held(),
        Err(fs::TryLockError::WouldBlock) => WriterState::Held {
            basis: WriterLockBasis::SharedTryLock,
            pid_hint: None,
        },
        Err(fs::TryLockError::Error(_)) => WriterState::Unknown {
            reason: UnknownLockReason::Unreadable,
        },
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::fs::File;
    use std::path::PathBuf;

    use fss_object::HostSpoolIo;

    use super::*;

    type TestResult = Result<(), Box<dyn Error>>;

    #[test]
    fn test_decode_st_dev() {
        assert_eq!(decode_st_dev(0x0801), (8, 1));
        assert_eq!(decode_st_dev(0x0800), (8, 0));
        assert_eq!(decode_st_dev(0), (0, 0));
    }

    #[test]
    fn test_parse_proc_locks_line() {
        let normal = "1: FLOCK  ADVISORY  WRITE 1234 08:01:654321 0 EOF";
        let entry = parse_proc_locks_line(normal);
        assert!(entry.is_some());
        if let Some(entry) = entry {
            assert!(!entry.is_waiter);
            assert_eq!(entry.lock_type, "FLOCK");
            assert_eq!(entry.mode, "WRITE");
            assert_eq!(entry.pid, Some(1234));
            assert_eq!(entry.major, 8);
            assert_eq!(entry.minor, 1);
            assert_eq!(entry.ino, 654321);
        }

        let waiter = "1: -> FLOCK  ADVISORY  WRITE 5678 08:01:654321 0 EOF";
        let entry2 = parse_proc_locks_line(waiter);
        assert!(entry2.is_some());
        if let Some(entry) = entry2 {
            assert!(entry.is_waiter);
            assert_eq!(entry.lock_type, "FLOCK");
            assert_eq!(entry.mode, "WRITE");
            assert_eq!(entry.pid, Some(5678));
        }

        assert!(parse_proc_locks_line("garbage").is_none());
        assert!(parse_proc_locks_line("").is_none());
    }

    #[test]
    fn test_display_formats() {
        assert_eq!(WriterLockBasis::ProcLocks.to_string(), "proc_locks");
        assert_eq!(
            WriterLockBasis::SharedTryLock.to_string(),
            "shared_try_lock"
        );
        assert_eq!(UnknownLockReason::NoLockTable.to_string(), "no_lock_table");
        assert_eq!(UnknownLockReason::Unreadable.to_string(), "unreadable");
        assert_eq!(UnknownLockReason::ParseError.to_string(), "parse_error");
        assert_eq!(UnknownLockReason::OverBudget.to_string(), "over_budget");
        assert_eq!(
            UnknownLockReason::DeviceMismatch.to_string(),
            "device_mismatch"
        );
        assert_eq!(
            UnknownLockReason::LockFileReplaced.to_string(),
            "lock_file_replaced"
        );
        assert_eq!(
            UnknownLockReason::InvalidLayout.to_string(),
            "invalid_layout"
        );

        let not_obs = WriterState::not_observed();
        assert!(!not_obs.is_held());
        let not_held = WriterState::not_held();
        assert!(!not_held.is_held());
        let no_lock = WriterState::no_lock_file();
        assert!(!no_lock.is_held());
        let shared = WriterState::shared_holder(WriterLockBasis::ProcLocks, Some(10));
        assert!(!shared.is_held());
        let invalid = WriterState::invalid_layout("test");
        assert!(!invalid.is_held());
        let held = WriterState::Held {
            basis: WriterLockBasis::ProcLocks,
            pid_hint: Some(42),
        };
        assert!(held.is_held());
    }

    #[test]
    fn test_detect_writers_probe_options() -> TestResult {
        let io = HostSpoolIo;
        let non_existent = PathBuf::from("/tmp/fss-nonexistent-lock-probe-test");

        // Self holds lock suppresses probe
        let state = detect_writers(
            &io,
            std::slice::from_ref(&non_existent),
            None,
            WriterDetectionOptions {
                probe_shared_lock: true,
                self_holds_lock: true,
            },
        );
        assert_eq!(state, WriterState::NotProbed);

        // Empty lock paths with probe suppresses probe
        let state2 = detect_writers(
            &io,
            &[],
            None,
            WriterDetectionOptions {
                probe_shared_lock: true,
                self_holds_lock: false,
            },
        );
        assert_eq!(state2, WriterState::NotProbed);

        // Probe non-existent file gives NoLockFile
        let state3 = detect_writers(
            &io,
            &[non_existent],
            None,
            WriterDetectionOptions {
                probe_shared_lock: true,
                self_holds_lock: false,
            },
        );
        assert_eq!(state3, WriterState::no_lock_file());
        Ok(())
    }

    #[test]
    fn test_detect_writers_proc_locks_source() -> TestResult {
        let io = HostSpoolIo;
        let temp_dir = std::env::temp_dir();
        let lock_file_path = temp_dir.join(format!("fss-test-lock-{}", std::process::id()));
        let _file = File::create(&lock_file_path)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = std::fs::symlink_metadata(&lock_file_path)?;
            let (maj, min) = decode_st_dev(meta.dev());
            let ino = meta.ino();

            // Match case
            let table_held =
                format!("1: FLOCK ADVISORY WRITE 4242 {maj:02x}:{min:02x}:{ino} 0 EOF\n");
            let source_held = StringLockTableSource(table_held);
            let state_held = detect_writers(
                &io,
                std::slice::from_ref(&lock_file_path),
                Some(&source_held),
                WriterDetectionOptions::default(),
            );
            assert_eq!(
                state_held,
                WriterState::Held {
                    basis: WriterLockBasis::ProcLocks,
                    pid_hint: Some(4242),
                }
            );

            // Shared holder case
            let table_shared =
                format!("1: FLOCK ADVISORY READ 4242 {maj:02x}:{min:02x}:{ino} 0 EOF\n");
            let source_shared = StringLockTableSource(table_shared);
            let state_shared = detect_writers(
                &io,
                std::slice::from_ref(&lock_file_path),
                Some(&source_shared),
                WriterDetectionOptions::default(),
            );
            assert_eq!(
                state_shared,
                WriterState::SharedHolder {
                    basis: WriterLockBasis::ProcLocks,
                    pid_hint: Some(4242),
                }
            );

            // Waiter-only case does not count as holder
            let table_waiter =
                format!("1: -> FLOCK ADVISORY WRITE 9999 {maj:02x}:{min:02x}:{ino} 0 EOF\n");
            let source_waiter = StringLockTableSource(table_waiter);
            let state_waiter = detect_writers(
                &io,
                std::slice::from_ref(&lock_file_path),
                Some(&source_waiter),
                WriterDetectionOptions::default(),
            );
            assert_eq!(state_waiter, WriterState::not_observed());

            // Device mismatch case
            let table_dev_mismatch = format!("1: FLOCK ADVISORY WRITE 4242 99:99:{ino} 0 EOF\n");
            let source_dev_mismatch = StringLockTableSource(table_dev_mismatch);
            let state_dev_mismatch = detect_writers(
                &io,
                std::slice::from_ref(&lock_file_path),
                Some(&source_dev_mismatch),
                WriterDetectionOptions::default(),
            );
            assert_eq!(
                state_dev_mismatch,
                WriterState::Unknown {
                    reason: UnknownLockReason::DeviceMismatch,
                }
            );

            // Parse error case
            let source_garbage =
                StringLockTableSource("unparseable line without colon format\n".to_string());
            let state_garbage = detect_writers(
                &io,
                std::slice::from_ref(&lock_file_path),
                Some(&source_garbage),
                WriterDetectionOptions::default(),
            );
            assert_eq!(
                state_garbage,
                WriterState::Unknown {
                    reason: UnknownLockReason::ParseError,
                }
            );

            // Non-regular file (directory) case
            let temp_sub = temp_dir.join(format!("fss-test-lock-dir-{}", std::process::id()));
            let _ = std::fs::create_dir(&temp_sub);
            let state_dir = detect_writers(
                &io,
                std::slice::from_ref(&temp_sub),
                None,
                WriterDetectionOptions::default(),
            );
            assert_eq!(
                state_dir,
                WriterState::invalid_layout("non_regular_lock_file")
            );
            let _ = std::fs::remove_dir(&temp_sub);
        }

        let _ = std::fs::remove_file(&lock_file_path);
        Ok(())
    }

    #[test]
    fn test_probe_shared_locks_multi_path_and_child_process_flock() -> TestResult {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::process::{Command, Stdio};

        if let Ok(path) = std::env::var("FSS_WRITER_TEST_HOLD_FLOCK_PATH") {
            let file = fs::OpenOptions::new().read(true).write(true).open(&path)?;
            file.try_lock()
                .map_err(|err| format!("child try_lock failed: {err:?}"))?;
            println!("LOCKED");
            let _ = io::stdout().flush();
            let mut hold = Vec::new();
            let _ = io::stdin().read_to_end(&mut hold);
            return Ok(());
        }

        let io = HostSpoolIo;
        let base =
            std::env::temp_dir().join(format!("fss-writer-shared-probe-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base)?;

        let lock_a = base.join("LOCK_A");
        let lock_b = base.join("LOCK_B");

        // Missing files -> NoLockFile without creating them.
        assert_eq!(
            probe_shared_locks(&io, &[lock_a.clone(), lock_b.clone()]),
            WriterState::no_lock_file()
        );
        assert!(!lock_a.exists());
        assert!(!lock_b.exists());

        // Unlocked existing files -> NotHeld (possibly_stale == false, is_clear == true).
        drop(File::create(&lock_a)?);
        drop(File::create(&lock_b)?);
        let idle = probe_shared_locks(&io, &[lock_a.clone(), lock_b.clone()]);
        assert_eq!(idle, WriterState::not_held());
        assert!(!idle.possibly_stale());
        assert!(idle.is_clear());

        // Non-regular directory on second path -> InvalidLayout.
        let dir_path = base.join("LOCK_DIR");
        fs::create_dir(&dir_path)?;
        assert_eq!(
            probe_shared_locks(&io, &[lock_a.clone(), dir_path.clone()]),
            WriterState::invalid_layout("non_regular_lock_file")
        );

        // Separate child process holding exclusive flock on second lock path -> Held.
        let exe = std::env::current_exe()?;
        let mut child = Command::new(exe)
            .args([
                "--exact",
                "local::writer::tests::test_probe_shared_locks_multi_path_and_child_process_flock",
                "--nocapture",
            ])
            .env("FSS_WRITER_TEST_HOLD_FLOCK_PATH", &lock_b)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;

        let mut stdout = BufReader::new(child.stdout.take().ok_or("child stdout missing")?);
        let mut locked_ready = false;
        let mut line = String::new();
        while stdout.read_line(&mut line)? > 0 {
            if line.trim() == "LOCKED" {
                locked_ready = true;
                break;
            }
            line.clear();
        }
        assert!(locked_ready, "child failed to signal LOCKED");

        let held = probe_shared_locks(&io, &[lock_a.clone(), lock_b.clone()]);
        assert_eq!(
            held,
            WriterState::Held {
                basis: WriterLockBasis::SharedTryLock,
                pid_hint: None,
            }
        );
        assert!(held.is_held());
        assert!(held.possibly_stale());

        // Default host detect_writers on macOS/non-Linux must observe the same child lock.
        #[cfg(not(target_os = "linux"))]
        {
            let host_held = detect_writers(
                &io,
                &[lock_a.clone(), lock_b.clone()],
                None,
                WriterDetectionOptions::default(),
            );
            assert_eq!(host_held, held);
        }

        // Release child lock by closing stdin and waiting for clean exit.
        drop(child.stdin.take());
        let status = child.wait()?;
        assert!(status.success());

        let after_release = probe_shared_locks(&io, &[lock_a.clone(), lock_b.clone()]);
        assert_eq!(after_release, WriterState::not_held());
        assert!(!after_release.possibly_stale());

        #[cfg(not(target_os = "linux"))]
        {
            let host_idle = detect_writers(
                &io,
                &[lock_a, lock_b],
                None,
                WriterDetectionOptions::default(),
            );
            assert_eq!(host_idle, WriterState::not_held());
        }

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn parse_btrfs_superblock_from_mountinfo_selects_deepest_btrfs_mount_only() {
        let mountinfo = "\
45 1 0:35 / / rw,noatime shared:1 - btrfs /dev/nvme0n1p6 rw,subvol=/\n\
67 45 0:51 / /data rw,noatime shared:135 - btrfs /dev/nvme1n1 rw,subvol=/\n\
68 45 0:38 / /tmp rw,nosuid - tmpfs tmpfs rw\n\
69 45 8:1 / /data/ext4\\040vol rw - ext4 /dev/sda1 rw\n";
        assert_eq!(
            parse_btrfs_superblock_from_mountinfo(
                mountinfo,
                Path::new("/data/cargo-targets/tmp/journal.fssj")
            ),
            Some((0, 51))
        );
        assert_eq!(
            parse_btrfs_superblock_from_mountinfo(mountinfo, Path::new("/database/journal.fssj")),
            Some((0, 35))
        );
        assert_eq!(
            parse_btrfs_superblock_from_mountinfo(mountinfo, Path::new("/tmp/journal.fssj")),
            None
        );
        assert_eq!(
            parse_btrfs_superblock_from_mountinfo(
                mountinfo,
                Path::new("/data/ext4 vol/journal.fssj")
            ),
            None
        );
    }
}
