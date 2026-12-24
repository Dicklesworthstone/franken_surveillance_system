#![forbid(unsafe_code)]
//! Existing-only bounded effect custody must never manufacture or repair missing history.

use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_ledger::{IncompleteTailPolicy, Journal, JournalError};

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Result<Self, Box<dyn Error>> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let path = std::env::temp_dir().join(format!(
            "fss-existing-journal-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn clock_writer_requires_the_complete_verified_existing_prefix() -> Result<(), Box<dyn Error>> {
    let directory = TestDirectory::new()?;
    let path = directory.0.join("session.fssj");
    assert!(Journal::open_existing_exact(&path, &[]).is_err());
    assert!(!path.exists());
    let mut owner = Journal::open(&path, IncompleteTailPolicy::Reject)?;
    owner.append(1, b"first")?;
    let root = owner.last_root();
    drop(owner);
    let bytes = fs::read(&path)?;
    let mut changed = bytes.clone();
    changed[0] ^= 1;
    let mut longer = bytes.clone();
    longer.push(0);
    for other in [&bytes[..bytes.len() - 1], &changed, &longer] {
        assert!(Journal::open_existing_exact(&path, other).is_err());
        assert_eq!(fs::read(&path)?, bytes);
    }
    let (mut owner, report) = Journal::open_existing_exact(&path, &bytes)?;
    assert_eq!(report.last_root(), root);
    assert_eq!(owner.last_root(), root);
    owner.append(2, b"second")?;
    drop(owner);
    assert!(Journal::open_existing_exact(&path, &bytes).is_err());
    let incomplete = directory.0.join("incomplete.fssj");
    fs::write(&incomplete, b"F")?;
    assert!(matches!(
        Journal::open_existing_exact(&incomplete, b"F"),
        Err(JournalError::IncompleteTail { .. })
    ));
    assert_eq!(fs::read(&incomplete)?, b"F");
    Ok(())
}

#[test]
fn existing_only_open_never_creates_a_missing_journal() -> Result<(), Box<dyn Error>> {
    let directory = TestDirectory::new()?;
    let path = directory.0.join("missing.fssj");
    assert!(matches!(
        Journal::open_existing_exclusive_bounded(&path, 4096),
        Err(JournalError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound
    ));
    assert!(!path.exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn authority_recovery_never_recreates_repairs_or_follows_a_replaced_journal()
-> Result<(), Box<dyn Error>> {
    use fss_ledger::{DurableLedgerError, DurableReferenceLedger};
    let directory = TestDirectory::new()?;
    let path = directory.0.join("authority.fssj");
    let open =
        || DurableReferenceLedger::open_existing_exclusive_bounded(&path, "site:fixture", 4096);
    assert!(open().is_err());
    assert!(!path.exists());
    fs::write(&path, b"F")?;
    assert!(matches!(
        open(),
        Err(DurableLedgerError::Journal(
            JournalError::IncompleteTail { .. }
        ))
    ));
    assert_eq!(fs::read(&path)?, b"F");
    fs::write(&path, b"")?;
    let owner = open()?;
    assert!(owner.store_pin_is_current());
    assert!(matches!(
        open(),
        Err(DurableLedgerError::Journal(JournalError::Io(error)))
            if error.kind() == std::io::ErrorKind::WouldBlock
    ));
    let saved = directory.0.join("saved.fssj");
    fs::rename(&path, &saved)?;
    std::os::unix::fs::symlink(&saved, &path)?;
    assert!(
        matches!(open(), Err(DurableLedgerError::Journal(JournalError::Io(error))) if error.kind() == std::io::ErrorKind::InvalidInput)
    );
    fs::rename(&path, directory.0.join("link"))?;
    fs::copy(&saved, &path)?;
    assert!(!owner.store_pin_is_current());
    let replacement = open()?;
    assert_eq!(replacement.journal_root(), owner.journal_root());
    assert_ne!(replacement.store_pin(), owner.store_pin());
    Ok(())
}

#[cfg(unix)]
#[test]
fn existing_bounded_owner_replays_and_exclusively_appends_the_same_file()
-> Result<(), Box<dyn Error>> {
    let directory = TestDirectory::new()?;
    let path = directory.0.join("effects.fssj");
    let mut initial = Journal::open(&path, IncompleteTailPolicy::Reject)?;
    let prepared = initial.append(11, b"prepared-native-operation")?;
    let bound = initial.committed_len() as usize;
    drop(initial);
    let before = fs::read(&path)?;
    assert!(Journal::open_existing_exclusive_bounded(&path, bound - 1).is_err());
    assert_eq!(fs::read(&path)?, before);
    let (mut owner, report) = Journal::open_existing_exclusive_bounded(&path, bound)?;
    assert_eq!(report.records().len(), 1);
    assert_eq!(report.last_root(), prepared.root());
    let alias = directory.0.join("alias.fssj");
    fs::hard_link(&path, &alias)?;
    assert!(matches!(
        Journal::open_existing_exclusive_bounded(&alias, bound),
        Err(JournalError::Io(error)) if error.kind() == std::io::ErrorKind::WouldBlock
    ));
    let committed = owner.append(12, b"committed-before-socket")?;
    drop(owner);
    let (_owner, report) = Journal::open_existing_exclusive_bounded(&path, 4096)?;
    assert_eq!(report.records().len(), 2);
    assert_eq!(report.last_root(), committed.root());
    Ok(())
}

#[cfg(unix)]
#[test]
fn existing_bounded_owner_refuses_symlinks_and_preserves_incomplete_history()
-> Result<(), Box<dyn Error>> {
    let directory = TestDirectory::new()?;
    let path = directory.0.join("effects.fssj");
    let mut initial = Journal::open(&path, IncompleteTailPolicy::Reject)?;
    initial.append(11, b"prepared-native-operation")?;
    drop(initial);
    let alias = directory.0.join("symlink.fssj");
    std::os::unix::fs::symlink(&path, &alias)?;
    assert!(Journal::open_existing_exclusive_bounded(&alias, 4096).is_err());
    assert!(Journal::open_existing_exclusive_bounded(&directory.0, 4096).is_err());
    let mut bytes = fs::read(&path)?;
    bytes.push(b'F');
    fs::write(&path, &bytes)?;
    assert!(matches!(
        Journal::open_existing_exclusive_bounded(&path, 4096),
        Err(JournalError::IncompleteTail { .. })
    ));
    assert_eq!(fs::read(&path)?, bytes);
    // Refusal drops its exclusive descriptor and does not authorize implicit repair.
    assert!(Journal::open_existing_exclusive_bounded(&path, 4096).is_err());
    Ok(())
}

#[cfg(not(unix))]
#[test]
fn existing_pinned_open_refuses_when_platform_has_no_physical_identity()
-> Result<(), Box<dyn Error>> {
    let directory = TestDirectory::new()?;
    let path = directory.0.join("effects.fssj");
    fs::write(&path, b"")?;
    assert!(matches!(
        Journal::open_existing_exclusive_bounded(&path, 4096),
        Err(JournalError::Io(error)) if error.kind() == std::io::ErrorKind::Unsupported
    ));
    assert_eq!(fs::read(path)?, b"");
    Ok(())
}
