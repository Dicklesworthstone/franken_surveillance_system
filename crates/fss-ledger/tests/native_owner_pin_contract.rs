#![forbid(unsafe_code)]
//! Native publication authority binds the retained owner descriptor, not matching copied bytes.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_ledger::{EpochLedgerConfig, IncompleteTailPolicy, MerkleEpochLedger};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Result<Self, std::io::Error> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let path = std::env::temp_dir().join(format!(
            "fss-native-owner-pin-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }

    fn open(&self) -> Result<MerkleEpochLedger, fss_ledger::EpochLedgerError> {
        MerkleEpochLedger::open(
            &self.0,
            "site:native-owner-pin",
            EpochLedgerConfig::default(),
            IncompleteTailPolicy::Reject,
        )
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn owner_pin_survives_reopen_and_refuses_unsupported_file_identity() -> TestResult {
    let directory = TempDir::new()?;
    let ledger = directory.open()?;
    let pin = ledger.store_pin();
    assert_eq!(pin.is_some(), cfg!(unix));
    assert_eq!(ledger.store_pin_is_current(), cfg!(unix));
    drop(ledger);
    let reopened = directory.open()?;
    assert_eq!(reopened.store_pin(), pin);
    assert_eq!(reopened.store_pin_is_current(), cfg!(unix));
    Ok(())
}

#[cfg(unix)]
#[test]
fn replacing_owner_with_matching_bytes_never_retargets_the_held_pin() -> TestResult {
    let directory = TempDir::new()?;
    let ledger = directory.open()?;
    let pin = ledger.store_pin().ok_or("Unix native owner pin absent")?;
    let owner = directory.0.join("LOCK");
    let retained = directory.0.join("LOCK.retained");
    fs::rename(&owner, &retained)?;
    fs::copy(&retained, &owner)?;
    assert_eq!(ledger.store_pin(), Some(pin));
    assert!(!ledger.store_pin_is_current());
    drop(ledger);
    let copied_owner = directory.open()?;
    assert_ne!(copied_owner.store_pin(), Some(pin));
    assert!(copied_owner.store_pin_is_current());
    Ok(())
}

#[cfg(unix)]
#[test]
fn missing_or_symlinked_owner_does_not_preserve_authority() -> TestResult {
    use std::os::unix::fs::symlink;

    let directory = TempDir::new()?;
    let ledger = directory.open()?;
    let pin = ledger.store_pin();
    let owner = directory.0.join("LOCK");
    let retained = directory.0.join("LOCK.retained");
    fs::rename(&owner, &retained)?;
    assert!(!ledger.store_pin_is_current());
    symlink(&retained, &owner)?;
    assert_eq!(ledger.store_pin(), pin);
    assert!(!ledger.store_pin_is_current());
    Ok(())
}
