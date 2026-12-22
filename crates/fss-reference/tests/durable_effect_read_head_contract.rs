#![forbid(unsafe_code)]
#![cfg(unix)]
//! Bounded read custody proves append-only ancestry without changing effect state.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::{
    ContentDigest, EffectIntent, EffectState, IdempotencyKey, ObligationId, OperationId,
    TimestampNs,
};
use fss_reference::DurableEffectJournal;

type TestResult = Result<(), Box<dyn std::error::Error>>;
const MAXIMUM: usize = 1024 * 1024;

struct Directory(PathBuf);
impl Directory {
    fn new() -> Result<Self, std::io::Error> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "fss-effect-read-head-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn prepare(journal: &mut DurableEffectJournal) -> TestResult {
    journal.prepare(
        EffectIntent::new(
            OperationId::parse("op:read-head")?,
            IdempotencyKey::parse("idem:read-head")?,
            "test.read-custody",
            ContentDigest::sha256(b"request"),
            ContentDigest::sha256(b"precondition"),
        )?,
        ObligationId::parse("obligation:read-head")?,
        "fixture only; no transport",
        TimestampNs(1),
    )?;
    Ok(())
}

#[test]
fn bounded_prefix_verification_accepts_descendants_and_rejects_rollback() -> TestResult {
    let dir = Directory::new()?;
    let path = dir.0.join("effects.journal");
    let mut journal = DurableEffectJournal::open_exclusive(&path)?;
    let genesis = (journal.committed_len(), journal.last_root());
    prepare(&mut journal)?;
    let prepared = (journal.committed_len(), journal.last_root());
    journal.transition(
        &OperationId::parse("op:read-head")?,
        EffectState::Failed,
        TimestampNs(2),
        Some(ContentDigest::sha256(b"read-head-failure-evidence")),
        Some("ERR-TEST-FAILURE-001".to_owned()),
    )?;
    let failed = (journal.committed_len(), journal.last_root());
    let before = fs::read(&path)?;
    assert!(journal.verify_read_prefixes_bounded(&[genesis, prepared, failed], MAXIMUM)?);
    assert!(!journal.verify_read_prefixes_bounded(&[(prepared.0 + 1, prepared.1)], MAXIMUM)?);
    assert!(journal.verify_read_head_bounded(1).is_err());
    assert_eq!(fs::read(&path)?, before);
    let pin = journal.store_pin();
    drop(journal);
    fs::write(&path, [])?;
    let journal = DurableEffectJournal::open_existing_exclusive_bounded(&path, MAXIMUM)?;
    assert_eq!(journal.store_pin(), pin);
    assert!(journal.verify_read_prefixes_bounded(&[genesis], MAXIMUM)?);
    assert!(!journal.verify_read_prefixes_bounded(&[prepared, failed], MAXIMUM)?);
    Ok(())
}

#[test]
fn same_length_corruption_and_replaced_paths_are_not_read_head_custody() -> TestResult {
    for replace in [false, true] {
        let dir = Directory::new()?;
        let path = dir.0.join("effects.journal");
        let mut journal = DurableEffectJournal::open_exclusive(&path)?;
        prepare(&mut journal)?;
        journal.verify_read_head_bounded(MAXIMUM)?;
        let mut bytes = fs::read(&path)?;
        if replace {
            fs::rename(&path, dir.0.join("original.journal"))?;
        } else {
            let last = bytes.last_mut().ok_or("empty journal fixture")?;
            *last ^= 0xff;
        }
        fs::write(&path, &bytes)?;
        assert!(journal.verify_read_head_bounded(MAXIMUM).is_err());
        assert_eq!(
            fs::read(&path)?,
            bytes,
            "verification must not repair or truncate custody"
        );
    }
    Ok(())
}
