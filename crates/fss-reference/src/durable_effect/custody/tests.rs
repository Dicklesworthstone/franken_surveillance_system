#![forbid(unsafe_code)]
//! Immutable custody metadata travels with the real journal and never creates fake effects.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::{
    CanonicalEncode, EffectIntent, EffectJournalTransition, EffectRecordVersion, IdempotencyKey,
    ObligationId, OperationId, TimestampNs,
};
#[cfg(unix)]
use fss_ledger::{AppendPhase, JournalError};
use fss_ledger::{IncompleteTailPolicy, Journal};

use super::*;
use crate::durable_effect::{
    EFFECT_TRANSITION_RECORD_KIND, EFFECT_TRANSITION_V3_RECORD_KIND, replay_records,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const LIMIT: usize = 1024 * 1024;

struct Directory(PathBuf);
impl Directory {
    fn new() -> TestResult<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let path = std::env::temp_dir().join(format!(
            "fss-effect-custody-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
    fn path(&self) -> PathBuf {
        self.0.join("effects.fssj")
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
fn binding(journal: &DurableEffectJournal, root: &[u8]) -> TestResult<EffectJournalCustodyBinding> {
    Ok(EffectJournalCustodyBinding::new(
        ContentDigest::sha256(root),
        journal.store_pin().ok_or("physical pin unavailable")?,
    )?)
}

fn preparation(label: &str) -> TestResult<EffectJournalTransition> {
    Ok(EffectJournalTransition::Prepare {
        intent: EffectIntent::new(
            OperationId::parse(format!("op:custody:{label}"))?,
            IdempotencyKey::parse(format!("idempotency:custody:{label}"))?,
            "custody_fixture.effect",
            ContentDigest::sha256(b"request"),
            ContentDigest::sha256(b"preconditions"),
        )?,
        obligation_id: ObligationId::parse(format!("obligation:custody:{label}"))?,
        terminal_predicate: "fixture terminal proof".to_owned(),
        now: TimestampNs(1),
    })
}

#[test]
fn custody_codec_is_bounded_canonical_and_rejects_unknown_purpose() -> TestResult {
    let binding = EffectJournalCustodyBinding::new(
        ContentDigest::sha256(b"root"),
        ContentDigest::sha256(b"physical pin"),
    )?;
    let bytes = binding.canonical_bytes()?;
    assert!(bytes.len() <= MAX_EFFECT_CUSTODY_BINDING_BYTES);
    assert_eq!(
        EffectJournalCustodyBinding::from_canonical_bytes(&bytes)?,
        binding
    );
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(EffectJournalCustodyBinding::from_canonical_bytes(&trailing).is_err());
    assert!(
        EffectJournalCustodyBinding::from_canonical_bytes(&vec![
            0;
            MAX_EFFECT_CUSTODY_BINDING_BYTES
                + 1
        ])
        .is_err()
    );
    let mut wrong = CanonicalEncoder::new();
    wrong.text(DOMAIN);
    wrong.text("other_dispatch_scope");
    wrong.digest(binding.deployment_root_digest());
    wrong.digest(binding.effect_store_pin());
    assert!(EffectJournalCustodyBinding::from_canonical_bytes(&wrong.finish()).is_err());
    assert!(
        EffectJournalCustodyBinding::new(
            binding.deployment_root_digest().with_laboratory(true),
            binding.effect_store_pin()
        )
        .is_err()
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn binding_changes_only_durable_custody_and_exact_reopen_is_a_noop() -> TestResult {
    let directory = Directory::new()?;
    let mut journal = DurableEffectJournal::open_exclusive(directory.path())?;
    let binding = binding(&journal, b"deployment A")?;
    let memory_root = journal.effect_journal().journal_root();
    journal.bind_custody(binding)?;
    assert_eq!(journal.custody_binding(), Some(binding));
    assert_eq!(journal.operations().count(), 0);
    assert_eq!(journal.obligations().count(), 0);
    assert_eq!(journal.effect_journal().journal_root(), memory_root);
    let root = journal.last_root();
    let length = journal.committed_len();
    journal.bind_custody(binding)?;
    assert_eq!(journal.last_root(), root);
    assert_eq!(journal.committed_len(), length);
    drop(journal);
    let inspected = DurableEffectJournal::inspect(directory.path(), LIMIT)?;
    assert!(inspected.is_clean());
    assert_eq!(inspected.obligation_counts.total, 0);
    let mut reopened =
        DurableEffectJournal::open_existing_exclusive_bounded(directory.path(), LIMIT)?;
    assert_eq!(reopened.custody_binding(), Some(binding));
    reopened.bind_custody(binding)?;
    assert_eq!(reopened.last_root(), root);
    assert_eq!(reopened.committed_len(), length);
    drop(reopened);
    let report = fss_ledger::inspect(directory.path())?;
    assert_eq!(report.records().len(), 1);
    assert_eq!(
        report.records()[0].kind(),
        EFFECT_CUSTODY_BINDING_RECORD_KIND
    );
    assert_eq!(replay_records(report.records())?.operations().count(), 0);
    Ok(())
}

#[cfg(unix)]
#[test]
fn conflicting_location_or_physical_owner_cannot_replace_existing_binding() -> TestResult {
    let directory = Directory::new()?;
    let mut journal = DurableEffectJournal::open_exclusive(directory.path())?;
    let original = binding(&journal, b"deployment A")?;
    journal.bind_custody(original)?;
    let before = fs::read(directory.path())?;
    assert!(
        journal
            .bind_custody(binding(&journal, b"deployment B")?)
            .is_err()
    );
    assert!(
        journal
            .bind_custody(EffectJournalCustodyBinding::new(
                original.deployment_root_digest(),
                ContentDigest::sha256(b"different journal"),
            )?)
            .is_err()
    );
    assert_eq!(fs::read(directory.path())?, before);
    drop(journal);
    let copy = directory.0.join("copied.fssj");
    fs::copy(directory.path(), &copy)?;
    let mut copied = DurableEffectJournal::open_existing_exclusive_bounded(&copy, LIMIT)?;
    assert_eq!(copied.custody_binding(), Some(original));
    assert_ne!(copied.store_pin(), Some(original.effect_store_pin()));
    assert!(copied.bind_custody(original).is_err());
    assert!(
        copied
            .bind_custody(binding(&copied, b"deployment B")?)
            .is_err()
    );
    assert_eq!(fs::read(&copy)?, before);
    Ok(())
}

#[cfg(unix)]
#[test]
fn moved_or_hardlinked_journal_retains_original_location_through_return() -> TestResult {
    let directory = Directory::new()?;
    let mut journal = DurableEffectJournal::open_exclusive(directory.path())?;
    let original = binding(&journal, b"deployment A")?;
    journal.bind_custody(original)?;
    drop(journal);
    let alias = directory.0.join("deployment-B.fssj");
    fs::hard_link(directory.path(), &alias)?;
    let mut at_b = DurableEffectJournal::open_existing_exclusive_bounded(&alias, LIMIT)?;
    assert_eq!(at_b.store_pin(), Some(original.effect_store_pin()));
    assert_eq!(at_b.custody_binding(), Some(original));
    assert!(at_b.bind_custody(binding(&at_b, b"deployment B")?).is_err());
    drop(at_b);
    fs::remove_file(&alias)?;
    fs::rename(directory.path(), &alias)?;
    let mut moved = DurableEffectJournal::open_existing_exclusive_bounded(&alias, LIMIT)?;
    assert!(
        moved
            .bind_custody(binding(&moved, b"deployment B")?)
            .is_err()
    );
    drop(moved);
    fs::rename(&alias, directory.path())?;
    let mut returned =
        DurableEffectJournal::open_existing_exclusive_bounded(directory.path(), LIMIT)?;
    returned.bind_custody(original)?;
    assert_eq!(returned.custody_binding(), Some(original));
    Ok(())
}

#[cfg(unix)]
#[test]
fn displaced_owner_refuses_even_an_exact_metadata_retry() -> TestResult {
    let directory = Directory::new()?;
    let mut journal = DurableEffectJournal::open_exclusive(directory.path())?;
    let original = binding(&journal, b"deployment A")?;
    journal.bind_custody(original)?;
    let retained = directory.0.join("retained.fssj");
    fs::rename(directory.path(), &retained)?;
    fs::copy(&retained, directory.path())?;
    assert!(journal.bind_custody(original).is_err());
    assert_eq!(journal.custody_binding(), Some(original));
    assert_eq!(fs::read(&retained)?, fs::read(directory.path())?);
    Ok(())
}

#[test]
fn duplicate_or_malformed_metadata_is_rejected_by_every_replay_entrypoint() -> TestResult {
    let binding = EffectJournalCustodyBinding::new(
        ContentDigest::sha256(b"root"),
        ContentDigest::sha256(b"pin"),
    )?;
    for second in [
        binding.canonical_bytes()?,
        b"malformed".to_vec(),
        vec![0; MAX_EFFECT_CUSTODY_BINDING_BYTES + 1],
    ] {
        let directory = Directory::new()?;
        let mut raw = Journal::open(directory.path(), IncompleteTailPolicy::Reject)?;
        raw.append(
            EFFECT_CUSTODY_BINDING_RECORD_KIND,
            &binding.canonical_bytes()?,
        )?;
        raw.append(EFFECT_CUSTODY_BINDING_RECORD_KIND, &second)?;
        drop(raw);
        let before = fs::read(directory.path())?;
        let report = fss_ledger::inspect(directory.path())?;
        assert!(replay_records(report.records()).is_err());
        assert!(DurableEffectJournal::inspect(directory.path(), LIMIT).is_err());
        assert!(
            DurableEffectJournal::open(directory.path(), IncompleteTailPolicy::Reject).is_err()
        );
        assert_eq!(fs::read(directory.path())?, before);
    }
    Ok(())
}

#[test]
fn metadata_preserves_legacy_receipts_but_rejects_later_version_downgrade() -> TestResult {
    let binding = EffectJournalCustodyBinding::new(
        ContentDigest::sha256(b"root"),
        ContentDigest::sha256(b"pin"),
    )?;
    let directory = Directory::new()?;
    let mut raw = Journal::open(directory.path(), IncompleteTailPolicy::Reject)?;
    raw.append(
        EFFECT_TRANSITION_RECORD_KIND,
        &preparation("legacy")?.canonical_bytes(),
    )?;
    raw.append(
        EFFECT_CUSTODY_BINDING_RECORD_KIND,
        &binding.canonical_bytes()?,
    )?;
    raw.append(
        EFFECT_TRANSITION_V3_RECORD_KIND,
        &preparation("modern")?.canonical_bytes(),
    )?;
    drop(raw);
    let opened = DurableEffectJournal::open(directory.path(), IncompleteTailPolicy::Reject)?;
    assert_eq!(opened.custody_binding(), Some(binding));
    assert_eq!(
        opened
            .operation(&OperationId::parse("op:custody:legacy")?)
            .ok_or("legacy receipt missing")?
            .record_version(),
        EffectRecordVersion::V1
    );
    assert_eq!(
        opened
            .operation(&OperationId::parse("op:custody:modern")?)
            .ok_or("modern receipt missing")?
            .record_version(),
        EffectRecordVersion::V3
    );
    drop(opened);
    let mut raw = Journal::open(directory.path(), IncompleteTailPolicy::Reject)?;
    raw.append(
        EFFECT_TRANSITION_RECORD_KIND,
        &preparation("downgrade")?.canonical_bytes(),
    )?;
    drop(raw);
    assert!(matches!(
        DurableEffectJournal::open(directory.path(), IncompleteTailPolicy::Reject),
        Err(DurableEffectError::UnexpectedRecordKind {
            sequence: 4,
            kind: EFFECT_TRANSITION_RECORD_KIND
        })
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn ambiguous_metadata_append_never_updates_memory_or_permits_duplicate_append() -> TestResult {
    for phase in [AppendPhase::BodySync, AppendPhase::CommitSync] {
        let directory = Directory::new()?;
        let mut journal = DurableEffectJournal::open_exclusive(directory.path())?;
        let binding = binding(&journal, b"deployment A")?;
        journal.journal.fail_after_phase(phase);
        assert!(matches!(
            journal.bind_custody(binding),
            Err(DurableEffectError::Journal(
                JournalError::AppendIndeterminate { .. }
            ))
        ));
        assert!(journal.custody_binding().is_none());
        assert!(matches!(
            journal.bind_custody(binding),
            Err(DurableEffectError::Journal(
                JournalError::ReconciliationRequired { .. }
            ))
        ));
        drop(journal);
        if phase == AppendPhase::CommitSync {
            let mut reopened =
                DurableEffectJournal::open_existing_exclusive_bounded(directory.path(), LIMIT)?;
            assert_eq!(reopened.custody_binding(), Some(binding));
            let root = reopened.last_root();
            reopened.bind_custody(binding)?;
            assert_eq!(reopened.last_root(), root);
        } else {
            assert!(
                DurableEffectJournal::open(directory.path(), IncompleteTailPolicy::Reject).is_err()
            );
            let repaired =
                DurableEffectJournal::open(directory.path(), IncompleteTailPolicy::Truncate)?;
            assert!(repaired.custody_binding().is_none());
            assert_eq!(repaired.operations().count(), 0);
        }
    }
    Ok(())
}
