#![forbid(unsafe_code)]
use super::*;
use fss_core::ProvenanceClass;
use fss_object::{FaultInjectingSpoolIo, SpoolFaultPlan, SpoolIoCall};
use fss_search::memory::MAX_MEMORY_ROWS;
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};

fn note(id: &str, claim: &str) -> Note {
    let subject = "zone:oak";
    Note {
        memory_id: id.into(),
        subject: subject.into(),
        claim: claim.into(),
        provenance: ProvenanceClass::Remembered,
        base_confidence: 0.875,
        half_life_days: 14.0,
        created_at_ns: 1,
        inverted_antipattern: false,
        inversion_reason: None,
        digest: identity(id, subject, claim, 1),
    }
}

fn old(entry: &Note) -> Result<String> {
    let (mut bytes, _) = record::render(entry, Origin::Legacy, None, true)?;
    bytes.push('\n');
    Ok(bytes)
}

#[test]
fn canonical_legacy_retries_stop_at_both_journal_bounds() -> Result<()> {
    let original = note("memory:oak", "a");
    let width = old(&original)?.len();
    let long = note("memory:oak", &"a".repeat(1025 - width));
    let exact = old(&long)?.repeat(MAX_SNAPSHOT_WIRE_BYTES / 1024);
    assert_eq!(exact.len(), MAX_SNAPSHOT_WIRE_BYTES);
    let control = RequestControl::uncancelled();
    let history = History::replay(exact.as_bytes(), &control)?;
    assert_eq!(history.notes.as_slice(), std::slice::from_ref(&long));
    let inversion = Mutation::Invert {
        id: "memory:oak",
        reason: "wrong",
    };
    assert!(matches!(history.plan(inversion), Err(Fault::Limit)));
    assert!(
        history
            .plan(Mutation::Note(&long, Origin::Supplied))?
            .1
            .is_none()
    );
    let mut over = exact;
    over.push('\n');
    assert!(matches!(
        History::replay(over.as_bytes(), &control),
        Err(Fault::Limit)
    ));
    let row = old(&original)?;
    let mut full = row.repeat(2 * MAX_MEMORY_ROWS);
    let by_count = History::replay(full.as_bytes(), &control)?;
    assert_eq!(by_count.legacy_rows, MAX_MEMORY_ROWS * 2);
    assert!(matches!(by_count.plan(inversion), Err(Fault::Limit)));
    full.push_str(&row);
    assert!(matches!(
        History::replay(full.as_bytes(), &control),
        Err(Fault::Limit)
    ));
    Ok(())
}

#[test]
fn linkage_rejects_reordering_and_arbitrary_substitution() -> Result<()> {
    let control = RequestControl::uncancelled();
    let a = note("memory:1", "one");
    let b = note("memory:2", "two");
    let mut history = History::default();
    let mut bytes = String::new();
    let mut rows = Vec::new();
    for op in [
        Mutation::Note(&a, Origin::Supplied),
        Mutation::Note(&b, Origin::Host),
        Mutation::Invert {
            id: "memory:1",
            reason: "corrected",
        },
    ] {
        let (receipt, row) = history.plan(op)?;
        let row = row.ok_or(Fault::Invalid)?;
        bytes.push_str(&row);
        rows.push(row);
        history = History::replay(bytes.as_bytes(), &control)?;
        assert_eq!(history.head, Some(receipt.head));
    }
    assert!(history.notes[0].inverted_antipattern);
    assert_eq!(history.notes[1], b);
    for damaged in [
        rows[1].clone() + &rows[0] + &rows[2],
        rows[0].clone() + &rows[2],
        bytes.clone() + &old(&a)?,
        bytes.clone() + &rows[2],
        bytes.replace("0.875000", "0.775000"),
        bytes.replace("corrected", "forgotten"),
        bytes.replace("supplied", "host"),
        bytes.replace("14.000", "1.4000e1"),
        bytes.replace("memoryId", "spoof"),
    ] {
        assert_ne!(bytes, damaged);
        assert!(matches!(
            History::replay(damaged.as_bytes(), &control),
            Err(Fault::Read)
        ));
    }
    let count = AtomicUsize::new(0);
    let cancel = || count.fetch_add(1, Ordering::Relaxed) >= 2;
    assert!(matches!(
        History::replay(bytes.as_bytes(), &RequestControl::new(&cancel)),
        Err(Fault::Cancelled)
    ));
    Ok(())
}

#[test]
fn legacy_field_boundaries_do_not_define_note_equality() -> Result<()> {
    let first = note("memory:1", "tree:oak");
    let mut other = first.clone();
    other.subject.push_str(":tree");
    other.claim = "oak".into();
    assert_eq!(
        identity(&other.memory_id, &other.subject, &other.claim, 1),
        first.digest
    );
    let old = old(&first)?;
    let history = History::replay(old.as_bytes(), &RequestControl::uncancelled())?;
    assert!(matches!(
        history.plan(Mutation::Note(&other, Origin::Supplied)),
        Err(Fault::Conflict)
    ));
    let first_head = record::render(&first, Origin::Supplied, None, false)?.1;
    assert_ne!(
        record::render(&other, Origin::Supplied, None, false)?.1,
        first_head
    );
    Ok(())
}

#[test]
fn failed_acknowledgement_retries_the_durable_row_and_never_replaces_an_inversion() -> Result<()> {
    // Keep the tiny synthetic journal in the test runner's private scratch
    // directory as a receipt. No pre-existing path is adopted.
    let base = std::env::temp_dir();
    let root = (0..16)
        .find_map(|i| {
            let dir = base.join(format!("rc-t188-{}-{i}", std::process::id()));
            fs::create_dir(&dir).ok().map(|()| dir)
        })
        .ok_or(Fault::Destination)?;
    let control = RequestControl::uncancelled();
    let entry = note("memory:oak", "green");
    let insert = Mutation::Note(&entry, Origin::Supplied);
    let invert = Mutation::Invert {
        id: "memory:oak",
        reason: "season changed",
    };
    assert!(matches!(
        apply(&root, invert, &control),
        Err(Fault::Missing)
    ));
    let stop = RequestControl::new(&|| true);
    assert!(matches!(apply(&root, insert, &stop), Err(Fault::Cancelled)));
    assert!(!root.join("agent").exists());
    let path = root.join("agent/memory/operational_memory.jsonl");
    // Cancellation just after initialization leaves visible state. The same
    // observation on the next open stops before any new change.
    let created = || path.is_file();
    let after_create = RequestControl::new(&created);
    assert!(matches!(
        apply(&root, insert, &after_create),
        Err(Fault::Partial)
    ));
    assert_eq!(fs::metadata(&path).map_err(|_| Fault::Read)?.len(), 0);
    assert!(matches!(
        apply(&root, insert, &after_create),
        Err(Fault::Cancelled)
    ));

    let io =
        FaultInjectingSpoolIo::new(SpoolFaultPlan::new().short_write(1, 7).fail_after_applying(
            SpoolIoCall::SyncFile,
            1,
            io::ErrorKind::Other,
        ));
    {
        let mut held = Held::open(&io, &root, Access::Store(&mut false))?.ok_or(Fault::Missing)?;
        let history = held.replay(&control)?;
        let (_, line) = history.plan(insert)?;
        assert_eq!(held.commit(0, line.as_deref()), Err(Fault::Partial));
        assert!(io.all_fired());
        assert!(matches!(inspect(&root, &control), Err(Fault::Locked)));
    }
    let before = fs::read(&path).map_err(|_| Fault::Read)?;
    assert!(apply(&root, insert, &control)?.already_recorded);
    assert_eq!(before, fs::read(&path).map_err(|_| Fault::Read)?);

    let io = FaultInjectingSpoolIo::new(SpoolFaultPlan::new().fail(
        SpoolIoCall::SyncDirectory,
        1,
        io::ErrorKind::Other,
    ));
    {
        let mut held = Held::open(&io, &root, Access::Invert)?.ok_or(Fault::Missing)?;
        let history = held.replay(&control)?;
        let (_, line) = history.plan(invert)?;
        assert_eq!(
            held.commit(history.bytes, line.as_deref()),
            Err(Fault::Partial)
        );
        assert!(io.all_fired());
    }
    let after = fs::read(&path).map_err(|_| Fault::Read)?;
    assert!(after.starts_with(&before));
    assert!(apply(&root, invert, &control)?.already_recorded);
    assert!(apply(&root, insert, &control)?.note.inverted_antipattern);
    assert_eq!(after, fs::read(&path).map_err(|_| Fault::Read)?);
    Ok(())
}
