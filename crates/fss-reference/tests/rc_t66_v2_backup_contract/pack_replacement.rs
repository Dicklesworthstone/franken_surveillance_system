#![forbid(unsafe_code)]
//! RC-T165. Backup owns an independent, read-only inventory verifier.
//! It must accept a completed replacement before any writer can repair it.

use super::*;
use fss_pack::{
    CompactionPolicy, DurabilityMode, PackBoundaryRecord, PackBoundaryState, PackCompactionAction,
    RetentionCandidate, RetentionPlanOutcome, RetentionRingConfig, plan_retention,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Layout {
    Latest,
    WithWriter,
    RetireWhole,
}

fn compact_native_site(durability: DurabilityMode, layout: Layout) -> TestResult {
    let tmp = TempRoot::new("physical-replacement")?;
    let source = tmp.path().join("source");
    let cx = make_cx(tmp.path())?;
    let limits = DeploymentLimits::standard();
    let sizing = BackupLimits::default();
    let config = PackConfig {
        durability,
        ..PackConfig::default()
    };
    let payload = create_v2_site(&source, true)?;
    let plan = || prepare_backup(&source, limits, sizing, &AllowAll, &cx);
    let index = source.join("objects/index");
    let boundary = || -> TestResult<_> {
        PackBoundaryRecord::load_verified(&index)?.ok_or_else(|| "no boundary".into())
    };
    let initial = plan()?;
    let store = PackStore::open(&source, config)?;
    let root_id = "root:rc-t66:cam1";
    let previous = store.get_root(root_id)?.ok_or("missing root")?;
    let held = store.lookup(&payload)?.ok_or("missing retained payload")?;
    let empty = layout == Layout::RetireWhole;
    if empty {
        store.seal_active_pack()?;
    }
    let retired = [0x45; 4096];
    let digest = ContentDigest::sha256(&retired);
    let append = |bytes: &[u8]| -> TestResult<_> {
        Ok(store.append_batch(&[PackObjectInput::new(PACK_KIND_RAW_PAYLOAD, 0, bytes)])?[0])
    };
    let old = append(&retired)?.pack_id;
    assert_eq!(held.pack_id == old, !empty);
    store.seal_active_pack()?;
    let later = b"later acknowledged bytes";
    if layout == Layout::WithWriter {
        assert!(append(later)?.pack_id > old);
    }
    let before = boundary()?;
    let candidate = |id: &str, value, byte_size, held: bool| RetentionCandidate {
        import_id: id.to_owned(),
        sensor_id: "cam-1".to_owned(),
        capture_end_ns: TimestampNs(if held { 1000 } else { 1 }),
        byte_size,
        object_digests: vec![value],
        is_derived_proxy: false,
        held_by: if held {
            vec!["hold-1".to_owned()]
        } else {
            Vec::new()
        },
        active_obligation_ids: Vec::new(),
        active_event_ids: Vec::new(),
    };
    let candidates = [
        candidate(root_id, payload, held.len, true),
        candidate("retire", digest, 4096, false),
    ];
    let RetentionPlanOutcome::Evict(batch) = plan_retention(
        &RetentionRingConfig::new(100, 100_000, 100_000, 75, 95)?,
        &candidates,
        TimestampNs(500),
    )?
    else {
        return Err("missing retirement".into());
    };
    let proof = store.commit_eviction_tombstones(&batch, Some(1))?;
    let receipt = store.compact_pack(old, &proof, CompactionPolicy::default())?;
    let newest = match receipt.action {
        PackCompactionAction::RewrittenAndUnlinked {
            replacement_pack_id,
        } if !empty => replacement_pack_id,
        PackCompactionAction::UnlinkedEmpty if empty => held.pack_id,
        other => return Err(format!("unexpected compaction {other:?}").into()),
    };
    assert!(!store.packs_dir().join(old.file_name()).try_exists()?);
    assert_eq!(store.verify_pack(newest)?.entries.len(), 1);
    drop(store);
    let after = boundary()?;
    let prepared = plan()?;
    assert_eq!(initial.source_anchor(), prepared.source_anchor());
    assert_ne!(initial.digest(), prepared.digest());
    assert_eq!(after.pack_id, newest);
    assert_eq!(after.state, PackBoundaryState::Sealed);
    assert!(after.generation > before.generation);
    let path = source.join("objects/packs").join(newest.file_name());
    let actual = fs::read(&path)?;
    assert_eq!(after.committed_offset, actual.len() as u64);
    assert_eq!(
        after.committed_prefix_sha256,
        ContentDigest::sha256(&actual).bytes()
    );
    assert_eq!(after.committed_entry_count, 1);
    for _ in 0..2 {
        let reopened = PackStore::open(&source, config)?;
        assert_eq!(reopened.get_root(root_id)?, Some(previous.clone()));
        assert_eq!(
            ContentDigest::sha256(&reopened.read_verified(&payload)?),
            payload
        );
        if layout == Layout::WithWriter {
            assert_eq!(
                reopened.read_verified(&ContentDigest::sha256(later))?,
                later
            );
        }
        assert!(reopened.lookup(&digest)?.is_none());
        assert!(reopened.object_tombstone(&digest)?.is_some());
        drop(reopened);
        assert_eq!(boundary()?, after);
        assert_eq!(plan()?, prepared);
    }
    let bundle = tmp.path().join("bundle");
    let restored = tmp.path().join("restored");
    let mut damaged = actual.clone();
    damaged[fss_pack::PACK_RECORD_HEADER_LEN] ^= 1;
    fs::write(&path, &damaged)?;
    assert!(matches!(plan(), Err(BackupError::Corrupt(_))));
    assert!(matches!(
        create_backup(
            &source,
            &bundle,
            prepared.digest(),
            limits,
            sizing,
            &AllowAll,
            &cx
        ),
        Err(BackupError::Corrupt(_))
    ));
    assert!(!bundle.exists());
    assert_eq!(fs::read(&path)?, damaged);
    fs::write(&path, actual)?;
    before.save_atomic(&index, durability)?;
    assert_eq!(
        plan().err(),
        Some(BackupError::RecoveryRequired("pack_boundary"))
    );
    after.save_atomic(&index, durability)?;
    create_backup(
        &source,
        &bundle,
        prepared.digest(),
        limits,
        sizing,
        &AllowAll,
        &cx,
    )?;
    restore_backup(
        &bundle,
        &restored,
        prepared.digest(),
        sizing,
        &AllowAll,
        &cx,
    )?;
    let copy = PackStore::open(&restored, config)?;
    assert_eq!(
        ContentDigest::sha256(&copy.read_verified(&payload)?),
        payload
    );
    assert!(copy.object_tombstone(&digest)?.is_some());
    assert!(copy.lookup(&digest)?.is_none());
    drop(copy);
    let store = PackStore::open(&source, config)?;
    store.append_batch(&[PackObjectInput::new(
        PACK_KIND_RAW_PAYLOAD,
        0,
        b"after compaction",
    )])?;
    drop(store);
    assert!(boundary()?.generation > after.generation);
    assert_ne!(plan()?.digest(), prepared.digest());
    cx.drain_and_finalize();
    Ok(())
}

#[test]
fn plan_after_replacing_the_latest_seal() -> TestResult {
    for mode in [DurabilityMode::Fsync, DurabilityMode::FullSync] {
        compact_native_site(mode, Layout::Latest)?;
    }
    Ok(())
}

#[test]
fn plan_after_compacting_below_an_active_writer() -> TestResult {
    for mode in [DurabilityMode::Fsync, DurabilityMode::FullSync] {
        compact_native_site(mode, Layout::WithWriter)?;
    }
    Ok(())
}

#[test]
fn plan_after_retiring_an_entire_pack() -> TestResult {
    for mode in [DurabilityMode::Fsync, DurabilityMode::FullSync] {
        compact_native_site(mode, Layout::RetireWhole)?;
    }
    Ok(())
}
