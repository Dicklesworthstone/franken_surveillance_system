#![forbid(unsafe_code)]
//! RC-T165. Check the physical last file independently of the lookup cache.

use super::*;
use fss_pack::{PackBoundaryRecord, PackBoundaryState};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Scenario {
    ReplaceLast,
    NewerActive,
    RetireLast,
}

fn verify_tip(store: &PackStore, dir: &TempTestDir) -> TestResult {
    let boundary = PackBoundaryRecord::load_verified(&dir.path.join("objects/index"))?
        .ok_or("missing pack boundary")?;
    let active = store.active_pack_id()?;
    let last = store
        .sealed_pack_ids()?
        .into_iter()
        .chain(active)
        .max()
        .ok_or("no surviving file")?;
    assert_eq!(boundary.pack_id, last);
    assert!(active.is_none_or(|id| id == last));
    let bytes = fs::read(store.packs_dir().join(last.file_name()))?;
    assert_eq!(boundary.committed_offset, u64::try_from(bytes.len())?);
    assert_eq!(boundary.committed_prefix_sha256, fss_core::sha256(&bytes));
    assert_eq!(boundary.committed_entry_count, 1);
    if active.is_some() {
        assert_eq!(boundary.state, PackBoundaryState::Committed);
    } else {
        assert_eq!(boundary.state, PackBoundaryState::Sealed);
        let _ = store.verify_pack(last)?;
    }
    Ok(())
}

fn exercise(scenario: Scenario) -> TestResult {
    for durability in [DurabilityMode::Fsync, DurabilityMode::FullSync] {
        let dir = TempTestDir::new("pack-replacement")?;
        let cfg = PackConfig {
            durability,
            ..pack_cfg(64 * 1024)
        };
        let store = PackStore::open(&dir.path, cfg)?;
        let held = make_payload("held", 512);
        let expired = make_payload("expired", 3072);
        let fresh = make_payload("fresh", 512);
        let held_digest = ContentDigest::sha256(&held);
        let dead_digest = ContentDigest::sha256(&expired);
        let fresh_digest = ContentDigest::sha256(&fresh);
        let append = |bytes: &[u8]| {
            store.append_batch(&[PackObjectInput::with_digest(
                PACK_KIND_MEDIA_CHUNK,
                0,
                bytes,
                ContentDigest::sha256(bytes),
            )])
        };
        append(&held)?;
        if scenario == Scenario::RetireLast {
            store.seal_active_pack()?;
        }
        let old = append(&expired)?[0].pack_id;
        store.seal_active_pack()?;
        if scenario == Scenario::NewerActive {
            append(&fresh)?;
        }
        let candidate = |id: &str, byte_size, digest, held_by| RetentionCandidate {
            import_id: id.to_owned(),
            sensor_id: "cam-1".to_owned(),
            capture_end_ns: TimestampNs(1),
            byte_size,
            object_digests: vec![digest],
            is_derived_proxy: false,
            held_by,
            active_obligation_ids: Vec::new(),
            active_event_ids: Vec::new(),
        };
        let candidates = [
            candidate("held", 512, held_digest, vec!["keep".to_owned()]),
            candidate("expired", 3072, dead_digest, Vec::new()),
        ];
        let ring = RetentionRingConfig::new(100, 100_000, 100_000, 75, 95)?;
        let RetentionPlanOutcome::Evict(batch) =
            plan_retention(&ring, &candidates, TimestampNs(500))?
        else {
            return Err("missing eviction".into());
        };
        let proof = store.commit_eviction_tombstones(&batch, Some(1))?;
        let receipt = store.compact_pack(old, &proof, CompactionPolicy::default())?;
        assert_eq!(
            receipt.copied_live_objects,
            u64::from(scenario != Scenario::RetireLast)
        );
        assert!(!store.packs_dir().join(old.file_name()).exists());
        let verify = |store: &PackStore| -> TestResult {
            verify_tip(store, &dir)?;
            assert_eq!(store.read_verified(&held_digest)?, held);
            assert!(store.object_tombstone(&dead_digest)?.is_some());
            assert!(store.lookup(&dead_digest)?.is_none());
            if scenario == Scenario::NewerActive {
                assert_eq!(store.read_verified(&fresh_digest)?, fresh);
            }
            Ok(())
        };
        verify(&store)?;
        drop(store);
        for _ in 0..2 {
            let reopened = PackStore::open(&dir.path, cfg)?;
            verify(&reopened)?;
        }
        let next = PackStore::open(&dir.path, cfg)?;
        let later = b"after replacement";
        let digest = ContentDigest::sha256(later);
        next.append_batch(&[PackObjectInput::with_digest(
            PACK_KIND_MEDIA_CHUNK,
            0,
            later,
            digest,
        )])?;
        verify(&next)?;
        assert_eq!(next.read_verified(&digest)?, later);
    }
    Ok(())
}

#[test]
fn replace_last() -> TestResult {
    exercise(Scenario::ReplaceLast)
}

#[test]
fn order_active_writer() -> TestResult {
    exercise(Scenario::NewerActive)
}

#[test]
fn retire_last() -> TestResult {
    exercise(Scenario::RetireLast)
}

#[test]
fn first_write_covers_exactly_the_prefix_including_any_inline_seal() -> TestResult {
    let a = make_payload("intent-a", 2048);
    let b = make_payload("intent-b", 2048);
    let first = PackObjectInput::new(PACK_KIND_MEDIA_CHUNK, 0, &a);
    let second = PackObjectInput::new(PACK_KIND_MEDIA_CHUNK, 0, &b);
    for target in [4204, 65536] {
        for split in [false, true] {
            let dir = TempTestDir::new("initial-write")?;
            let store = PackStore::open(&dir.path, pack_cfg(target))?;
            let offset = if split {
                store.append_batch(&[first])?;
                2102
            } else {
                0
            };
            store.append_batch(&[first, second, first])?;
            let record = PackBoundaryRecord::load_verified(&dir.path.join("objects/index"))?
                .ok_or("missing write boundary")?;
            let bytes = fs::read(store.packs_dir().join(record.pack_id.file_name()))?;
            assert_eq!(record.committed_entry_count, 2);
            assert_eq!(record.committed_offset, bytes.len() as u64);
            assert_eq!(record.state == PackBoundaryState::Sealed, target == 4204);
            assert_eq!(record.committed_prefix_sha256, fss_core::sha256(&bytes));
            assert_eq!(
                record.committed_prefix_sha256 == fss_core::sha256(&bytes[offset..]),
                !split
            );
            assert_eq!(store.read_verified(&ContentDigest::sha256(&a))?, a);
            assert_eq!(store.read_verified(&ContentDigest::sha256(&b))?, b);
        }
    }
    Ok(())
}

fn expire(
    store: &PackStore,
    payload: &[u8],
) -> Result<TombstoneCommitProof, Box<dyn std::error::Error>> {
    let ring = RetentionRingConfig::new(100, 100_000, 100_000, 75, 95)?;
    let candidates = [RetentionCandidate {
        import_id: "retired".to_owned(),
        sensor_id: "cam-1".to_owned(),
        capture_end_ns: TimestampNs(1),
        byte_size: u64::try_from(payload.len())?,
        object_digests: vec![ContentDigest::sha256(payload)],
        is_derived_proxy: false,
        held_by: Vec::new(),
        active_obligation_ids: Vec::new(),
        active_event_ids: Vec::new(),
    }];
    let RetentionPlanOutcome::Evict(batch) = plan_retention(&ring, &candidates, TimestampNs(500))?
    else {
        return Err("missing eviction".into());
    };
    Ok(store.commit_eviction_tombstones(&batch, Some(1))?)
}

#[test]
fn retire_only_pack_preserves_generation_without_reusing_the_old_id() -> TestResult {
    let dir = TempTestDir::new("retire-only")?;
    let cfg = pack_cfg(64 * 1024);
    let store = PackStore::open(&dir.path, cfg)?;
    let expired = b"only retired object";
    let old =
        store.append_batch(&[PackObjectInput::new(PACK_KIND_MEDIA_CHUNK, 0, expired)])?[0].pack_id;
    store.seal_active_pack()?;
    let boundary = || PackBoundaryRecord::load_verified(&dir.path.join("objects/index"));
    let before = boundary()?.ok_or("missing original boundary")?;
    let proof = expire(&store, expired)?;
    store.compact_pack(old, &proof, CompactionPolicy::default())?;
    let after = boundary()?.ok_or("missing empty writer")?;
    assert!(after.generation > before.generation);
    assert!(after.pack_id > old);
    assert_eq!(after.state, PackBoundaryState::Committed);
    assert_eq!(after.committed_entry_count, 0);
    assert_eq!(after.committed_prefix_sha256, fss_core::sha256(&[]));
    assert!(!store.packs_dir().join(old.file_name()).exists());
    drop(store);
    let next = PackStore::open(&dir.path, cfg)?;
    assert_eq!(next.active_pack_id()?, Some(after.pack_id));
    assert!(
        next.object_tombstone(&ContentDigest::sha256(expired))?
            .is_some()
    );
    next.append_batch(&[PackObjectInput::new(PACK_KIND_MEDIA_CHUNK, 0, b"new")])?;
    verify_tip(&next, &dir)
}

#[test]
fn new_append_during_reader_drain_keeps_the_newer_proof() -> TestResult {
    for durability in [DurabilityMode::Fsync, DurabilityMode::FullSync] {
        let dir = TempTestDir::new("writer-during-drain")?;
        let cfg = PackConfig {
            durability,
            auto_save_index_on_seal: true,
            ..pack_cfg(64 * 1024)
        };
        let store = PackStore::open(&dir.path, cfg)?;
        let expired = b"retire this pack";
        let old = store.append_batch(&[PackObjectInput::new(PACK_KIND_MEDIA_CHUNK, 0, expired)])?
            [0]
        .pack_id;
        store.seal_active_pack()?;
        let proof = expire(&store, expired)?;
        let later = b"acknowledged while the old reader is pinned";
        let guard = store.pin_reader_epoch()?;
        let boundary = || PackBoundaryRecord::load_verified(&dir.path.join("objects/index"));
        thread::scope(|scope| -> TestResult {
            let worker = scope.spawn(|| {
                store.compact_pack(
                    old,
                    &proof,
                    CompactionPolicy {
                        reader_drain_timeout_ms: 15_000,
                        ..CompactionPolicy::default()
                    },
                )
            });
            let start = std::time::Instant::now();
            while store.pin_reader_epoch()?.epoch() == guard.epoch() {
                assert!(!worker.is_finished() && start.elapsed() < Duration::from_secs(10));
                thread::sleep(Duration::from_millis(1));
            }
            let active =
                store.append_batch(&[PackObjectInput::new(PACK_KIND_MEDIA_CHUNK, 0, later)])?[0];
            let published = boundary()?.ok_or("append has no boundary")?;
            assert!(active.pack_id > old);
            assert_eq!(published.pack_id, active.pack_id);
            assert!(store.packs_dir().join(old.file_name()).exists());
            drop(guard);
            let receipt = worker.join().map_err(|_| "compactor panicked")??;
            assert_eq!(receipt.action, PackCompactionAction::UnlinkedEmpty);
            assert_eq!(boundary()?, Some(published));
            Ok(())
        })?;
        drop(store);
        let reopened = PackStore::open(&dir.path, cfg)?;
        assert_eq!(
            reopened.read_verified(&ContentDigest::sha256(later))?,
            later
        );
        assert!(
            reopened
                .object_tombstone(&ContentDigest::sha256(expired))?
                .is_some()
        );
        verify_tip(&reopened, &dir)?;
    }
    Ok(())
}

#[test]
fn repair_custody_excludes_surviving_tips_and_active_writers() -> TestResult {
    for active in [false, true] {
        let dir = TempTestDir::new("protected-witness")?;
        let store = PackStore::open(&dir.path, pack_cfg(64 * 1024))?;
        let append = |bytes: &[u8]| {
            store.append_batch(&[PackObjectInput::new(PACK_KIND_MEDIA_CHUNK, 0, bytes)])
        };
        let held = append(b"preserve")?[0].pack_id;
        if !active {
            store.seal_active_pack()?;
        }
        let expired = make_payload("retired", 4096);
        let source = append(&expired)?[0].pack_id;
        store.seal_active_pack()?;
        let protected = if active {
            append(b"active")?[0].pack_id
        } else {
            held
        };
        let proof = expire(&store, &expired)?;
        let path = store.packs_dir().join(protected.file_name());
        let bytes = fs::read(&path)?;
        let isolated = dir.path.join("in-repair");
        fs::rename(&path, &isolated)?;
        let boundary = || PackBoundaryRecord::load_verified(&dir.path.join("objects/index"));
        let before = boundary()?;
        let report = store.compact_sealed_packs_excluding(
            &proof,
            CompactionPolicy::default(),
            &[protected].into(),
        )?;
        assert!(report.receipts.is_empty());
        assert_eq!(report.total_bytes_reclaimed, 0);
        assert_eq!(boundary()?, before);
        assert_eq!(fs::read(&isolated)?, bytes);
        assert!(store.packs_dir().join(source.file_name()).exists());
        assert!(!path.exists());
        fs::rename(&isolated, &path)?;
        let receipt = store.compact_pack(source, &proof, CompactionPolicy::default())?;
        assert_eq!(receipt.copied_live_objects, u64::from(active));
        verify_tip(&store, &dir)?;
    }
    Ok(())
}

#[test]
fn damaged_superseding_copy_cannot_authorize_unlink() -> TestResult {
    let dir = TempTestDir::new("superseded")?;
    let store = PackStore::open(&dir.path, pack_cfg(64 * 1024))?;
    let kept = b"held";
    let expired = make_payload("retire", 1024);
    let old = store.append_batch(&[
        PackObjectInput::new(PACK_KIND_MEDIA_CHUNK, 0, kept),
        PackObjectInput::new(PACK_KIND_MEDIA_CHUNK, 0, &expired),
    ])?[0]
        .pack_id;
    store.seal_active_pack()?;
    let proof = expire(&store, &expired)?;
    let cut = PackCutPoint::CompactionAfterIndexSwapBeforeOldPackUnlink;
    assert!(matches!(
        store.compact_pack_with_cut_point(old, &proof, CompactionPolicy::default(), cut),
        Err(PackError::InjectedCrash(c)) if c == cut
    ));
    let replacement = store
        .lookup(&ContentDigest::sha256(kept))?
        .ok_or("no replacement")?;
    assert_ne!(replacement.pack_id, old);
    let path = store.packs_dir().join(replacement.pack_id.file_name());
    let mut bytes = fs::read(&path)?;
    bytes[PACK_RECORD_HEADER_LEN] ^= 1;
    fs::write(&path, &bytes)?;
    let deferred = store.reclaim_superseded_packs_excluding(
        CompactionPolicy::default(),
        &[replacement.pack_id].into(),
    )?;
    assert!(deferred.receipts.is_empty());
    assert_eq!(deferred.total_bytes_reclaimed, 0);
    assert!(store.packs_dir().join(old.file_name()).exists());
    let result = store.reclaim_superseded_packs(CompactionPolicy::default());
    assert!(
        store.packs_dir().join(old.file_name()).exists(),
        "removed the only intact copy: {result:?}"
    );
    assert!(matches!(
        result,
        Err(PackError::CrcMismatch { .. } | PackError::DigestMismatch { .. })
    ));
    let _ = store.verify_pack(old)?;
    assert_eq!(fs::read(&path)?, bytes);
    Ok(())
}
