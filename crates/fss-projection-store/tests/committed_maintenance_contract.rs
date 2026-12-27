#![forbid(unsafe_code)]
//! A durable canonical append remains committed when optional checkpoints fail.
//! Invalid projected payloads must be refused before they enter canonical history.

use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::{
    BatchId, CaptureInterval, ContentDigest, EvidenceDelta, EvidenceDeltaBatch, ObjectId, Plane,
    SensorId, TimestampNs,
};
use fss_ledger::{CommitReceipt, EpochLedgerConfig, IncompleteTailPolicy, MerkleEpochLedger};
use fss_pack::{PACK_KIND_METADATA, PackConfig, PackStore};
use fss_projection_store::{
    CombinerError, CommitCombiner, CommitCombinerConfig, CommitProposal, CommitSink,
    CoverageStatus, CoverageWitnessPayload, DoctorScrubReceipt, FAMILY_COVERAGE_WITNESS,
    InMemoryPayloadResolver, LedgerPackProjectionSink, MvccProjectionStore, OwnedPackObject,
    PackStorePayloadResolver, ProjectionError, ProjectionRecordPayload, ProjectionRecoveryMode,
    ProjectionStore, ProjectionStoreConfig, ScrubVerdict, SinkCommitOutcome,
};

type TestResult = Result<(), Box<dyn Error>>;
static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Result<Self, Box<dyn Error>> {
        let index = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "fss-projection-commit-maintenance-{label}-{}-{index}",
            std::process::id()
        ));
        fs::create_dir(&root)?;
        Ok(Self(root))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn proposal(index: u64) -> Result<CommitProposal, Box<dyn Error>> {
    let interval = CaptureInterval::new(TimestampNs(0), TimestampNs(100))?;
    let payload = ProjectionRecordPayload::CoverageWitness(CoverageWitnessPayload {
        sensor_id: SensorId::parse(format!("sensor:maintenance:{index}"))?,
        zone_id: "zone:maintenance".to_owned(),
        window: interval,
        status: CoverageStatus::NotObservable,
        active_gaps: 1,
        health_conflicts: 0,
    })
    .encode_bytes()?;
    let digest = ContentDigest::sha256(&payload);
    Ok(CommitProposal {
        request_digest: ContentDigest::sha256(format!("maintenance-request-{index}").as_bytes()),
        sensor_scope: "sensor:maintenance".to_owned(),
        objects: vec![OwnedPackObject::with_digest(
            PACK_KIND_METADATA,
            0,
            payload,
            digest,
        )],
        deltas: vec![EvidenceDelta {
            delta_id: format!("maintenance-delta-{index}"),
            family: FAMILY_COVERAGE_WITNESS.to_owned(),
            object_id: ObjectId::parse(format!("obj:maintenance:{index}"))?,
            prior_generation: None,
            new_generation: 1,
            validity: interval,
            plane: Plane::Authority,
            payload_digest: digest,
            witness_digest: None,
            operation_id: None,
        }],
        batch_id_prefix: format!("maintenance-{index}"),
    })
}

fn stores(
    dir: &TempDir,
    checkpoint_stride: u64,
    snapshot_stride: u64,
) -> Result<(LedgerPackProjectionSink, Arc<MvccProjectionStore>), Box<dyn Error>> {
    let ledger = MerkleEpochLedger::open(
        dir.0.join("ledger"),
        "site:commit-maintenance",
        EpochLedgerConfig {
            checkpoint_stride,
            ..EpochLedgerConfig::default()
        },
        IncompleteTailPolicy::Reject,
    )?;
    let packs = Arc::new(PackStore::open(dir.0.join("packs"), PackConfig::default())?);
    let projection = Arc::new(MvccProjectionStore::open_empty(
        dir.0.join("projection"),
        ledger.genesis_anchor(),
        ProjectionStoreConfig {
            snapshot_stride,
            ..ProjectionStoreConfig::default()
        },
    )?);
    Ok((
        LedgerPackProjectionSink::new(ledger, packs, Arc::clone(&projection)),
        projection,
    ))
}

fn prepare_exact(
    sink: &LedgerPackProjectionSink,
    index: u64,
) -> Result<EvidenceDeltaBatch, Box<dyn Error>> {
    let prop = proposal(index)?;
    let inputs: Vec<_> = prop
        .objects
        .iter()
        .map(OwnedPackObject::as_pack_input)
        .collect();
    sink.pack_store().append_batch(&inputs)?;
    let children: Vec<_> = prop
        .deltas
        .iter()
        .map(|delta| delta.payload_digest)
        .collect();
    Ok(sink.ledger().prepare_batch(
        BatchId::parse(format!("maintenance-exact-{index}"))?,
        prop.deltas,
        children,
    )?)
}

#[test]
fn a_cancelled_wal_resolver_never_falls_back_to_rebuild() -> TestResult {
    use fss_projection_store::PayloadResolver;

    // An interruption can be a single observation. A second call would
    // succeed, concealing the stop and mislabelling a healthy WAL as corrupt.
    struct StopOnce<'a> {
        packs: &'a PackStore,
        calls: AtomicU64,
    }
    impl PayloadResolver for StopOnce<'_> {
        fn resolve(&self, digest: &ContentDigest) -> Result<Option<Vec<u8>>, ProjectionError> {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                return Err(ProjectionError::Cancelled);
            }
            PackStorePayloadResolver::new(self.packs).resolve(digest)
        }
    }

    let dir = TempDir::new("wal-cancel")?;
    let root = dir.0.join("projection");
    let (sink, projection) = stores(&dir, 0, 0)?;
    let combiner = CommitCombiner::new(sink, CommitCombinerConfig::default())?;
    let first = combiner.submit(proposal(1)?)?;
    let (ledger, packs, owned) = combiner.into_sink()?.into_parts();
    drop(owned);
    drop(projection);
    let resolver = StopOnce {
        packs: &packs,
        calls: AtomicU64::new(0),
    };
    let wal = fs::read(root.join("mvcc.wal"))?;
    assert!(!wal.is_empty());
    let stop = MvccProjectionStore::open_or_rebuild(&root, &ledger, &resolver);
    assert!(matches!(stop, Err(ProjectionError::Cancelled)));
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
    assert_eq!(fs::read(root.join("mvcc.wal"))?, wal);
    assert!(!root.join("quarantine").try_exists()?);
    let retry = MvccProjectionStore::open_or_rebuild(&root, &ledger, &resolver)?;
    assert_eq!(retry.head_anchor().history_root, first.history_root);
    assert_eq!(
        retry.recovery_report().mode,
        ProjectionRecoveryMode::LoadedCurrent
    );
    Ok(())
}

#[test]
fn stopping_at_every_recovery_probe_leaves_all_evidence_for_a_cold_retry() -> TestResult {
    use std::cell::Cell;

    for (force, behind) in [(false, false), (false, true), (true, true)] {
        let dir = TempDir::new("recover-stop")?;
        let root = dir.0.join("projection");
        let (sink, projection) = stores(&dir, 0, 0)?;
        let combiner = CommitCombiner::new(sink, CommitCombinerConfig::default())?;
        combiner.submit(proposal(1)?)?;
        let sink = combiner.into_sink()?;
        let second = if behind {
            Some(prepare_exact(&sink, 2)?)
        } else {
            None
        };
        let (mut ledger, packs, owned) = sink.into_parts();
        if let Some(batch) = second {
            ledger.append_batch(batch)?;
        }
        drop(owned);
        drop(projection);
        let resolver = PackStorePayloadResolver::new(&packs);
        let stage = root.join(".mvcc.snap.tmp");
        fs::write(&stage, b"publication in progress")?;
        let quarantine = root.join("quarantine");
        fs::create_dir_all(&quarantine)?;
        let occupied = quarantine.join(".mvcc.snap.tmp.interrupted-0001");
        fs::write(&occupied, b"prior interruption")?;
        let bytes = || -> std::io::Result<_> {
            Ok([
                fs::read(&stage)?,
                fs::read(root.join("mvcc.snap"))?,
                fs::read(root.join("mvcc.wal"))?,
                fs::read(&occupied)?,
            ])
        };
        let before = bytes()?;
        let mut completed = false;
        for at in 1..=256 {
            let probes = Cell::new(0_u32);
            let cancelled = || {
                probes.set(probes.get() + 1);
                probes.get() == at
            };
            let config = ProjectionStoreConfig::default();
            let result = if force {
                MvccProjectionStore::rebuild_from_canonical_cancellable(
                    &root, &ledger, &resolver, config, &cancelled,
                )
            } else {
                MvccProjectionStore::open_or_rebuild_cancellable(
                    &root, &ledger, &resolver, config, &cancelled,
                )
            };
            match result {
                Err(ProjectionError::Cancelled) => {
                    assert_eq!(probes.get(), at);
                    assert_eq!(bytes()?, before);
                    assert_eq!(fs::read_dir(&quarantine)?.count(), 1);
                }
                Err(err) => return Err(err.into()),
                Ok(store) => {
                    assert!(at > 10 && probes.get() < at);
                    assert_eq!(store.head_anchor().history_root, ledger.history_root());
                    let expected = if force {
                        ProjectionRecoveryMode::RebuiltFromGenesis
                    } else if behind {
                        ProjectionRecoveryMode::CaughtUpFromSnapshot
                    } else {
                        ProjectionRecoveryMode::LoadedCurrent
                    };
                    assert_eq!(store.recovery_report().mode, expected);
                    assert_eq!(fs::read(&occupied)?, b"prior interruption");
                    assert_eq!(
                        fs::read(quarantine.join(".mvcc.snap.tmp.interrupted-0002"))?,
                        before[0]
                    );
                    let digest = store.snapshot_latest().state_digest();
                    drop(store);
                    let cold = MvccProjectionStore::open_or_rebuild(&root, &ledger, &resolver)?;
                    assert_eq!(cold.snapshot_latest().state_digest(), digest);
                    assert!(cold.recovery_report().quarantined_files.is_empty());
                    completed = true;
                    break;
                }
            }
        }
        assert!(
            completed,
            "recovery did not finish within the fixture's probe bound"
        );
    }
    Ok(())
}

#[test]
fn live_writer_fences_a_second_wal_handle_until_its_last_owner_drops() -> TestResult {
    let dir = TempDir::new("second-writer")?;
    let root = dir.0.join("projection");
    let (sink, projection) = stores(&dir, 0, 0)?;
    let combiner = CommitCombiner::new(sink, CommitCombinerConfig::default())?;
    let first = combiner.submit(proposal(1)?)?;
    let wal = fs::read(root.join("mvcc.wal"))?;
    assert!(!wal.is_empty());
    let (ledger, packs, owned) = combiner.into_sink()?.into_parts();
    let resolver = PackStorePayloadResolver::new(&packs);
    let reopen = || MvccProjectionStore::open_or_rebuild(&root, &ledger, &resolver);
    assert!(
        matches!(reopen(), Err(ProjectionError::Io {source,..}) if source.kind()==std::io::ErrorKind::WouldBlock)
    );
    let pinned = owned.snapshot_latest();
    drop(projection);
    assert!(
        matches!(MvccProjectionStore::open_empty(&root, ledger.genesis_anchor(), ProjectionStoreConfig::default()),
        Err(ProjectionError::Io {source,..}) if source.kind()==std::io::ErrorKind::WouldBlock)
    );
    assert_eq!(fs::read(root.join("mvcc.wal"))?, wal);
    drop(owned);
    let prior = fs::read(root.join("mvcc.snap"))?;
    let reset = MvccProjectionStore::open_empty(
        &root,
        ledger.genesis_anchor(),
        ProjectionStoreConfig::default(),
    );
    assert_eq!(
        fs::read(root.join("mvcc.wal"))?,
        wal,
        "genesis open erased a committed WAL"
    );
    assert_eq!(fs::read(root.join("mvcc.snap"))?, prior);
    assert!(matches!(reset, Err(ProjectionError::InvalidRequest(_))));
    let recovered = reopen()?;
    assert_eq!(
        recovered.snapshot_latest().state_digest(),
        pinned.state_digest()
    );
    assert_eq!(recovered.head_anchor().history_root, first.history_root);
    recovered.compact_snapshot()?;
    assert_eq!(
        pinned.state_digest(),
        recovered.snapshot_latest().state_digest()
    );
    Ok(())
}

#[test]
fn genesis_open_never_replaces_incomplete_prior_publication() -> TestResult {
    let dir = TempDir::new("fresh-only")?;
    let (sink, _projection) = stores(&dir, 0, 0)?;
    let (ledger, _packs, _owned) = sink.into_parts();
    for name in ["mvcc.snap", "mvcc.wal", ".mvcc.snap.tmp"] {
        let path = dir.0.join(format!("interrupted-{name}"));
        fs::create_dir(&path)?;
        fs::write(path.join(name), b"retained")?;
        let result = MvccProjectionStore::open_empty(
            &path,
            ledger.genesis_anchor(),
            ProjectionStoreConfig::default(),
        );
        assert!(
            matches!(result, Err(ProjectionError::InvalidRequest(_))),
            "{name}"
        );
        assert_eq!(fs::read(path.join(name))?, b"retained");
        assert_eq!(
            fs::read_dir(&path)?.count(),
            2,
            "only the artifact and the lease"
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn no_hard_linked_stage_or_lease_is_a_private_projection_file() -> TestResult {
    for name in [".mvcc.snap.tmp", "mvcc.snap.lock", "mvcc.snap", "mvcc.wal"] {
        let dir = TempDir::new("linked-stage")?;
        let root = dir.0.join("projection");
        let (sink, projection) = stores(&dir, 0, 0)?;
        let (ledger, packs, owned) = sink.into_parts();
        drop(projection);
        drop(owned);
        let file = root.join(name);
        if !file.try_exists()? {
            fs::write(&file, b"stage")?;
        }
        let before = fs::read(&file)?;
        let other = dir.0.join("other");
        fs::hard_link(&file, &other)?;
        assert!(
            MvccProjectionStore::open_or_rebuild(
                &root,
                &ledger,
                &PackStorePayloadResolver::new(&packs)
            )
            .is_err(),
            "{name}"
        );
        assert_eq!(fs::read(&other)?, before);
        assert_eq!(fs::read(&file)?, before);
        assert!(!root.join("quarantine").try_exists()?);
    }
    Ok(())
}

#[test]
fn loaded_current_preserves_the_exact_staged_snapshot_without_admitting_it() -> TestResult {
    let dir = TempDir::new("current-stage")?;
    let root = dir.0.join("projection");
    let (sink, projection) = stores(&dir, 0, 0)?;
    let combiner = CommitCombiner::new(sink, CommitCombinerConfig::default())?;
    let first = combiner.submit(proposal(1)?)?;
    let expected = projection.snapshot_latest().state_digest();
    let (ledger, packs, owned) = combiner.into_sink()?.into_parts();
    drop(owned);
    drop(projection);

    // The old verified snapshot is valid for genesis, but the WAL has advanced.
    let published = fs::read(root.join("mvcc.snap"))?;
    let wal = fs::read(root.join("mvcc.wal"))?;
    let stage = root.join(".mvcc.snap.tmp");
    let unrelated = root.join(".mvcc.someone-else.tmp");
    fs::write(&stage, &published)?;
    fs::write(&unrelated, b"unrelated")?;
    let quarantine = root.join("quarantine");
    fs::create_dir(&quarantine)?;
    let existing = quarantine.join(".mvcc.snap.tmp.interrupted-0001");
    let retained = quarantine.join(".mvcc.snap.tmp.interrupted-0002");
    fs::write(&existing, b"earlier")?;

    let resolver = PackStorePayloadResolver::new(&packs);
    let reopened = MvccProjectionStore::open_or_rebuild(&root, &ledger, &resolver)?;
    assert!(!stage.try_exists()?);
    assert_eq!(
        reopened.recovery_report().mode,
        ProjectionRecoveryMode::LoadedCurrent
    );
    assert_eq!(
        reopened.recovery_report().quarantined_files,
        std::slice::from_ref(&retained)
    );
    assert_eq!(reopened.head_anchor().history_root, first.history_root);
    assert_eq!(reopened.snapshot_latest().state_digest(), expected);
    assert_eq!(fs::read(&retained)?, published);
    assert_eq!(fs::read(root.join("mvcc.snap"))?, published);
    assert_eq!(fs::read(root.join("mvcc.wal"))?, wal);
    drop(reopened);

    let reopened = Arc::new(MvccProjectionStore::open_or_rebuild(
        &root, &ledger, &resolver,
    )?);
    assert!(reopened.recovery_report().quarantined_files.is_empty());
    let sink = LedgerPackProjectionSink::new(ledger, packs, Arc::clone(&reopened));
    let combiner = CommitCombiner::new(sink, CommitCombinerConfig::default())?;
    let second = combiner.submit(proposal(2)?)?;
    assert_eq!(second.commit_sequence, 2);
    reopened.compact_snapshot()?;
    let (ledger, packs, owned) = combiner.into_sink()?.into_parts();
    drop(owned);
    drop(reopened);
    let final_store = MvccProjectionStore::open_or_rebuild(
        &root,
        &ledger,
        &PackStorePayloadResolver::new(&packs),
    )?;
    assert_eq!(final_store.head_anchor().history_root, second.history_root);
    assert_eq!(fs::read(existing)?, b"earlier");
    assert_eq!(fs::read(retained)?, published);
    assert_eq!(fs::read(unrelated)?, b"unrelated");
    Ok(())
}

#[test]
fn recovery_requires_successful_replay_before_disposing_of_staging() -> TestResult {
    for corrupt in [false, true] {
        let dir = TempDir::new("catch-up-stage")?;
        let root = dir.0.join("projection");
        let (sink, projection) = stores(&dir, 0, 0)?;
        let batch = prepare_exact(&sink, 1)?;
        let (mut ledger, packs, owned) = sink.into_parts();
        let committed = ledger.append_batch(batch)?;
        drop(owned);
        drop(projection);
        let stage = root.join(".mvcc.snap.tmp");
        let published = root.join("mvcc.snap");
        if corrupt {
            fs::write(&published, b"damaged")?;
        }
        let before = fs::read(&published)?;
        let wal = fs::read(root.join("mvcc.wal"))?;
        fs::write(&stage, b"partial")?;
        let forced = MvccProjectionStore::rebuild_from_canonical(
            &root,
            &ledger,
            &InMemoryPayloadResolver::new(),
            ProjectionStoreConfig::default(),
        );
        assert!(matches!(
            forced,
            Err(ProjectionError::MissingPayload { ref family, .. }) if family == FAMILY_COVERAGE_WITNESS
        ));
        assert_eq!(fs::read(&stage)?, b"partial");
        assert_eq!(fs::read(&published)?, before);
        assert_eq!(fs::read(root.join("mvcc.wal"))?, wal);
        assert!(!root.join("quarantine").try_exists()?);
        assert!(
            MvccProjectionStore::open_or_rebuild(&root, &ledger, &InMemoryPayloadResolver::new())
                .is_err()
        );
        assert_eq!(fs::read(&stage)?, b"partial");
        assert_eq!(fs::read(&published)?, before);
        assert_eq!(fs::read(root.join("mvcc.wal"))?, wal);
        assert!(!root.join("quarantine").try_exists()?);

        let resolver = PackStorePayloadResolver::new(&packs);
        let recovered = MvccProjectionStore::open_or_rebuild(&root, &ledger, &resolver)?;
        let report = recovered.recovery_report();
        let mode = if corrupt {
            ProjectionRecoveryMode::RebuiltFromGenesis
        } else {
            ProjectionRecoveryMode::CaughtUpFromSnapshot
        };
        assert_eq!(report.mode, mode);
        assert_eq!(report.replayed_ledger_batches, 1);
        assert_eq!(report.head_anchor.history_root, committed.history_root);
        assert!(!stage.try_exists()?);
        let retained = root.join("quarantine/.mvcc.snap.tmp.interrupted-0001");
        assert!(report.quarantined_files.contains(&retained));
        assert_eq!(fs::read(retained)?, b"partial");
        if corrupt {
            assert_eq!(
                fs::read(root.join("quarantine/mvcc.snap.corrupt-0001"))?,
                before
            );
        }
        let expected = recovered.snapshot_latest().state_digest();
        drop(recovered);
        let current = MvccProjectionStore::open_or_rebuild(&root, &ledger, &resolver)?;
        assert_eq!(current.snapshot_latest().state_digest(), expected);
        assert!(current.recovery_report().quarantined_files.is_empty());
        drop(current);

        // Retry the original forced rebuild with the real packs. A matching
        // digest alone would miss a stuck lease or an unusable replacement WAL.
        let forced = Arc::new(MvccProjectionStore::rebuild_from_canonical(
            &root,
            &ledger,
            &resolver,
            ProjectionStoreConfig::default(),
        )?);
        assert_eq!(forced.snapshot_latest().state_digest(), expected);
        assert_eq!(forced.head_anchor().history_root, committed.history_root);
        assert_eq!(
            forced.recovery_report().rebuild_reason,
            Some(fss_projection_store::ProjectionRebuildReason::Requested)
        );
        let sink = LedgerPackProjectionSink::new(ledger, packs, Arc::clone(&forced));
        let combiner = CommitCombiner::new(sink, CommitCombinerConfig::default())?;
        let next = combiner.submit(proposal(2)?)?;
        assert_eq!(next.commit_sequence, 2);
        let advanced = forced.snapshot_latest().state_digest();
        let (ledger, packs, owned) = combiner.into_sink()?.into_parts();
        drop(owned);
        drop(forced);
        let cold = MvccProjectionStore::open_or_rebuild(
            &root,
            &ledger,
            &PackStorePayloadResolver::new(&packs),
        )?;
        assert_eq!(cold.head_anchor().history_root, next.history_root);
        assert_eq!(cold.snapshot_latest().state_digest(), advanced);
        assert_eq!(
            fs::read(root.join("quarantine/.mvcc.snap.tmp.interrupted-0001"))?,
            b"partial"
        );
    }
    Ok(())
}

#[test]
fn live_snapshot_publication_and_blocked_quarantine_preserve_the_stage() -> TestResult {
    let dir = TempDir::new("busy-stage")?;
    let root = dir.0.join("projection");
    let (sink, projection) = stores(&dir, 0, 0)?;
    let (ledger, packs, owned) = sink.into_parts();
    drop(owned);
    let lease = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(root.join("mvcc.snap.lock"))?;
    assert!(matches!(
        lease.try_lock(),
        Err(fs::TryLockError::WouldBlock)
    ));
    let stage = root.join(".mvcc.snap.tmp");
    fs::write(&stage, b"publishing")?;
    let snapshot = fs::read(root.join("mvcc.snap"))?;
    let resolver = PackStorePayloadResolver::new(&packs);
    let open = || MvccProjectionStore::open_or_rebuild(&root, &ledger, &resolver);
    assert!(
        matches!(open(), Err(ProjectionError::Io {source,..}) if source.kind()==std::io::ErrorKind::WouldBlock)
    );
    assert!(projection.compact_snapshot().is_err());
    assert_eq!(fs::read(&stage)?, b"publishing");
    drop(projection);
    lease.try_lock()?;
    assert!(
        matches!(open(), Err(ProjectionError::Io {source,..}) if source.kind()==std::io::ErrorKind::WouldBlock)
    );
    drop(lease);
    assert_eq!(fs::read(&stage)?, b"publishing");
    let quarantine = root.join("quarantine");
    fs::write(&quarantine, b"occupied")?;
    assert!(matches!(open(), Err(ProjectionError::Io { .. })));
    assert_eq!(fs::read(&stage)?, b"publishing");
    assert_eq!(fs::read(&quarantine)?, b"occupied");
    assert_eq!(fs::read(root.join("mvcc.snap"))?, snapshot);
    fs::rename(&quarantine, dir.0.join("occupied-aside"))?;
    let repaired = open()?;
    assert_eq!(repaired.recovery_report().quarantined_files.len(), 1);
    assert_eq!(
        fs::read(&repaired.recovery_report().quarantined_files[0])?,
        b"publishing"
    );
    assert!(!stage.try_exists()?);
    Ok(())
}

#[test]
fn durable_checkpoint_failure_still_publishes_projection_and_next_commit() -> TestResult {
    let dir = TempDir::new("ledger")?;
    let (sink, projection) = stores(&dir, 1, 0)?;
    // Checkpoint staging cannot open this directory, after the epoch append succeeds.
    let blocked = dir
        .0
        .join("ledger/checkpoints/.seq-00000000000000000001.fssc.tmp");
    fs::create_dir(&blocked)?;
    let combiner = CommitCombiner::new(sink, CommitCombinerConfig::default())?;
    let first = combiner.submit(proposal(1)?)?;
    assert_eq!(first.commit_sequence, 1);
    assert_eq!(projection.head_anchor().commit_sequence, 1);
    assert_eq!(projection.head_anchor().history_root, first.history_root);
    assert!(
        first
            .checkpoint_failure
            .as_ref()
            .is_some_and(|detail| !detail.is_empty())
    );
    assert!(first.projection_snapshot_failure.is_none());
    assert_eq!(
        projection
            .query_coverage(&projection.snapshot_latest(), None, None)
            .len(),
        1
    );

    fs::remove_dir(&blocked)?;
    let second = combiner.submit(proposal(2)?)?;
    assert_eq!(second.commit_sequence, 2);
    assert_eq!(projection.head_anchor().commit_sequence, 2);
    assert!(second.checkpoint_failure.is_none());
    assert!(second.projection_snapshot_failure.is_none());
    let sink = combiner.into_sink()?;
    assert_eq!(sink.ledger().verify_full_chain()?.batches_verified, 2);
    let (ledger, packs, owned_projection) = sink.into_parts();
    drop(owned_projection);
    drop(projection);
    let reopened = MvccProjectionStore::open_or_rebuild(
        dir.0.join("projection"),
        &ledger,
        &PackStorePayloadResolver::new(&packs),
    )?;
    assert_eq!(reopened.head_anchor().history_root, second.history_root);
    assert_eq!(
        reopened
            .query_coverage(&reopened.snapshot_latest(), None, None)
            .len(),
        2
    );
    Ok(())
}

#[test]
fn projection_snapshot_failure_does_not_turn_a_published_commit_into_failure() -> TestResult {
    let dir = TempDir::new("projection")?;
    let (sink, projection) = stores(&dir, 0, 1)?;
    let snapshot = dir.0.join("projection/mvcc.snap");
    fs::rename(&snapshot, dir.0.join("projection/genesis.saved"))?;
    fs::create_dir(&snapshot)?;
    let combiner = CommitCombiner::new(sink, CommitCombinerConfig::default())?;
    let first = combiner.submit(proposal(1)?)?;
    assert_eq!(first.commit_sequence, 1);
    assert_eq!(projection.head_anchor().commit_sequence, 1);

    assert!(first.checkpoint_failure.is_none());
    assert!(
        first
            .projection_snapshot_failure
            .as_ref()
            .is_some_and(|detail| !detail.is_empty())
    );
    fs::remove_dir(&snapshot)?;
    let saved = dir
        .0
        .join("projection/quarantine/.mvcc.snap.tmp.interrupted-0001");
    let attempted = fs::read(&saved)?;
    assert!(!attempted.is_empty());
    assert!(!dir.0.join("projection/.mvcc.snap.tmp").try_exists()?);
    projection.compact_snapshot()?;
    assert_eq!(fs::read(&snapshot)?, attempted);
    let second = combiner.submit(proposal(2)?)?;
    assert_eq!(fs::read(saved)?, attempted);
    assert_eq!(second.commit_sequence, 2);
    assert!(second.checkpoint_failure.is_none());
    assert!(second.projection_snapshot_failure.is_none());
    let sink = combiner.into_sink()?;
    assert_eq!(sink.ledger().verify_full_chain()?.batches_verified, 2);
    Ok(())
}

#[test]
#[cfg(unix)]
fn snapshot_recovery_refuses_aliases_and_preserves_occupied_slots() -> TestResult {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new("stage-alias")?;
    let root = dir.0.join("projection");
    let (sink, projection) = stores(&dir, 0, 0)?;
    let (ledger, packs, owned) = sink.into_parts();
    drop(owned);
    let resolver = PackStorePayloadResolver::new(&packs);
    let open = || MvccProjectionStore::open_or_rebuild(&root, &ledger, &resolver);
    let other = dir.0.join("other");
    fs::create_dir(&other)?;
    fs::write(other.join("prior"), b"prior")?;
    let stage = root.join(".mvcc.snap.tmp");
    symlink(other.join("prior"), &stage)?;
    assert!(projection.compact_snapshot().is_err());
    drop(projection);
    assert!(open().is_err());
    assert_eq!(fs::read(other.join("prior"))?, b"prior");
    assert!(fs::symlink_metadata(&stage)?.is_symlink());
    fs::rename(&stage, dir.0.join("stage-aside"))?;
    fs::write(&stage, b"partial")?;
    let quarantine = root.join("quarantine");
    symlink(&other, &quarantine)?;
    assert!(open().is_err());
    assert_eq!(fs::read_dir(&other)?.count(), 1);
    assert_eq!(fs::read(&stage)?, b"partial");
    fs::rename(&quarantine, dir.0.join("quarantine-link-aside"))?;
    fs::create_dir(&quarantine)?;
    let occupied = quarantine.join(".mvcc.snap.tmp.interrupted-0001");
    symlink(other.join("absent"), &occupied)?;
    let recovered = open()?;
    assert_eq!(
        recovered.recovery_report().quarantined_files,
        [quarantine.join(".mvcc.snap.tmp.interrupted-0002")]
    );
    assert!(fs::symlink_metadata(occupied)?.is_symlink());
    assert_eq!(
        fs::read(&recovered.recovery_report().quarantined_files[0])?,
        b"partial"
    );
    Ok(())
}

#[test]
fn missing_or_malformed_projection_payload_cannot_poison_canonical_history() -> TestResult {
    for malformed in [false, true] {
        let dir = TempDir::new(if malformed { "malformed" } else { "missing" })?;
        let (sink, projection) = stores(&dir, 0, 0)?;
        let combiner = CommitCombiner::new(sink, CommitCombinerConfig::default())?;
        let mut bad = proposal(1)?;
        if malformed {
            let raw = b"not a coverage witness".to_vec();
            let digest = ContentDigest::sha256(&raw);
            bad.objects = vec![OwnedPackObject::with_digest(
                PACK_KIND_METADATA,
                0,
                raw,
                digest,
            )];
            bad.deltas[0].payload_digest = digest;
        } else {
            bad.objects.clear();
        }
        assert!(combiner.submit(bad).is_err());
        assert_eq!(projection.head_anchor().commit_sequence, 0);
        // The exact same object generation remains admissible; no malformed canonical row exists.
        let receipt = combiner.submit(proposal(1)?)?;
        assert_eq!(receipt.commit_sequence, 1);
        let sink = combiner.into_sink()?;
        assert_eq!(sink.ledger().verify_full_chain()?.batches_verified, 1);
    }
    Ok(())
}

#[test]
fn simultaneous_maintenance_failures_preserve_both_owners_and_committed_receipt() -> TestResult {
    let dir = TempDir::new("both")?;
    let (sink, projection) = stores(&dir, 1, 1)?;
    fs::create_dir(
        dir.0
            .join("ledger/checkpoints/.seq-00000000000000000001.fssc.tmp"),
    )?;
    fs::create_dir(dir.0.join("projection/.mvcc.snap.tmp"))?;
    let combiner = CommitCombiner::new(sink, CommitCombinerConfig::default())?;
    let receipt = combiner.submit(proposal(1)?)?;
    assert_eq!(receipt.commit_sequence, 1);
    assert_eq!(projection.head_anchor().history_root, receipt.history_root);
    assert!(receipt.checkpoint_failure.is_some());
    assert!(receipt.projection_snapshot_failure.is_some());
    let sink = combiner.into_sink()?;
    assert_eq!(sink.ledger().verify_full_chain()?.batches_verified, 1);
    Ok(())
}

#[test]
fn public_projection_apply_reports_already_visible_anchor_on_maintenance_failure() -> TestResult {
    let dir = TempDir::new("public-apply")?;
    let (sink, projection) = stores(&dir, 0, 1)?;
    let (mut ledger, _packs, _owned_projection) = sink.into_parts();
    let prop = proposal(1)?;
    let resolver = InMemoryPayloadResolver::new();
    for object in &prop.objects {
        resolver.insert(object.payload.clone())?;
    }
    let batch = ledger.prepare_batch(BatchId::parse("public-apply")?, prop.deltas, Vec::new())?;
    ledger.append_batch(batch.clone())?;
    fs::create_dir(dir.0.join("projection/.mvcc.snap.tmp"))?;
    let result = projection.apply_delta_batch(&batch, &resolver);
    let Err(ProjectionError::AppliedMaintenanceFailed { anchor, source }) = result else {
        return Err("expected an already-applied maintenance failure".into());
    };
    assert_eq!(anchor, projection.head_anchor());
    assert_eq!(anchor.commit_sequence, 1);
    assert!(matches!(*source, ProjectionError::Io { .. }));
    assert_eq!(
        projection
            .query_coverage(&projection.snapshot_latest(), None, None)
            .len(),
        1
    );
    fs::remove_dir(dir.0.join("projection/.mvcc.snap.tmp"))?;
    projection.compact_snapshot()?;
    assert!(matches!(
        projection.apply_delta_batch(&batch, &resolver),
        Err(ProjectionError::AnchorMismatch { .. })
    ));
    Ok(())
}

#[test]
fn lagging_projection_fences_new_canonical_commits_before_pack_io() -> TestResult {
    let dir = TempDir::new("lagging")?;
    let (sink, projection) = stores(&dir, 0, 0)?;
    let (mut ledger, packs, _owned_projection) = sink.into_parts();
    let batch =
        ledger.prepare_batch(BatchId::parse("already-committed")?, Vec::new(), Vec::new())?;
    ledger.append_batch(batch)?;
    let before = packs.telemetry_snapshot()?.pack_fsync_count;
    let mut sink = LedgerPackProjectionSink::new(ledger, Arc::clone(&packs), projection);
    let prop = proposal(1)?;
    let result = sink.commit_coalesced_wave(
        BatchId::parse("must-not-commit")?,
        &prop.objects,
        prop.deltas,
        Vec::new(),
    );
    assert!(matches!(
        result,
        Err(CombinerError::Projection(ProjectionError::AnchorMismatch {
            expected_sequence: 1,
            actual_sequence: 0,
            ..
        }))
    ));
    assert_eq!(packs.telemetry_snapshot()?.pack_fsync_count, before);
    assert_eq!(sink.ledger().head_anchor().commit_sequence, 1);
    assert_eq!(sink.ledger().verify_full_chain()?.batches_verified, 1);
    Ok(())
}

#[test]
fn scrub_receipt_stays_visible_when_snapshot_maintenance_fails() -> TestResult {
    let dir = TempDir::new("scrub")?;
    let (_sink, projection) = stores(&dir, 0, 1)?;
    let receipt = DoctorScrubReceipt {
        scrubbed_at_ns: TimestampNs(100),
        anchor: projection.head_anchor(),
        first_seq: 0,
        last_seq: 0,
        verified_objects: 0,
        verified_packs: 0,
        verified_fraction_ppm: 0,
        verdict: ScrubVerdict::Degraded,
    };
    fs::create_dir(dir.0.join("projection/.mvcc.snap.tmp"))?;
    let result = projection.record_scrub_receipt(receipt.clone());
    assert!(matches!(
        result,
        Err(ProjectionError::AppliedMaintenanceFailed { anchor, .. })
            if anchor == receipt.anchor
    ));
    assert_eq!(projection.latest_scrub_receipt(), Some(receipt));
    fs::remove_dir(dir.0.join("projection/.mvcc.snap.tmp"))?;
    projection.compact_snapshot()?;
    Ok(())
}

#[test]
fn combiner_preserves_typed_postcommit_projection_failure_and_exact_receipt() -> TestResult {
    struct FailingPublicationSink {
        receipt: Arc<CommitReceipt>,
    }

    impl CommitSink for FailingPublicationSink {
        fn current_object_generation(&self, _object_id: &ObjectId) -> Option<u64> {
            None
        }

        fn commit_coalesced_wave(
            &mut self,
            _batch_id: BatchId,
            _objects: &[OwnedPackObject],
            _deltas: Vec<EvidenceDelta>,
            _child_roots: Vec<ContentDigest>,
        ) -> Result<SinkCommitOutcome, CombinerError> {
            Err(CombinerError::CommittedProjectionFailed {
                receipt: Arc::clone(&self.receipt),
                checkpoint_failure: Some(Arc::<str>::from("checkpoint failed after commitment")),
                source: Arc::new(ProjectionError::LockPoisoned),
            })
        }
    }

    let dir = TempDir::new("receipt")?;
    let (sink, _projection) = stores(&dir, 0, 0)?;
    let (mut ledger, _packs, _owned_projection) = sink.into_parts();
    let batch =
        ledger.prepare_batch(BatchId::parse("publication-fault")?, Vec::new(), Vec::new())?;
    let canonical_receipt = Arc::new(ledger.append_batch(batch)?);
    let combiner = CommitCombiner::new(
        FailingPublicationSink {
            receipt: Arc::clone(&canonical_receipt),
        },
        CommitCombinerConfig::default(),
    )?;
    let result = combiner.submit(proposal(1)?);
    let Err(CombinerError::CommittedProjectionFailed {
        receipt,
        checkpoint_failure,
        source,
    }) = result
    else {
        return Err("combiner erased an already-committed receipt".into());
    };
    assert!(Arc::ptr_eq(&receipt, &canonical_receipt));
    assert_eq!(receipt.sequence, 1);
    assert_eq!(receipt.anchor, *ledger.head_anchor());
    assert_eq!(
        checkpoint_failure.as_deref(),
        Some("checkpoint failed after commitment")
    );
    assert!(matches!(source.as_ref(), ProjectionError::LockPoisoned));
    Ok(())
}

#[test]
fn exact_batch_reports_both_maintenance_failures_and_retains_head_recovery() -> TestResult {
    let dir = TempDir::new("exact-maintenance")?;
    let (sink, projection) = stores(&dir, 1, 1)?;
    let batch = prepare_exact(&sink, 1)?;
    let checkpoint_blocker = dir
        .0
        .join("ledger/checkpoints/.seq-00000000000000000001.fssc.tmp");
    let snapshot_blocker = dir.0.join("projection/.mvcc.snap.tmp");
    fs::create_dir(&checkpoint_blocker)?;
    fs::create_dir(&snapshot_blocker)?;
    let combiner = CommitCombiner::new(sink, CommitCombinerConfig::default())?;
    let receipt = combiner.submit_exact_batch(batch.clone())?;
    assert_eq!(receipt.commit_sequence, 1);
    assert_eq!(receipt.batch_id, batch.batch_id);
    assert_eq!(receipt.batch_digest, batch.batch_digest);
    assert!(receipt.checkpoint_failure.is_some());
    assert!(receipt.projection_snapshot_failure.is_some());
    assert_eq!(projection.head_anchor().history_root, receipt.history_root);
    let recovered = combiner
        .receipt_for_exact_head(&batch)?
        .ok_or("published exact head lost its receipt")?;
    assert_eq!(recovered.batch_digest, receipt.batch_digest);
    assert_eq!(recovered.anchor, batch.new_anchor);
    fs::remove_dir(&checkpoint_blocker)?;
    fs::remove_dir(&snapshot_blocker)?;
    projection.compact_snapshot()?;

    let sink = combiner.into_sink()?;
    let next = prepare_exact(&sink, 2)?;
    let combiner = CommitCombiner::new(sink, CommitCombinerConfig::default())?;
    let receipt = combiner.submit_exact_batch(next.clone())?;
    assert_eq!(receipt.commit_sequence, 2);
    assert_eq!(receipt.batch_digest, next.batch_digest);
    assert!(receipt.checkpoint_failure.is_none());
    assert!(receipt.projection_snapshot_failure.is_none());
    let sink = combiner.into_sink()?;
    assert_eq!(sink.ledger().verify_full_chain()?.batches_verified, 2);
    Ok(())
}
