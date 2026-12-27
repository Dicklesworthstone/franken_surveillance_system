#![forbid(unsafe_code)]
//! Integration & differential contract tests verifying Track A3 (`fss-x4a.31.1.3`):
//! - Decoupling `orient` / `query` / `follow` from full-spool `fss doctor` scans;
//! - Epistemic separation between `projection_caught_up` and `DoctorScrubReceipt` (`NeverScrubbed`
//!   never falsely claims `"healthy"`);
//! - Bit-exact `SituationCapsule` and `decisionFingerprint` parity between full-replay
//!   `ReferenceDeployment` and MVCC `ProjectionBridge::orient_decoupled` once scrubbed;
//! - Writer handoff and forced replay with bit-exact equivalence;
//! - Structured JSONL trace output.

use std::error::Error;
use std::fs;
use std::path::PathBuf;

use fss_core::region::{ContextAuthority, RootAuthoritySpec};
use fss_core::{
    AgentView, BudgetVector, CaptureInterval, ContentDigest, DecisionPath, EventHypothesis,
    EventId, EventKind, EventState, OperationId, PrincipalId, ProbabilityInterval, TimestampNs,
};
use fss_projection_store::{
    EventQueryFilter, FootageQueryFilter, ProjectionRecoveryMode, ProjectionStore, ScrubVerdict,
};
use fss_reference::agent_orient::projection_bridge::{
    PROJECTION_SUBDIR, ProjectionBridge, ScrubStatus,
};
use fss_reference::agent_orient::{
    OrientLimits, OrientRequest, orient_deployment, read_deployment,
};
use fss_reference::doctor::DoctorVerdict;
use fss_reference::{
    ReferenceDeployment, ReferencePolicyAction, ReferencePolicyDecision, ReplayCx,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const SITE: &str = "site:mvcc-orient-contract";

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(tag: &str) -> TestResult<Self> {
        for attempt in 0..100_u32 {
            let path = std::env::temp_dir().join(format!(
                "fss-mvcc-orient-{tag}-{}-{attempt}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err.into()),
            }
        }
        Err("could not allocate temp directory".into())
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_cx(root: &std::path::Path) -> TestResult<ReplayCx> {
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:mvcc-orient".to_owned(),
        operation_id: OperationId::parse("operation:mvcc-orient")?,
        principal: "principal:mvcc-orient".to_owned(),
        capabilities: vec!["ADP-REPLAY-001".to_owned()],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::builder()
            .bytes(64 * 1024 * 1024)
            .storage_operations(8_192)
            .build()?,
        privacy_scope: "privacy:test".to_owned(),
        retention_scope: "retention:test".to_owned(),
        anchor_universe: ContentDigest::sha256(SITE.as_bytes()),
        generation: 1,
    })?;
    authority.validate()?;
    Ok(ReplayCx::from_context_authority(
        &authority,
        root.to_path_buf(),
    )?)
}

fn make_event(idx: u64) -> TestResult<EventHypothesis> {
    let event = EventHypothesis {
        schema: EventHypothesis::SCHEMA.to_owned(),
        event_id: EventId::parse(format!("event:mvcc-orient:{idx:04}"))?,
        revision: 1,
        supersedes: None,
        state: EventState::Hypothesized,
        kind: EventKind::UnknownPresence,
        interval: CaptureInterval::new(
            TimestampNs(1_000_000 * i128::from(idx + 1)),
            TimestampNs(1_000_000 * i128::from(idx + 2)),
        )?,
        uncertainty_reason: Some("synthetic motion hypothesis".to_owned()),
        zone_ids: vec![format!("zone:{}", idx % 3)],
        track_ids: Vec::new(),
        probability: ProbabilityInterval::new(0.2, 0.8)?,
        evidence: Vec::new(),
        model_receipts: Vec::new(),
        decision_path: DecisionPath {
            policy_generation: ContentDigest::sha256(b"mvcc-orient-policy"),
            fingerprint: ContentDigest::sha256(format!("mvcc-orient-fp-{idx}").as_bytes()),
            abstained: true,
            abstention_reason: Some("reference event".to_owned()),
        },
    };
    event.verify()?;
    Ok(event)
}

#[test]
fn failed_canonical_rebuild_leaves_the_previous_projection_tree_intact() -> TestResult {
    let temp = TempRoot::new("missing-layout")?;
    let root = temp.0.join("deployment");
    let projection = root.join(PROJECTION_SUBDIR);
    fs::create_dir_all(projection.join("quarantine"))?;
    let paths = [
        "mvcc.snap",
        "mvcc.wal",
        ".mvcc.snap.tmp",
        "quarantine/.mvcc.snap.tmp.interrupted-0001",
        "operator-note",
    ];
    for path in paths {
        fs::write(projection.join(path), path.as_bytes())?;
    }
    assert!(ProjectionBridge::rebuild_from_canonical(&root, &OrientLimits::default()).is_err());
    for path in paths {
        assert_eq!(
            fs::read(projection.join(path)).ok().as_deref(),
            Some(path.as_bytes()),
            "{path}"
        );
    }
    Ok(())
}

fn publish_events(root: &std::path::Path, count: u64) -> TestResult {
    let cx = make_cx(root)?;
    let mut deployment = ReferenceDeployment::open(root, SITE, &cx)?;
    for idx in 0..count {
        deployment.publish_event(
            &ReferencePolicyDecision {
                event: make_event(idx)?,
                action: ReferencePolicyAction::Hold,
            },
            &cx,
        )?;
    }
    drop(deployment);
    cx.drain_and_finalize();
    Ok(())
}

#[test]
fn v1_layout_keeps_its_events_when_an_unowned_epochs_directory_exists() -> TestResult {
    let temp = TempRoot::new("mixed-layout")?;
    let root = temp.0.join("deployment");
    publish_events(&root, 2)?;
    let epochs = root.join("ledger/epochs");
    fs::create_dir(&epochs)?;
    let limits = OrientLimits::default();
    for open in [
        ProjectionBridge::open_or_catch_up,
        ProjectionBridge::rebuild_from_canonical,
    ] {
        let bridge = open(&root, &limits)?;
        assert_eq!(bridge.orient_summary().0.total_events, 2);
        assert!(fs::read_dir(&epochs)?.next().is_none());
    }
    Ok(())
}

#[test]
fn an_incomplete_deployment_cannot_supersede_a_projection() -> TestResult {
    for marker in [
        fss_reference::migration::MIGRATE_INCOMPLETE_FILENAME,
        fss_reference::deployment_backup::RESTORE_INCOMPLETE_FILENAME,
    ] {
        let temp = TempRoot::new("incomplete-publication")?;
        let root = temp.0.join("deployment");
        publish_events(&root, 1)?;
        let limits = OrientLimits::default();
        drop(ProjectionBridge::open_or_catch_up(&root, &limits)?);
        let dir = root.join(PROJECTION_SUBDIR);
        fs::write(dir.join(".mvcc.snap.tmp"), b"interrupted")?;
        fs::write(root.join(marker), b"pending")?;
        for open in [
            ProjectionBridge::open_or_catch_up,
            ProjectionBridge::rebuild_from_canonical,
        ] {
            assert!(open(&root, &limits).is_err(), "ignored {marker}");
            assert_eq!(fs::read(dir.join(".mvcc.snap.tmp"))?, b"interrupted");
            assert!(!dir.join("quarantine").try_exists()?);
        }
    }
    Ok(())
}

#[test]
#[cfg(unix)]
fn projection_recovery_does_not_traverse_an_aliased_deployment_directory() -> TestResult {
    use fss_reference::agent_orient::DeploymentReadError;
    use fss_reference::migration::{MigrationRequest, migrate_v1_to_v2};
    use std::os::unix::fs::symlink;

    let temp = TempRoot::new("projection-ownership")?;
    let source = temp.0.join("source");
    let native = temp.0.join("native");
    publish_events(&source, 2)?;
    migrate_v1_to_v2(&MigrationRequest::new(&source, &native), &|| false)?;
    let limits = OrientLimits::default();
    for site in [&source, &native] {
        drop(ProjectionBridge::open_or_catch_up(site, &limits)?);
        let path = site.join(PROJECTION_SUBDIR);
        let original = fs::read(path.join("mvcc.snap"))?;
        fs::write(path.join(".mvcc.snap.tmp"), b"preserve")?;
        for name in ["projections", "objects", "ledger"] {
            let owned = site.join(name);
            let elsewhere = site.join(format!("{name}-offline"));
            fs::rename(&owned, &elsewhere)?;
            symlink(&elsewhere, &owned)?;
            for open in [
                ProjectionBridge::open_or_catch_up,
                ProjectionBridge::rebuild_from_canonical,
            ] {
                assert!(
                    matches!(
                        open(site, &limits),
                        Err(DeploymentReadError::Unreadable { .. })
                    ),
                    "accepted aliased {name}"
                );
                assert_eq!(fs::read(path.join(".mvcc.snap.tmp"))?, b"preserve");
                assert_eq!(fs::read(path.join("mvcc.snap"))?, original);
                assert!(!path.join("quarantine").try_exists()?);
            }
            fs::rename(&owned, site.join(format!("{name}-link")))?;
            fs::rename(&elsewhere, &owned)?;
        }
        let retry = ProjectionBridge::rebuild_from_canonical(site, &limits)?;
        assert_eq!(retry.orient_summary().0.total_events, 2);
    }
    Ok(())
}

#[test]
fn v2_recovery_respects_descriptor_budget_and_the_native_pack_owner() -> TestResult {
    use fss_pack::{PackConfig, PackStore};
    use fss_reference::agent_orient::DeploymentReadError;
    use fss_reference::migration::{MigrationRequest, migrate_v1_to_v2};

    let temp = TempRoot::new("native-packs-busy")?;
    let source = temp.0.join("source");
    let root = temp.0.join("native");
    publish_events(&source, 3)?;
    migrate_v1_to_v2(&MigrationRequest::new(&source, &root), &|| false)?;
    let dir = root.join(PROJECTION_SUBDIR);
    let before = fs::read(dir.join("mvcc.snap"))?;
    let wal = fs::read(dir.join("mvcc.wal"))?;
    let stage = dir.join(".mvcc.snap.tmp");
    fs::write(&stage, b"prior work")?;
    let size = usize::try_from(fs::metadata(root.join("LAYOUT"))?.len())?;
    let exact = OrientLimits {
        max_layout_bytes: size,
        ..OrientLimits::default()
    };
    let short = OrientLimits {
        max_layout_bytes: size - 1,
        ..exact
    };
    for open in [
        ProjectionBridge::open_or_catch_up,
        ProjectionBridge::rebuild_from_canonical,
    ] {
        assert!(
            matches!(open(&root, &short), Err(DeploymentReadError::Unreadable { reason }) if reason == "LAYOUT exceeds maximum allowed bytes")
        );
        let owner = PackStore::open(&root, PackConfig::default())?;
        assert!(
            matches!(open(&root, &exact), Err(DeploymentReadError::Unreadable { reason }) if reason.contains("native projection pack store"))
        );
        drop(owner);
        let writer = fss_ledger::MerkleEpochLedger::open_existing(
            root.join("ledger"),
            SITE,
            fss_ledger::EpochLedgerConfig::default(),
            fss_ledger::IncompleteTailPolicy::Reject,
        )?;
        assert!(
            matches!(open(&root, &exact), Err(DeploymentReadError::Unreadable { reason }) if reason.contains("active writer"))
        );
        drop(writer);
        assert_eq!(fs::read(dir.join("mvcc.snap"))?, before);
        assert_eq!(fs::read(dir.join("mvcc.wal"))?, wal);
        assert_eq!(fs::read(&stage)?, b"prior work");
        assert!(!dir.join("quarantine").try_exists()?);
    }
    let recovered = ProjectionBridge::open_or_catch_up(&root, &exact)?;
    assert_eq!(recovered.orient_summary().0.total_events, 3);
    assert_eq!(
        fs::read(dir.join("quarantine/.mvcc.snap.tmp.interrupted-0001"))?,
        b"prior work"
    );
    drop(recovered);
    assert_eq!(
        ProjectionBridge::rebuild_from_canonical(&root, &exact)?
            .orient_summary()
            .0
            .total_events,
        3
    );
    Ok(())
}

#[test]
fn v2_recovery_cannot_initialize_missing_authority_or_switch_to_a_flat_journal() -> TestResult {
    use fss_reference::migration::{MigrationRequest, migrate_v1_to_v2};

    let temp = TempRoot::new("missing-native-ledger")?;
    let source = temp.0.join("source");
    publish_events(&source, 2)?;
    for empty in [true, false] {
        let root = temp.0.join(if empty { "empty" } else { "absent" });
        migrate_v1_to_v2(&MigrationRequest::new(&source, &root), &|| false)?;
        let ledger = root.join("ledger");
        let epochs = ledger.join("epochs");
        let projection = root.join(PROJECTION_SUBDIR);
        let before = fs::read(projection.join("mvcc.snap"))?;
        fs::rename(&ledger, root.join("offline"))?;
        fs::create_dir(&ledger)?;
        fs::copy(
            source.join("ledger/journal.fssj"),
            ledger.join("journal.fssj"),
        )?;
        if empty {
            fs::create_dir(&epochs)?;
        }
        let limits = OrientLimits::default();
        for open in [
            ProjectionBridge::open_or_catch_up,
            ProjectionBridge::rebuild_from_canonical,
        ] {
            assert!(open(&root, &limits).is_err(), "empty epochs = {empty}");
            assert_eq!(epochs.try_exists()?, empty);
            if empty {
                assert!(fs::read_dir(&epochs)?.next().is_none());
            }
            assert_eq!(fs::read(projection.join("mvcc.snap"))?, before);
            assert!(!projection.join("quarantine").try_exists()?);
        }
    }
    Ok(())
}

#[test]
fn cancellation_after_writer_admission_preserves_staging_and_allows_retry() -> TestResult {
    let temp = TempRoot::new("stop-on-lease")?;
    let root = temp.0.join("deployment");
    publish_events(&root, 2)?;
    let dir = root.join(PROJECTION_SUBDIR);
    fs::create_dir_all(&dir)?;
    let stage = dir.join(".mvcc.snap.tmp");
    fs::write(&stage, b"interrupted")?;
    let lease = dir.join("mvcc.snap.lock");
    assert!(!lease.try_exists()?);
    let limits = OrientLimits::default();
    let stopped =
        ProjectionBridge::open_or_catch_up_cancellable(&root, &limits, &|| lease.exists());
    let err = stopped
        .err()
        .ok_or("projection committed after cancellation")?;
    assert!(
        err.to_string()
            .contains("retained read authority cancelled")
    );
    assert_eq!(fs::read(&stage)?, b"interrupted");
    for name in ["mvcc.snap", "mvcc.wal", "quarantine"] {
        assert!(!dir.join(name).try_exists()?);
    }
    let retry = ProjectionBridge::open_or_catch_up(&root, &limits)?;
    assert_eq!(retry.orient_summary().0.total_events, 2);
    assert_eq!(
        fs::read(dir.join("quarantine/.mvcc.snap.tmp.interrupted-0001"))?,
        b"interrupted"
    );
    Ok(())
}

#[test]
fn missing_event_bytes_preserve_the_scrubbed_snapshot_until_a_verified_retry() -> TestResult {
    use fss_pack::{PackConfig, PackStore};
    use fss_reference::migration::{MigrationRequest, migrate_v1_to_v2};
    use std::collections::BTreeMap;
    fn inventory(dir: &std::path::Path) -> TestResult<BTreeMap<PathBuf, Vec<u8>>> {
        let mut rows = BTreeMap::new();
        let mut pending = vec![dir.to_owned()];
        while let Some(parent) = pending.pop() {
            for child in fs::read_dir(parent)? {
                let item = child?;
                if item.file_type()?.is_dir() {
                    pending.push(item.path());
                } else {
                    assert!(item.file_type()?.is_file());
                    rows.insert(item.path(), fs::read(item.path())?);
                }
            }
        }
        Ok(rows)
    }

    for native in [false, true] {
        let temp = TempRoot::new("rebuild-payload")?;
        let v1 = temp.0.join("recorded");
        let cx = make_cx(&v1)?;
        let mut writer = ReferenceDeployment::open(&v1, SITE, &cx)?;
        let publish = |idx| -> TestResult<ReferencePolicyDecision> {
            Ok(ReferencePolicyDecision {
                event: make_event(idx)?,
                action: ReferencePolicyAction::Hold,
            })
        };
        let first = writer.publish_event(&publish(0)?, &cx)?;
        writer.publish_event(&publish(1)?, &cx)?;
        let digest = first.event_object_digest;
        let loose = writer.publisher().spool().object_path(digest);
        let expected = writer.publisher().spool().read(digest)?;
        assert_eq!(ContentDigest::sha256(&expected), digest);
        drop(writer);
        cx.drain_and_finalize();

        let (root, payload) = if native {
            let root = temp.0.join("native");
            migrate_v1_to_v2(&MigrationRequest::new(&v1, &root), &|| false)?;
            let packs = PackStore::open(&root, PackConfig::default())?;
            let reader = packs.reader();
            let record = reader.lookup(&digest)?.ok_or("event is not packed")?;
            assert_eq!(reader.read_verified(&digest)?, expected);
            let path = packs.packs_dir().join(record.pack_id.file_name());
            (root, path)
        } else {
            (v1, loose)
        };
        let limits = OrientLimits::default();
        let open = || ProjectionBridge::open_or_catch_up(&root, &limits);
        let force = || ProjectionBridge::rebuild_from_canonical(&root, &limits);
        let before = open()?;
        let scrub = before.scrub_and_record_receipt(TimestampNs(100_000_000))?;
        let view = before.store().snapshot_latest();
        let fingerprint = view.state_digest();
        let dir = before.projection_dir().to_owned();
        assert_eq!(before.health_view().scrub_receipt.as_ref(), Some(&scrub));
        assert_eq!(before.orient_summary().0.total_events, 2);
        let stage = dir.join(".mvcc.snap.tmp");
        fs::write(&stage, b"interrupted publication")?;
        let bytes = inventory(&dir)?;
        assert!(force().is_err(), "a second writer acquired the projection");
        assert_eq!(inventory(&dir)?, bytes);
        drop(before);

        let offline = temp.0.join("offline");
        fs::rename(&payload, &offline)?;
        assert!(
            force().is_err(),
            "missing canonical payload accepted, native={native}"
        );
        assert!(
            !payload.try_exists()?,
            "the missing authority was recreated"
        );
        assert_eq!(
            inventory(&dir)?,
            bytes,
            "failed replay changed published or staged bytes"
        );
        assert_eq!(view.state_digest(), fingerprint);
        fs::rename(&offline, &payload)?;

        let after = force()?;
        assert_eq!(after.store().snapshot_latest().state_digest(), fingerprint);
        assert_eq!(view.state_digest(), fingerprint);
        assert_eq!(after.orient_summary().0.total_events, 2);
        let report = after.store().recovery_report();
        assert_eq!(
            report.replayed_ledger_batches,
            report.head_anchor.commit_sequence
        );
        let archive = dir.join("quarantine");
        for (active, retained) in [
            ("mvcc.snap", "mvcc.snap.superseded-0001"),
            ("mvcc.wal", "mvcc.wal.superseded-0001"),
            (".mvcc.snap.tmp", ".mvcc.snap.tmp.interrupted-0001"),
        ] {
            assert_eq!(
                bytes.get(&dir.join(active)),
                Some(&fs::read(archive.join(retained))?)
            );
        }
        assert_eq!(after.health_view().scrub_status, ScrubStatus::NeverScrubbed);
        assert!(after.health_view().scrub_receipt.is_none());
        drop(after);
        let cold = open()?;
        assert_eq!(cold.store().snapshot_latest().state_digest(), fingerprint);
        assert_eq!(cold.health_view().scrub_status, ScrubStatus::NeverScrubbed);
        assert!(cold.health_view().scrub_receipt.is_none());
        let fresh = cold.scrub_and_record_receipt(TimestampNs(200_000_000))?;
        assert_ne!(fresh, scrub);
        drop(cold);
        assert_eq!(open()?.health_view().scrub_receipt, Some(fresh));
        if !native {
            let cx = make_cx(&root)?;
            let mut writer = ReferenceDeployment::open(&root, SITE, &cx)?;
            writer.publish_event(&publish(2)?, &cx)?;
            drop(writer);
            cx.drain_and_finalize();
            let later = open()?;
            assert_eq!(later.orient_summary().0.total_events, 3);
            assert_eq!(
                later.health_view().scrub_status,
                ScrubStatus::VerifiedStale { behind_commits: 1 }
            );
            assert_ne!(later.store().snapshot_latest().state_digest(), fingerprint);
            assert_eq!(view.state_digest(), fingerprint);
        }
    }
    Ok(())
}

#[test]
fn decoupled_mvcc_orient_preserves_epistemic_honesty_matches_full_replay_and_rebuilds_bit_exact()
-> TestResult {
    let temp = TempRoot::new("parity")?;
    let root = temp.0.join("deployment");
    publish_events(&root, 6)?;

    let limits = OrientLimits::default();
    let request = OrientRequest {
        view: AgentView::Brief,
        principal: PrincipalId::parse("principal:mvcc-orient")?,
        budget_tokens: None,
    };

    // 1. Fresh open catches up from canonical ledger; scrub status MUST be NeverScrubbed
    // (never falsely claiming Healthy without a verified scrub receipt!).
    let bridge = ProjectionBridge::open_or_catch_up(&root, &limits)?;
    let unscrubbed_health = bridge.health_view();
    assert!(unscrubbed_health.projection_caught_up);
    assert_eq!(unscrubbed_health.scrub_status, ScrubStatus::NeverScrubbed);
    assert!(unscrubbed_health.scrub_receipt.is_none());
    assert_eq!(
        unscrubbed_health.scrub_status.to_doctor_state(),
        (DoctorVerdict::AttentionRequired, false)
    );

    let (summary, summary_trace) = bridge.orient_summary();
    assert_eq!(summary.total_events, 6);
    assert!(summary.scrub_receipt.is_none());
    let jsonl = summary_trace.to_jsonl();
    assert!(jsonl.contains("\"op\":\"orient_summary\""), "{jsonl}");
    assert!(jsonl.contains("\"mvcc_read_us\":"), "{jsonl}");

    let (unscrubbed_orient, _, _) = bridge.orient_decoupled(&request, &limits)?;
    assert!(
        unscrubbed_orient
            .degradation
            .iter()
            .any(|note| note.contains("full spool doctor was not run")),
        "unscrubbed decoupled orient must state conservative attention verdict explicitly: {:?}",
        unscrubbed_orient.degradation
    );

    // 2. Indexed query_events & follow_since operate O(page)/O(delta) against MVCC store.
    let (ev_page, ev_trace) = bridge.query_events(&EventQueryFilter::default(), 32);
    assert_eq!(ev_page.entries.len(), 6);
    assert!(ev_trace.to_jsonl().contains("\"op\":\"query_events\""));

    let (footage_page, footage_trace) = bridge.query_footage(&FootageQueryFilter::default(), 32);
    assert_eq!(footage_page.entries.len(), 0);
    assert!(
        footage_trace
            .to_jsonl()
            .contains("\"op\":\"query_footage\"")
    );

    let (follow_page, follow_trace) = bridge.follow_since(3, 32)?;
    assert_eq!(follow_page.commits.len(), 3);
    assert!(follow_trace.to_jsonl().contains("\"op\":\"follow_since\""));

    // 3. Explicit out-of-band doctor scrub records an anchor-bound receipt reflecting real doctor state.
    let expected_full_verdict = fss_reference::doctor::inspect_deployment(&root).verdict;
    let receipt = bridge.scrub_and_record_receipt(TimestampNs(99_000_000))?;
    let expected_scrub_verdict = match expected_full_verdict {
        DoctorVerdict::Healthy => ScrubVerdict::Clean,
        DoctorVerdict::AttentionRequired => ScrubVerdict::Degraded,
        DoctorVerdict::Unreadable | DoctorVerdict::NotADeployment => ScrubVerdict::Failed,
    };
    assert_eq!(receipt.verdict, expected_scrub_verdict);
    let expected_scrub_status = match expected_scrub_verdict {
        ScrubVerdict::Clean => ScrubStatus::VerifiedCurrent,
        ScrubVerdict::Degraded => ScrubStatus::ScrubDegraded,
        ScrubVerdict::Failed => ScrubStatus::ScrubFailed,
    };
    let scrubbed_health = bridge.health_view();
    assert_eq!(scrubbed_health.scrub_status, expected_scrub_status);

    // 4. Bit-exact SituationCapsule + decisionFingerprint parity vs full-replay ReferenceDeployment!
    let full_snapshot = read_deployment(&root, &limits)?;
    let full_orient = orient_deployment(&full_snapshot, &request, &limits)?;
    let (decoupled_orient, _, decoupled_trace) = bridge.orient_decoupled(&request, &limits)?;
    assert_eq!(
        decoupled_orient.capsule().decision_fingerprint()?,
        full_orient.capsule().decision_fingerprint()?,
        "decoupled scrubbed orient must match full-replay decisionFingerprint bit-for-bit"
    );
    assert_eq!(
        decoupled_orient.publication.publication_digest, full_orient.publication.publication_digest,
        "decoupled scrubbed orient must match full-replay publication_digest bit-for-bit"
    );
    assert!(
        decoupled_trace
            .to_jsonl()
            .contains("\"op\":\"orient_decoupled\"")
    );

    // 5. Reopening hits LoadedCurrent with 0 replayed ledger batches and retains scrub receipt!
    assert!(matches!(
        ProjectionBridge::open_or_catch_up(&root, &limits),
        Err(fss_reference::agent_orient::DeploymentReadError::Unreadable { .. })
    ));
    drop(bridge);
    let reopened = ProjectionBridge::open_or_catch_up(&root, &limits)?;
    assert_eq!(
        reopened.health_view().recovery_mode,
        ProjectionRecoveryMode::LoadedCurrent
    );
    assert_eq!(reopened.health_view().replayed_batches, 0);
    assert_eq!(reopened.health_view().scrub_status, expected_scrub_status);

    // 6. Keep a reader pinned and prove that only a new writer can start replay.
    let pinned = reopened.store().snapshot_latest();
    let before_digest = pinned.state_digest();
    let dir = root.join(PROJECTION_SUBDIR);
    let snapshot = fs::read(dir.join("mvcc.snap"))?;
    let wal = fs::read(dir.join("mvcc.wal"))?;
    let stage = dir.join(".mvcc.snap.tmp");
    fs::write(&stage, b"interrupted")?;
    fs::write(dir.join("other"), b"unrelated")?;
    assert!(matches!(
        ProjectionBridge::rebuild_from_canonical(&root, &limits),
        Err(fss_reference::agent_orient::DeploymentReadError::Unreadable { .. })
    ));
    assert_eq!(fs::read(&stage)?, b"interrupted");
    assert_eq!(fs::read(dir.join("mvcc.snap"))?, snapshot);
    assert_eq!(fs::read(dir.join("mvcc.wal"))?, wal);
    drop(reopened);
    let rebuilt = ProjectionBridge::rebuild_from_canonical(&root, &limits)?;
    let report = rebuilt.store().recovery_report();
    assert_eq!(
        report.rebuild_reason,
        Some(fss_projection_store::ProjectionRebuildReason::Requested)
    );
    assert_eq!(
        report.replayed_ledger_batches,
        report.head_anchor.commit_sequence
    );
    let quarantine = dir.join("quarantine");
    assert_eq!(report.quarantined_files.len(), 3);
    assert_eq!(
        fs::read(quarantine.join("mvcc.snap.superseded-0001"))?,
        snapshot
    );
    assert_eq!(fs::read(quarantine.join("mvcc.wal.superseded-0001"))?, wal);
    assert_eq!(
        fs::read(quarantine.join(".mvcc.snap.tmp.interrupted-0001"))?,
        b"interrupted"
    );
    assert_eq!(fs::read(dir.join("other"))?, b"unrelated");
    assert_eq!(pinned.state_digest(), before_digest);
    assert_eq!(
        rebuilt.store().snapshot_latest().state_digest(),
        before_digest,
        "canonical replay must reproduce the state digest"
    );
    assert_eq!(
        rebuilt.health_view().scrub_status,
        ScrubStatus::NeverScrubbed,
        "freshly rebuilt derived state must NOT fabricate a scrub receipt"
    );
    drop(rebuilt);
    let cold = ProjectionBridge::open_or_catch_up(&root, &limits)?;
    assert_eq!(cold.health_view().scrub_status, ScrubStatus::NeverScrubbed);
    assert_eq!(cold.store().snapshot_latest().state_digest(), before_digest);
    assert!(cold.store().recovery_report().quarantined_files.is_empty());
    Ok(())
}

#[test]
fn decoupled_orient_does_not_scan_spool_and_detects_stale_scrub_on_new_commits() -> TestResult {
    let temp = TempRoot::new("stale-scrub")?;
    let root = temp.0.join("deployment");
    let cx = make_cx(&root)?;
    let deployment = ReferenceDeployment::open(&root, SITE, &cx)?;
    drop(deployment);

    let limits = OrientLimits::default();
    let request = OrientRequest {
        view: AgentView::Brief,
        principal: PrincipalId::parse("principal:mvcc-orient")?,
        budget_tokens: None,
    };
    let bridge = ProjectionBridge::open_or_catch_up(&root, &limits)?;
    let receipt = bridge.scrub_and_record_receipt(TimestampNs(100_000_000))?;
    assert_eq!(receipt.verdict, ScrubVerdict::Clean);
    assert_eq!(
        bridge.health_view().scrub_status,
        ScrubStatus::VerifiedCurrent
    );

    // Clean deployment matches Healthy full-replay orient bit-for-bit!
    let full_snapshot = read_deployment(&root, &limits)?;
    let full_orient = orient_deployment(&full_snapshot, &request, &limits)?;
    let (decoupled_orient, _, _) = bridge.orient_decoupled(&request, &limits)?;
    assert_eq!(
        decoupled_orient.capsule().decision_fingerprint()?,
        full_orient.capsule().decision_fingerprint()?
    );

    // Append an event -> ledger advances past the Clean scrub receipt anchor!
    let mut deployment = ReferenceDeployment::open(&root, SITE, &cx)?;
    deployment.publish_event(
        &ReferencePolicyDecision {
            event: make_event(11)?,
            action: ReferencePolicyAction::Hold,
        },
        &cx,
    )?;
    drop(deployment);
    cx.drain_and_finalize();

    // Incremental catch-up replays ONLY the 1 new batch and classifies the prior scrub as Stale!
    drop(bridge);
    let caught_up = ProjectionBridge::open_or_catch_up(&root, &limits)?;
    assert_eq!(
        caught_up.health_view().recovery_mode,
        ProjectionRecoveryMode::CaughtUpFromSnapshot
    );
    assert_eq!(caught_up.health_view().replayed_batches, 1);
    assert_eq!(
        caught_up.health_view().scrub_status,
        ScrubStatus::VerifiedStale { behind_commits: 1 }
    );
    assert_eq!(
        caught_up.health_view().scrub_status.to_doctor_state(),
        (DoctorVerdict::AttentionRequired, false)
    );
    Ok(())
}
