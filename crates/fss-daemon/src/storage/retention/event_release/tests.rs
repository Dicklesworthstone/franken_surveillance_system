#![forbid(unsafe_code)]

use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};

use fss_core::{
    BudgetVector, EventEvidence, EventKind, EvidenceClass, EvidenceEdgeRelation, OperationId,
    ProbabilityInterval, RegionId, RegionKind, RootAuthoritySpec, StreamId,
};
use fss_pack::{MediaCodec, PACK_RECORD_HEADER_LEN};
use fss_reference::ingest::model_pool::FramePixelInput;
use fss_reference::{ReferencePolicyAction, policy_decision_path};

use super::super::tests::{TestDirectory, manifest, selected_batch};
use super::*;
use crate::regions::DaemonRegionTree;

type TestResult = Result<(), Box<dyn std::error::Error>>;
const SENSOR: &str = "sensor:retention";

fn ingest(storage: &mut StorageEngine, regions: &DaemonRegionTree, sequence: u64) -> TestResult {
    let pixels = vec![sequence as u8; 32 * 32];
    let mut encoded_payload = b"FSSA".to_vec();
    encoded_payload.extend_from_slice(&sequence.to_be_bytes());
    encoded_payload.extend_from_slice(&1_u64.to_be_bytes());
    encoded_payload.extend_from_slice(&pixels);
    let source_digest = ContentDigest::sha256(&encoded_payload);
    let frame = CameraFrame {
        sensor_id: SensorId::parse(SENSOR)?,
        stream_generation: 1,
        stream_id: StreamId::parse("stream:retention:g1")?,
        sequence,
        media_pts_ns: 9 + i128::from(sequence),
        host_receive_ns: 9 + i128::from(sequence),
        rtt_jitter_ns: 0,
        node_clock_uncertainty_ns: 0,
        codec: MediaCodec::H264,
        is_keyframe: true,
        discontinuity_before: false,
        dimensions: [32, 32],
        encoded_payload,
        pixels: FramePixelInput::Luma { pixels },
        source_digest,
        zone_id: "driveway".to_owned(),
        synthetic_detections: Vec::new(),
    };
    assert!(
        storage
            .ingest_frame(
                Arc::new(frame),
                CameraAdapterKind::Synthetic,
                1,
                regions.storage_ledger_cx(),
                regions.region_tree(),
            )?
            .is_some()
    );
    Ok(())
}

fn event(id: &str, state: EventState) -> Result<EventHypothesis, Box<dyn std::error::Error>> {
    let event_id = EventId::parse(id)?;
    let evidence = ["power:a", "power:b"]
        .into_iter()
        .map(|domain| EventEvidence {
            digest: ContentDigest::sha256(format!("{id}:{domain}").as_bytes()),
            class: EvidenceClass::Derived,
            failure_domain: domain.to_owned(),
            supports: true,
            relation: EvidenceEdgeRelation::Supports,
            capsule_digest: None,
            identity_digest: None,
        })
        .collect::<Vec<_>>();
    let action = if state == EventState::Corroborated {
        ReferencePolicyAction::PrepareAlert
    } else {
        ReferencePolicyAction::Hold
    };
    let decision_path = policy_decision_path(&event_id, &evidence, state, action);
    Ok(EventHypothesis {
        schema: EventHypothesis::SCHEMA.to_owned(),
        event_id,
        revision: 1,
        supersedes: None,
        state,
        kind: EventKind::UnknownPresence,
        interval: CaptureInterval::new(TimestampNs(10), TimestampNs(11))?,
        uncertainty_reason: None,
        zone_ids: vec!["driveway".to_owned()],
        track_ids: Vec::new(),
        probability: ProbabilityInterval::new(0.0, 1.0)?,
        evidence,
        model_receipts: Vec::new(),
        decision_path,
    })
}

fn successor(prior: &EventHypothesis, state: EventState) -> EventHypothesis {
    let mut next = prior.clone();
    next.revision += 1;
    next.supersedes = Some(prior.revision_digest());
    next.state = state;
    next.decision_path = policy_decision_path(
        &next.event_id,
        &next.evidence,
        state,
        ReferencePolicyAction::Hold,
    );
    next
}

fn commit(
    storage: &mut StorageEngine,
    regions: &DaemonRegionTree,
    event: &EventHypothesis,
) -> Result<StorageCommitReceipt, DaemonError> {
    storage.commit_event_hypothesis(
        event,
        vec![SensorId::parse(SENSOR)?],
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )
}

fn preview(
    storage: &StorageEngine,
    regions: &DaemonRegionTree,
    event: &EventId,
) -> Result<EventHoldReleasePreview, DaemonError> {
    storage.preview_event_hold_release(event, regions.storage_ledger_cx(), regions.region_tree())
}

fn release(
    storage: &mut StorageEngine,
    regions: &DaemonRegionTree,
    plan: &EventHoldReleasePreview,
) -> Result<EventHoldReleaseReport, DaemonError> {
    storage.release_event_holds(
        &plan.event_id,
        plan.approval_digest,
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )
}

fn rejected(
    storage: &mut StorageEngine,
    regions: &DaemonRegionTree,
    id: &str,
) -> Result<EventHypothesis, Box<dyn std::error::Error>> {
    let first = event(id, EventState::Corroborated)?;
    commit(storage, regions, &first)?;
    let last = successor(&first, EventState::Rejected);
    commit(storage, regions, &last)?;
    Ok(last)
}

#[test]
fn release_is_atomic_retains_bytes_and_reopens_as_an_honest_empty_closure() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions = DaemonRegionTree::initialize(&config, "principal:release-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    ingest(&mut storage, &regions, 1)?;
    ingest(&mut storage, &regions, 2)?;
    let last = rejected(&mut storage, &regions, "event:release")?;
    let plan = preview(&storage, &regions, &last.event_id)?;
    assert_eq!(plan.holds.len(), 2);
    assert_eq!(plan.event_digest, last.revision_digest());
    assert_eq!(
        storage.head_snapshot()?.commit_sequence,
        plan.head.commit_sequence
    );
    assert!(
        plan.holds
            .windows(2)
            .all(|pair| pair[0].hold_id < pair[1].hold_id)
    );
    let report = release(&mut storage, &regions, &plan)?;
    assert_eq!(report.preview, plan);
    assert_eq!(report.released_holds, 2);
    assert!(report.retention_refresh_failure.is_none());
    let receipt = report.receipt.ok_or("release lost its canonical receipt")?;
    assert_eq!(receipt.commit_sequence, plan.head.commit_sequence + 1);
    let snapshot = storage.projection.try_snapshot_latest()?;
    for pin in &plan.holds {
        let hold = snapshot
            .get_hold(&pin.hold_id)
            .ok_or("hold history disappeared")?;
        assert!(!hold.active);
        assert_eq!(hold.committed_sequence, receipt.commit_sequence);
        assert!(storage.pack_store.lookup(&pin.target_digest)?.is_some());
        assert!(
            storage
                .pack_store
                .object_tombstone(&pin.target_digest)?
                .is_none()
        );
    }
    let head = snapshot.anchor();
    assert!(
        release(&mut storage, &regions, &plan).is_err(),
        "successful approval must not authorize a second operation"
    );
    assert_eq!(storage.projection.head_anchor(), head);
    storage.shutdown_and_flush()?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    let empty = preview(&storage, &regions, &last.event_id)?;
    assert!(empty.holds.is_empty());
    assert_ne!(empty.approval_digest, plan.approval_digest);
    let no_op = release(&mut storage, &regions, &empty)?;
    assert_eq!(no_op.released_holds, 0);
    assert!(no_op.receipt.is_none());
    assert_eq!(storage.projection.head_anchor(), head);
    assert!(release(&mut storage, &regions, &plan).is_err());
    Ok(())
}

#[test]
fn releasing_one_incident_preserves_other_incident_and_operator_holds() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions = DaemonRegionTree::initialize(&config, "principal:release-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    ingest(&mut storage, &regions, 1)?;
    let root = storage
        .retention_candidates()
        .keys()
        .next()
        .ok_or("missing recording")?
        .clone();
    let first = rejected(&mut storage, &regions, "event:release-a")?;
    let second = event("event:release-b", EventState::Corroborated)?;
    commit(&mut storage, &regions, &second)?;
    storage.set_candidate_hold(
        &root,
        "hold:operator:legal",
        true,
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    let snapshot = storage.projection.try_snapshot_latest()?;
    let remaining: Vec<_> = snapshot
        .holds()
        .filter(|hold| hold.scope != format!("{EVENT_HOLD_SCOPE}{}", first.event_id))
        .cloned()
        .collect();
    assert_eq!(remaining.len(), 2);
    let plan = preview(&storage, &regions, &first.event_id)?;
    release(&mut storage, &regions, &plan)?;
    let snapshot = storage.projection.try_snapshot_latest()?;
    for hold in remaining {
        assert_eq!(snapshot.get_hold(&hold.hold_id), Some(&hold));
    }
    let report = storage.run_maintenance_tick(
        regions.storage_ledger_cx(),
        regions.region_tree(),
        TimestampNs(10_000),
        false,
    )?;
    assert_eq!(report.evicted_imports, 0);
    assert!(storage.retention_candidates().contains_key(&root));
    Ok(())
}

#[test]
fn unresolved_events_never_release_and_resolved_lineage_is_supported() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions = DaemonRegionTree::initialize(&config, "principal:release-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    ingest(&mut storage, &regions, 1)?;
    let first = event("event:resolution", EventState::Corroborated)?;
    commit(&mut storage, &regions, &first)?;
    let head = storage.projection.head_anchor();
    assert!(preview(&storage, &regions, &first.event_id).is_err());
    assert!(
        storage
            .release_event_holds(
                &first.event_id,
                ContentDigest::sha256(b"not approval"),
                regions.storage_ledger_cx(),
                regions.region_tree()
            )
            .is_err()
    );
    assert_eq!(storage.projection.head_anchor(), head);
    let uncertain = successor(&first, EventState::Indeterminate);
    commit(&mut storage, &regions, &uncertain)?;
    assert!(preview(&storage, &regions, &uncertain.event_id).is_err());
    let adjudicated = successor(&uncertain, EventState::Adjudicated);
    commit(&mut storage, &regions, &adjudicated)?;
    let resolved = successor(&adjudicated, EventState::Resolved);
    commit(&mut storage, &regions, &resolved)?;
    let plan = preview(&storage, &regions, &resolved.event_id)?;
    assert_eq!(plan.state, EventState::Resolved);
    assert_eq!(release(&mut storage, &regions, &plan)?.released_holds, 1);
    Ok(())
}

#[test]
fn any_canonical_advance_or_principal_change_invalidates_approval() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions = DaemonRegionTree::initialize(&config, "principal:release-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    ingest(&mut storage, &regions, 1)?;
    let last = rejected(&mut storage, &regions, "event:stale")?;
    let original = preview(&storage, &regions, &last.event_id)?;
    commit(
        &mut storage,
        &regions,
        &event("event:unrelated", EventState::Indeterminate)?,
    )?;
    let changed = storage.projection.head_anchor();
    assert!(release(&mut storage, &regions, &original).is_err());
    assert_eq!(storage.projection.head_anchor(), changed);
    let current = preview(&storage, &regions, &last.event_id)?;
    assert_eq!(original.holds, current.holds);
    assert_ne!(original.approval_digest, current.approval_digest);
    let other = DaemonRegionTree::initialize(&config, "principal:different", TimestampNs(0))?;
    assert!(release(&mut storage, &other, &current).is_err());
    assert_eq!(storage.projection.head_anchor(), changed);
    let other_plan = preview(&storage, &other, &last.event_id)?;
    assert_ne!(other_plan.approval_digest, current.approval_digest);
    assert_eq!(release(&mut storage, &regions, &current)?.released_holds, 1);
    Ok(())
}

fn authority(
    grants: &[RuntimeGrant],
) -> Result<(AuthorityCx, RegionTree), Box<dyn std::error::Error>> {
    let budget = BudgetVector::builder()
        .bytes(1_u64 << 32)
        .storage_operations(10_000)
        .cpu_millis(100_000)
        .build()?;
    Ok(AuthorityCx::root(
        RootAuthoritySpec {
            trace_id: "trace:release-authority".to_owned(),
            operation_id: OperationId::parse("op:release-authority")?,
            principal: "principal:release-test".to_owned(),
            capabilities: grants
                .iter()
                .map(|grant| grant.as_str().to_owned())
                .collect(),
            deadline: None,
            priority: 0,
            budgets: budget,
            privacy_scope: "privacy:site-local".to_owned(),
            retention_scope: "retention:site-ring".to_owned(),
            anchor_universe: ContentDigest::sha256(b"release test authority"),
            generation: 1,
        },
        RegionId::new("region:release-authority")?,
        RegionKind::Process,
        budget,
        TimestampNs(0),
    )?)
}

#[test]
fn prepare_commit_grants_resource_scopes_and_cancellation_are_independent() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions = DaemonRegionTree::initialize(&config, "principal:release-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    ingest(&mut storage, &regions, 1)?;
    let last = rejected(&mut storage, &regions, "event:authority")?;
    let plan = preview(&storage, &regions, &last.event_id)?;
    let head = storage.projection.head_anchor();
    let (none, none_tree) = authority(&[])?;
    assert!(matches!(
        storage.preview_event_hold_release(&last.event_id, &none, &none_tree),
        Err(DaemonError::Authority(_))
    ));
    let (prepare, prepare_tree) = authority(&[RuntimeGrant::RetentionPrepare])?;
    assert_eq!(
        storage
            .preview_event_hold_release(&last.event_id, &prepare, &prepare_tree)?
            .approval_digest,
        plan.approval_digest
    );
    assert!(matches!(
        storage.release_event_holds(
            &last.event_id,
            plan.approval_digest,
            &prepare,
            &prepare_tree
        ),
        Err(DaemonError::Authority(_))
    ));
    let grants = [
        RuntimeGrant::RetentionPrepare,
        RuntimeGrant::RetentionCommit,
        RuntimeGrant::LedgerAppend,
        RuntimeGrant::ObjectStage,
        RuntimeGrant::ObjectPublish,
    ];
    let (mut scoped, scoped_tree) = authority(&grants)?;
    let restricted = scoped.grants().clone().with_scope(
        RuntimeGrant::RetentionPrepare,
        BTreeSet::from(["event:another".to_owned()]),
    );
    scoped.narrow_grants(restricted)?;
    assert!(matches!(
        storage.preview_event_hold_release(&last.event_id, &scoped, &scoped_tree),
        Err(DaemonError::Authority(_))
    ));
    assert!(
        storage
            .preview_event_hold_release(&last.event_id, &prepare, &none_tree)
            .is_err(),
        "equal labels cannot exchange region tree ownership"
    );
    let (cancelled, mut cancelled_tree) = authority(&grants)?;
    cancelled.request_cancellation(&mut cancelled_tree, TimestampNs(20))?;
    assert!(matches!(
        storage.release_event_holds(
            &last.event_id,
            plan.approval_digest,
            &cancelled,
            &cancelled_tree
        ),
        Err(DaemonError::Combiner(CombinerError::Cancelled))
    ));
    assert_eq!(storage.projection.head_anchor(), head);
    assert!(
        storage
            .projection
            .snapshot_latest()
            .holds()
            .all(|hold| hold.active)
    );
    Ok(())
}

fn corrupt_metadata(storage: &StorageEngine, digest: ContentDigest) -> TestResult {
    let location = storage
        .pack_store
        .lookup(&digest)?
        .ok_or("missing metadata fixture")?;
    let mut file = OpenOptions::new().write(true).open(
        storage
            .pack_store
            .packs_dir()
            .join(location.pack_id.file_name()),
    )?;
    file.seek(SeekFrom::Start(
        location.offset + PACK_RECORD_HEADER_LEN as u64,
    ))?;
    file.write_all(&[0xff])?;
    file.sync_all()?;
    Ok(())
}

#[test]
fn corrupt_current_event_prior_event_or_hold_metadata_never_releases() -> TestResult {
    for subject in 0..3 {
        let dir = TestDirectory::new()?;
        let config = manifest()?;
        let regions =
            DaemonRegionTree::initialize(&config, "principal:release-test", TimestampNs(0))?;
        let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
        ingest(&mut storage, &regions, 1)?;
        let first = event("event:corrupt", EventState::Corroborated)?;
        commit(&mut storage, &regions, &first)?;
        let last = successor(&first, EventState::Rejected);
        commit(&mut storage, &regions, &last)?;
        let plan = preview(&storage, &regions, &last.event_id)?;
        let digest = match subject {
            0 => last.revision_digest(),
            1 => first.revision_digest(),
            _ => ContentDigest::sha256(
                &ProjectionRecordPayload::EvidenceHold(EvidenceHoldPayload {
                    hold_id: plan.holds[0].hold_id.clone(),
                    scope: format!("{EVENT_HOLD_SCOPE}{}", last.event_id),
                    target_digest: plan.holds[0].target_digest,
                    active: true,
                })
                .encode_bytes()?,
            ),
        };
        corrupt_metadata(&storage, digest)?;
        assert!(release(&mut storage, &regions, &plan).is_err());
        assert_eq!(storage.projection.head_anchor(), plan.head);
        assert!(
            storage
                .projection
                .snapshot_latest()
                .holds()
                .all(|hold| hold.active)
        );
        assert!(
            storage
                .pack_store
                .lookup(&plan.holds[0].target_digest)?
                .is_some()
        );
    }
    Ok(())
}

fn publish_hold_fixture(
    storage: &mut StorageEngine,
    regions: &DaemonRegionTree,
    rows: Vec<(String, String, ContentDigest, bool)>,
) -> TestResult {
    let mut objects = Vec::new();
    let mut deltas = Vec::new();
    let mut generations = Vec::new();
    for (id, scope, target, active) in rows {
        let (object, delta) = storage.hold_delta(id, scope, target, active, TimestampNs(11))?;
        generations.push((delta.object_id.clone(), delta.new_generation));
        objects.push(object);
        deltas.push(delta);
    }
    storage.combiner.submit_with_authority(
        regions.storage_ledger_cx(),
        regions.region_tree(),
        CommitProposal {
            request_digest: ContentDigest::sha256(b"hold fixture mutation"),
            sensor_scope: "retention:fixture".to_owned(),
            objects,
            deltas,
            batch_id_prefix: "hold-fixture".to_owned(),
        },
    )?;
    for (id, generation) in generations {
        storage.record_object_generation(id, generation)?;
    }
    Ok(())
}

#[test]
fn changed_hold_generation_invalidates_old_approval_without_reactivation() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions = DaemonRegionTree::initialize(&config, "principal:release-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    ingest(&mut storage, &regions, 1)?;
    let last = rejected(&mut storage, &regions, "event:external-release")?;
    let original = preview(&storage, &regions, &last.event_id)?;
    let pin = &original.holds[0];
    publish_hold_fixture(
        &mut storage,
        &regions,
        vec![(
            pin.hold_id.clone(),
            format!("{EVENT_HOLD_SCOPE}{}", last.event_id),
            pin.target_digest,
            false,
        )],
    )?;
    let head = storage.projection.head_anchor();
    assert!(release(&mut storage, &regions, &original).is_err());
    let current = preview(&storage, &regions, &last.event_id)?;
    assert!(current.holds.is_empty());
    assert!(release(&mut storage, &regions, &current)?.receipt.is_none());
    assert_eq!(storage.projection.head_anchor(), head);
    Ok(())
}

#[test]
fn invented_or_retargeted_incident_pin_is_not_a_native_release_closure() -> TestResult {
    for retarget in [false, true] {
        let dir = TestDirectory::new()?;
        let config = manifest()?;
        let regions =
            DaemonRegionTree::initialize(&config, "principal:release-test", TimestampNs(0))?;
        let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
        ingest(&mut storage, &regions, 1)?;
        let last = rejected(&mut storage, &regions, "event:changed-pin")?;
        let original = preview(&storage, &regions, &last.event_id)?;
        let target = ContentDigest::sha256(b"unrelated canonical target");
        let hold = if retarget {
            original.holds[0].hold_id.clone()
        } else {
            native_hold_id(&last.event_id, target)
        };
        publish_hold_fixture(
            &mut storage,
            &regions,
            vec![(
                hold,
                format!("{EVENT_HOLD_SCOPE}{}", last.event_id),
                target,
                true,
            )],
        )?;
        let head = storage.projection.head_anchor();
        assert!(preview(&storage, &regions, &last.event_id).is_err());
        assert!(release(&mut storage, &regions, &original).is_err());
        assert_eq!(storage.projection.head_anchor(), head);
    }
    Ok(())
}

#[test]
fn oversized_atomic_closure_refuses_before_any_release() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions = DaemonRegionTree::initialize(&config, "principal:release-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    let last = event("event:bounded-release", EventState::Rejected)?;
    commit(&mut storage, &regions, &last)?;
    let scope = format!("{EVENT_HOLD_SCOPE}{}", last.event_id);
    let rows = (0..=MAX_RELEASE_HOLDS)
        .map(|index| {
            let target = ContentDigest::sha256(format!("retained fixture {index}").as_bytes());
            (
                native_hold_id(&last.event_id, target),
                scope.clone(),
                target,
                true,
            )
        })
        .collect();
    publish_hold_fixture(&mut storage, &regions, rows)?;
    let head = storage.projection.head_anchor();
    let error = preview(&storage, &regions, &last.event_id)
        .err()
        .ok_or("oversized closure must refuse")?;
    assert!(error.to_string().contains("atomic incident pin bound"));
    assert_eq!(storage.projection.head_anchor(), head);
    assert_eq!(
        storage
            .projection
            .snapshot_latest()
            .holds()
            .filter(|hold| hold.active)
            .count(),
        MAX_RELEASE_HOLDS + 1
    );
    Ok(())
}

#[test]
fn terminal_release_allows_retention_to_unblock_recording_capacity() -> TestResult {
    let dir = TestDirectory::new()?;
    let mut config = manifest()?;
    config.cameras[0].max_sensor_bytes = Some(1);
    let regions = DaemonRegionTree::initialize(&config, "principal:release-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    ingest(&mut storage, &regions, 1)?;
    let last = rejected(&mut storage, &regions, "event:capacity")?;
    assert!(storage.is_camera_quota_pinned(&SensorId::parse(SENSOR)?));
    storage.run_maintenance_tick(
        regions.storage_ledger_cx(),
        regions.region_tree(),
        TimestampNs(20),
        false,
    )?;
    let sensor = SensorId::parse(SENSOR)?;
    assert!(storage.is_camera_quota_pinned(&sensor));
    assert!(ingest(&mut storage, &regions, 2).is_err());
    let plan = preview(&storage, &regions, &last.event_id)?;
    assert_eq!(release(&mut storage, &regions, &plan)?.released_holds, 1);
    assert!(!storage.is_camera_quota_pinned(&sensor));
    assert!(
        storage
            .pack_store
            .lookup(&plan.holds[0].target_digest)?
            .is_some(),
        "release itself must retain source bytes"
    );
    let maintenance = storage.run_maintenance_tick(
        regions.storage_ledger_cx(),
        regions.region_tree(),
        TimestampNs(10_000),
        false,
    )?;
    assert_eq!(maintenance.evicted_imports, 1);
    assert!(!storage.is_camera_quota_pinned(&sensor));
    ingest(&mut storage, &regions, 3)?;
    assert_eq!(storage.retention_candidates().len(), 1);
    Ok(())
}

#[test]
fn definitely_precommit_failure_leaves_all_pins_active_and_owner_unfenced() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions = DaemonRegionTree::initialize(&config, "principal:release-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    ingest(&mut storage, &regions, 1)?;
    let last = rejected(&mut storage, &regions, "event:shutdown")?;
    let plan = preview(&storage, &regions, &last.event_id)?;
    storage.combiner.shutdown()?;
    assert!(matches!(
        release(&mut storage, &regions, &plan),
        Err(DaemonError::Combiner(CombinerError::Shutdown))
    ));
    assert!(!storage.retention_reopen_required);
    assert_eq!(storage.projection.head_anchor(), plan.head);
    assert!(
        storage
            .projection
            .snapshot_latest()
            .holds()
            .all(|hold| hold.active)
    );
    Ok(())
}

#[test]
fn maximum_event_lineage_remains_inspectable_after_release_adds_a_batch() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions = DaemonRegionTree::initialize(&config, "principal:release-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    ingest(&mut storage, &regions, 1)?;
    let mut current = event("event:long-release", EventState::Corroborated)?;
    commit(&mut storage, &regions, &current)?;
    for revision in 2..=MAX_LINEAGE_DEPTH {
        current = successor(
            &current,
            if revision == MAX_LINEAGE_DEPTH {
                EventState::Rejected
            } else {
                EventState::Corroborated
            },
        );
        commit(&mut storage, &regions, &current)?;
    }
    let plan = preview(&storage, &regions, &current.event_id)?;
    assert_eq!(plan.event_revision, MAX_LINEAGE_DEPTH as u64);
    assert_eq!(release(&mut storage, &regions, &plan)?.released_holds, 1);
    let head = storage.projection.head_anchor();
    let empty = preview(&storage, &regions, &current.event_id)?;
    assert!(empty.holds.is_empty());
    assert!(release(&mut storage, &regions, &empty)?.receipt.is_none());
    assert_eq!(storage.projection.head_anchor(), head);
    Ok(())
}

#[test]
fn identical_canonical_history_in_another_root_cannot_reuse_approval() -> TestResult {
    let first_dir = TestDirectory::new()?;
    let second_dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions = DaemonRegionTree::initialize(&config, "principal:release-test", TimestampNs(0))?;
    let mut first = StorageEngine::open(&config, Some(&first_dir.0))?;
    let mut second = StorageEngine::open(&config, Some(&second_dir.0))?;
    for storage in [&mut first, &mut second] {
        ingest(storage, &regions, 1)?;
        rejected(storage, &regions, "event:root-bound")?;
    }
    let id = EventId::parse("event:root-bound")?;
    let first_plan = preview(&first, &regions, &id)?;
    let second_plan = preview(&second, &regions, &id)?;
    assert_eq!(first_plan.head, second_plan.head);
    assert_eq!(first_plan.holds, second_plan.holds);
    assert_ne!(
        first_plan.deployment_root_digest,
        second_plan.deployment_root_digest
    );
    assert_ne!(first_plan.approval_digest, second_plan.approval_digest);
    assert!(release(&mut second, &regions, &first_plan).is_err());
    assert_eq!(second.projection.head_anchor(), second_plan.head);
    assert_eq!(
        release(&mut second, &regions, &second_plan)?.released_holds,
        1
    );
    assert!(
        first
            .projection
            .snapshot_latest()
            .holds()
            .all(|hold| hold.active)
    );
    Ok(())
}

#[test]
fn hold_management_defers_pending_retirement_until_normal_daemon_recovery() -> TestResult {
    for root_already_retired in [false, true] {
        let dir = TestDirectory::new()?;
        let config = manifest()?;
        let regions =
            DaemonRegionTree::initialize(&config, "principal:release-test", TimestampNs(0))?;
        let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
        ingest(&mut storage, &regions, 1)?;
        let retirement = selected_batch(&storage)?;
        let pending = retirement
            .tombstones
            .first()
            .ok_or("missing retirement")?
            .clone();
        let source = pending.object_digests[0];
        storage.commit_retention_deletions(
            &retirement,
            regions.storage_ledger_cx(),
            regions.region_tree(),
        )?;
        if root_already_retired {
            storage
                .pack_store
                .tombstone_root(&pending.import_id, pending.reason_digest)?;
        }

        // A separate source interval belongs to the incident being reviewed. The already
        // authorized retirement must not execute while previewing or releasing these pins.
        ingest(&mut storage, &regions, 2)?;
        let mut current = event("event:offline-hold-management", EventState::Corroborated)?;
        current.interval = CaptureInterval::point(TimestampNs(11));
        commit(&mut storage, &regions, &current)?;
        let terminal = successor(&current, EventState::Rejected);
        commit(&mut storage, &regions, &terminal)?;
        let before = storage
            .pack_store
            .get_root(&pending.import_id)?
            .ok_or("missing pending root")?;
        let head = storage.projection.head_anchor();
        assert!(storage.pack_store.object_tombstone(&source)?.is_none());
        storage.shutdown_and_flush()?;

        let mut management = StorageEngine::open_for_event_hold_management(&config, Some(&dir.0))?;
        assert_eq!(management.projection.head_anchor(), head);
        let plan = preview(&management, &regions, &terminal.event_id)?;
        assert_eq!(plan.holds.len(), 1);
        assert_ne!(plan.holds[0].target_digest, source);
        assert_eq!(release(&mut management, &regions, &plan)?.released_holds, 1);
        let after = management
            .pack_store
            .get_root(&pending.import_id)?
            .ok_or("management removed pending root")?;
        assert_eq!(after.record, before.record);
        assert_eq!(after.status, before.status);
        assert!(management.pack_store.object_tombstone(&source)?.is_none());
        assert!(
            !management
                .pack_store
                .read_verified_with_budget(&source, &PackReadBudget::new(64 * 1024),)?
                .is_empty()
        );
        let released_head = management.projection.head_anchor();
        management.shutdown_and_flush()?;

        // Regular startup still resumes the original durable retirement with its original
        // reason and no new canonical decision; the management mode did not discard it.
        let reopened = StorageEngine::open(&config, Some(&dir.0))?;
        assert_eq!(reopened.projection.head_anchor(), released_head);
        assert!(matches!(
            reopened.pack_store.get_root(&pending.import_id)?.ok_or("lost retired root")?.status,
            RootStatus::Tombstoned { reason_digest, .. } if reason_digest == pending.reason_digest
        ));
        assert_eq!(
            reopened.pack_store.object_tombstone(&source)?,
            Some(pending.reason_digest)
        );
        assert!(
            preview(&reopened, &regions, &terminal.event_id)?
                .holds
                .is_empty()
        );
        reopened.shutdown_and_flush()?;
    }
    Ok(())
}
