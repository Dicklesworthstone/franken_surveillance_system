#![forbid(unsafe_code)]
//! Retention publication checks precede irreversible canonical query retirement.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::{
    EventEvidence, EventId, EventKind, EvidenceClass, EvidenceEdgeRelation, ProbabilityInterval,
    StreamId,
};
use fss_pack::{MediaCodec, PackObjectInput, VirtualRootRecord};
use fss_reference::ingest::model_pool::FramePixelInput;
use fss_reference::{ReferencePolicyAction, policy_decision_path};

use super::*;
use crate::regions::DaemonRegionTree;

type TestResult = Result<(), Box<dyn std::error::Error>>;

pub(super) struct TestDirectory(pub(super) PathBuf);

impl TestDirectory {
    pub(super) fn new() -> Result<Self, std::io::Error> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "fss-retention-preparation-{}-{serial}",
            std::process::id()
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

pub(super) fn manifest() -> Result<SiteManifest, DaemonError> {
    SiteManifest::parse_json(
        r#"{
  "schema": "fss.site_manifest.v1",
  "site_id": "site-retention-preparation",
  "ring_cap_bytes": 1048576,
  "retain_hot_ns": 1000,
  "soft_watermark_pct": 75,
  "hard_watermark_pct": 95,
  "pack_target_bytes": 65536,
  "scrub_budget_bytes_per_tick": 1048576,
  "cameras": [{
    "sensor_id": "sensor:retention",
    "adapter": "synthetic",
    "endpoint": "synthetic://retention",
    "secret_id": "secret:retention:a",
    "priority_tier": "standard",
    "zone_id": "driveway",
    "dimensions": [32, 32],
    "failure_domains": ["power:circuit-a"],
    "gop_frames": 1
  }]
}"#,
    )
}

pub(super) fn ingest(storage: &mut StorageEngine, regions: &DaemonRegionTree) -> TestResult {
    ingest_number(storage, regions, 1)
}

fn ingest_number(
    storage: &mut StorageEngine,
    regions: &DaemonRegionTree,
    sequence: u64,
) -> TestResult {
    ingest_for_sensor(storage, regions, sequence, "sensor:retention")
}

fn ingest_for_sensor(
    storage: &mut StorageEngine,
    regions: &DaemonRegionTree,
    sequence: u64,
    sensor: &str,
) -> TestResult {
    let luma = vec![0; 32 * 32];
    let mut encoded_payload = b"FSSA".to_vec();
    encoded_payload.extend_from_slice(&sequence.to_be_bytes());
    encoded_payload.extend_from_slice(&1_u64.to_be_bytes());
    encoded_payload.extend_from_slice(&luma);
    let source_digest = ContentDigest::sha256(&encoded_payload);
    let frame = CameraFrame {
        sensor_id: SensorId::parse(sensor)?,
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
        pixels: FramePixelInput::Luma { pixels: luma },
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

#[test]
fn live_record_floor_pauses_only_fully_protected_storage_and_survives_reopen() -> TestResult {
    let dir = TestDirectory::new()?;
    let mut config = manifest()?;
    let regions =
        DaemonRegionTree::initialize(&config, "principal:retention-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    ingest(&mut storage, &regions)?;
    let candidate = storage
        .retention_candidates()
        .values()
        .next()
        .ok_or("GOP")?
        .clone();
    let hold = "hold:required-frames";
    assert!(storage.pin_candidate_hold(&candidate.import_id, hold));
    let inventory = storage.pack_store().telemetry_snapshot()?;
    let payload = inventory.total_payload_bytes;
    let floor =
        payload + u64::try_from(inventory.indexed_objects * fss_pack::PACK_RECORD_OVERHEAD_LEN)?;
    assert_eq!(storage.head_snapshot()?.ring_used_bytes, payload);
    assert!(payload * 100 < floor * u64::from(config.hard_watermark_pct));
    let committed = storage.shutdown_and_flush()?;

    // A sealed footer can put this file over the limit. It isn't a live record.
    config.ring_cap_bytes = floor + 1;
    let storage = StorageEngine::open(&config, Some(&dir.0))?;
    assert!(storage.head_snapshot()?.on_disk_pack_bytes > config.ring_cap_bytes);
    assert!(!storage.is_quota_pinned());
    assert_eq!(
        storage.shutdown_and_flush()?.history_root,
        committed.history_root
    );

    config.ring_cap_bytes = floor;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    assert!(storage.is_quota_pinned());
    assert_eq!(
        storage.ingest_paused_reason(),
        Some(fss_pack::ERR_STORAGE_QUOTA_PINNED_001)
    );
    let maintain = |storage: &mut StorageEngine| {
        storage.run_maintenance_tick(
            regions.storage_pack_cx(),
            regions.region_tree(),
            TimestampNs(10_000),
            false,
        )
    };
    let blocked = maintain(&mut storage)?;
    assert!(blocked.quota_pinned);
    assert_eq!(blocked.pinned_bytes, floor);
    assert_eq!(blocked.evicted_imports, 0);
    let head = storage.head_snapshot()?;
    assert_eq!(head.ring_used_bytes, payload);
    assert_eq!(head.history_root, committed.history_root);
    for digest in &candidate.object_digests {
        storage.pack_store().read_verified(digest)?;
    }
    assert!(storage.set_candidate_hold(
        &candidate.import_id,
        hold,
        false,
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?);
    let recovered = maintain(&mut storage)?;
    assert_eq!(recovered.evicted_imports, 1);
    assert!(!recovered.quota_pinned);
    storage.shutdown_and_flush()?;
    Ok(())
}

#[test]
fn stale_pack_reference_refuses_before_canonical_footage_retirement() -> TestResult {
    for (as_metadata, references_import_metadata) in
        [(false, false), (true, false), (false, true), (true, true)]
    {
        let dir = TestDirectory::new()?;
        let config = manifest()?;
        let regions =
            DaemonRegionTree::initialize(&config, "principal:retention-test", TimestampNs(0))?;
        let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
        ingest(&mut storage, &regions)?;
        let candidate = storage
            .retention_candidates()
            .values()
            .next()
            .ok_or("missing retained GOP")?
            .clone();
        let original = storage
            .pack_store
            .get_root(&candidate.import_id)?
            .ok_or("missing GOP catalog root")?;
        let media = original.record.root_digest;
        let metadata = original
            .record
            .metadata_digest
            .ok_or("missing GOP metadata")?;
        let RetentionPlanOutcome::Evict(batch) = plan_retention(
            &storage.retention_config,
            &storage.retention_plan_candidates_for_eviction()?,
            TimestampNs(10_000),
        )?
        else {
            return Err("fixture did not select an expired GOP".into());
        };

        // Publish after planning, as an independent catalog owner can do while a
        // maintenance tick is between its reference-pin scan and eviction execution.
        let descriptor_bytes = b"independent catalog descriptor";
        storage.pack_store.append_batch(&[PackObjectInput::new(
            PACK_KIND_METADATA,
            0,
            descriptor_bytes,
        )])?;
        let descriptor = ContentDigest::sha256(descriptor_bytes);
        let reference = if references_import_metadata {
            metadata
        } else {
            media
        };
        storage.pack_store.publish_root(VirtualRootRecord::new(
            "foreign-reference",
            if as_metadata { descriptor } else { reference },
            "retained-evidence",
            1,
            candidate.byte_size,
            1,
            TimestampNs(10),
            as_metadata.then_some(reference),
        )?)?;
        let before = storage.projection.head_anchor();
        let result = storage.execute_eviction_and_compaction(
            &batch,
            regions.storage_ledger_cx(),
            regions.region_tree(),
        );
        let Err(error) = result else {
            return Err("stale plan unexpectedly retired retained footage".into());
        };
        assert!(error.to_string().contains("eviction"));
        assert_eq!(storage.projection.head_anchor(), before);
        assert!(
            storage
                .projection
                .snapshot_latest()
                .get_footage_import(&media)
                .is_some()
        );
        assert!(storage.pack_store.object_tombstone(&media)?.is_none());
        assert!(storage.pack_store.lookup(&media)?.is_some());
        assert!(matches!(
            storage
                .pack_store
                .get_root(&candidate.import_id)?
                .ok_or("missing GOP")?
                .status,
            RootStatus::Live
        ));
        assert!(
            storage
                .retention_candidates()
                .contains_key(&candidate.import_id)
        );
        storage.shutdown_and_flush()?;
    }
    Ok(())
}

pub(super) fn selected_batch(
    storage: &StorageEngine,
) -> Result<RetentionEvictionBatch, Box<dyn std::error::Error>> {
    match plan_retention(
        &storage.retention_config,
        &storage.retention_plan_candidates_for_eviction()?,
        TimestampNs(10_000),
    )? {
        RetentionPlanOutcome::Evict(batch) => Ok(batch),
        RetentionPlanOutcome::QuotaPinned {
            partial_eviction: Some(batch),
            ..
        } => Ok(batch),
        _ => Err("fixture did not select expired source".into()),
    }
}

pub(super) fn targets(storage: &StorageEngine) -> Vec<ContentDigest> {
    storage
        .candidate_roots
        .values()
        .map(|root| root.media_digest)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn event_pin_subject() -> Result<EventHypothesis, Box<dyn std::error::Error>> {
    let event_id = EventId::parse("event:pin-identity")?;
    let evidence = ["power:a", "power:b"]
        .into_iter()
        .map(|domain| EventEvidence {
            digest: ContentDigest::sha256(domain.as_bytes()),
            class: EvidenceClass::Derived,
            failure_domain: domain.to_owned(),
            supports: true,
            relation: EvidenceEdgeRelation::Supports,
            capsule_digest: None,
            identity_digest: None,
        })
        .collect::<Vec<_>>();
    let decision_path = policy_decision_path(
        &event_id,
        &evidence,
        EventState::Corroborated,
        ReferencePolicyAction::PrepareAlert,
    );
    Ok(EventHypothesis {
        schema: EventHypothesis::SCHEMA.to_owned(),
        event_id,
        revision: 1,
        supersedes: None,
        state: EventState::Corroborated,
        kind: EventKind::UnknownPresence,
        interval: CaptureInterval::point(TimestampNs(10)),
        uncertainty_reason: None,
        zone_ids: vec!["driveway".to_owned()],
        track_ids: Vec::new(),
        probability: ProbabilityInterval::new(0.0, 1.0)?,
        evidence,
        model_receipts: Vec::new(),
        decision_path,
    })
}

fn event_pin_successor(prior: &EventHypothesis) -> EventHypothesis {
    let mut next = prior.clone();
    next.revision += 1;
    next.supersedes = Some(prior.revision_digest());
    next.evidence[0].digest = ContentDigest::sha256(&next.revision.to_be_bytes());
    next.decision_path = policy_decision_path(
        &next.event_id,
        &next.evidence,
        next.state,
        ReferencePolicyAction::PrepareAlert,
    );
    next
}

fn commit_pin_fixture_hold(
    storage: &mut StorageEngine,
    regions: &DaemonRegionTree,
    hold_id: &str,
    scope: &str,
    target: ContentDigest,
    active: bool,
) -> Result<(), DaemonError> {
    let (object, delta) = storage.hold_delta(
        hold_id.to_owned(),
        scope.to_owned(),
        target,
        active,
        TimestampNs(10),
    )?;
    let object_id = delta.object_id.clone();
    let generation = delta.new_generation;
    storage.combiner.submit_with_authority(
        regions.storage_ledger_cx(),
        regions.region_tree(),
        CommitProposal {
            request_digest: delta.payload_digest,
            sensor_scope: "retention:event-pin-fixture".to_owned(),
            objects: vec![object],
            deltas: vec![delta],
            batch_id_prefix: "event-pin-fixture".to_owned(),
        },
    )?;
    storage.record_object_generation(object_id, generation)?;
    storage.refresh_retention_pins()?;
    Ok(())
}

#[test]
fn event_pin_collision_never_reassigns_active_or_inactive_foreign_protection() -> TestResult {
    for active in [true, false] {
        for collision in ["operator", "other-event", "other-target"] {
            let dir = TestDirectory::new()?;
            let config = manifest()?;
            let regions = DaemonRegionTree::initialize(
                &config,
                "principal:retention-test",
                TimestampNs(0),
            )?;
            let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
            ingest_number(&mut storage, &regions, 1)?;
            ingest_number(&mut storage, &regions, 2)?;
            let (source_id, source) = storage
                .candidate_roots
                .iter()
                .find(|(_, root)| root.capture_interval.latest == TimestampNs(10))
                .map(|(id, root)| (id.clone(), root.media_digest))
                .ok_or("missing event source")?;
            let other = storage
                .candidate_roots
                .values()
                .find(|root| root.capture_interval.latest == TimestampNs(11))
                .ok_or("missing unrelated source")?
                .media_digest;
            assert_ne!(source, other);
            let event = event_pin_subject()?;
            let scope = format!("{EVENT_HOLD_SCOPE}{}", event.event_id.as_str());
            let key = ContentDigest::sha256(
                format!("{}\0{}", event.event_id.as_str(), source.to_text()).as_bytes(),
            );
            let hold_id = format!("hold:event-gop:{}", key.to_text());
            match collision {
                "operator" => {
                    assert!(storage.set_candidate_hold(
                        &source_id,
                        hold_id.clone(),
                        active,
                        regions.storage_ledger_cx(),
                        regions.region_tree(),
                    )?);
                }
                "other-event" => commit_pin_fixture_hold(
                    &mut storage,
                    &regions,
                    &hold_id,
                    "daemon:event:event:unrelated",
                    source,
                    active,
                )?,
                _ => commit_pin_fixture_hold(
                    &mut storage,
                    &regions,
                    &hold_id,
                    &scope,
                    other,
                    active,
                )?,
            }
            let before = storage.projection.try_snapshot_latest()?;
            let previous = before
                .get_hold(&hold_id)
                .ok_or("missing preexisting hold")?
                .clone();
            let refused = storage.commit_event_hypothesis(
                &event,
                vec![SensorId::parse("sensor:retention")?],
                regions.storage_ledger_cx(),
                regions.region_tree(),
            );
            assert!(matches!(
                refused,
                Err(DaemonError::InvalidConfig { ref detail })
                    if detail == "event evidence hold identity belongs to another target or scope"
            ));
            let after = storage.projection.try_snapshot_latest()?;
            assert_eq!(after.anchor(), before.anchor());
            assert_eq!(after.get_hold(&hold_id), Some(&previous));
            assert!(after.get_event(&event.event_id).is_none());
            assert!(storage.pack_store.read_verified(&source).is_ok());
            assert!(storage.pack_store.read_verified(&other).is_ok());
            storage.shutdown_and_flush()?;

            let reopened = StorageEngine::open(&config, Some(&dir.0))?;
            let retained = reopened.projection.try_snapshot_latest()?;
            assert_eq!(retained.anchor(), before.anchor());
            assert_eq!(retained.get_hold(&hold_id), Some(&previous));
            assert!(retained.get_event(&event.event_id).is_none());
            reopened.shutdown_and_flush()?;
        }
    }
    Ok(())
}

#[test]
fn matching_native_pin_repeats_and_reactivates_without_changing_identity() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions =
        DaemonRegionTree::initialize(&config, "principal:retention-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    ingest(&mut storage, &regions)?;
    let first = event_pin_subject()?;
    let sensor = SensorId::parse("sensor:retention")?;
    let first_receipt = storage.commit_event_hypothesis(
        &first,
        vec![sensor.clone()],
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    let initial = storage.projection.try_snapshot_latest()?;
    let held = initial
        .holds()
        .next()
        .ok_or("missing native event pin")?
        .clone();
    assert!(held.active);
    let replay = storage.commit_event_hypothesis(
        &first,
        vec![sensor.clone()],
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    assert_eq!(replay.commit_sequence, first_receipt.commit_sequence);
    assert_eq!(storage.projection.head_anchor(), initial.anchor());
    let second = event_pin_successor(&first);
    storage.commit_event_hypothesis(
        &second,
        vec![sensor.clone()],
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    assert_eq!(
        storage
            .projection
            .try_snapshot_latest()?
            .get_hold(&held.hold_id),
        Some(&held)
    );

    // Model an explicitly released native row through the real canonical hold publisher.
    commit_pin_fixture_hold(
        &mut storage,
        &regions,
        &held.hold_id,
        &held.scope,
        held.target_digest,
        false,
    )?;
    assert!(
        !storage
            .projection
            .try_snapshot_latest()?
            .get_hold(&held.hold_id)
            .ok_or("missing released native pin")?
            .active
    );
    let third = event_pin_successor(&second);
    let receipt = storage.commit_event_hypothesis(
        &third,
        vec![sensor],
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    let final_snapshot = storage.projection.try_snapshot_latest()?;
    let reactivated = final_snapshot
        .get_hold(&held.hold_id)
        .ok_or("missing reactivated pin")?;
    assert!(reactivated.active);
    assert_eq!(reactivated.scope, held.scope);
    assert_eq!(reactivated.target_digest, held.target_digest);
    assert_eq!(reactivated.committed_sequence, receipt.commit_sequence);
    assert_eq!(final_snapshot.holds().count(), 1);
    storage.shutdown_and_flush()?;
    Ok(())
}

#[test]
fn canonical_retirement_recovers_exact_reason_after_reopen_without_new_commit() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions =
        DaemonRegionTree::initialize(&config, "principal:retention-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    ingest(&mut storage, &regions)?;
    let batch = selected_batch(&storage)?;
    let tomb = batch.tombstones.first().ok_or("missing tombstone")?.clone();
    let metadata = storage.candidate_roots[&tomb.import_id].metadata_digest;
    storage.commit_retention_deletions(
        &batch,
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    let committed_head = storage.projection.head_anchor();
    let intent_digests: Vec<_> = storage.retention_intents.keys().copied().collect();
    assert_eq!(intent_digests.len(), 1);
    assert!(matches!(
        storage
            .pack_store
            .get_root(&tomb.import_id)?
            .ok_or("missing root")?
            .status,
        RootStatus::Live
    ));
    assert!(
        storage
            .pack_store
            .object_tombstone(&tomb.object_digests[0])?
            .is_none()
    );
    // Crash cut: canonical retirement succeeded; no catalog/object tombstone was attempted.
    storage.shutdown_and_flush()?;
    let reopened = StorageEngine::open(&config, Some(&dir.0))?;
    assert_eq!(reopened.projection.head_anchor(), committed_head);
    assert!(reopened.retention_intents.is_empty());
    assert!(reopened.retention_candidates().is_empty());
    assert_eq!(
        reopened
            .pack_store
            .object_tombstone(&tomb.object_digests[0])?,
        Some(tomb.reason_digest)
    );
    assert!(
        reopened
            .pack_store
            .lookup(&tomb.object_digests[0])?
            .is_none()
    );
    assert!(matches!(
        reopened.pack_store.get_root(&tomb.import_id)?.ok_or("missing tombstone")?.status,
        RootStatus::Tombstoned { reason_digest, .. } if reason_digest == tomb.reason_digest
    ));
    assert!(
        reopened
            .pack_store
            .read_verified_with_budget(&metadata, &PackReadBudget::new(64 * 1024))
            .is_ok()
    );
    assert!(
        reopened
            .pack_store
            .read_verified_with_budget(&intent_digests[0], &PackReadBudget::new(64 * 1024))
            .is_ok()
    );
    reopened.shutdown_and_flush()?;
    let again = StorageEngine::open(&config, Some(&dir.0))?;
    assert_eq!(again.projection.head_anchor(), committed_head);
    assert_eq!(
        again.pack_store.object_tombstone(&tomb.object_digests[0])?,
        Some(tomb.reason_digest)
    );
    again.shutdown_and_flush()?;
    Ok(())
}

#[test]
fn partial_256_target_commit_recovers_only_its_committed_prefix() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions =
        DaemonRegionTree::initialize(&config, "principal:retention-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    for sequence in 1..=257 {
        ingest_number(&mut storage, &regions, sequence)?;
    }
    let batch = selected_batch(&storage)?;
    let intents = storage.prepare_retention_intents(&batch, &targets(&storage))?;
    assert_eq!(intents.len(), 257);
    storage.commit_retention_intent_chunk(
        &intents[..256],
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    let head = storage.projection.head_anchor();
    let suffix = intents[256].1.source;
    // The next target wave never submitted. It must retain both its import and source.
    storage.shutdown_and_flush()?;
    let reopened = StorageEngine::open(&config, Some(&dir.0))?;
    assert_eq!(reopened.projection.head_anchor(), head);
    for (_, intent, _) in &intents[..256] {
        assert!(
            reopened
                .pack_store
                .object_tombstone(&intent.source)?
                .is_some()
        );
        assert!(
            reopened
                .projection
                .snapshot_latest()
                .get_footage_import(&intent.source)
                .is_none()
        );
    }
    assert!(reopened.pack_store.object_tombstone(&suffix)?.is_none());
    assert!(reopened.pack_store.lookup(&suffix)?.is_some());
    assert!(
        reopened
            .projection
            .snapshot_latest()
            .get_footage_import(&suffix)
            .is_some()
    );
    assert_eq!(reopened.retention_candidates().len(), 1);
    reopened.shutdown_and_flush()?;
    Ok(())
}

#[test]
fn lost_retirement_receipt_fences_running_owner_until_canonical_replay() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions =
        DaemonRegionTree::initialize(&config, "principal:retention-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    ingest(&mut storage, &regions)?;
    let batch = selected_batch(&storage)?;
    let intents = storage.prepare_retention_intents(&batch, &targets(&storage))?;
    storage.commit_retention_intent_chunk(
        &intents,
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    let before_ambiguity = storage.source_custody
        .sample(storage.pack_store.deletion_snapshot())
        .ok_or("settled canonical retirement has no new custody cut")?;
    let head = storage.projection.head_anchor();
    // Model lost acknowledgement after the real canonical commit: discard only volatile
    // receipt bookkeeping, then deliver an uncertain outcome at the submission boundary.
    storage.retention_intents.clear();
    assert!(
        storage
            .accept_retention_intent_result(
                &intents,
                Err(CombinerError::SinkFailure(
                    "lost durable acknowledgement".to_owned()
                )),
            )
            .is_err()
    );
    assert!(storage.retention_reopen_required);
    assert!(!before_ambiguity.is_current());
    assert!(storage.source_custody.sample(storage.pack_store.deletion_snapshot()).is_none());
    assert!(storage.resume_committed_retention_intents().is_err());
    assert!(
        storage
            .commit_retention_deletions(&batch, regions.storage_ledger_cx(), regions.region_tree(),)
            .is_err()
    );
    assert_eq!(storage.projection.head_anchor(), head);
    assert!(
        storage
            .pack_store
            .object_tombstone(&intents[0].1.source)?
            .is_none()
    );
    storage.shutdown_and_flush()?;
    let reopened = StorageEngine::open(&config, Some(&dir.0))?;
    assert_eq!(reopened.projection.head_anchor(), head);
    assert!(!before_ambiguity.is_current());
    assert!(reopened.source_custody.sample(reopened.pack_store.deletion_snapshot()).is_some());
    assert!(
        reopened
            .pack_store
            .object_tombstone(&intents[0].1.source)?
            .is_some()
    );
    reopened.shutdown_and_flush()?;
    Ok(())
}

#[test]
fn hold_published_after_canonical_retirement_defers_recovery_until_release() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions =
        DaemonRegionTree::initialize(&config, "principal:retention-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    ingest(&mut storage, &regions)?;
    let batch = selected_batch(&storage)?;
    let tomb = batch.tombstones.first().ok_or("missing tombstone")?.clone();
    storage.commit_retention_deletions(
        &batch,
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    assert!(storage.set_candidate_hold(
        &tomb.import_id,
        "hold:after-retirement",
        true,
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?);
    storage.shutdown_and_flush()?;
    let mut reopened = StorageEngine::open(&config, Some(&dir.0))?;
    assert_eq!(reopened.retention_intents.len(), 1);
    assert!(
        reopened
            .pack_store
            .lookup(&tomb.object_digests[0])?
            .is_some()
    );
    assert!(
        reopened
            .pack_store
            .object_tombstone(&tomb.object_digests[0])?
            .is_none()
    );
    assert!(reopened.set_candidate_hold(
        &tomb.import_id,
        "hold:after-retirement",
        false,
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?);
    let released_head = reopened.projection.head_anchor();
    reopened.resume_committed_retention_intents()?;
    assert_eq!(reopened.projection.head_anchor(), released_head);
    assert_eq!(
        reopened
            .pack_store
            .object_tombstone(&tomb.object_digests[0])?,
        Some(tomb.reason_digest)
    );
    reopened.shutdown_and_flush()?;
    Ok(())
}

#[test]
fn new_source_or_metadata_references_defer_exact_intent_recovery() -> TestResult {
    for (as_metadata, import_metadata) in
        [(false, false), (true, false), (false, true), (true, true)]
    {
        let dir = TestDirectory::new()?;
        let config = manifest()?;
        let regions =
            DaemonRegionTree::initialize(&config, "principal:retention-test", TimestampNs(0))?;
        let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
        ingest(&mut storage, &regions)?;
        let batch = selected_batch(&storage)?;
        let tomb = batch.tombstones.first().ok_or("missing tombstone")?.clone();
        let meta = storage.candidate_roots[&tomb.import_id].metadata_digest;
        storage.commit_retention_deletions(
            &batch,
            regions.storage_ledger_cx(),
            regions.region_tree(),
        )?;
        let bytes = b"retained independent evidence";
        storage
            .pack_store
            .append_batch(&[PackObjectInput::new(PACK_KIND_METADATA, 0, bytes)])?;
        let referenced = if import_metadata {
            meta
        } else {
            tomb.object_digests[0]
        };
        storage.pack_store.publish_root(VirtualRootRecord::new(
            "foreign-retirement-reference",
            if as_metadata {
                ContentDigest::sha256(bytes)
            } else {
                referenced
            },
            "retained-evidence",
            1,
            1,
            1,
            TimestampNs(10),
            as_metadata.then_some(referenced),
        )?)?;
        storage.shutdown_and_flush()?;
        let mut reopened = StorageEngine::open(&config, Some(&dir.0))?;
        assert!(
            reopened
                .pack_store
                .object_tombstone(&tomb.object_digests[0])?
                .is_none()
        );
        assert!(matches!(
            reopened
                .pack_store
                .get_root(&tomb.import_id)?
                .ok_or("missing root")?
                .status,
            RootStatus::Live
        ));
        reopened.pack_store.tombstone_root(
            "foreign-retirement-reference",
            ContentDigest::sha256(b"release foreign reference"),
        )?;
        reopened.resume_committed_retention_intents()?;
        assert_eq!(
            reopened
                .pack_store
                .object_tombstone(&tomb.object_digests[0])?,
            Some(tomb.reason_digest)
        );
        assert!(
            reopened
                .pack_store
                .read_verified_with_budget(&meta, &PackReadBudget::new(64 * 1024))
                .is_ok()
        );
        reopened.shutdown_and_flush()?;
    }
    Ok(())
}

#[test]
fn staged_intent_and_legacy_absent_row_never_grant_recovery_authority() -> TestResult {
    for delete_legacy_row in [false, true] {
        let dir = TestDirectory::new()?;
        let config = manifest()?;
        let regions =
            DaemonRegionTree::initialize(&config, "principal:retention-test", TimestampNs(0))?;
        let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
        ingest(&mut storage, &regions)?;
        let batch = selected_batch(&storage)?;
        let intents = storage.prepare_retention_intents(&batch, &targets(&storage))?;
        let (digest, intent, bytes) = &intents[0];
        storage
            .pack_store
            .append_batch(&[PackObjectInput::with_digest(
                PACK_KIND_METADATA,
                0,
                bytes,
                *digest,
            )])?;
        if delete_legacy_row {
            let payload = ProjectionRecordPayload::DeletionTombstone(DeletionTombstonePayload {
                target: DeletionTarget::FootageImport(intent.source),
            })
            .encode_bytes()?;
            let payload_digest = ContentDigest::sha256(&payload);
            storage.combiner.submit(CommitProposal {
                request_digest: payload_digest,
                sensor_scope: "retention:legacy".to_owned(),
                objects: vec![OwnedPackObject::with_digest(
                    PACK_KIND_METADATA,
                    0,
                    payload,
                    payload_digest,
                )],
                batch_id_prefix: "retention-legacy".to_owned(),
                deltas: vec![EvidenceDelta {
                    delta_id: "delta:legacy-retirement".to_owned(),
                    family: FAMILY_DELETION_TOMBSTONE.to_owned(),
                    object_id: ObjectId::parse(format!(
                        "obj:retention-delete:{}",
                        intent.source.to_text()
                    ))?,
                    prior_generation: None,
                    new_generation: 1,
                    validity: CaptureInterval::new(TimestampNs(10_000), TimestampNs(10_000))?,
                    plane: Plane::Authority,
                    payload_digest,
                    witness_digest: None,
                    operation_id: None,
                }],
            })?;
        }
        let head = storage.projection.head_anchor();
        storage.shutdown_and_flush()?;
        let reopened = StorageEngine::open(&config, Some(&dir.0))?;
        assert_eq!(reopened.projection.head_anchor(), head);
        assert!(reopened.retention_intents.is_empty());
        assert!(
            reopened
                .pack_store
                .object_tombstone(&intent.source)?
                .is_none()
        );
        assert!(reopened.pack_store.lookup(&intent.source)?.is_some());
        let candidate = reopened
            .retention_candidates()
            .values()
            .next()
            .ok_or("missing candidate")?;
        if delete_legacy_row {
            assert!(
                candidate
                    .held_by
                    .iter()
                    .any(|pin| pin == UNPROVEN_RETIREMENT_BLOCKER)
            );
        } else {
            assert!(!candidate.is_pinned());
        }
        reopened.shutdown_and_flush()?;
    }
    Ok(())
}

#[test]
fn newer_reimport_and_catalog_identity_cannot_inherit_old_retirement() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions =
        DaemonRegionTree::initialize(&config, "principal:retention-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    ingest(&mut storage, &regions)?;
    let batch = selected_batch(&storage)?;
    let old_id = batch.tombstones[0].import_id.clone();
    let old = storage
        .pack_store
        .get_root(&old_id)?
        .ok_or("missing root")?
        .record;
    storage.commit_retention_deletions(
        &batch,
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    let metadata = old.metadata_digest.ok_or("missing metadata")?;
    let payload = storage
        .pack_store
        .read_verified_with_budget(&metadata, &PackReadBudget::new(64 * 1024))?;
    storage.combiner.submit(CommitProposal {
        request_digest: ContentDigest::sha256(b"newer authorized import"),
        sensor_scope: "retention:reimport-test".to_owned(),
        objects: vec![OwnedPackObject::with_digest(
            PACK_KIND_METADATA,
            0,
            payload,
            metadata,
        )],
        batch_id_prefix: "retention-reimport".to_owned(),
        deltas: vec![EvidenceDelta {
            delta_id: "delta:newer-import".to_owned(),
            family: fss_projection_store::FAMILY_FOOTAGE_IMPORT.to_owned(),
            object_id: ObjectId::parse("obj:test:newer-import")?,
            prior_generation: None,
            new_generation: 1,
            validity: CaptureInterval::new(TimestampNs(10), TimestampNs(10))?,
            plane: Plane::Authority,
            payload_digest: metadata,
            witness_digest: None,
            operation_id: None,
        }],
    })?;
    let new_id = "gop:retention:1:99999";
    storage.pack_store.publish_root(VirtualRootRecord::new(
        new_id,
        old.root_digest,
        old.kind,
        old.child_count,
        old.total_payload_bytes,
        old.generation + 1,
        old.created_at_ns,
        old.metadata_digest,
    )?)?;
    let head = storage.projection.head_anchor();
    storage.shutdown_and_flush()?;
    let reopened = StorageEngine::open(&config, Some(&dir.0))?;
    assert_eq!(reopened.projection.head_anchor(), head);
    assert!(
        reopened
            .projection
            .snapshot_latest()
            .get_footage_import(&old.root_digest)
            .is_some()
    );
    assert!(
        reopened
            .pack_store
            .object_tombstone(&old.root_digest)?
            .is_none()
    );
    for id in [old_id.as_str(), new_id] {
        assert!(matches!(
            reopened
                .pack_store
                .get_root(id)?
                .ok_or("missing live import")?
                .status,
            RootStatus::Live
        ));
    }
    assert_eq!(reopened.retention_intents.len(), 1);
    reopened.shutdown_and_flush()?;
    Ok(())
}

#[test]
fn catalog_prefix_failure_resumes_original_reasons_and_preserves_metadata() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions =
        DaemonRegionTree::initialize(&config, "principal:retention-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    ingest(&mut storage, &regions)?;
    // Repeated identical bytes produce another immutable root for the same source.
    ingest(&mut storage, &regions)?;
    let batch = selected_batch(&storage)?;
    assert_eq!(batch.tombstones.len(), 2);
    storage.commit_retention_deletions(
        &batch,
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    let first = &batch.tombstones[0];
    storage
        .pack_store
        .tombstone_root(&first.import_id, first.reason_digest)?;
    assert!(
        storage
            .pack_store
            .object_tombstone(&first.object_digests[0])?
            .is_none()
    );
    let head = storage.projection.head_anchor();
    storage.shutdown_and_flush()?;
    let reopened = StorageEngine::open(&config, Some(&dir.0))?;
    assert_eq!(reopened.projection.head_anchor(), head);
    for tomb in &batch.tombstones {
        assert!(matches!(
            reopened.pack_store.get_root(&tomb.import_id)?.ok_or("missing retired root")?.status,
            RootStatus::Tombstoned { reason_digest, .. } if reason_digest == tomb.reason_digest
        ));
    }
    assert_eq!(
        reopened
            .pack_store
            .object_tombstone(&first.object_digests[0])?,
        Some(first.reason_digest)
    );
    reopened.shutdown_and_flush()?;
    Ok(())
}

#[test]
fn metadata_hold_protects_source_after_canonical_retirement() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions =
        DaemonRegionTree::initialize(&config, "principal:retention-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    ingest(&mut storage, &regions)?;
    let batch = selected_batch(&storage)?;
    let tomb = batch.tombstones[0].clone();
    let metadata = storage.candidate_roots[&tomb.import_id].metadata_digest;
    storage.commit_retention_deletions(
        &batch,
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    let (object, delta) = storage.hold_delta(
        "hold:import-metadata".to_owned(),
        "test:metadata".to_owned(),
        metadata,
        true,
        TimestampNs(20),
    )?;
    storage.combiner.submit(CommitProposal {
        request_digest: delta.payload_digest,
        sensor_scope: "retention:metadata-hold".to_owned(),
        objects: vec![object],
        deltas: vec![delta],
        batch_id_prefix: "metadata-hold".to_owned(),
    })?;
    storage.shutdown_and_flush()?;
    let mut reopened = StorageEngine::open(&config, Some(&dir.0))?;
    assert!(
        reopened
            .pack_store
            .object_tombstone(&tomb.object_digests[0])?
            .is_none()
    );
    let (object, delta) = reopened.hold_delta(
        "hold:import-metadata".to_owned(),
        "test:metadata".to_owned(),
        metadata,
        false,
        TimestampNs(30),
    )?;
    reopened.combiner.submit(CommitProposal {
        request_digest: delta.payload_digest,
        sensor_scope: "retention:metadata-hold".to_owned(),
        objects: vec![object],
        deltas: vec![delta],
        batch_id_prefix: "metadata-release".to_owned(),
    })?;
    reopened.refresh_retention_pins()?;
    reopened.resume_committed_retention_intents()?;
    assert_eq!(
        reopened
            .pack_store
            .object_tombstone(&tomb.object_digests[0])?,
        Some(tomb.reason_digest)
    );
    assert!(
        reopened
            .pack_store
            .read_verified_with_budget(&metadata, &PackReadBudget::new(64 * 1024))
            .is_ok()
    );
    reopened.shutdown_and_flush()?;
    Ok(())
}

#[test]
fn grouped_metadata_blocker_cannot_be_bypassed_by_legacy_root_cleanup() -> TestResult {
    for retired_count in [1, 2] {
        for catalog_reference in [false, true] {
            let dir = TestDirectory::new()?;
            let config = manifest()?;
            let regions =
                DaemonRegionTree::initialize(&config, "principal:retention-test", TimestampNs(0))?;
            let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
            ingest(&mut storage, &regions)?;
            // The same source stream/frame is imported under a second sensor identity:
            // media bytes deduplicate, but the two immutable import descriptors differ.
            ingest_for_sensor(&mut storage, &regions, 1, "sensor:retention-alias")?;
            let batch = selected_batch(&storage)?;
            assert_eq!(batch.tombstones.len(), 2);
            let first = batch.tombstones[0].clone();
            let second = batch.tombstones[1].clone();
            assert_eq!(first.object_digests, second.object_digests);
            let meta_a = storage.candidate_roots[&first.import_id].metadata_digest;
            let meta_b = storage.candidate_roots[&second.import_id].metadata_digest;
            assert_ne!(meta_a, meta_b);
            storage.commit_retention_deletions(
                &batch,
                regions.storage_ledger_cx(),
                regions.region_tree(),
            )?;
            for tomb in &batch.tombstones[..retired_count] {
                storage
                    .pack_store
                    .tombstone_root(&tomb.import_id, tomb.reason_digest)?;
            }
            if catalog_reference {
                let descriptor = b"grouped source evidence";
                storage.pack_store.append_batch(&[PackObjectInput::new(
                    PACK_KIND_METADATA,
                    0,
                    descriptor,
                )])?;
                storage.pack_store.publish_root(VirtualRootRecord::new(
                    "foreign-group-metadata",
                    ContentDigest::sha256(descriptor),
                    "evidence",
                    1,
                    1,
                    1,
                    TimestampNs(10),
                    Some(meta_b),
                )?)?;
            } else {
                let (object, delta) = storage.hold_delta(
                    "hold:second-root-metadata".to_owned(),
                    "test:group".to_owned(),
                    meta_b,
                    true,
                    TimestampNs(20),
                )?;
                storage.combiner.submit(CommitProposal {
                    request_digest: delta.payload_digest,
                    sensor_scope: "retention:group-hold".to_owned(),
                    objects: vec![object],
                    deltas: vec![delta],
                    batch_id_prefix: "group-hold".to_owned(),
                })?;
            }
            storage.shutdown_and_flush()?;
            let mut reopened = StorageEngine::open(&config, Some(&dir.0))?;
            assert_eq!(reopened.retention_intents.len(), 1);
            assert!(
                reopened
                    .pack_store
                    .object_tombstone(&first.object_digests[0])?
                    .is_none()
            );
            assert!(
                reopened
                    .pack_store
                    .lookup(&first.object_digests[0])?
                    .is_some()
            );
            // Exercise both reconciliation paths repeatedly, including the legacy path.
            reopened.resume_committed_retention_intents()?;
            reopened.resume_pending_retention_deletions()?;
            assert!(
                reopened
                    .pack_store
                    .object_tombstone(&first.object_digests[0])?
                    .is_none()
            );
            if catalog_reference {
                reopened.pack_store.tombstone_root(
                    "foreign-group-metadata",
                    ContentDigest::sha256(b"release group reference"),
                )?;
            } else {
                let (object, delta) = reopened.hold_delta(
                    "hold:second-root-metadata".to_owned(),
                    "test:group".to_owned(),
                    meta_b,
                    false,
                    TimestampNs(30),
                )?;
                reopened.combiner.submit(CommitProposal {
                    request_digest: delta.payload_digest,
                    sensor_scope: "retention:group-hold".to_owned(),
                    objects: vec![object],
                    deltas: vec![delta],
                    batch_id_prefix: "group-release".to_owned(),
                })?;
            }
            reopened.refresh_retention_pins()?;
            reopened.resume_committed_retention_intents()?;
            assert_eq!(
                reopened
                    .pack_store
                    .object_tombstone(&first.object_digests[0])?,
                Some(first.reason_digest)
            );
            assert!(
                reopened
                    .pack_store
                    .read_verified_with_budget(&meta_a, &PackReadBudget::new(64 * 1024))
                    .is_ok()
            );
            assert!(
                reopened
                    .pack_store
                    .read_verified_with_budget(&meta_b, &PackReadBudget::new(64 * 1024))
                    .is_ok()
            );
            reopened.shutdown_and_flush()?;
        }
    }
    Ok(())
}
