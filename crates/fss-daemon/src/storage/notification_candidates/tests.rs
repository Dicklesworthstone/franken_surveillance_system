#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::{
    CaptureInterval, EventEvidence, EventKind, EvidenceClass, EvidenceEdgeRelation,
    ProbabilityInterval, SensorId, StreamId, TimestampNs,
};
use fss_object::HostSpoolIo;
use fss_pack::{MediaCodec, PACK_RECORD_HEADER_LEN};
use fss_projection_store::{FootageQueryFilter, ProjectionStore};
use fss_reference::ingest::model_pool::FramePixelInput;
use fss_reference::policy_decision_path;

use super::*;
use crate::manifest::{CameraAdapterKind, SiteManifest};
use crate::regions::DaemonRegionTree;
use crate::sensor::CameraFrame;
use crate::storage::StorageCommitReceipt;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Result<Self, std::io::Error> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "fss-notification-candidates-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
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

fn manifest() -> Result<SiteManifest, DaemonError> {
    SiteManifest::parse_json(
        r#"{
        "schema": "fss.site_manifest.v1", "site_id": "site-notification-candidates",
        "ring_cap_bytes": 1048576, "retain_hot_ns": 1000,
        "soft_watermark_pct": 75, "hard_watermark_pct": 95,
        "pack_target_bytes": 65536, "scrub_budget_bytes_per_tick": 1048576,
        "cameras": [{
            "sensor_id": "sensor:event", "adapter": "synthetic",
            "endpoint": "synthetic://event", "secret_id": "secret:event:a",
            "priority_tier": "standard", "zone_id": "yard", "dimensions": [32, 32],
            "failure_domains": ["power:a"], "gop_frames": 4
        }]
    }"#,
    )
}

fn event(
    id: &str,
    state: EventState,
    action: ReferencePolicyAction,
) -> Result<EventHypothesis, Box<dyn std::error::Error>> {
    let event_id = EventId::parse(id)?;
    let evidence = ["sensor:a", "sensor:b"]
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
    let decision_path = policy_decision_path(&event_id, &evidence, state, action);
    Ok(EventHypothesis {
        schema: EventHypothesis::SCHEMA.to_owned(),
        event_id,
        revision: 1,
        supersedes: None,
        state,
        kind: EventKind::UnknownPresence,
        interval: CaptureInterval::new(TimestampNs(1), TimestampNs(1))?,
        uncertainty_reason: None,
        zone_ids: vec!["yard".to_owned()],
        track_ids: Vec::new(),
        probability: ProbabilityInterval::new(0.0, 1.0)?,
        evidence,
        model_receipts: Vec::new(),
        decision_path,
    })
}

fn successor(
    prior: &EventHypothesis,
    state: EventState,
    action: ReferencePolicyAction,
) -> EventHypothesis {
    let mut next = prior.clone();
    next.revision += 1;
    next.supersedes = Some(prior.revision_digest());
    next.state = state;
    next.interval = CaptureInterval {
        earliest: TimestampNs(next.revision as i128),
        latest: TimestampNs(next.revision as i128),
    };
    next.evidence[0].digest = ContentDigest::sha256(
        format!("{}:revision:{}", next.event_id.as_str(), next.revision).as_bytes(),
    );
    next.decision_path = policy_decision_path(&next.event_id, &next.evidence, next.state, action);
    next
}

fn commit(
    storage: &mut StorageEngine,
    regions: &DaemonRegionTree,
    event: &EventHypothesis,
) -> Result<StorageCommitReceipt, DaemonError> {
    retain_event_source(storage, regions, event)?;
    storage.commit_event_hypothesis(
        event,
        vec![SensorId::parse("sensor:event")?],
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )
}

/// Corroborated fixture events use the real GOP publisher and canonical source holds.
/// Reuse existing interval coverage so an exact event retry introduces no source commit.
fn retain_event_source(
    storage: &mut StorageEngine,
    regions: &DaemonRegionTree,
    event: &EventHypothesis,
) -> Result<(), DaemonError> {
    if event.state != EventState::Corroborated {
        return Ok(());
    }
    let sensor = SensorId::parse("sensor:event")?;
    let source = storage.projection().try_snapshot_latest()?.query_footage(
        &FootageQueryFilter {
            sensor: Some(sensor.clone()),
            from_ns: Some(event.interval.earliest.0),
            through_ns: Some(event.interval.latest.0),
            completed_only: true,
            ..FootageQueryFilter::default()
        },
        1,
    );
    if !source.entries.is_empty() {
        return Ok(());
    }
    let luma = vec![0; 32 * 32];
    let mut encoded_payload = b"FSSA".to_vec();
    encoded_payload.extend_from_slice(&event.revision.to_be_bytes());
    encoded_payload.extend_from_slice(&10_000_u64.to_be_bytes());
    encoded_payload.extend_from_slice(&luma);
    let source_digest = ContentDigest::sha256(&encoded_payload);
    let frame = CameraFrame {
        sensor_id: sensor,
        stream_generation: 10_000,
        stream_id: StreamId::parse("stream:notification-fixture:g10000")?,
        sequence: event.revision,
        media_pts_ns: event.interval.latest.0,
        host_receive_ns: event.interval.latest.0,
        rtt_jitter_ns: 0,
        node_clock_uncertainty_ns: 0,
        codec: MediaCodec::H264,
        is_keyframe: true,
        discontinuity_before: false,
        dimensions: [32, 32],
        encoded_payload,
        pixels: FramePixelInput::Luma { pixels: luma },
        source_digest,
        zone_id: "yard".to_owned(),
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

fn page(
    storage: &StorageEngine,
    regions: &DaemonRegionTree,
    cursor: Option<&EventId>,
    watermark: u64,
    limit: usize,
) -> Result<NotificationCandidatePage, DaemonError> {
    storage.verified_notification_candidates(
        cursor,
        watermark,
        None,
        limit,
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )
}

fn corrupt_metadata(storage: &StorageEngine, digest: ContentDigest) -> TestResult {
    let location = storage
        .pack_store
        .lookup(&digest)?
        .ok_or("missing event object")?;
    let path = storage
        .pack_store
        .packs_dir()
        .join(location.pack_id.file_name());
    let mut file = OpenOptions::new().write(true).open(path)?;
    file.seek(SeekFrom::Start(
        location.offset + PACK_RECORD_HEADER_LEN as u64,
    ))?;
    file.write_all(&[0xff])?;
    file.sync_all()?;
    Ok(())
}

#[test]
fn discovery_pages_current_heads_in_bounded_event_id_order() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions =
        DaemonRegionTree::initialize(&config, "principal:notification-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    for id in ["event:c", "event:a", "event:b"] {
        commit(
            &mut storage,
            &regions,
            &event(id, EventState::Indeterminate, ReferencePolicyAction::Hold)?,
        )?;
    }
    let before = storage.projection.head_anchor();
    let mut cursor = None;
    for id in ["event:a", "event:b", "event:c"] {
        let result = page(&storage, &regions, cursor.as_ref(), 0, 1)?;
        assert_eq!(result.anchor, before);
        assert_eq!(result.entries.len(), 1);
        assert_eq!(result.entries[0].candidate.event_id.as_str(), id);
        assert!(!result.entries[0].eligible_for_notification);
        assert!(!result.entries[0].candidate.prepare_alert);
        cursor = result.next_cursor;
        assert_eq!(cursor.is_none(), id == "event:c");
    }
    assert!(page(&storage, &regions, None, 0, 0).is_err());
    assert!(
        page(
            &storage,
            &regions,
            None,
            0,
            MAX_NOTIFICATION_CANDIDATE_PAGE + 1,
        )
        .is_err()
    );
    assert_eq!(storage.projection.head_anchor(), before);
    Ok(())
}

#[test]
fn restart_recovers_exact_current_event_and_original_receipt() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions =
        DaemonRegionTree::initialize(&config, "principal:notification-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    let eligible = event(
        "event:a",
        EventState::Corroborated,
        ReferencePolicyAction::PrepareAlert,
    )?;
    let receipt = commit(&mut storage, &regions, &eligible)?;
    commit(
        &mut storage,
        &regions,
        &event(
            "event:z",
            EventState::Indeterminate,
            ReferencePolicyAction::Hold,
        )?,
    )?;
    let before = storage.projection.head_anchor();
    drop(storage);
    let reopened = StorageEngine::open(&config, Some(&dir.0))?;
    let result = page(&reopened, &regions, None, 0, 32)?;
    let verified = result.entries.first().ok_or("missing recovered event")?;
    let candidate = &verified.candidate;
    assert!(verified.eligible_for_notification);
    assert!(candidate.prepare_alert);
    assert_eq!(candidate.event_id, eligible.event_id);
    assert_eq!(candidate.event_revision, eligible.revision);
    assert_eq!(candidate.event_digest, eligible.revision_digest());
    assert_eq!(
        candidate.decision_fingerprint,
        eligible.decision_path.fingerprint
    );
    assert_eq!(candidate.commit_sequence, receipt.commit_sequence);
    assert_eq!(candidate.history_root, receipt.history_root);
    assert_eq!(candidate.state_root, receipt.authority_root);
    assert!(candidate.commit_sequence < result.anchor.commit_sequence);
    assert_eq!(reopened.projection.head_anchor(), before);
    Ok(())
}

#[test]
fn corroboration_requires_exact_committed_prepare_alert_decision() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions =
        DaemonRegionTree::initialize(&config, "principal:notification-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    let held = event(
        "event:hold",
        EventState::Corroborated,
        ReferencePolicyAction::Hold,
    )?;
    let mut wrong_generation = event(
        "event:wrong-generation",
        EventState::Corroborated,
        ReferencePolicyAction::PrepareAlert,
    )?;
    wrong_generation.decision_path.policy_generation = ContentDigest::sha256(b"unknown policy");
    for revision in [&held, &wrong_generation] {
        commit(&mut storage, &regions, revision)?;
    }
    let result = page(&storage, &regions, None, 0, 32)?;
    assert_eq!(result.entries.len(), 2);
    assert!(result.entries.iter().all(|entry| {
        entry.candidate.state == EventState::Corroborated
            && !entry.eligible_for_notification
            && !entry.candidate.prepare_alert
    }));
    Ok(())
}

#[test]
fn current_held_and_terminal_successors_replace_earlier_eligible_heads() -> TestResult {
    for next_state in [
        EventState::Corroborated,
        EventState::Indeterminate,
        EventState::Rejected,
    ] {
        let dir = TestDirectory::new()?;
        let config = manifest()?;
        let regions =
            DaemonRegionTree::initialize(&config, "principal:notification-test", TimestampNs(0))?;
        let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
        let first = event(
            "event:continuing",
            EventState::Corroborated,
            ReferencePolicyAction::PrepareAlert,
        )?;
        let first_receipt = commit(&mut storage, &regions, &first)?;
        let next = successor(&first, next_state, ReferencePolicyAction::Hold);
        let next_receipt = commit(&mut storage, &regions, &next)?;
        let current = |event: &EventHypothesis, receipt: &StorageCommitReceipt| {
            storage.notification_retry_is_current(
                event,
                receipt,
                regions.storage_ledger_cx(),
                regions.region_tree(),
            )
        };
        assert!(!current(&first, &first_receipt)?);
        assert!(current(&next, &next_receipt)?);
        assert!(current(&next, &first_receipt).is_err());
        assert!(current(&first, &next_receipt).is_err());
        let mut changed = next.clone();
        changed.evidence[0].digest = ContentDigest::sha256(b"changed immutable revision");
        assert!(current(&changed, &next_receipt).is_err());
        let mut absent = next.clone();
        absent.event_id = EventId::parse("event:missing")?;
        assert!(current(&absent, &next_receipt).is_err());
        let result = page(&storage, &regions, None, first_receipt.commit_sequence, 32)?;
        assert_eq!(result.entries.len(), 1);
        let entry = &result.entries[0];
        assert_eq!(entry.candidate.event_revision, 2);
        assert_eq!(entry.candidate.event_digest, next.revision_digest());
        assert_eq!(entry.candidate.state, next_state);
        assert_eq!(
            entry.candidate.commit_sequence,
            next_receipt.commit_sequence
        );
        assert!(!entry.eligible_for_notification);
        assert!(!entry.candidate.prepare_alert);
        assert!(entry.missed_first.is_none());

        let empty =
            DurableNotificationOutbox::open(&dir.0, storage.site_id(), Arc::new(HostSpoolIo))?;
        let recover = || {
            storage.verified_notification_candidates(
                None,
                0,
                Some(&empty),
                1,
                regions.storage_ledger_cx(),
                regions.region_tree(),
            )
        };
        let recovered = recover()?;
        let earlier = recovered.entries[0]
            .missed_first
            .as_ref()
            .ok_or("missing earlier eligible revision")?;
        assert_eq!(earlier.event_digest, first.revision_digest());
        assert_eq!(earlier.commit_sequence, first_receipt.commit_sequence);
        assert_eq!(earlier.history_root, first_receipt.history_root);
        assert_eq!(earlier.state_root, first_receipt.authority_root);
        assert_eq!(recovered.entries[0].candidate, entry.candidate);
        corrupt_metadata(&storage, first.revision_digest())?;
        let refused = recover()?;
        assert!(refused.entries.is_empty());
        assert_eq!(refused.refusals.len(), 1);
    }
    Ok(())
}

#[test]
fn watermark_skips_old_heads_without_stalling_cursor_or_losing_earlier_updates() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions =
        DaemonRegionTree::initialize(&config, "principal:notification-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    let first = event(
        "event:a",
        EventState::Indeterminate,
        ReferencePolicyAction::Hold,
    )?;
    commit(&mut storage, &regions, &first)?;
    commit(
        &mut storage,
        &regions,
        &event(
            "event:z",
            EventState::Indeterminate,
            ReferencePolicyAction::Hold,
        )?,
    )?;
    let sweep_start_sequence = storage.projection.head_anchor().commit_sequence;
    let skipped = page(&storage, &regions, None, sweep_start_sequence, 1)?;
    assert!(skipped.entries.is_empty());
    assert_eq!(skipped.next_cursor.as_ref(), Some(&first.event_id));
    let next = successor(
        &first,
        EventState::Corroborated,
        ReferencePolicyAction::PrepareAlert,
    );
    let next_receipt = commit(&mut storage, &regions, &next)?;
    let end = page(
        &storage,
        &regions,
        skipped.next_cursor.as_ref(),
        sweep_start_sequence,
        1,
    )?;
    assert!(end.entries.is_empty());
    assert!(end.next_cursor.is_none());
    assert!(end.anchor.commit_sequence > sweep_start_sequence);
    // Advance only to the sweep's starting sequence: the earlier ID changed mid-sweep.
    let next_sweep = page(&storage, &regions, None, sweep_start_sequence, 1)?;
    assert_eq!(next_sweep.entries.len(), 1);
    assert_eq!(
        next_sweep.entries[0].candidate.commit_sequence,
        next_receipt.commit_sequence
    );
    assert!(next_sweep.entries[0].eligible_for_notification);
    Ok(())
}

#[test]
fn corrupt_head_or_predecessor_is_isolated_without_admitting_its_candidate() -> TestResult {
    for (revision, projection_payload) in [(1, false), (1, true), (2, false)] {
        let dir = TestDirectory::new()?;
        let config = manifest()?;
        let regions =
            DaemonRegionTree::initialize(&config, "principal:notification-test", TimestampNs(0))?;
        let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
        commit(
            &mut storage,
            &regions,
            &event(
                "event:a-valid",
                EventState::Indeterminate,
                ReferencePolicyAction::Hold,
            )?,
        )?;
        let first = event(
            "event:z-corrupt",
            EventState::Corroborated,
            ReferencePolicyAction::PrepareAlert,
        )?;
        commit(&mut storage, &regions, &first)?;
        let next = successor(
            &first,
            EventState::Corroborated,
            ReferencePolicyAction::PrepareAlert,
        );
        let receipt = commit(&mut storage, &regions, &next)?;
        let snapshot = storage.projection.try_snapshot_latest()?;
        let row = snapshot
            .get_event_revision(&first.event_id, revision)
            .ok_or("missing event revision")?;
        let digest = if projection_payload {
            row.revision_digest
        } else {
            row.event_root
        };
        let before = snapshot.anchor();
        corrupt_metadata(&storage, digest)?;
        let result = page(&storage, &regions, None, 0, 32)?;
        assert_eq!(result.entries.len(), 1);
        assert_eq!(
            result.entries[0].candidate.event_id.as_str(),
            "event:a-valid"
        );
        assert_eq!(result.refusals.len(), 1);
        assert_eq!(result.refusals[0].event_id, next.event_id);
        assert_eq!(result.refusals[0].commit_sequence, receipt.commit_sequence);
        assert_eq!(result.refusals[0].error_id, "ERR-DAEMON-STORAGE-001");
        assert!(result.next_cursor.is_none());
        assert_eq!(storage.projection.head_anchor(), before);
    }
    Ok(())
}

#[test]
fn skipped_old_heads_do_not_reread_retained_metadata() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions =
        DaemonRegionTree::initialize(&config, "principal:notification-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    let first = event(
        "event:a",
        EventState::Indeterminate,
        ReferencePolicyAction::Hold,
    )?;
    let receipt = commit(&mut storage, &regions, &first)?;
    corrupt_metadata(&storage, first.revision_digest())?;
    let result = page(&storage, &regions, None, receipt.commit_sequence, 1)?;
    assert!(result.entries.is_empty());
    assert!(result.next_cursor.is_none());
    // A fresh sweep with no watermark must prove custody and therefore withholds this head.
    let fresh = page(&storage, &regions, None, 0, 1)?;
    assert!(fresh.entries.is_empty());
    assert_eq!(fresh.refusals.len(), 1);
    assert_eq!(fresh.refusals[0].event_id, first.event_id);
    Ok(())
}

#[test]
fn exact_observed_reference_is_deduplicated_without_claiming_fresh_custody() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions =
        DaemonRegionTree::initialize(&config, "principal:notification-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    let first = event(
        "event:a",
        EventState::Corroborated,
        ReferencePolicyAction::PrepareAlert,
    )?;
    commit(&mut storage, &regions, &first)?;
    let verified = page(&storage, &regions, None, 0, 1)?
        .entries
        .pop()
        .ok_or("missing initial candidate")?;
    let mut observed =
        DurableNotificationOutbox::open(&dir.0, storage.site_id(), Arc::new(HostSpoolIo))?;
    observed.observe(verified.candidate)?;
    corrupt_metadata(&storage, first.revision_digest())?;
    let before = storage.projection.head_anchor();
    let skipped = storage.verified_notification_candidates(
        None,
        0,
        Some(&observed),
        1,
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    assert!(skipped.entries.is_empty());
    assert!(skipped.refusals.is_empty());
    assert!(skipped.next_cursor.is_none());
    // No candidate was returned: the skip is not a fresh proof of the unreadable bytes.
    let fresh = page(&storage, &regions, None, 0, 1)?;
    assert!(fresh.entries.is_empty());
    assert_eq!(fresh.refusals.len(), 1);
    assert_eq!(fresh.refusals[0].event_id, first.event_id);
    assert_eq!(storage.projection.head_anchor(), before);
    Ok(())
}

#[test]
fn observed_older_revision_never_skips_verifying_changed_current_head() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions =
        DaemonRegionTree::initialize(&config, "principal:notification-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    let first = event(
        "event:a",
        EventState::Corroborated,
        ReferencePolicyAction::PrepareAlert,
    )?;
    commit(&mut storage, &regions, &first)?;
    let verified = page(&storage, &regions, None, 0, 1)?
        .entries
        .pop()
        .ok_or("missing initial candidate")?;
    let mut observed =
        DurableNotificationOutbox::open(&dir.0, storage.site_id(), Arc::new(HostSpoolIo))?;
    observed.observe(verified.candidate)?;
    let next = successor(
        &first,
        EventState::Corroborated,
        ReferencePolicyAction::Hold,
    );
    commit(&mut storage, &regions, &next)?;
    let changed = storage.verified_notification_candidates(
        None,
        0,
        Some(&observed),
        1,
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    assert_eq!(changed.entries.len(), 1);
    assert_eq!(changed.entries[0].candidate.event_revision, 2);
    assert!(!changed.entries[0].eligible_for_notification);
    assert!(changed.entries[0].missed_first.is_none());
    corrupt_metadata(&storage, next.revision_digest())?;
    let refused = storage.verified_notification_candidates(
        None,
        0,
        Some(&observed),
        1,
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    assert!(refused.entries.is_empty());
    assert_eq!(refused.refusals.len(), 1);
    assert_eq!(refused.refusals[0].event_id, next.event_id);
    Ok(())
}

#[test]
fn shared_authority_and_store_failures_are_not_per_incident_refusals() {
    use fss_projection_store::{CombinerError, ProjectionError};

    for error in [
        invalid("event query and canonical publication anchors differ"),
        invalid("event publication anchor changed during admission"),
        invalid("an unrecognized future admission failure"),
        DaemonError::Combiner(CombinerError::Cancelled),
        DaemonError::Combiner(CombinerError::LockPoisoned),
        DaemonError::Projection(ProjectionError::InvalidRequest("projection unavailable")),
        DaemonError::LockPoisoned {
            component: "retention_gate",
        },
        DaemonError::Pack(PackError::LockPoisoned),
        DaemonError::Pack(PackError::Cancelled),
        DaemonError::Pack(PackError::StoreLocked),
        DaemonError::Pack(PackError::CorruptIndex {
            detail: "corrupt shared index".into(),
        }),
        DaemonError::Pack(PackError::CorruptCatalog {
            detail: "corrupt shared catalog".into(),
        }),
        DaemonError::Pack(PackError::Io {
            operation: PackIoOperation::Read,
            kind: std::io::ErrorKind::Other,
            detail: "shared device failure".into(),
        }),
    ] {
        assert!(
            !is_head_local_refusal(&error),
            "shared failure was swallowed: {error}"
        );
    }
}
