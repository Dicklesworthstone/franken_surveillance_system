#![forbid(unsafe_code)]
//! Supervisor recovery of committed notification candidates without external effects.

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use fss_core::{
    CaptureInterval, ContentDigest, DeltaPriority, EventEvidence, EventHypothesis, EventId,
    EventKind, EventState, EvidenceClass, EvidenceEdgeRelation, MeaningfulDeltaClass, PrincipalId,
    ProbabilityInterval, SensorId, StreamId, TimestampNs,
};
use fss_ipc::{DeltaSubscriptionItem, IpcClient, IpcClientConfig, StreamEndReason};
use fss_object::SPOOL_OBJECTS_DIR;
use fss_pack::{MediaCodec, PACK_RECORD_HEADER_LEN};
use fss_projection_store::FootageQueryFilter;
use fss_reference::ingest::model_pool::FramePixelInput;
use fss_reference::{ReferencePolicyAction, policy_decision_path};
use fss_runtime::effect_journal::EffectPersistenceError;

use crate::DaemonRuntimeDescriptor;
use crate::error::DaemonError;
use crate::manifest::{CameraAdapterKind, SiteManifest};
use crate::notification_outbox::{DurableNotificationOutbox, NotificationOutboxReport};
use crate::sensor::{
    CameraFrame, SensorDriver, SyntheticCameraControl, SyntheticCameraDriver, SyntheticFrameSpec,
};
use crate::storage::StorageCommitReceipt;
use crate::supervisor::{DaemonStartConfig, DaemonSupervisor};

type TestResult = Result<(), Box<dyn std::error::Error>>;
const START_NS: i128 = 1_700_000_000_000_000_000;

#[test]
fn dispatch_setup_failures_do_not_expose_configuration_or_queue_depth() -> TestResult {
    use fss_core::{CanonicalDecode, CanonicalEncode};
    use fss_ipc::DeltaEventSummary;

    let mut public_digest = None;
    for reason in [
        "standing_alerts_vault_unconfigured active_rules=3 action=fail_closed_skip",
        "standing_alert_journal_unavailable error_id=ERR-TEST pending=5",
        "standing_alert_vault_unlock_failed error_id=ERR-TEST action=deferred pending=7 retries=2",
    ] {
        let (base, detail) = super::dispatch_blocked(format_args!("{reason}"));
        assert_eq!(base.delta_class, MeaningfulDeltaClass::Obligation);
        assert_eq!(base.priority, DeltaPriority::High);
        assert_eq!(
            base.summary,
            "standing_alerts_step status=review delivery=unknown"
        );
        assert_eq!(base.digest(), *public_digest.get_or_insert(base.digest()));
        assert_eq!(detail.summary, format!("{} reason={reason}", base.summary));
        let encoded = detail.try_canonical_bytes()?;
        assert_eq!(DeltaEventSummary::from_canonical_bytes(&encoded)?, detail);
    }
    Ok(())
}

#[test]
fn dispatch_follow_preserves_uncertainty_refusals_and_delivery_boundaries() -> TestResult {
    use crate::standing_alerts::StandingAlertDispatchReport as Report;
    use fss_core::{CanonicalDecode, CanonicalEncode};
    use fss_ipc::DeltaEventSummary;

    let deferred = Report {
        deferred_remaining: 1,
        ..Report::default()
    };
    assert!(super::dispatch_delta(&deferred).is_none());
    let accepted = Report {
        attempted: 1,
        delivered: 1,
        ..Report::default()
    };
    let (base, detail) = super::dispatch_delta(&accepted).ok_or("missing acceptance")?;
    assert_eq!(base.delta_class, MeaningfulDeltaClass::Obligation);
    assert_eq!(base.priority, DeltaPriority::Normal);
    assert!(detail.summary.contains("adapter_accepted=1"));
    assert!(detail.summary.contains("delivery=unknown"));
    assert!(!detail.summary.contains("delivered="));
    assert!(!base.summary.contains("attempted="));

    let mixed = Report {
        attempted: 4,
        indeterminate: 1,
        failed_before_send: 2,
        retry_queue_full: 1,
        retry_unconfirmed: 1,
        ..accepted
    };
    let (base, detail) = super::dispatch_delta(&mixed).ok_or("lost ambiguous send")?;
    for view in [&base, &detail] {
        assert_eq!(view.delta_class, MeaningfulDeltaClass::EffectUncertainty);
        assert_eq!(view.priority, DeltaPriority::Critical);
        assert!(view.summary.contains("reconcile_before_retry"));
        assert!(view.summary.contains("delivery=unknown"));
        let bytes = view.try_canonical_bytes()?;
        assert_eq!(&DeltaEventSummary::from_canonical_bytes(&bytes)?, view);
    }
    for field in [
        "indeterminate=1",
        "retry_queue_full=1",
        "retry_unconfirmed=1",
    ] {
        assert!(detail.summary.contains(field));
        assert!(!base.summary.contains(field));
    }

    // Each refusal alone warrants an update, including failures before any I/O.
    for (i, field) in [
        "skipped_revoked=1",
        "skipped_no_vault=1",
        "skipped_trust=1",
        "skipped_scope=1",
        "skipped_authority=1",
    ]
    .into_iter()
    .enumerate()
    {
        let mut report = Report::default();
        *[
            &mut report.skipped_revoked,
            &mut report.skipped_no_vault,
            &mut report.skipped_trust_error,
            &mut report.skipped_scope_error,
            &mut report.skipped_authority,
        ][i] = 1;
        let (base, detail) = super::dispatch_delta(&report).ok_or("lost refusal")?;
        assert_eq!(base.priority, DeltaPriority::High);
        assert!(base.delta_class.is_non_coalescible());
        assert!(detail.summary.contains(field));
        assert!(!base.summary.contains(field));
    }
    Ok(())
}

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Result<Self, std::io::Error> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let base = if std::env::temp_dir().as_os_str().len() > 40 && Path::new("/tmp").is_dir() {
            PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let path = base.join(format!(
            "fss-sn-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&path)?;
        Ok(Self(path.canonicalize()?))
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn start(
    dir: &TestDirectory,
) -> Result<(DaemonSupervisor, Arc<SyntheticCameraControl>), Box<dyn std::error::Error>> {
    start_with_ipc(dir, false)
}

fn start_with_ipc(
    dir: &TestDirectory,
    enable_ipc: bool,
) -> Result<(DaemonSupervisor, Arc<SyntheticCameraControl>), Box<dyn std::error::Error>> {
    let root = crate::telemetry::escape_json(&dir.0.to_string_lossy());
    let manifest = SiteManifest::parse_json(&format!(
        r#"{{
            "schema":"fss.site_manifest.v1",
            "site_id":"site-supervisor-notifications",
            "deployment_root":"{root}",
            "ring_cap_bytes":67108864,
            "retain_hot_ns":86400000000000,
            "soft_watermark_pct":75,
            "hard_watermark_pct":95,
            "pack_target_bytes":65536,
            "scrub_budget_bytes_per_tick":1048576,
            "cameras":[{{
                "sensor_id":"sensor:event",
                "adapter":"synthetic",
                "endpoint":"synthetic://event",
                "priority_tier":"standard",
                "zone_id":"yard",
                "dimensions":[32,32],
                "failure_domains":["power:event"],
                "gop_frames":4
            }}]
        }}"#,
    ))?;
    let camera = manifest.cameras.first().ok_or("missing synthetic camera")?;
    let sensor = camera.sensor_id.clone();
    let control = SyntheticCameraControl::new(sensor.clone());
    let driver: Box<dyn SensorDriver> =
        Box::new(SyntheticCameraDriver::new(camera, Arc::clone(&control)));
    let mut config = DaemonStartConfig::new(manifest);
    config.custom_drivers.insert(sensor, driver);
    config.enable_ipc = enable_ipc;
    config.started_at_ns = START_NS;
    Ok((DaemonSupervisor::start(config)?, control))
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
        interval: CaptureInterval::point(TimestampNs(START_NS + 1)),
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
    next.interval = CaptureInterval::point(TimestampNs(START_NS + i128::from(next.revision)));
    next.evidence[0].digest = ContentDigest::sha256(
        format!("{}:revision:{}", next.event_id.as_str(), next.revision).as_bytes(),
    );
    next.decision_path = policy_decision_path(&next.event_id, &next.evidence, next.state, action);
    next
}

fn commit(
    supervisor: &mut DaemonSupervisor,
    event: &EventHypothesis,
) -> Result<StorageCommitReceipt, DaemonError> {
    retain_event_source(supervisor, event)?;
    supervisor.storage.commit_event_hypothesis(
        event,
        vec![SensorId::parse("sensor:event")?],
        supervisor.regions.storage_ledger_cx(),
        supervisor.regions.region_tree(),
    )
}

/// Establish real retained source custody before an eligible event is published. The
/// dedicated fixture stream does not collide with frames subsequently polled by the camera.
fn retain_event_source(
    supervisor: &mut DaemonSupervisor,
    event: &EventHypothesis,
) -> Result<(), DaemonError> {
    if event.state != EventState::Corroborated {
        return Ok(());
    }
    let sensor = SensorId::parse("sensor:event")?;
    let source = supervisor
        .storage
        .projection()
        .try_snapshot_latest()?
        .query_footage(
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
        supervisor
            .storage
            .ingest_frame(
                Arc::new(frame),
                CameraAdapterKind::Synthetic,
                1,
                supervisor.regions.storage_ledger_cx(),
                supervisor.regions.region_tree(),
            )?
            .is_some()
    );
    Ok(())
}

fn finish_sweep(supervisor: &mut DaemonSupervisor) -> TestResult {
    // Fixtures contain at most two event heads. A fixed bound makes a stuck cursor fail.
    for _ in 0..8 {
        supervisor.catch_up_notification_outbox()?;
        if !supervisor.notification_outbox_status().scan_in_progress {
            return Ok(());
        }
    }
    Err("notification sweep did not complete within its bounded fixture".into())
}

fn only_entry(
    report: &NotificationOutboxReport,
) -> Result<&crate::notification_outbox::NotificationOutboxEntry, Box<dyn std::error::Error>> {
    if report.total_entries != 1 || report.entries.len() != 1 {
        return Err(format!("expected exactly one retained candidate: {report:?}").into());
    }
    Ok(&report.entries[0])
}

fn corrupt_event(
    supervisor: &DaemonSupervisor,
    digest: ContentDigest,
) -> Result<(PathBuf, u64, u8), Box<dyn std::error::Error>> {
    let packs = supervisor.storage.pack_store();
    let location = packs.lookup(&digest)?.ok_or("missing event metadata")?;
    let path = packs.packs_dir().join(location.pack_id.file_name());
    let offset = location.offset + PACK_RECORD_HEADER_LEN as u64;
    let mut file = OpenOptions::new().read(true).write(true).open(&path)?;
    file.seek(SeekFrom::Start(offset))?;
    let mut original = [0_u8; 1];
    file.read_exact(&mut original)?;
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(&[original[0] ^ 0xff])?;
    file.sync_all()?;
    Ok((path, offset, original[0]))
}

fn restore_byte(path: &Path, offset: u64, original: u8) -> TestResult {
    let mut file = OpenOptions::new().write(true).open(path)?;
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(&[original])?;
    file.sync_all()?;
    Ok(())
}

fn assert_quarantined(
    supervisor: &DaemonSupervisor,
    expected: &EffectPersistenceError,
) -> TestResult {
    match supervisor.notification_outbox(8) {
        Err(DaemonError::NotificationHistory(error)) => assert_eq!(&error, expected),
        result => return Err(format!("expected original custody refusal, got {result:?}").into()),
    }
    let status = supervisor.notification_outbox_status();
    assert_eq!(status.custody_state, "quarantined");
    assert_eq!(status.standing_reviews, None);
    assert_eq!(status.retained_entries, None);
    assert_eq!(status.review_required_entries, None);
    assert_eq!(status.incidents_with_revision_gaps, None);
    assert_eq!(status.scanned_through_sequence, 0);
    assert!(!status.scan_in_progress);
    assert_eq!(
        status.refusal.as_deref(),
        Some(DaemonError::NotificationHistory(expected.clone()).error_id()),
    );
    let json = status.to_json();
    assert!(json.contains("\"custody_state\":\"quarantined\""));
    assert!(json.contains("\"retained_entries\":null"));
    assert!(json.contains("\"review_required_entries\":null"));
    assert!(json.contains("\"incidents_with_revision_gaps\":null"));
    assert!(json.contains(r#""standing_reviews":{"state":"unavailable"}"#));
    assert!(json.contains("\"dispatch_authority\":false"));
    assert!(supervisor.notification_scan.cursor.is_none());
    assert!(supervisor.notification_outbox.is_none());
    assert_eq!(
        supervisor.notification_outbox_open_error.as_ref(),
        Some(expected)
    );
    Ok(())
}

fn assert_quarantined_capture(
    supervisor: &mut DaemonSupervisor,
    control: &SyntheticCameraControl,
    expected: &EffectPersistenceError,
    now_ns: i128,
) -> TestResult {
    assert_quarantined(supervisor, expected)?;
    match supervisor.catch_up_notification_outbox() {
        Err(DaemonError::NotificationHistory(error)) => assert_eq!(&error, expected),
        result => {
            return Err(format!("expected quarantined recovery refusal, got {result:?}").into());
        }
    }
    let sources_before = supervisor.storage.retention_candidates().len();
    for _ in 0..8 {
        control.push_spec(SyntheticFrameSpec::Quiescent { is_keyframe: true });
    }
    let tick = supervisor.step_tick(now_ns)?;
    assert!(tick.frames_received > 0);
    assert!(tick.frames_committed > 0);
    assert!(supervisor.storage.retention_candidates().len() > sources_before);
    assert!(!supervisor.is_shutdown_requested());
    assert_eq!(control.active_session_count(), 1);
    assert_quarantined(supervisor, expected)
}

#[test]
fn corrupt_startup_outbox_is_quarantined_while_source_recording_continues() -> TestResult {
    let dir = TestDirectory::new()?;
    let (supervisor, _) = start(&dir)?;
    let before = supervisor.notification_outbox(8)?;
    supervisor.shutdown_graceful()?;
    let object = fs::read_dir(dir.0.join("notification-outbox").join(SPOOL_OBJECTS_DIR))?
        .next()
        .ok_or("missing outbox bootstrap")??;
    let original = fs::read(object.path())?;
    let corrupt = b"corrupted notification bootstrap before daemon startup";
    fs::write(object.path(), corrupt)?;

    let expected = DurableNotificationOutbox::open(
        &dir.0,
        "site-supervisor-notifications",
        Arc::new(fss_object::HostSpoolIo),
    )
    .err()
    .ok_or("corrupt outbox unexpectedly reopened")?;
    let (mut degraded, control) = start(&dir)?;
    assert_quarantined_capture(&mut degraded, &control, &expected, START_NS + 100_000_000)?;
    assert_eq!(fs::read(object.path())?, corrupt);

    let first = event(
        "event:quarantined",
        EventState::Corroborated,
        ReferencePolicyAction::PrepareAlert,
    )?;
    let receipt = commit(&mut degraded, &first)?;
    let canonical = degraded.storage.head_snapshot()?;
    degraded.observe_committed_notification(&first, &receipt);
    assert_eq!(degraded.storage.head_snapshot()?, canonical);
    assert_quarantined(&degraded, &expected)?;

    // Repairing files while capture runs does not give this process a new custody owner.
    fs::write(object.path(), original)?;
    assert_quarantined_capture(&mut degraded, &control, &expected, START_NS + 200_000_000)?;
    let shutdown = degraded.shutdown_graceful()?;
    assert_eq!(shutdown.active_tasks, 0);
    assert_eq!(shutdown.leaked_obligations, 0);

    let (mut recovered, _) = start(&dir)?;
    finish_sweep(&mut recovered)?;
    let report = recovered.notification_outbox(8)?;
    assert_eq!(
        only_entry(&report)?.first.event_digest,
        first.revision_digest()
    );
    assert_eq!(report.head.sequence, before.head.sequence + 1);
    assert_eq!(only_entry(&report)?.standing_status(), "unknown");
    let counts = recovered
        .notification_outbox_status()
        .standing_reviews
        .ok_or("recovered candidate lacked coverage counts")?;
    assert_eq!((counts.attention_required, counts.unknown), (0, 1));
    assert_eq!(
        recovered.notification_outbox_status().custody_state,
        "ready"
    );
    assert_eq!(
        recovered.notification_outbox_status().retained_entries,
        Some(1)
    );
    recovered.shutdown_graceful()?;
    Ok(())
}

#[test]
fn missing_startup_custody_is_never_recreated_while_cameras_keep_recording() -> TestResult {
    for missing in ["notification-outbox", "notification-outbox-pins"] {
        let dir = TestDirectory::new()?;
        let (supervisor, _) = start(&dir)?;
        let before = supervisor.notification_outbox(8)?;
        supervisor.shutdown_graceful()?;
        let missing_path = dir.0.join(missing);
        let preserved_path = dir.0.join("preserved-notification-custody");
        fs::rename(&missing_path, &preserved_path)?;
        let expected = EffectPersistenceError::InvalidHistory(
            "notification history or pin custody is missing or partially initialized",
        );

        let (mut degraded, control) = start(&dir)?;
        assert_quarantined_capture(&mut degraded, &control, &expected, START_NS + 100_000_000)?;
        assert!(!missing_path.exists());
        assert!(preserved_path.is_dir());
        fs::rename(&preserved_path, &missing_path)?;
        assert_quarantined_capture(&mut degraded, &control, &expected, START_NS + 200_000_000)?;
        degraded.shutdown_graceful()?;

        let (recovered, _) = start(&dir)?;
        assert_eq!(recovered.notification_outbox(8)?.head, before.head);
        assert_eq!(
            recovered.notification_outbox_status().custody_state,
            "ready"
        );
        recovered.shutdown_graceful()?;
    }
    Ok(())
}

#[test]
fn competing_outbox_owner_quarantines_review_without_stopping_cameras() -> TestResult {
    let dir = TestDirectory::new()?;
    let owner = DurableNotificationOutbox::open(
        &dir.0,
        "site-supervisor-notifications",
        Arc::new(fss_object::HostSpoolIo),
    )?;
    let before = owner.inspect(8)?;
    let (mut degraded, control) = start(&dir)?;
    let expected = degraded
        .notification_outbox_open_error
        .clone()
        .ok_or("competing outbox owner was not refused")?;
    assert_quarantined_capture(&mut degraded, &control, &expected, START_NS + 100_000_000)?;
    assert_eq!(owner.inspect(8)?, before);
    drop(owner);
    assert_quarantined_capture(&mut degraded, &control, &expected, START_NS + 200_000_000)?;
    degraded.shutdown_graceful()?;

    let (recovered, _) = start(&dir)?;
    assert_eq!(recovered.notification_outbox(8)?.head, before.head);
    assert_eq!(
        recovered.notification_outbox_status().custody_state,
        "ready"
    );
    recovered.shutdown_graceful()?;
    Ok(())
}

#[test]
fn invalid_initial_outbox_path_is_preserved_while_cameras_keep_recording() -> TestResult {
    let dir = TestDirectory::new()?;
    let blocked_path = dir.0.join("notification-outbox");
    let original = b"existing custody path is not a directory";
    fs::write(&blocked_path, original)?;
    let expected =
        EffectPersistenceError::InvalidHistory("notification custody path is not a real directory");
    let (mut degraded, control) = start(&dir)?;
    assert_quarantined_capture(&mut degraded, &control, &expected, START_NS + 100_000_000)?;
    assert_eq!(fs::read(blocked_path)?, original);
    assert!(!dir.0.join("notification-outbox-pins").exists());
    degraded.shutdown_graceful()?;
    Ok(())
}

#[test]
fn cold_catchup_closes_commit_to_outbox_gap_and_retains_original_receipt() -> TestResult {
    let dir = TestDirectory::new()?;
    let (mut supervisor, _) = start(&dir)?;
    let first = event(
        "event:a",
        EventState::Corroborated,
        ReferencePolicyAction::PrepareAlert,
    )?;
    let receipt = commit(&mut supervisor, &first)?;
    commit(
        &mut supervisor,
        &event(
            "event:z",
            EventState::Indeterminate,
            ReferencePolicyAction::Hold,
        )?,
    )?;
    assert_eq!(supervisor.notification_outbox(8)?.total_entries, 0);
    // Deliberately omit observe_committed_notification and drop the live owner to model
    // process loss after the canonical commit succeeded but before outbox bookkeeping.
    drop(supervisor);

    let (mut recovered, _) = start(&dir)?;
    let canonical_before_scan = recovered.storage.head_snapshot()?;
    finish_sweep(&mut recovered)?;
    assert_eq!(recovered.storage.head_snapshot()?, canonical_before_scan);
    let report = recovered.notification_outbox(8)?;
    let entry = only_entry(&report)?;
    assert_eq!(entry.first.event_id, first.event_id);
    assert_eq!(entry.first.event_revision, first.revision);
    assert_eq!(entry.first.event_digest, first.revision_digest());
    assert_eq!(entry.first.commit_sequence, receipt.commit_sequence);
    assert_eq!(entry.first.history_root, receipt.history_root);
    assert_eq!(entry.first.state_root, receipt.authority_root);
    assert!(receipt.commit_sequence < canonical_before_scan.commit_sequence);
    assert_eq!(report.review_required_entries, 1);
    assert_eq!(report.head.sequence, 2);
    let id = entry.candidate_id;
    for _ in 0..3 {
        finish_sweep(&mut recovered)?;
    }
    assert_eq!(recovered.notification_outbox(8)?.head, report.head);
    let shutdown = recovered.shutdown_graceful()?;
    assert_eq!(shutdown.active_tasks, 0);
    assert_eq!(shutdown.leaked_obligations, 0);

    let (mut reopened, _) = start(&dir)?;
    finish_sweep(&mut reopened)?;
    let restarted = reopened.notification_outbox(8)?;
    assert_eq!(restarted.head, report.head);
    let entry = only_entry(&restarted)?;
    assert_eq!(entry.candidate_id, id);
    assert_eq!(entry.first.history_root, receipt.history_root);
    assert!(entry.recovered);
    assert!(restarted.to_json().contains("\"dispatch_authority\":false"));
    reopened.shutdown_graceful()?;
    Ok(())
}

#[test]
fn missed_eligibility_uses_the_first_qualifying_commit_and_skips_never_eligible_heads() -> TestResult
{
    let dir = TestDirectory::new()?;
    let (mut supervisor, _) = start(&dir)?;
    let hold = ReferencePolicyAction::Hold;
    let prepare = ReferencePolicyAction::PrepareAlert;
    let initial = event("event:late", EventState::Corroborated, hold)?;
    commit(&mut supervisor, &initial)?;
    let first = successor(&initial, EventState::Corroborated, prepare);
    let receipt = commit(&mut supervisor, &first)?;
    let second = successor(&first, EventState::Corroborated, prepare);
    commit(&mut supervisor, &second)?;
    let withdrawn = successor(&second, EventState::Indeterminate, hold);
    commit(&mut supervisor, &withdrawn)?;
    let never = event("event:never", EventState::Corroborated, hold)?;
    commit(&mut supervisor, &never)?;
    commit(
        &mut supervisor,
        &successor(&never, EventState::Rejected, hold),
    )?;
    drop(supervisor);

    let (mut recovered, _) = start(&dir)?;
    finish_sweep(&mut recovered)?;
    let report = recovered.notification_outbox(8)?;
    assert_eq!(report.total_entries, 1);
    assert_eq!(report.review_required_entries, 0);
    let entry = only_entry(&report)?;
    assert_eq!(entry.first.event_digest, first.revision_digest());
    assert_eq!(entry.first.commit_sequence, receipt.commit_sequence);
    assert_eq!(entry.latest.event_digest, withdrawn.revision_digest());
    assert_eq!(entry.observed_revisions, 2);
    // One incident, even though there is both an initial and a middle gap.
    let tick = recovered.step_tick(START_NS + 100_000_000)?;
    assert_eq!(
        tick.notification_outbox.incidents_with_revision_gaps,
        Some(1)
    );
    assert_eq!(tick.notification_outbox.review_required_entries, Some(0));
    assert!(
        tick.telemetry
            .to_jsonl()
            .contains("\"incidents_with_revision_gaps\":1")
    );
    assert_eq!(recovered.standing_alerts().pending_count(), 0);
    recovered.shutdown_graceful()?;
    Ok(())
}

#[test]
fn publication_retry_before_sweep_never_revives_a_withdrawn_incident() -> TestResult {
    for retry_first in [true, false] {
        let dir = TestDirectory::new()?;
        let (mut supervisor, _) = start(&dir)?;
        let first = event(
            "event:missed",
            EventState::Corroborated,
            ReferencePolicyAction::PrepareAlert,
        )?;
        let original = commit(&mut supervisor, &first)?;
        let withdrawn = successor(&first, EventState::Rejected, ReferencePolicyAction::Hold);
        let last = commit(&mut supervisor, &withdrawn)?;
        let before = supervisor.storage.head_snapshot()?;
        // Idempotent publication returns the original receipt, even when
        // another revision has already superseded it in canonical history.
        let replay = if retry_first { &first } else { &withdrawn };
        let receipt = commit(&mut supervisor, replay)?;
        assert_eq!(
            receipt.commit_sequence,
            if retry_first {
                original.commit_sequence
            } else {
                last.commit_sequence
            }
        );
        supervisor.observe_committed_notification(replay, &receipt);
        let immediate = supervisor.notification_outbox(8)?;
        assert_eq!(
            immediate.review_required_entries, 0,
            "retry revived a withdrawn alert"
        );
        assert_eq!(immediate.head.sequence, 1);
        assert!(immediate.entries.is_empty());
        assert!(supervisor.notification_outbox_status().refusal.is_none());
        finish_sweep(&mut supervisor)?;
        let report = supervisor.notification_outbox(8)?;
        assert_eq!(report.review_required_entries, 0);
        assert_eq!(
            supervisor
                .notification_outbox_status()
                .incidents_with_revision_gaps,
            Some(0)
        );
        let entry = only_entry(&report)?;
        assert_eq!(entry.first.event_digest, first.revision_digest());
        assert_eq!(entry.first.history_root, original.history_root);
        assert_eq!(entry.latest.event_digest, withdrawn.revision_digest());
        assert_eq!(entry.latest.state_root, last.authority_root);
        assert_eq!(entry.observed_revisions, 2);
        assert!(entry.first_standing.is_none() && entry.latest_standing.is_none());
        assert_eq!(supervisor.retained_review(&first, &original), None);
        assert_eq!(supervisor.standing_alerts().pending_count(), 0);
        assert_eq!(supervisor.storage.head_snapshot()?, before);
        assert!(supervisor.notification_outbox_status().refusal.is_none());
        supervisor.observe_committed_notification(&first, &original);
        finish_sweep(&mut supervisor)?;
        assert_eq!(supervisor.notification_outbox(8)?, report);
        supervisor.shutdown_graceful()?;
    }
    Ok(())
}

#[test]
fn stale_retry_cannot_bypass_a_damaged_successor_or_starve_other_incidents() -> TestResult {
    let dir = TestDirectory::new()?;
    let (mut supervisor, _) = start(&dir)?;
    let alert = |id| {
        event(
            id,
            EventState::Corroborated,
            ReferencePolicyAction::PrepareAlert,
        )
    };
    let first = alert("event:a")?;
    let original = commit(&mut supervisor, &first)?;
    let held = successor(
        &first,
        EventState::Corroborated,
        ReferencePolicyAction::Hold,
    );
    commit(&mut supervisor, &held)?;
    let other = alert("event:z")?;
    commit(&mut supervisor, &other)?;
    let replay = commit(&mut supervisor, &first)?;
    assert_eq!(replay.commit_sequence, original.commit_sequence);
    let (path, offset, byte) = corrupt_event(&supervisor, held.revision_digest())?;
    supervisor.observe_committed_notification(&first, &replay);
    supervisor.catch_up_notification_outbox()?;
    let refusal = supervisor.notification_outbox_status().refusal;
    assert!(refusal.is_some());
    assert_eq!(supervisor.notification_outbox(8)?.total_entries, 0);
    supervisor.observe_committed_notification(&first, &replay);
    assert_eq!(
        supervisor.notification_scan.cursor.as_ref(),
        Some(&first.event_id)
    );
    supervisor.catch_up_notification_outbox()?;
    let report = supervisor.notification_outbox(8)?;
    assert_eq!(only_entry(&report)?.latest.event_id, other.event_id);
    assert_eq!(supervisor.notification_outbox_status().refusal, refusal);
    restore_byte(&path, offset, byte)?;
    finish_sweep(&mut supervisor)?;
    let repaired = supervisor.notification_outbox(8)?;
    assert_eq!(repaired.total_entries, 2);
    assert_eq!(repaired.review_required_entries, 1);
    let entry = repaired
        .entries
        .iter()
        .find(|entry| entry.latest.event_id == first.event_id)
        .ok_or("missing recovered incident")?;
    assert_eq!(entry.first.event_digest, first.revision_digest());
    assert_eq!(entry.latest.event_digest, held.revision_digest());
    assert!(supervisor.notification_outbox_status().refusal.is_none());
    supervisor.shutdown_graceful()?;
    Ok(())
}

#[test]
fn cold_sweep_preserves_missed_eligibility_without_reviving_a_withdrawn_alert() -> TestResult {
    let dir = TestDirectory::new()?;
    let (mut supervisor, _) = start(&dir)?;
    let first = event(
        "event:missed",
        EventState::Corroborated,
        ReferencePolicyAction::PrepareAlert,
    )?;
    let first_receipt = commit(&mut supervisor, &first)?;
    let held = successor(
        &first,
        EventState::Corroborated,
        ReferencePolicyAction::Hold,
    );
    commit(&mut supervisor, &held)?;
    let withdrawn = successor(&held, EventState::Rejected, ReferencePolicyAction::Hold);
    let final_receipt = commit(&mut supervisor, &withdrawn)?;
    assert_eq!(supervisor.notification_outbox(8)?.total_entries, 0);
    // Lose the original owner after the commits and before any review observation.
    drop(supervisor);

    let (mut recovered, _) = start(&dir)?;
    let canonical = recovered.storage.head_snapshot()?;
    finish_sweep(&mut recovered)?;
    let report = recovered.notification_outbox(8)?;
    assert_eq!(report.total_entries, 1, "missed incident disappeared");
    assert_eq!(report.review_required_entries, 0);
    let entry = only_entry(&report)?;
    assert_eq!(entry.first.event_digest, first.revision_digest());
    assert_eq!(entry.first.commit_sequence, first_receipt.commit_sequence);
    assert_eq!(entry.first.history_root, first_receipt.history_root);
    assert_eq!(entry.first.state_root, first_receipt.authority_root);
    assert_eq!(entry.latest.event_digest, withdrawn.revision_digest());
    assert_eq!(entry.latest.commit_sequence, final_receipt.commit_sequence);
    assert_eq!(entry.latest.history_root, final_receipt.history_root);
    assert_eq!(entry.latest.state_root, final_receipt.authority_root);
    assert_eq!(entry.latest.state, EventState::Rejected);
    assert_eq!(entry.observed_revisions, 2);
    assert!(entry.first_standing.is_none() && entry.latest_standing.is_none());
    assert_eq!(recovered.retained_review(&first, &first_receipt), None);
    assert_eq!(recovered.standing_alerts().pending_count(), 0);
    assert_eq!(recovered.storage.head_snapshot()?, canonical);
    recovered.observe_committed_notification(&first, &first_receipt);
    assert_eq!(recovered.notification_outbox(8)?, report);
    assert!(recovered.notification_outbox_status().refusal.is_none());
    drop(recovered);

    let (mut again, _) = start(&dir)?;
    finish_sweep(&mut again)?;
    let reopened = again.notification_outbox(8)?;
    assert_eq!(reopened.head, report.head);
    assert_eq!(reopened.review_required_entries, 0);
    assert_eq!(
        again
            .notification_outbox_status()
            .incidents_with_revision_gaps,
        Some(1)
    );
    let restored = only_entry(&reopened)?;
    assert!(restored.recovered);
    assert_eq!(restored.candidate_id, entry.candidate_id);
    assert_eq!(restored.latest, entry.latest);
    assert_eq!(again.standing_alerts().pending_count(), 0);
    again.shutdown_graceful()?;
    Ok(())
}

#[test]
fn standing_lookup_failures_survive_the_ipc_limit_and_supersession_hides_old_review() -> TestResult
{
    use super::StandingAdmission;
    let first = event(
        "event:standing-limits",
        EventState::Corroborated,
        ReferencePolicyAction::PrepareAlert,
    )?;
    for failure in [
        StandingAdmission::SnapshotUnavailable,
        StandingAdmission::MissingEvent,
    ] {
        let mut summary = format!(
            "shared_failure_domain_held domains={}",
            "d".repeat(fss_ipc::MAX_REASON_BYTES)
        );
        let mut priority = DeltaPriority::Normal;
        failure.annotate(&mut summary, &mut priority, &first, None);
        assert!(summary.len() <= fss_ipc::MAX_REASON_BYTES);
        assert!(
            summary.starts_with("shared_failure_domain_held event=event:standing-limits rev=1 ")
        );
        assert!(summary.contains("standing_unknown="));
        assert!(summary.contains("retained_review=unconfirmed"));
        assert!(!summary.contains("standing_queued="));
        assert_eq!(priority, DeltaPriority::Critical);
    }
    let mut priority = DeltaPriority::High;
    let mut summary = String::from("corroborated event=event:standing-limits rev=1");
    let id = ContentDigest::sha256(b"obsolete");
    StandingAdmission::Superseded(2).annotate(&mut summary, &mut priority, &first, Some(id));
    assert_eq!(priority, DeltaPriority::High);
    assert!(!summary.contains(&id.to_text()));
    assert!(summary.contains("standing_superseded_by_rev=2"));
    Ok(())
}

fn install_epoch_rule(supervisor: &mut DaemonSupervisor) -> TestResult {
    let config = fss_core::json_input::parse(&format!(
        r#"{{"rule_id":"rule:epoch","target_id":"epoch","webhook_url":"https://example.test/epoch","secret_id":"secret:webhook:epoch","approval_digest":"{}"}}"#,
        ContentDigest::sha256(b"placeholder").to_text(),
    ))?;
    let mut rule = crate::standing_alerts::StandingAlertRule::from_json_value(&config, 0)?;
    rule.approval_digest = rule.commitment_digest();
    supervisor.manifest.alert_rules = vec![rule.clone()];
    supervisor.standing_alerts.reload_rules(vec![rule]);
    Ok(())
}

#[test]
fn historical_retry_leaves_the_new_revision_for_its_live_admission() -> TestResult {
    let dir = TestDirectory::new()?;
    let (mut supervisor, _) = start(&dir)?;
    install_epoch_rule(&mut supervisor)?;
    let first = event(
        "event:epoch",
        EventState::Corroborated,
        ReferencePolicyAction::PrepareAlert,
    )?;
    let original = commit(&mut supervisor, &first)?;
    let replay = commit(&mut supervisor, &first)?;
    assert_eq!(replay.commit_sequence, original.commit_sequence);
    let current = successor(
        &first,
        EventState::Corroborated,
        ReferencePolicyAction::PrepareAlert,
    );
    let receipt = commit(&mut supervisor, &current)?;
    // Publication commits the whole epoch before processing its callbacks.
    supervisor.observe_committed_notification(&first, &replay);
    assert_eq!(supervisor.notification_outbox(1)?.total_entries, 0);
    assert_eq!(supervisor.standing_alerts().total_suppressed(), 0);
    let admission = supervisor
        .evaluate_standing_alerts_for_commit(&current, &receipt, None)
        .ok_or("missing standing evaluation")?;
    supervisor.observe_notification_with_admission(&current, &receipt, Some((&admission, 0)));
    let report = supervisor.notification_outbox(1)?;
    let entry = only_entry(&report)?;
    assert_eq!(entry.first.event_digest, current.revision_digest());
    assert_eq!(entry.observed_revisions, 1);
    assert!(entry.latest_standing.is_some());
    assert_eq!(supervisor.retained_review(&first, &original), None);
    assert_eq!(
        supervisor.retained_review(&current, &receipt),
        Some(entry.candidate_id)
    );
    supervisor.observe_committed_notification(&first, &original);
    supervisor.observe_committed_notification(&current, &receipt);
    finish_sweep(&mut supervisor)?;
    assert_eq!(supervisor.notification_outbox(1)?, report);
    assert!(supervisor.notification_outbox_status().refusal.is_none());
    assert_eq!(supervisor.standing_alerts().total_suppressed(), 1);
    assert_eq!(supervisor.standing_alerts().pending_count(), 0);
    supervisor.shutdown_graceful()?;
    Ok(())
}

#[test]
fn superseded_publication_is_not_counted_as_a_rule_evaluation() -> TestResult {
    use super::StandingAdmission;
    let dir = TestDirectory::new()?;
    let (mut supervisor, _) = start(&dir)?;
    install_epoch_rule(&mut supervisor)?;
    let first = event(
        "event:epoch",
        EventState::Corroborated,
        ReferencePolicyAction::PrepareAlert,
    )?;
    let receipt = commit(&mut supervisor, &first)?;
    let next = successor(
        &first,
        EventState::Corroborated,
        ReferencePolicyAction::Hold,
    );
    let current = commit(&mut supervisor, &next)?;
    let admission = supervisor.evaluate_standing_alerts_for_commit(&first, &receipt, None);
    assert!(matches!(admission, Some(StandingAdmission::Superseded(2))));
    assert_eq!(supervisor.standing_alerts().total_suppressed(), 0);
    assert_eq!(supervisor.standing_alerts().pending_count(), 0);
    supervisor.observe_notification_with_admission(
        &first,
        &receipt,
        admission.as_ref().map(|decision| (decision, 0)),
    );
    let report = supervisor.notification_outbox(1)?;
    assert_eq!(only_entry(&report)?.standing_status(), "superseded");
    // The current revision still has to pass the retained-evidence check.
    assert!(matches!(
        supervisor.evaluate_standing_alerts_for_commit(&next, &current, None),
        Some(StandingAdmission::Evaluated(_))
    ));
    assert_eq!(supervisor.standing_alerts().total_suppressed(), 1);
    assert_eq!(supervisor.standing_alerts().pending_count(), 0);
    supervisor.shutdown_graceful()?;
    Ok(())
}

#[test]
fn standing_review_references_only_the_durable_exact_observation() -> TestResult {
    let dir = TestDirectory::new()?;
    let (mut supervisor, _) = start(&dir)?;
    let first = event(
        "event:standing-review",
        EventState::Corroborated,
        ReferencePolicyAction::PrepareAlert,
    )?;
    let receipt = commit(&mut supervisor, &first)?;
    assert_eq!(supervisor.retained_review(&first, &receipt), None);
    supervisor.observe_committed_notification(&first, &receipt);
    let candidate = only_entry(&supervisor.notification_outbox(8)?)?.candidate_id;
    assert_eq!(
        supervisor.retained_review(&first, &receipt),
        Some(candidate)
    );
    let mut unrelated = receipt.clone();
    unrelated.history_root = ContentDigest::sha256(b"other history");
    assert_eq!(supervisor.retained_review(&first, &unrelated), None);
    let held = successor(
        &first,
        EventState::Corroborated,
        ReferencePolicyAction::Hold,
    );
    let next = commit(&mut supervisor, &held)?;
    supervisor.observe_committed_notification(&held, &next);
    assert_eq!(supervisor.retained_review(&first, &receipt), None);
    assert_eq!(supervisor.retained_review(&held, &next), None);
    assert!(supervisor.drain_pending_standing_alerts().is_empty());
    supervisor.shutdown_graceful()?;
    Ok(())
}

#[test]
fn live_observation_deduplicates_and_missed_policy_hold_withdraws_review() -> TestResult {
    let dir = TestDirectory::new()?;
    let (mut supervisor, _) = start(&dir)?;
    let first = event(
        "event:a",
        EventState::Corroborated,
        ReferencePolicyAction::PrepareAlert,
    )?;
    let first_receipt = commit(&mut supervisor, &first)?;
    supervisor.observe_committed_notification(&first, &first_receipt);
    let initial = supervisor.notification_outbox(8)?;
    let id = only_entry(&initial)?.candidate_id;
    assert_eq!(initial.review_required_entries, 1);
    assert!(supervisor.notification_outbox_status().refusal.is_none());
    let replay_receipt = commit(&mut supervisor, &first)?;
    supervisor.observe_committed_notification(&first, &replay_receipt);
    finish_sweep(&mut supervisor)?;
    assert_eq!(supervisor.notification_outbox(8)?.head, initial.head);

    let held = successor(
        &first,
        EventState::Corroborated,
        ReferencePolicyAction::Hold,
    );
    let held_receipt = commit(&mut supervisor, &held)?;
    // Recovery must send noneligible later revisions to an existing candidate.
    finish_sweep(&mut supervisor)?;
    let report = supervisor.notification_outbox(8)?;
    let entry = only_entry(&report)?;
    assert_eq!(entry.candidate_id, id);
    assert_eq!(entry.first.event_digest, first.revision_digest());
    assert_eq!(entry.latest.event_digest, held.revision_digest());
    assert_eq!(entry.latest.commit_sequence, held_receipt.commit_sequence);
    assert!(!entry.latest.prepare_alert);
    assert_eq!(report.review_required_entries, 0);

    let terminal = successor(&held, EventState::Rejected, ReferencePolicyAction::Hold);
    let terminal_receipt = commit(&mut supervisor, &terminal)?;
    supervisor.observe_committed_notification(&terminal, &terminal_receipt);
    let terminal_report = supervisor.notification_outbox(8)?;
    assert_eq!(
        only_entry(&terminal_report)?.latest.state,
        EventState::Rejected
    );
    assert_eq!(terminal_report.review_required_entries, 0);
    // An exact old original-commit callback is inert even after terminal progression.
    supervisor.observe_committed_notification(&first, &first_receipt);
    finish_sweep(&mut supervisor)?;
    assert_eq!(supervisor.notification_outbox(8)?, terminal_report);
    supervisor.shutdown_graceful()?;
    Ok(())
}

#[test]
fn sweep_start_watermark_preserves_updates_to_an_already_traversed_event_id() -> TestResult {
    let dir = TestDirectory::new()?;
    let (mut supervisor, _) = start(&dir)?;
    let first = event(
        "event:a",
        EventState::Corroborated,
        ReferencePolicyAction::PrepareAlert,
    )?;
    commit(&mut supervisor, &first)?;
    commit(
        &mut supervisor,
        &event(
            "event:z",
            EventState::Indeterminate,
            ReferencePolicyAction::Hold,
        )?,
    )?;
    let starting_sequence = supervisor.storage.head_snapshot()?.commit_sequence;
    supervisor.catch_up_notification_outbox()?;
    assert_eq!(
        supervisor.notification_scan.cursor.as_ref(),
        Some(&first.event_id)
    );
    assert_eq!(
        supervisor.notification_scan.sweep_started_at,
        Some(starting_sequence)
    );
    assert!(supervisor.notification_outbox_status().scan_in_progress);

    let held = successor(
        &first,
        EventState::Corroborated,
        ReferencePolicyAction::Hold,
    );
    let held_receipt = commit(&mut supervisor, &held)?;
    supervisor.catch_up_notification_outbox()?;
    assert!(!supervisor.notification_outbox_status().scan_in_progress);
    assert_eq!(
        supervisor
            .notification_outbox_status()
            .scanned_through_sequence,
        starting_sequence,
    );
    assert!(starting_sequence < held_receipt.commit_sequence);
    assert_eq!(
        only_entry(&supervisor.notification_outbox(8)?)?
            .latest
            .event_revision,
        1
    );

    // The next sweep uses the captured starting watermark, so the earlier ID is not skipped.
    supervisor.catch_up_notification_outbox()?;
    let report = supervisor.notification_outbox(8)?;
    assert_eq!(only_entry(&report)?.latest.event_revision, 2);
    assert_eq!(report.review_required_entries, 0);
    finish_sweep(&mut supervisor)?;
    assert_eq!(
        supervisor
            .notification_outbox_status()
            .scanned_through_sequence,
        held_receipt.commit_sequence,
    );
    supervisor.shutdown_graceful()?;
    Ok(())
}

#[test]
fn unreadable_first_incident_does_not_block_later_recovery_and_retries_after_repair() -> TestResult
{
    let dir = TestDirectory::new()?;
    let (mut supervisor, _) = start(&dir)?;
    let first = event(
        "event:a",
        EventState::Corroborated,
        ReferencePolicyAction::PrepareAlert,
    )?;
    let later = event(
        "event:z",
        EventState::Corroborated,
        ReferencePolicyAction::PrepareAlert,
    )?;
    let first_receipt = commit(&mut supervisor, &first)?;
    let later_receipt = commit(&mut supervisor, &later)?;
    let canonical = supervisor.storage.head_snapshot()?;
    let completed = supervisor.notification_scan.completed_through;
    let (path, offset, original) = corrupt_event(&supervisor, first.revision_digest())?;

    // This first page cannot retain the corrupt event, but it must allow the following
    // healthy incident to be examined without claiming that recovery is complete.
    supervisor.catch_up_notification_outbox()?;
    assert_eq!(
        supervisor.notification_scan.cursor.as_ref(),
        Some(&first.event_id)
    );
    assert_eq!(supervisor.notification_scan.completed_through, completed);
    assert!(supervisor.notification_scan.sweep_had_refusal);
    assert_eq!(supervisor.notification_outbox(8)?.total_entries, 0);
    let refusal = supervisor.notification_outbox_status().refusal;
    assert_eq!(refusal.as_deref(), Some("ERR-DAEMON-STORAGE-001"));

    supervisor.catch_up_notification_outbox()?;
    let recovered_later = supervisor.notification_outbox(8)?;
    let retained = only_entry(&recovered_later)?;
    assert_eq!(retained.latest.event_id, later.event_id);
    assert_eq!(
        retained.latest.commit_sequence,
        later_receipt.commit_sequence
    );
    assert_eq!(supervisor.notification_scan.completed_through, completed);
    assert!(supervisor.notification_scan.cursor.is_none());
    assert!(!supervisor.notification_outbox_status().scan_in_progress);
    assert_eq!(supervisor.notification_outbox_status().refusal, refusal);
    assert_eq!(supervisor.storage.head_snapshot()?, canonical);

    // Another failed pass retries the first head, preserves the diagnostic even after
    // its healthy terminal page, and does not append a duplicate later incident.
    finish_sweep(&mut supervisor)?;
    assert_eq!(supervisor.notification_outbox(8)?, recovered_later);
    assert_eq!(supervisor.notification_scan.completed_through, completed);
    assert_eq!(supervisor.notification_outbox_status().refusal, refusal);

    restore_byte(&path, offset, original)?;
    supervisor.catch_up_notification_outbox()?;
    let report = supervisor.notification_outbox(8)?;
    assert_eq!(report.total_entries, 2);
    let repaired = report
        .entries
        .iter()
        .find(|entry| entry.latest.event_id == first.event_id)
        .ok_or("repaired incident was not recovered")?;
    assert_eq!(
        repaired.latest.commit_sequence,
        first_receipt.commit_sequence
    );
    assert_eq!(repaired.latest.event_digest, first.revision_digest());
    // Repairing one head is insufficient to clear a diagnostic before the sweep finishes.
    assert_eq!(supervisor.notification_outbox_status().refusal, refusal);
    assert_eq!(supervisor.notification_scan.completed_through, completed);
    finish_sweep(&mut supervisor)?;
    assert_eq!(
        supervisor.notification_scan.completed_through,
        canonical.commit_sequence
    );
    assert!(supervisor.notification_outbox_status().refusal.is_none());
    assert_eq!(supervisor.storage.head_snapshot()?, canonical);
    supervisor.shutdown_graceful()?;
    Ok(())
}

#[test]
fn unverified_withheld_successor_never_replaces_retained_incident_or_blocks_another() -> TestResult
{
    for state in [EventState::Corroborated, EventState::Rejected] {
        let dir = TestDirectory::new()?;
        let (mut supervisor, _) = start(&dir)?;
        let first = event(
            "event:a",
            EventState::Corroborated,
            ReferencePolicyAction::PrepareAlert,
        )?;
        let first_receipt = commit(&mut supervisor, &first)?;
        supervisor.observe_committed_notification(&first, &first_receipt);
        finish_sweep(&mut supervisor)?;
        let completed = supervisor.notification_scan.completed_through;

        let held = successor(&first, state, ReferencePolicyAction::Hold);
        let held_receipt = commit(&mut supervisor, &held)?;
        let later = event(
            "event:z",
            EventState::Corroborated,
            ReferencePolicyAction::PrepareAlert,
        )?;
        let later_receipt = commit(&mut supervisor, &later)?;
        let (path, offset, original) = corrupt_event(&supervisor, held.revision_digest())?;
        finish_sweep(&mut supervisor)?;

        let report = supervisor.notification_outbox(8)?;
        assert_eq!(report.total_entries, 2);
        assert_eq!(report.review_required_entries, 2);
        let original_entry = report
            .entries
            .iter()
            .find(|entry| entry.latest.event_id == first.event_id)
            .ok_or("original incident was lost")?;
        assert_eq!(original_entry.latest.event_revision, 1);
        assert_eq!(original_entry.latest.event_digest, first.revision_digest());
        let later_entry = report
            .entries
            .iter()
            .find(|entry| entry.latest.event_id == later.event_id)
            .ok_or("later incident was blocked by a withheld successor")?;
        assert_eq!(
            later_entry.latest.commit_sequence,
            later_receipt.commit_sequence
        );
        assert_eq!(supervisor.notification_scan.completed_through, completed);
        assert!(supervisor.notification_outbox_status().refusal.is_some());

        restore_byte(&path, offset, original)?;
        finish_sweep(&mut supervisor)?;
        let repaired = supervisor.notification_outbox(8)?;
        let held_entry = repaired
            .entries
            .iter()
            .find(|entry| entry.latest.event_id == first.event_id)
            .ok_or("repaired successor was not recovered")?;
        assert_eq!(held_entry.latest.event_revision, 2);
        assert_eq!(held_entry.latest.event_digest, held.revision_digest());
        assert_eq!(
            held_entry.latest.commit_sequence,
            held_receipt.commit_sequence
        );
        assert_eq!(held_entry.latest.state, state);
        assert_eq!(repaired.review_required_entries, 1);
        assert_eq!(
            supervisor.notification_scan.completed_through,
            later_receipt.commit_sequence
        );
        assert!(supervisor.notification_outbox_status().refusal.is_none());
        supervisor.shutdown_graceful()?;
    }
    Ok(())
}

#[test]
fn cancelled_recovery_keeps_the_cursor_and_durable_observations_unchanged() -> TestResult {
    let dir = TestDirectory::new()?;
    let (mut supervisor, _) = start(&dir)?;
    let eligible = |id| {
        event(
            id,
            EventState::Corroborated,
            ReferencePolicyAction::PrepareAlert,
        )
    };
    commit(&mut supervisor, &eligible("event:a")?)?;
    let later = eligible("event:z")?;
    let receipt = commit(&mut supervisor, &later)?;
    supervisor.catch_up_notification_outbox()?;
    let cursor = supervisor.notification_scan.cursor.clone();
    let completed = supervisor.notification_scan.completed_through;
    let started = supervisor.notification_scan.sweep_started_at;
    let before = supervisor.notification_outbox(8)?;
    assert!(cursor.is_some());
    supervisor
        .regions
        .request_shutdown(TimestampNs(START_NS + 10))?;

    supervisor.observe_committed_notification(&later, &receipt);
    assert_eq!(supervisor.notification_outbox(8)?, before);
    assert!(supervisor.notification_outbox_status().refusal.is_some());
    assert!(matches!(
        supervisor.catch_up_notification_outbox(),
        Err(DaemonError::Combiner(
            fss_projection_store::CombinerError::Cancelled
        ))
    ));
    assert_eq!(supervisor.notification_scan.cursor, cursor);
    assert_eq!(supervisor.notification_scan.completed_through, completed);
    assert_eq!(supervisor.notification_scan.sweep_started_at, started);
    assert!(!supervisor.notification_scan.sweep_had_refusal);
    assert_eq!(supervisor.notification_outbox(8)?, before);
    assert!(supervisor.notification_outbox_status().refusal.is_some());
    assert!(matches!(
        supervisor.shutdown_graceful(),
        Err(DaemonError::Combiner(
            fss_projection_store::CombinerError::Cancelled
        ))
    ));
    Ok(())
}

#[test]
fn outbox_write_failure_reports_refusal_and_preserves_source_ingest() -> TestResult {
    let dir = TestDirectory::new()?;
    let (mut supervisor, control) = start(&dir)?;
    commit(
        &mut supervisor,
        &event(
            "event:a",
            EventState::Indeterminate,
            ReferencePolicyAction::Hold,
        )?,
    )?;
    let first = event(
        "event:z",
        EventState::Corroborated,
        ReferencePolicyAction::PrepareAlert,
    )?;
    let receipt = commit(&mut supervisor, &first)?;
    supervisor.catch_up_notification_outbox()?;
    assert!(supervisor.notification_scan.cursor.is_some());
    let source_before = supervisor.storage.head_snapshot()?;
    let completed_before = supervisor.notification_scan.completed_through;
    let object = fs::read_dir(dir.0.join("notification-outbox").join(SPOOL_OBJECTS_DIR))?
        .next()
        .ok_or("missing outbox bootstrap")??;
    fs::write(object.path(), b"corrupted notification bootstrap")?;

    supervisor.observe_committed_notification(&first, &receipt);
    assert!(
        supervisor
            .notification_outbox
            .as_ref()
            .is_some_and(DurableNotificationOutbox::is_poisoned)
    );
    assert!(supervisor.notification_outbox(8).is_err());
    assert!(supervisor.notification_outbox_status().refusal.is_some());
    assert!(supervisor.notification_scan.cursor.is_none());
    assert!(supervisor.notification_scan.sweep_started_at.is_none());
    assert_eq!(
        supervisor.notification_scan.completed_through,
        completed_before.min(receipt.commit_sequence.saturating_sub(1)),
    );
    assert_eq!(supervisor.storage.head_snapshot()?, source_before);

    control.push_spec(SyntheticFrameSpec::Quiescent { is_keyframe: true });
    let tick = supervisor.step_tick(START_NS + 100_000_000)?;
    assert!(tick.frames_received > 0);
    assert!(supervisor.notification_outbox_status().refusal.is_some());
    assert_eq!(
        supervisor.notification_outbox_status().custody_state,
        "poisoned"
    );
    assert_eq!(tick.notification_outbox.incidents_with_revision_gaps, None);
    assert!(
        tick.telemetry
            .to_jsonl()
            .contains("\"incidents_with_revision_gaps\":null")
    );
    assert_eq!(
        supervisor.notification_outbox_status().retained_entries,
        None
    );
    assert_eq!(
        supervisor
            .notification_outbox_status()
            .review_required_entries,
        None
    );
    let shutdown = supervisor.shutdown_graceful()?;
    assert_eq!(shutdown.active_tasks, 0);
    assert_eq!(shutdown.leaked_obligations, 0);
    Ok(())
}

#[test]
fn outbox_failure_does_not_precede_canonical_announcements_with_an_unsolicited_delta() -> TestResult
{
    let dir = TestDirectory::new()?;
    let (mut supervisor, _) = start_with_ipc(&dir, true)?;
    let since = supervisor.storage.head_snapshot()?.commit_sequence;
    let first = event(
        "event:a",
        EventState::Corroborated,
        ReferencePolicyAction::PrepareAlert,
    )?;
    let later = event(
        "event:z",
        EventState::Corroborated,
        ReferencePolicyAction::PrepareAlert,
    )?;
    let first_receipt = commit(&mut supervisor, &first)?;
    let later_receipt = commit(&mut supervisor, &later)?;
    let canonical = supervisor.storage.head_snapshot()?;
    let object = fs::read_dir(dir.0.join("notification-outbox").join(SPOOL_OBJECTS_DIR))?
        .next()
        .ok_or("missing outbox bootstrap")??;
    fs::write(object.path(), b"corrupted notification bootstrap")?;
    supervisor.observe_committed_notification(&first, &first_receipt);
    assert!(supervisor.notification_outbox_status().refusal.is_some());
    assert_eq!(supervisor.storage.head_snapshot()?, canonical);

    // Model the ordered announcements after a successful multi-event publication.
    // A refusal summary inserted at the later head would overtake the first receipt
    // and make a commit-only subscriber cursor stale at the batch boundary.
    for receipt in [&first_receipt, &later_receipt] {
        supervisor.broadcast_delta(
            receipt.commit_sequence,
            receipt.batch_digest,
            MeaningfulDeltaClass::Hypothesis,
            DeltaPriority::Critical,
            "canonical event published".to_owned(),
        );
    }
    let descriptor = DaemonRuntimeDescriptor::read_from_root(&dir.0)?;
    let mut client = IpcClient::connect(IpcClientConfig {
        deployment_root: dir.0.clone(),
        deployment_id: descriptor.site_id,
        contract_basis_digest: descriptor.contract_basis_digest,
        principal: PrincipalId::parse("principal:notification-observer")?,
        capabilities: vec!["CAP-OBSERVE-STATUS-001".to_owned()],
        io_timeout: Duration::from_secs(3),
    })?;
    let request_id = client.next_request_id();
    let mut observed = Vec::new();
    let mut end = None;
    for item in client.subscribe_deltas(request_id, since, 2)? {
        match item? {
            DeltaSubscriptionItem::Event {
                commit_sequence,
                delta_digest,
                ..
            } => observed.push((commit_sequence, delta_digest)),
            DeltaSubscriptionItem::End { reason, .. } => end = Some(reason),
        }
    }
    assert_eq!(
        observed,
        vec![
            (first_receipt.commit_sequence, first_receipt.batch_digest),
            (later_receipt.commit_sequence, later_receipt.batch_digest),
        ],
    );
    assert_eq!(end, Some(StreamEndReason::BatchLimitReached));
    drop(client);
    supervisor.shutdown_graceful()?;
    Ok(())
}
