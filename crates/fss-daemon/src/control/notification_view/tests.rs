#![forbid(unsafe_code)]
//! Real retained custody, immutable pagination, and read-only live-handler contracts.

use std::collections::BTreeSet;
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use fss_core::{ContentDigest, EventState, PrincipalId, reference_contract_basis};
use fss_ipc::{
    ActiveScrubStatus, CancelReason, DaemonIpcHandler, IpcClient, IpcClientConfig, IpcRequest,
    RequestCancelToken, RingWatermarkStatus,
};
use fss_object::{HostSpoolIo, SPOOL_OBJECTS_DIR};

use super::*;
use crate::control::{ControlPlaneServer, ControlStatusSnapshot, ForwardBatchWriter};
use crate::{DaemonStartConfig, SiteManifest};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const SITE: &str = "site-notification-view";

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Result<Self, std::io::Error> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "fss-notification-view-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&path)?;
        Ok(Self(path.canonicalize()?))
    }

    fn open(&self) -> TestResult<DurableNotificationOutbox> {
        Ok(DurableNotificationOutbox::open(
            &self.0,
            SITE,
            Arc::new(HostSpoolIo),
        )?)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn candidate(event: &str, revision: u64, prepare_alert: bool) -> TestResult<NotificationCandidate> {
    // These are inert fixture references, never an event-verification or dispatch grant.
    Ok(NotificationCandidate {
        event_id: EventId::parse(event)?,
        event_revision: revision,
        event_digest: ContentDigest::sha256(format!("{event}:{revision}:event").as_bytes()),
        decision_fingerprint: ContentDigest::sha256(
            format!("{event}:{revision}:policy:{prepare_alert}").as_bytes(),
        ),
        state: EventState::Corroborated,
        prepare_alert,
        commit_sequence: 100 + revision,
        history_root: ContentDigest::sha256(format!("{event}:{revision}:history").as_bytes()),
        state_root: ContentDigest::sha256(format!("{event}:{revision}:state").as_bytes()),
    })
}

fn status(owner: &DurableNotificationOutbox) -> NotificationOutboxStatus {
    let counts = owner.review_counts();
    NotificationOutboxStatus {
        custody_state: "ready",
        retained_entries: Some(owner.len()),
        review_required_entries: Some(counts.required),
        incidents_with_revision_gaps: Some(counts.with_revision_gaps),
        standing_reviews: Some(counts.standing),
        scanned_through_sequence: 101,
        scan_in_progress: false,
        refusal: None,
    }
}

fn selected_page(
    index: &NotificationOutboxSnapshot,
    status: &NotificationOutboxStatus,
    maximum: u32,
    after: Option<&EventId>,
    expected_head: Option<EffectJournalPin>,
) -> TestResult<NotificationOutboxPage> {
    page(index, status, maximum, after, expected_head)
        .map(|(page, _)| page)
        .map_err(|refusal| format!("unexpected notification page refusal: {refusal:?}").into())
}

#[derive(Default)]
struct NoForwardWrites(AtomicU64);

impl ForwardBatchWriter for NoForwardWrites {
    fn forward_delta_batch(
        &self,
        _batch_bytes: &[u8],
    ) -> Result<(u64, ContentDigest, ContentDigest), DaemonError> {
        self.0.fetch_add(1, Ordering::AcqRel);
        Err(DaemonError::InvalidConfig {
            detail: "notification review must not forward evidence writes".to_owned(),
        })
    }
}

fn make_handler(root: &Path, site: &str) -> (DaemonIpcHandlerAdapter, Arc<NoForwardWrites>) {
    let writer = Arc::new(NoForwardWrites::default());
    let shared = ControlPlaneShared::new(
        site,
        fss_ipc::deployment_root_digest(root),
        Vec::new(),
        ControlStatusSnapshot {
            head_commit_sequence: 101,
            history_root: ContentDigest::sha256(b"fixture canonical history"),
            state_root: ContentDigest::sha256(b"fixture canonical state"),
            cameras: Vec::new(),
            ring: RingWatermarkStatus {
                used_bytes: 0,
                capacity_bytes: 1024,
                watermark_percent: 0,
            },
            scrub: ActiveScrubStatus::Idle,
        },
        writer.clone(),
    );
    (DaemonIpcHandlerAdapter { shared }, writer)
}

fn context() -> TestResult<RequestContext> {
    Ok(RequestContext {
        connection_id: 1,
        request_id: 7,
        deployment_id: SITE.to_owned(),
        contract_basis_digest: reference_contract_basis().basis_digest(),
        principal: PrincipalId::parse("principal:notification-reviewer")?,
        granted_capabilities: vec![CAP_OBSERVE_STATUS.to_owned()],
        cancel: RequestCancelToken::new(),
    })
}

fn published_index(shared: &ControlPlaneShared) -> TestResult<Arc<NotificationOutboxSnapshot>> {
    let published = shared
        .notification_snapshot
        .read()
        .map_err(|_| "notification publication lock poisoned")?;
    match &*published {
        PublishedNotificationOutbox::Ready { index, .. } => Ok(Arc::clone(index)),
        PublishedNotificationOutbox::Unavailable { error_id } => {
            Err(format!("notification snapshot unavailable: {error_id}").into())
        }
    }
}

fn response_page(
    response: IpcResponse,
    expected_request: u64,
) -> TestResult<NotificationOutboxPage> {
    match response {
        IpcResponse::NotificationOutbox { request_id, page } => {
            assert_eq!(request_id, expected_request);
            Ok(page)
        }
        other => Err(format!("expected notification page, got {other:?}").into()),
    }
}

fn assert_refused(response: IpcResponse, expected: &str) {
    assert!(
        matches!(&response, IpcResponse::Refused { error_id, retryable: false, .. }
            if error_id.as_str() == expected),
        "expected {expected}, got {response:?}",
    );
}

#[test]
fn every_retained_incident_beyond_the_offline_limit_is_reachable() -> TestResult {
    let dir = TestDirectory::new()?;
    let mut owner = dir.open()?;
    for ordinal in (0..257).rev() {
        owner.observe(candidate(&format!("event:{ordinal:04}"), 1, true)?)?;
    }
    // A withheld entry outside the first page must still reduce its global review count.
    owner.observe(candidate("event:0256", 2, false)?)?;
    assert_eq!(owner.inspect(256)?.omitted_entries, 1);
    let head = owner.retained_head()?;
    drop(owner);

    let owner = dir.open()?;
    let index = owner.retained_snapshot()?;
    let scan = status(&owner);
    let mut cursor = None;
    let mut expected_head = None;
    let mut seen = Vec::new();
    for page_number in 0..3 {
        let current = selected_page(&index, &scan, 128, cursor.as_ref(), expected_head)?;
        assert_eq!(current.head, head);
        assert_eq!(current.total_entries, 257);
        assert_eq!(current.review_required_entries, 256);
        assert_eq!(
            current.entries.len(),
            if page_number == 2 { 1 } else { 128 }
        );
        assert!(current.entries.iter().all(|entry| entry.recovered));
        seen.extend(
            current
                .entries
                .iter()
                .map(|entry| entry.latest.event_id.clone()),
        );
        cursor = current.next_cursor;
        expected_head = Some(current.head);
    }
    assert!(cursor.is_none());
    assert_eq!(seen.len(), 257);
    assert_eq!(seen.iter().collect::<BTreeSet<_>>().len(), 257);
    let expected = (0..257)
        .map(|ordinal| EventId::parse(format!("event:{ordinal:04}")))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(seen, expected);
    assert_eq!(owner.retained_head()?, head);
    Ok(())
}

#[test]
fn continuations_require_the_exact_head_and_a_retained_cursor() -> TestResult {
    let dir = TestDirectory::new()?;
    let mut owner = dir.open()?;
    for id in ["event:a", "event:b", "event:c"] {
        owner.observe(candidate(id, 1, true)?)?;
    }
    let index = owner.retained_snapshot()?;
    let scan = status(&owner);
    let first = selected_page(&index, &scan, 1, None, None)?;
    let cursor = first
        .next_cursor
        .as_ref()
        .ok_or("missing first-page cursor")?;
    let second = selected_page(&index, &scan, 1, Some(cursor), Some(first.head))?;
    assert_eq!(second.entries[0].latest.event_id.as_str(), "event:b");
    assert_eq!(
        second.next_cursor.as_ref().map(EventId::as_str),
        Some("event:b")
    );

    let wrong_root = EffectJournalPin {
        sequence: first.head.sequence,
        root: ContentDigest::sha256(b"wrong retained head"),
    };
    let wrong_sequence = EffectJournalPin {
        sequence: first.head.sequence + 1,
        root: first.head.root,
    };
    for expected in [None, Some(wrong_root), Some(wrong_sequence)] {
        assert_eq!(
            page(&index, &scan, 1, Some(cursor), expected),
            Err(PageRefusal::Stale)
        );
    }
    assert_eq!(
        page(&index, &scan, 1, None, Some(wrong_root)),
        Err(PageRefusal::Stale)
    );
    let unknown = EventId::parse("event:absent")?;
    assert_eq!(
        page(&index, &scan, 1, Some(&unknown), Some(first.head)),
        Err(PageRefusal::Stale),
    );
    for maximum in [0, 257, u32::MAX] {
        assert_eq!(
            page(&index, &scan, maximum, None, None),
            Err(PageRefusal::Invalid)
        );
    }

    owner.observe(candidate("event:c", 2, false)?)?;
    let changed = owner.retained_snapshot()?;
    assert_eq!(
        page(&changed, &status(&owner), 1, Some(cursor), Some(first.head)),
        Err(PageRefusal::Stale),
    );
    // An existing reader still owns a valid immutable generation after publication advances.
    assert_eq!(
        selected_page(&index, &scan, 1, Some(cursor), Some(first.head))?,
        second
    );
    Ok(())
}

#[test]
fn publication_reuses_unchanged_index_and_preserves_prior_revision_views() -> TestResult {
    let dir = TestDirectory::new()?;
    let mut owner = dir.open()?;
    owner.observe(candidate("event:a", 1, true)?)?;
    owner.observe(candidate("event:z", 1, true)?)?;
    let (handler, writer) = make_handler(&dir.0, SITE);
    let ctx = context()?;
    handler
        .shared
        .publish_notification_outbox(Some(&owner), status(&owner));
    let original = published_index(&handler.shared)?;
    let before = selected_page(&original, &status(&owner), 2, None, None)?;

    let mut progress = status(&owner);
    progress.scanned_through_sequence = 150;
    progress.scan_in_progress = true;
    progress.refusal = Some("ERR-BUDGET-EXHAUSTED-001".to_owned());
    handler
        .shared
        .publish_notification_outbox(Some(&owner), progress.clone());
    let unchanged = published_index(&handler.shared)?;
    assert!(Arc::ptr_eq(&original, &unchanged));
    let during_scan = response_page(handler.query_notification_outbox(&ctx, 2, None, None), 7)?;
    assert_eq!(during_scan.scanned_through_sequence, 150);
    assert!(during_scan.scan_in_progress);
    assert_eq!(
        during_scan.refusal.as_ref().map(ErrorId::as_str),
        Some("ERR-BUDGET-EXHAUSTED-001")
    );

    owner.observe(candidate("event:a", 2, false)?)?;
    handler
        .shared
        .publish_notification_outbox(Some(&owner), status(&owner));
    let changed = published_index(&handler.shared)?;
    assert!(!Arc::ptr_eq(&original, &changed));
    assert!(!Arc::ptr_eq(&original.entries[0], &changed.entries[0]));
    assert!(Arc::ptr_eq(&original.entries[1], &changed.entries[1]));
    let after = response_page(handler.query_notification_outbox(&ctx, 2, None, None), 7)?;
    assert_eq!(before.review_required_entries, 2);
    assert_eq!(after.review_required_entries, 1);
    assert_eq!(before.entries[0].latest.event_revision, 1);
    assert_eq!(after.entries[0].latest.event_revision, 2);
    assert!(!after.entries[0].latest.prepare_alert);
    assert_eq!(before.entries[0].first, after.entries[0].first);
    assert_eq!(
        before.entries[0].candidate_id,
        after.entries[0].candidate_id
    );
    assert_eq!(
        selected_page(&original, &status(&owner), 2, None, Some(before.head))?.entries,
        before.entries
    );
    assert_refused(
        handler.query_notification_outbox(
            &ctx,
            1,
            Some(&EventId::parse("event:a")?),
            Some(before.head),
        ),
        "ERR-PRECONDITION-STALE-001",
    );
    assert_eq!(writer.0.load(Ordering::Acquire), 0);
    assert!(handler.shared.drain_control_commands().is_empty());
    assert_eq!(handler.head_commit_sequence(), 101);
    Ok(())
}

#[test]
fn unavailable_owner_replaces_cached_view_without_bypassing_capability_or_cancellation()
-> TestResult {
    let dir = TestDirectory::new()?;
    let owner = dir.open()?;
    let (handler, writer) = make_handler(&dir.0, SITE);
    let ctx = context()?;
    assert_refused(
        handler.query_notification_outbox(&ctx, 1, None, None),
        fss_core::ERR_OP_RECONCILIATION_REQUIRED_001,
    );
    handler
        .shared
        .publish_notification_outbox(Some(&owner), status(&owner));
    let empty = response_page(handler.query_notification_outbox(&ctx, 1, None, None), 7)?;
    assert_eq!(empty.total_entries, 0);
    assert!(empty.entries.is_empty());
    assert!(empty.next_cursor.is_none());

    let mut unauthorized = context()?;
    unauthorized.granted_capabilities.clear();
    assert_refused(
        handler.query_notification_admissions(&unauthorized, 1, None, None),
        fss_ipc::ERR_IPC_CAPABILITY_DENIED_001,
    );
    match handler.query_notification_admissions(&ctx, 1, None, None) {
        IpcResponse::NotificationAdmissions { page, .. } => {
            assert_eq!(page.inventory, empty);
            assert!(page.admissions.is_empty());
        }
        _ => return Err("expected a live empty admission page".into()),
    }
    assert_refused(
        handler.query_notification_outbox(&unauthorized, 1, None, None),
        fss_ipc::ERR_IPC_CAPABILITY_DENIED_001,
    );
    let mut unavailable = status(&owner);
    unavailable.custody_state = "quarantined";
    unavailable.retained_entries = None;
    unavailable.review_required_entries = None;
    unavailable.refusal = Some("ERR-BUDGET-EXHAUSTED-001".to_owned());
    handler
        .shared
        .publish_notification_outbox(None, unavailable);
    assert_refused(
        handler.query_notification_outbox(&ctx, 1, None, None),
        "ERR-BUDGET-EXHAUSTED-001",
    );
    assert_refused(
        handler.query_notification_outbox(&unauthorized, 1, None, None),
        fss_ipc::ERR_IPC_CAPABILITY_DENIED_001,
    );
    ctx.cancel.cancel(CancelReason::ClientCancelRequest);
    assert_eq!(
        handler.query_notification_admissions(&ctx, 1, None, None),
        IpcResponse::Cancelled { request_id: 7 },
    );
    assert_eq!(
        handler.query_notification_outbox(&ctx, 1, None, None),
        IpcResponse::Cancelled { request_id: 7 },
    );
    assert_eq!(writer.0.load(Ordering::Acquire), 0);
    assert!(handler.shared.drain_control_commands().is_empty());
    Ok(())
}

#[test]
fn poisoned_disk_custody_and_wrong_deployment_cannot_republish_cached_pages() -> TestResult {
    let dir = TestDirectory::new()?;
    let mut owner = dir.open()?;
    let (handler, writer) = make_handler(&dir.0, SITE);
    let ctx = context()?;
    let last_healthy_status = status(&owner);
    handler
        .shared
        .publish_notification_outbox(Some(&owner), last_healthy_status.clone());
    let healthy = published_index(&handler.shared)?;
    let (wrong_site, _) = make_handler(&dir.0, "site-another-notification-view");
    wrong_site
        .shared
        .publish_notification_outbox(Some(&owner), status(&owner));
    assert_refused(
        wrong_site.query_notification_outbox(&ctx, 1, None, None),
        fss_ipc::ERR_IPC_HANDSHAKE_MISMATCH_001,
    );
    let other_root = TestDirectory::new()?;
    let other_owner = other_root.open()?;
    let (wrong_root, _) = make_handler(&dir.0, SITE);
    wrong_root
        .shared
        .publish_notification_outbox(Some(&other_owner), status(&other_owner));
    assert_refused(
        wrong_root.query_notification_outbox(&ctx, 1, None, None),
        fss_ipc::ERR_IPC_HANDSHAKE_MISMATCH_001,
    );

    let object = fs::read_dir(dir.0.join("notification-outbox").join(SPOOL_OBJECTS_DIR))?
        .next()
        .ok_or("missing notification bootstrap")??;
    fs::write(object.path(), b"corrupted bootstrap under the live owner")?;
    assert!(owner.observe(candidate("event:a", 1, true)?).is_err());
    assert!(owner.is_poisoned());
    // A cached head and the last healthy telemetry cannot hide a newly poisoned owner.
    handler
        .shared
        .publish_notification_outbox(Some(&owner), last_healthy_status);
    assert_refused(
        handler.query_notification_admissions(&ctx, 1, None, None),
        fss_core::ERR_OP_RECONCILIATION_REQUIRED_001,
    );
    assert_refused(
        handler.query_notification_outbox(&ctx, 1, None, None),
        fss_core::ERR_OP_RECONCILIATION_REQUIRED_001,
    );
    assert!(healthy.entries.is_empty());
    assert_eq!(writer.0.load(Ordering::Acquire), 0);
    Ok(())
}

#[test]
fn failed_tick_publishes_poisoned_custody_through_the_configured_ipc_override() -> TestResult {
    let dir = TestDirectory::new()?;
    let ipc = TestDirectory::new()?;
    let root_text = crate::telemetry::escape_json(&dir.0.to_string_lossy());
    let ipc_text = crate::telemetry::escape_json(&ipc.0.to_string_lossy());
    let manifest = SiteManifest::parse_json(&format!(
        r#"{{
            "schema":"fss.site_manifest.v1",
            "site_id":"{SITE}",
            "deployment_root":"{root_text}",
            "ipc_socket_override":"{ipc_text}",
            "ring_cap_bytes":67108864,
            "pack_target_bytes":65536,
            "cameras":[{{
                "sensor_id":"sensor:review",
                "adapter":"synthetic",
                "endpoint":"synthetic://review",
                "priority_tier":"standard",
                "zone_id":"yard",
                "dimensions":[32,32],
                "failure_domains":["power:review"],
                "gop_frames":4
            }}]
        }}"#,
    ))?;
    let mut config = DaemonStartConfig::new(manifest);
    config.started_at_ns = 1_700_000_000_000_000_000;
    let mut supervisor = DaemonSupervisor::start(config)?;
    let shared = Arc::clone(
        supervisor
            .control_shared
            .as_ref()
            .ok_or("missing control owner")?,
    );
    let mut client = IpcClient::connect(IpcClientConfig {
        deployment_root: ipc.0.clone(),
        deployment_id: SITE.to_owned(),
        contract_basis_digest: reference_contract_basis().basis_digest(),
        principal: PrincipalId::parse("principal:notification-reviewer")?,
        capabilities: vec![CAP_OBSERVE_STATUS.to_owned()],
        io_timeout: Duration::from_secs(3),
    })?;
    let first_id = client.next_request_id();
    let ready = response_page(
        client.request(&IpcRequest::QueryNotificationOutbox {
            request_id: first_id,
            max_entries: 1,
            after_event_id: None,
            expected_head: None,
        })?,
        first_id,
    )?;
    assert_eq!(ready.total_entries, 0);
    assert_eq!(
        published_index(&shared)?.deployment_root_digest,
        fss_ipc::deployment_root_digest(&dir.0)
    );
    assert_ne!(
        fss_ipc::deployment_root_digest(&dir.0),
        fss_ipc::deployment_root_digest(&ipc.0)
    );

    let object = fs::read_dir(dir.0.join("notification-outbox").join(SPOOL_OBJECTS_DIR))?
        .next()
        .ok_or("missing notification bootstrap")??;
    fs::write(
        object.path(),
        b"corrupted bootstrap before an independently failing tick",
    )?;
    let owner = supervisor
        .notification_outbox
        .as_mut()
        .ok_or("missing outbox owner")?;
    assert!(owner.observe(candidate("event:review", 1, true)?).is_err());
    assert!(owner.is_poisoned());
    // Until the next publication the IPC view still holds the prior immutable generation.
    assert_eq!(published_index(&shared)?.head, ready.head);

    // Poison a separate control boundary so the tick fails before its ordinary publication
    // point. The outer tick wrapper must still replace the now-untrustworthy cached view.
    let queue_failure = catch_unwind(AssertUnwindSafe(|| {
        let _guard = shared
            .control_queue
            .lock()
            .expect("initially healthy control queue");
        panic!("injected control-queue failure after outbox custody changed");
    }));
    assert!(queue_failure.is_err());
    assert!(matches!(
        supervisor.step_tick(1_700_000_000_100_000_000),
        Err(DaemonError::LockPoisoned { .. }),
    ));
    let refused_id = client.next_request_id();
    assert_refused(
        client.request(&IpcRequest::QueryNotificationOutbox {
            request_id: refused_id,
            max_entries: 1,
            after_event_id: None,
            expected_head: None,
        })?,
        fss_core::ERR_OP_RECONCILIATION_REQUIRED_001,
    );
    // No queue contents were changed by the injected unwind; release only this test's fault
    // so the real supervisor can finish its ordinary shutdown and join the IPC workers.
    shared.control_queue.clear_poison();
    drop(shared);
    drop(client);
    let shutdown = supervisor.shutdown_graceful()?;
    assert_eq!(shutdown.active_tasks, 0);
    assert_eq!(shutdown.leaked_obligations, 0);
    Ok(())
}

#[test]
fn live_socket_returns_pages_while_daemon_keeps_exclusive_outbox_custody() -> TestResult {
    let dir = TestDirectory::new()?;
    let mut owner = dir.open()?;
    owner.observe(candidate("event:a", 1, true)?)?;
    owner.observe(candidate("event:z", 1, true)?)?;
    let head = owner.retained_head()?;
    let (handler, writer) = make_handler(&dir.0, SITE);
    handler
        .shared
        .publish_notification_outbox(Some(&owner), status(&owner));
    let server = ControlPlaneServer::start(
        dir.0.clone(),
        SITE.to_owned(),
        "daemon:notification-view-test".to_owned(),
        ContentDigest::sha256(b"notification view fixture manifest"),
        1_700_000_000_000_000_000,
        Arc::clone(&handler.shared),
    )?;
    // A live query must use the published snapshot rather than compete for this lock.
    assert!(dir.open().is_err());
    let mut client = IpcClient::connect(IpcClientConfig {
        deployment_root: dir.0.clone(),
        deployment_id: SITE.to_owned(),
        contract_basis_digest: reference_contract_basis().basis_digest(),
        principal: PrincipalId::parse("principal:notification-reviewer")?,
        capabilities: vec![CAP_OBSERVE_STATUS.to_owned()],
        io_timeout: Duration::from_secs(3),
    })?;
    let first_id = client.next_request_id();
    let first = response_page(
        client.request(&IpcRequest::QueryNotificationOutbox {
            request_id: first_id,
            max_entries: 1,
            after_event_id: None,
            expected_head: None,
        })?,
        first_id,
    )?;
    assert_eq!(first.head, head);
    assert_eq!(first.entries[0].latest.event_id.as_str(), "event:a");
    let second_id = client.next_request_id();
    let second = response_page(
        client.request(&IpcRequest::QueryNotificationOutbox {
            request_id: second_id,
            max_entries: 1,
            after_event_id: first.next_cursor,
            expected_head: Some(first.head),
        })?,
        second_id,
    )?;
    assert_eq!(second.head, head);
    assert_eq!(second.entries[0].latest.event_id.as_str(), "event:z");
    assert!(second.next_cursor.is_none());
    assert_eq!(owner.retained_head()?, head);
    let query = |request_id| IpcRequest::QueryNotificationAdmissions {
        request_id,
        max_entries: 1,
        after_event_id: Some(first.entries[0].latest.event_id.clone()),
        expected_head: Some(head),
    };
    let id = client.next_request_id();
    let IpcResponse::NotificationAdmissions { request_id, page } = client.request(&query(id))?
    else {
        return Err("missing standing review continuation".into());
    };
    assert_eq!(request_id, id);
    assert_eq!(page.inventory, second);
    assert_eq!(page.admissions.len(), 1);
    assert_eq!(
        page.admissions[0].decision,
        fss_ipc::NotificationAdmission::Unknown
    );
    // Re-publishing a new generation must invalidate the existing v2 cursor.
    owner.observe(candidate("event:z", 2, false)?)?;
    handler
        .shared
        .publish_notification_outbox(Some(&owner), status(&owner));
    let id = client.next_request_id();
    assert_refused(client.request(&query(id))?, "ERR-PRECONDITION-STALE-001");
    assert_eq!(writer.0.load(Ordering::Acquire), 0);
    assert!(handler.shared.drain_control_commands().is_empty());
    drop(client);
    server.shutdown()?;
    Ok(())
}
