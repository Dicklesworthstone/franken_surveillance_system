#![forbid(unsafe_code)]
//! Native process-boundary observer custody and readback contracts.
//!
//! Synthetic source recording runs through DaemonSupervisor. The historical accepted beat
//! below is explicitly seeded through native storage: it does not claim a live provider,
//! remote egress, model quality, or an injectable observer-manager integration.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::{
    BoundAnswer, CaptureInterval, ClockBasis, ContentDigest, ContextAuthority, KnowledgeState,
    ObserverAnswerValue, ObserverBeatReceipt, ObserverExecutionTier, ObserverLineage,
    ObserverPlaneLocks, OperationId, PrincipalId, ProvenanceClass, ProviderRetentionClass,
    RootAuthoritySpec, RuntimeGrant, SensorId, TimestampNs,
};
use fss_daemon::{
    DaemonRegionTree, DaemonStartConfig, DaemonSupervisor, ObserverRetentionStatus, SensorState,
    SiteManifest, StorageEngine,
};
use fss_projection_store::{FootageQueryFilter, ProjectionStore};
use fss_reference::ReplayCx;
use fss_reference::agent_report_catalog::{
    DeploymentReportCatalogQuery, ObserverCatalogCurrentness, ObserverCatalogGap,
    ReportCatalogFamily, ReportCatalogFilter, ReportCatalogLimits, ReportCatalogRequest,
    query_report_catalog,
};
use fss_reference::ingest::privacy_mask::binding_digest;
use fss_reference::observer_cognition::retained::{
    RetainedObserverBeatMetadata, RetainedObserverEvent, RetainedObserverEventKind,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SITE: &str = "site-observer-retention";
const SENSOR: &str = "sensor:observer-retention";
const START_NS: i128 = 1_700_000_000_000_000_000;
const START_GAP: &str = "observer_process_start_continuity_unknown";
const SHUTDOWN_GAP: &str = "observer_process_shutdown_continuity_unknown";
const PRIVATE_ANSWER: &str = "private-observer-answer-must-not-survive";
const PRIVATE_LOG: &str = "private-provider-log-must-not-survive";
const PRIVATE_TRANSCRIPT: &[u8] = b"private-transcript-reference-must-not-survive";

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> TestResult<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let path = std::env::temp_dir().join(format!(
            "fss-obs-retention-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn manifest() -> TestResult<SiteManifest> {
    let manifest = SiteManifest::parse_json(&format!(
        r#"{{
            "schema":"fss.site_manifest.v1",
            "site_id":"{SITE}",
            "ring_cap_bytes":67108864,
            "pack_target_bytes":65536,
            "scrub_budget_bytes_per_tick":1048576,
            "cameras":[{{
                "sensor_id":"{SENSOR}",
                "adapter":"synthetic",
                "endpoint":"synthetic://observer-retention",
                "zone_id":"yard",
                "dimensions":[32,32],
                "failure_domains":["power:fixture"],
                "stall_timeout_ms":5000,
                "ring_max_frames":16,
                "ring_max_bytes":32768,
                "gop_frames":1
            }}]
        }}"#
    ))?;
    assert!(manifest.semantic_observer.is_none());
    Ok(manifest)
}

fn start(root: &Path, daemon: &str, at_ns: i128) -> TestResult<DaemonSupervisor> {
    let mut config = DaemonStartConfig::new(manifest()?);
    config.root_override = Some(root.to_path_buf());
    config.daemon_instance_id = Some(daemon.to_owned());
    config.started_at_ns = at_ns;
    config.enable_ipc = false;
    Ok(DaemonSupervisor::start(config)?)
}

fn assert_settled(status: &ObserverRetentionStatus, published: u64) {
    assert_eq!(status.published_records, published);
    assert_eq!(status.pending_groups, 0);
    assert_eq!(status.pending_records, 0);
    assert_eq!(status.pending_bytes, 0);
    assert_eq!(status.pending_dropped_events, 0);
    assert_eq!(status.unreported_dropped_events, 0);
    assert_eq!(status.dropped_events, 0);
    assert_eq!(status.publication_failures, 0);
    assert!(!status.queue_order_unverified);
    assert!(status.last_error.is_none());
}

fn request() -> TestResult<ReportCatalogRequest> {
    Ok(ReportCatalogRequest {
        filter: ReportCatalogFilter {
            family: Some(ReportCatalogFamily::ObserverEvent),
            ..ReportCatalogFilter::default()
        },
        principal: PrincipalId::parse("principal:observer-retention-reader")?,
        max_entries: 16,
        expected_anchor: None,
        continuation: None,
    })
}

fn snapshot(root: &Path) -> TestResult<BTreeMap<PathBuf, Option<ContentDigest>>> {
    fn visit(
        root: &Path,
        path: &Path,
        out: &mut BTreeMap<PathBuf, Option<ContentDigest>>,
    ) -> TestResult {
        let kind = fs::symlink_metadata(path)?.file_type();
        let relative = path.strip_prefix(root)?.to_path_buf();
        if kind.is_dir() {
            out.insert(relative, None);
            for entry in fs::read_dir(path)? {
                visit(root, &entry?.path(), out)?;
            }
        } else if kind.is_file() {
            out.insert(relative, Some(ContentDigest::sha256(&fs::read(path)?)));
        } else {
            return Err("unexpected non-regular entry in synthetic deployment".into());
        }
        Ok(())
    }
    let mut out = BTreeMap::new();
    visit(root, root, &mut out)?;
    Ok(out)
}

fn catalog(
    root: &Path,
    request: &ReportCatalogRequest,
) -> TestResult<DeploymentReportCatalogQuery> {
    let before = snapshot(root)?;
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:observer-retention-reader".to_owned(),
        operation_id: OperationId::parse("operation:observer-retention-reader")?,
        principal: request.principal.as_str().to_owned(),
        capabilities: vec![
            "ADP-REPLAY-001".to_owned(),
            RuntimeGrant::AgentQuery.as_str().to_owned(),
        ],
        deadline: None,
        priority: 10,
        budgets: ReportCatalogLimits::default().allowance()?,
        privacy_scope: "privacy:internal".to_owned(),
        retention_scope: "retention:ephemeral".to_owned(),
        anchor_universe: ContentDigest::sha256(SITE.as_bytes()),
        generation: 1,
    })?;
    assert!(!authority.has_capability(RuntimeGrant::ReadMedia.as_str()));
    let reader = ReplayCx::from_context_authority_read_only(&authority, root)?;
    let query = query_report_catalog(
        root,
        request,
        ReportCatalogLimits::default(),
        &reader,
        &|| false,
    )?;
    reader.drain_and_finalize();
    assert_eq!(snapshot(root)?, before, "metadata discovery must not modify custody");
    Ok(query)
}

fn assert_process_gaps(query: &DeploymentReportCatalogQuery, daemon: &str) -> TestResult {
    let mut reasons = BTreeSet::new();
    let mut count = 0;
    for row in &query.rows {
        assert_eq!(row.family, ReportCatalogFamily::ObserverEvent);
        let metadata = row.observer_event.as_ref().ok_or("missing observer metadata")?;
        if metadata.daemon_id != daemon {
            continue;
        }
        count += 1;
        assert_eq!(metadata.event_kind, "gap");
        assert!(metadata.sensor_id.is_none(), "a process boundary covers the whole site");
        assert_eq!(metadata.currentness, ObserverCatalogCurrentness::LifecycleOnly);
        assert!(metadata.gaps.contains(&ObserverCatalogGap::RetentionGap));
        assert!(metadata.evidence_basis.commit_sequence < row.committed_sequence);
        assert!(metadata.details_json.contains(r#""dropped_count":"0""#));
        assert!(metadata.details_json.contains(r#""gap_extent":"unknown""#));
        assert!(metadata.details_json.contains(r#""absence_evidence":false"#));
        let json = metadata.to_json();
        assert!(json.contains(r#""answer_content":"not_retained""#));
        assert!(json.contains(r#""transcript_access":"not_performed""#));
        assert!(json.contains(r#""effect_authority":false"#));
        for reason in [START_GAP, SHUTDOWN_GAP] {
            if metadata.details_json.contains(&format!(r#""reason":"{reason}""#)) {
                reasons.insert(reason);
            }
        }
    }
    assert_eq!(count, 2, "both process boundaries must survive cold readback");
    assert_eq!(reasons, BTreeSet::from([START_GAP, SHUTDOWN_GAP]));
    Ok(())
}

fn assert_private_content_absent(query: &DeploymentReportCatalogQuery) {
    let statements = query
        .epistemic()
        .propositions
        .into_iter()
        .map(|claim| claim.statement)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!statements.contains(PRIVATE_ANSWER));
    assert!(!statements.contains(PRIVATE_LOG));
    assert!(!statements.contains(&ContentDigest::sha256(PRIVATE_TRANSCRIPT).to_text()));
    assert!(statements.contains(r#""answer_content":"not_retained""#));
    assert!(statements.contains(r#""effect_authority":false"#));
}

#[test]
fn disabled_observer_keeps_source_recording_and_cold_native_gap_readback() -> TestResult {
    let dir = TempDirGuard::new("recording")?;
    let daemon = "daemon:observer-disabled";
    let mut supervisor = start(dir.path(), daemon, START_NS)?;
    assert_settled(&supervisor.observer_retention_status(), 1);
    for tick in 1..=4 {
        let report = supervisor.step_tick(START_NS + i128::from(tick) * 100_000_000)?;
        assert_settled(&report.observer_retention, 1);
    }
    let sensor = SensorId::parse(SENSOR)?;
    let view = supervisor
        .camera_views()
        .remove(&sensor)
        .ok_or("missing synthetic source")?;
    assert_eq!(view.state, SensorState::Streaming);
    assert_eq!(view.active_sessions, 1);
    assert_eq!(view.peak_concurrent_sessions, 1);
    assert!(view.frames_ingested >= 4);
    let footage = supervisor
        .storage()
        .projection()
        .snapshot_latest()
        .query_footage(&FootageQueryFilter::default(), 16);
    assert!(!footage.has_more);
    assert!(!footage.entries.is_empty(), "observer retention must preserve native source custody");
    assert!(footage.entries.iter().all(|entry| entry.sensor_id == sensor));
    let observer = supervisor.observer_status_snapshot(1, true, None);
    assert!(!observer.configured);
    assert_eq!(observer.total_frames_sent, 0);
    assert_eq!(observer.total_bytes_sent, 0);
    assert_eq!(observer.biometric_queries_sent, 0);
    assert!(observer.egress_audit_records.is_empty());

    let shutdown = supervisor.shutdown_graceful()?;
    assert_settled(&shutdown.observer_retention, 2);
    assert_eq!(shutdown.active_tasks, 0);
    assert_eq!(shutdown.leaked_obligations, 0);
    assert_eq!(shutdown.ticks_executed, 4);
    assert!(shutdown.to_json().contains(r#""observer_retention":"#));

    let query = catalog(dir.path(), &request()?)?;
    assert_eq!(query.matched_reports, 2);
    assert_eq!(query.rows.len(), 2);
    assert_process_gaps(&query, daemon)?;
    assert_private_content_absent(&query);
    Ok(())
}

#[test]
fn zero_tick_shutdown_retains_both_observer_process_boundaries() -> TestResult {
    let dir = TempDirGuard::new("zero-tick")?;
    let daemon = "daemon:observer-no-ticks";
    let supervisor = start(dir.path(), daemon, START_NS)?;
    assert_settled(&supervisor.observer_retention_status(), 1);
    let shutdown = supervisor.shutdown_graceful()?;
    assert_eq!(shutdown.ticks_executed, 0);
    assert_eq!(shutdown.active_tasks, 0);
    assert_eq!(shutdown.leaked_obligations, 0);
    assert_settled(&shutdown.observer_retention, 2);
    let query = catalog(dir.path(), &request()?)?;
    assert_eq!(query.rows.len(), 2);
    assert_process_gaps(&query, daemon)?;
    Ok(())
}

fn seed_historical_beat(root: &Path) -> TestResult<ContentDigest> {
    let manifest = manifest()?;
    let regions = DaemonRegionTree::initialize(
        &manifest,
        "principal:observer-retention-fixture",
        TimestampNs(START_NS - 1_000),
    )?;
    let mut storage = StorageEngine::open(&manifest, Some(root))?;
    // Receipt metadata may be retained without pretending these source/proof placeholders
    // have current custody. The catalog must report that independent uncertainty.
    let receipt = ObserverBeatReceipt {
        session_id: "session:previous-process".to_owned(),
        memory_epoch: 1,
        question_epoch: 2,
        beat_seq: 3,
        sensor_id: SensorId::parse(SENSOR)?,
        frame_anchor_start: 10,
        frame_anchor_end: 11,
        source_frame_digest: ContentDigest::sha256(b"source-fixture-not-opened"),
        redaction_receipt_digest: ContentDigest::sha256(b"redaction-fixture-not-opened"),
        mask_binding_digest: binding_digest(None),
        egress_extra_mask_digest: ContentDigest::sha256(b"extra-mask"),
        osd_ignore_digest: ContentDigest::sha256(b"osd"),
        question_contract_digest: ContentDigest::sha256(b"questions"),
        lineage: ObserverLineage {
            tier: ObserverExecutionTier::ExternalCloudApi,
            provider_id: "provider:fixture".to_owned(),
            requested_model: "model-v1".to_owned(),
            resolved_model: "model-v1".to_owned(),
            model_family: "family-v1".to_owned(),
            backbone_family: "backbone-v1".to_owned(),
            training_lineage: "training-v1".to_owned(),
            preprocess_id: "preprocess-v1".to_owned(),
            license_id: "fixture-terms".to_owned(),
            license_approved: true,
            commercial_use_allowed: true,
            terms_digest: ContentDigest::sha256(b"terms"),
            unpinned_lab_alias: false,
        },
        provenance: ProvenanceClass::VendorClaimed,
        knowledge_state: KnowledgeState::Estimated,
        stateful_memory_active: true,
        frames_in_memory_epoch: 11,
        capture: CaptureInterval::new(
            TimestampNs(START_NS - 100),
            TimestampNs(START_NS - 99),
        )?,
        clock_basis: ClockBasis::Estimated,
        source_media_pts_ns: Some(START_NS - 100),
        capture_monotonic_ns: TimestampNs(START_NS - 100),
        answered_monotonic_ns: TimestampNs(START_NS - 95),
        observation_lag_ns: 5,
        reasoning_budget_ms: Some(20),
        provider_latency_ms: Some(2),
        provider_log_id: Some(PRIVATE_LOG.to_owned()),
        provider_logging_opt_out_requested: true,
        provider_cache_opt_out_requested: true,
        provider_retention_contract: ProviderRetentionClass::ExternalOptOutRequestedNoZdr,
        cost_micro_usd: 123,
        input_tokens: 17,
        output_tokens: 5,
        reasoning_tokens: Some(9),
        answers: vec![BoundAnswer {
            question_id: "question:count".to_owned(),
            value: ObserverAnswerValue::number(None, PRIVATE_ANSWER, None)?,
        }],
        transcript_capsule_digest: Some(ContentDigest::sha256(PRIVATE_TRANSCRIPT)),
        plane_locks: ObserverPlaneLocks::all_locked(),
    };
    let event = RetainedObserverEvent {
        site_id: SITE.to_owned(),
        daemon_id: "daemon:previous-process".to_owned(),
        evidence_basis: storage.projection().head_anchor(),
        recorded_at_ns: TimestampNs(START_NS - 90),
        event: RetainedObserverEventKind::BeatAccepted(
            RetainedObserverBeatMetadata::from_receipt(&receipt)?,
        ),
    };
    let digest = event.digest()?;
    storage.publish_observer_events_with_authority(
        &[event],
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    storage.shutdown_and_flush()?;
    let proof = regions.drain_and_finalize(TimestampNs(START_NS - 1))?;
    assert_eq!(proof.active_tasks, 0);
    assert_eq!(proof.leaked_obligations, 0);
    Ok(digest)
}

#[test]
fn disabled_restart_invalidates_a_hidden_prior_beat_before_any_tick_or_shutdown() -> TestResult {
    let dir = TempDirGuard::new("restart")?;
    let digest = seed_historical_beat(dir.path())?;
    let mut request = request()?;
    request.filter.through_ns = Some(START_NS - 1);
    let before = catalog(dir.path(), &request)?;
    assert_eq!(before.rows.len(), 1);
    assert_eq!(before.rows[0].record_digest, digest);
    let metadata = before.rows[0]
        .observer_event
        .as_ref()
        .ok_or("missing historical metadata")?;
    assert_eq!(
        metadata.currentness,
        ObserverCatalogCurrentness::HistoricalReceiptUnrevalidated
    );
    assert_private_content_absent(&before);

    let daemon = "daemon:observer-restarted-disabled";
    let supervisor = start(dir.path(), daemon, START_NS)?;
    assert_settled(&supervisor.observer_retention_status(), 1);
    // Read while idle to isolate startup from shutdown: the later site-wide boundary is
    // outside the selected interval and must still invalidate the old receipt.
    let restarted = catalog(dir.path(), &request)?;
    assert_eq!(restarted.rows.len(), 1);
    assert_eq!(restarted.rows[0].record_digest, digest);
    let old = restarted.rows[0]
        .observer_event
        .as_ref()
        .ok_or("missing prior process metadata")?;
    assert_eq!(old.daemon_id, "daemon:previous-process");
    assert_eq!(old.currentness, ObserverCatalogCurrentness::SupersededByLifecycle);
    for gap in [
        ObserverCatalogGap::SupersededByLifecycle,
        ObserverCatalogGap::AnswerContentNotRetained,
        ObserverCatalogGap::SourceCustodyNotRevalidated,
        ObserverCatalogGap::RedactionProofNotRevalidated,
    ] {
        assert!(old.gaps.contains(&gap), "missing independent currentness limitation: {gap:?}");
    }
    assert_private_content_absent(&restarted);
    let shutdown = supervisor.shutdown_graceful()?;
    assert_settled(&shutdown.observer_retention, 2);
    assert_eq!(shutdown.active_tasks, 0);
    assert_eq!(shutdown.leaked_obligations, 0);

    request.filter.through_ns = None;
    let cold = catalog(dir.path(), &request)?;
    assert_eq!(cold.rows.len(), 3);
    assert_process_gaps(&cold, daemon)?;
    let old = cold
        .rows
        .iter()
        .find(|row| row.record_digest == digest)
        .and_then(|row| row.observer_event.as_ref())
        .ok_or("lost historical receipt after shutdown")?;
    assert_eq!(old.currentness, ObserverCatalogCurrentness::SupersededByLifecycle);
    assert_private_content_absent(&cold);
    Ok(())
}
