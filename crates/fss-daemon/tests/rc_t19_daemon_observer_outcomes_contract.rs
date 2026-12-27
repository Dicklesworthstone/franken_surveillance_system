#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `RC-26` (`fss-rc-bridge-epic-tzu2o.32`) & `RC-T19` (`fss-rc-bridge-epic-tzu2o.33`):
//! End-to-end daemon supervisor + `fss-reference` replay verification covering:
//! - Refusal before positive path (`PROV-001` laundering, unlocked plane locks, unwitnessed adjudication),
//! - Real synthetic camera stream -> derived beat + observer-recommended action -> ZERO effect requests,
//! - Duplicate retry deduplication & reordered beat rejection,
//! - Priority queue saturation -> durable `PrioritySaturationGap`,
//! - Monetary budget exhaustion -> durable terminal `BudgetExhausted`,
//! - Terminal camera reset + late beat rejection (never reverses terminal disposition),
//! - Crash between staged receipt and canonical publication -> pre-restart `DeploymentHistory` gap +
//!   post-restart `DaemonSupervisor::start` reconciliation into durable `CrashRecoveryGap`,
//! - Privacy revocation + source deletion invalidation -> projection-time `RedactionReason::PrivacyProjection`,
//! - Second lower-privilege principal readback (`principal:viewer-readonly`) -> `RedactionReason::CapabilityProjection`
//!   with zero leaked beat detail while preserving identical anchors, terminal dispositions, and gaps,
//! - Witnessed-case adjudication (`PROV-006` `VendorClaimed`) with SSO-12 transcript disposition.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use fss_core::semantic_observer::{
    BoundAnswer, OBSERVER_OUTCOMES_FILENAME, OBSERVER_OUTCOMES_STAGING_FILENAME,
    ObserverAnswerValue, ObserverBeatReceipt, ObserverExecutionTier, ObserverLineage,
    ObserverOutcomeInvalidator, ObserverOutcomeKind, ObserverOutcomeLedger, ObserverPlaneLocks,
    ObserverResetReason, ObserverTranscriptDisposition, ProviderRetentionClass,
};
use fss_core::{
    AgentView, CaptureInterval, ClockBasis, ContentDigest, EventState, KnowledgeState,
    KnowledgeStateBasis, PrincipalId, ProvenanceClass, REDACTED_STATEMENT_MARKER, RedactionReason,
    SensorId, TimestampNs,
};
use fss_daemon::observer_manifest::{
    DEFAULT_DAEMON_OBSERVER_DEADLINE_MS, DEFAULT_HEARTBEAT_INTERVAL_MS, DEFAULT_IDLE_QUIESCE_SECS,
    DEFAULT_MAX_GAP_FOR_MEMORY_NS, DEFAULT_MIN_DWELL_FAILBACK_SECS, ObserverBudgetConfig,
    ObserverOperatingMode, ObserverProviderEntry, ObserverSiteConfig, ObserverWatchContractEntry,
};
use fss_daemon::observer_supervisor::{
    LocalObserverObservation, ObserverAdjudicationRequest, ObserverAdjudicationResult,
    ObserverInboundBeat, ObserverSupervisorEvent,
};
use fss_daemon::{
    DaemonStartConfig, DaemonSupervisor, SiteManifest, SyntheticCameraControl,
    SyntheticCameraDriver, SyntheticFrameSpec, escape_json,
};
use fss_ipc::ERR_OBSERVER_BUDGET_EXCEEDED_001;
use fss_reference::agent_follow::{
    DEFAULT_FOLLOW_MAX_ENTRIES, FollowRequest, follow_deployment, snapshot_anchor_token,
};
use fss_reference::agent_orient::{
    DeploymentHistory, OrientLimits, OrientRequest, orient_deployment,
};
use fss_reference::agent_query::{
    DEFAULT_QUERY_ENTRIES, EventQueryFilter, EventQueryRequest, query_deployment,
};
use fss_reference::ingest::osd_mask::ImageRect;
use fss_reference::ingest::privacy_mask::PrivacyMaskPolicy;

#[path = "rc_t19_daemon_observer_outcomes_contract/rights.rs"]
mod rights;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

const NS_PER_SEC: i128 = 1_000_000_000;
const BASE_UNIX_NS: i128 = 1_760_000_000_i128 * NS_PER_SEC;
const RC_T19_SEED: u64 = 19_019;
const SECRET_CANARY: &str = "RC_T19_SECRET_CANARY_NEVER_LEAK_4419";
const WITHHELD_BEAT_CANARY: &str = "WITHHELD_PRIVATE_OBSERVER_DETAIL_9921";

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> TestResult<Self> {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "fss-rc-t19-daemon-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct RcT19StageRow<'a> {
    case: &'a str,
    seed: u64,
    source_digest: ContentDigest,
    fixture_digest: ContentDigest,
    stream_generation: u64,
    memory_epoch: u64,
    mask_epoch: u64,
    expected_disposition: &'a str,
    observed_disposition: &'a str,
    wall_time_ms: u64,
    peak_bytes: u64,
    leaked_obligations: u64,
    exit_identity: &'a str,
}

fn emit_stage_jsonl(row: &RcT19StageRow<'_>) -> TestResult {
    let Ok(path) = std::env::var("FSS_RC_T19_JSONL") else {
        return Ok(());
    };
    if path.is_empty() {
        return Ok(());
    }
    if let Some(parent) = Path::new(&path).parent() {
        fs::create_dir_all(parent)?;
    }
    let replay_cmd = "RCH_ENABLED=false cargo test -p fss-daemon --test rc_t19_daemon_observer_outcomes_contract --locked --offline";
    let line = format!(
        "{{\"case\":\"{}\",\"seed\":{},\"source_digest\":\"{}\",\"fixture_digest\":\"{}\",\"generations\":{{\"stream_generation\":{},\"memory_epoch\":{},\"mask_epoch\":{}}},\"expected_disposition\":\"{}\",\"observed_disposition\":\"{}\",\"wall_time_ms\":{},\"peak_bytes\":{},\"leaked_obligations\":{},\"exit_identity\":\"{}\",\"replay_command\":\"{}\"}}\n",
        escape_json(row.case),
        row.seed,
        row.source_digest.to_text(),
        row.fixture_digest.to_text(),
        row.stream_generation,
        row.memory_epoch,
        row.mask_epoch,
        escape_json(row.expected_disposition),
        escape_json(row.observed_disposition),
        row.wall_time_ms,
        row.peak_bytes,
        row.leaked_obligations,
        escape_json(row.exit_identity),
        escape_json(replay_cmd),
    );
    let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
    file.write_all(line.as_bytes())?;
    Ok(())
}

fn build_manifest(root: &Path, sensor_id: &SensorId) -> TestResult<SiteManifest> {
    let json = format!(
        r#"{{
  "schema": "fss.site_manifest.v1",
  "site_id": "site:rc-t19-daemon",
  "deployment_root": "{}",
  "ring_cap_bytes": 67108864,
  "soft_watermark_pct": 75,
  "hard_watermark_pct": 95,
  "pack_target_bytes": 65536,
  "scrub_budget_bytes_per_tick": 1048576,
  "cameras": [
    {{
      "sensor_id": "{}",
      "adapter": "synthetic",
      "endpoint": "synthetic://rc-t19-cam",
      "priority_tier": "high_consequence_zone",
      "zone_id": "zone:front-entry",
      "dimensions": [32, 32],
      "failure_domains": ["cam:front-entry"],
      "reconnect_min_ms": 200,
      "reconnect_max_ms": 2000,
      "stall_timeout_ms": 10000,
      "ring_max_frames": 32,
      "ring_max_bytes": 262144,
      "gop_frames": 2
    }}
  ],
  "topology": {{
    "shared_zones": []
  }}
}}"#,
        escape_json(&root.to_string_lossy()),
        escape_json(sensor_id.as_str()),
    );
    let mut manifest = SiteManifest::parse_json(&json)?;
    manifest.semantic_observer = Some(ObserverSiteConfig {
        providers: vec![ObserverProviderEntry {
            provider_id: "lan-sys1".to_owned(),
            driver_id: "systemone.lan.http.v1".to_owned(),
            tier: ObserverExecutionTier::OwnerHostedLanSidecar,
            endpoint: "http://127.0.0.1:18080/v1".to_owned(),
            model: "systemone-v2-2026-10-01".to_owned(),
            secret_ref: Some(format!("secret:observer:{SECRET_CANARY}")),
            tls_ca_bundle_path: None,
            allow_provider_logging: false,
            is_respan_gateway: false,
            prefer_binary_ws: false,
            deadline_ms: DEFAULT_DAEMON_OBSERVER_DEADLINE_MS,
            reasoning_budget_ms: 0,
            revoked: false,
        }],
        budget: ObserverBudgetConfig {
            session_cap_micro_usd: 100_000,
            daily_cap_micro_usd: 500_000,
            monthly_cap_micro_usd: 1_000_000,
            high_loss_reserve_pct: 10,
            ..ObserverBudgetConfig::default()
        },
        watch_contracts: vec![ObserverWatchContractEntry {
            contract_id: "wc:front".to_owned(),
            sensor_id: sensor_id.as_str().to_owned(),
            mode: ObserverOperatingMode::LocalOnly,
            provider_chain: vec!["lan-sys1".to_owned()],
            allow_tier_escalation_to_cloud: false,
            target_fps_millihz: 10_000,
            pre_roll_max_frames: 4,
            pre_roll_max_bytes: 2 * 1024 * 1024,
            pre_roll_frame_budget_bytes: 512 * 1024,
            heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
            idle_quiesce_secs: DEFAULT_IDLE_QUIESCE_SECS,
            max_gap_for_memory_ns: DEFAULT_MAX_GAP_FOR_MEMORY_NS,
            min_dwell_before_failback_secs: DEFAULT_MIN_DWELL_FAILBACK_SECS,
            schedule: None,
            rights_lease_expires_at_ns: None,
            osd_ignore_digest: ObserverWatchContractEntry::empty_osd_ignore_digest(),
            extra_mask_digests: Vec::new(),
            high_loss: false,
            revoked: false,
        }],
    });
    Ok(manifest)
}

fn start_supervisor(
    root: &Path,
    sensor_id: &SensorId,
    started_at_ns: i128,
) -> TestResult<(DaemonSupervisor, Arc<SyntheticCameraControl>)> {
    let manifest = build_manifest(root, sensor_id)?;
    start_with_manifest(root, sensor_id, started_at_ns, manifest)
}

fn start_with_manifest(
    root: &Path,
    sensor_id: &SensorId,
    started_at_ns: i128,
    manifest: SiteManifest,
) -> TestResult<(DaemonSupervisor, Arc<SyntheticCameraControl>)> {
    let cam_entry = manifest
        .cameras
        .first()
        .ok_or("manifest missing camera entry")?
        .clone();
    let ctrl = SyntheticCameraControl::new(sensor_id.clone());
    let mut cfg = DaemonStartConfig::new(manifest);
    cfg.root_override = Some(root.to_path_buf());
    cfg.enable_ipc = false;
    cfg.handle_os_signals = false;
    cfg.started_at_ns = started_at_ns;
    cfg.custom_drivers.insert(
        sensor_id.clone(),
        Box::new(SyntheticCameraDriver::new(&cam_entry, Arc::clone(&ctrl))),
    );
    let sup = DaemonSupervisor::start(cfg)?;
    Ok((sup, ctrl))
}

// Unattached inputs exercise the rights ledger in isolation. They cannot
// substitute for a frame admitted by the supervisor in the replay below.
enum FrameInput<'a> {
    Admitted(&'a LocalObserverObservation, u64),
    Unattached(ContentDigest, ContentDigest),
}

#[allow(clippy::too_many_arguments)]
fn build_beat_event(
    sensor_id: &SensorId,
    session_id: &str,
    memory_epoch: u64,
    beat_seq: u64,
    input: FrameInput<'_>,
    provenance: ProvenanceClass,
    transcript_capsule_digest: Option<ContentDigest>,
    choice_label: &str,
    advisory_action: Option<&str>,
    now_ns: i128,
) -> TestResult<ObserverSupervisorEvent> {
    let mut probs = BTreeMap::new();
    probs.insert(choice_label.to_owned(), 850_000);
    probs.insert("routine_background".to_owned(), 150_000);
    let tier = if provenance == ProvenanceClass::VendorClaimed {
        ObserverExecutionTier::OwnerHostedLanSidecar
    } else {
        ObserverExecutionTier::LocalPureRustFmpk
    };
    let (seq, source_digest, mask_binding_digest, redaction, captured, pts) = match input {
        FrameInput::Admitted(frame, seq) => {
            assert_eq!(&frame.sensor_id, sensor_id);
            (
                seq,
                frame.source_digest,
                frame.mask_binding_digest,
                frame.privacy_receipt_digest.ok_or("missing mask receipt")?,
                frame.host_receive_ns,
                Some(frame.pts_ns),
            )
        }
        FrameInput::Unattached(digest, binding) => (
            beat_seq,
            digest,
            binding,
            ContentDigest::sha256(b"redaction-receipt-rc-t19"),
            now_ns,
            None,
        ),
    };
    let capture = TimestampNs(captured);
    let answered = TimestampNs(now_ns);
    let receipt = ObserverBeatReceipt {
        session_id: session_id.to_owned(),
        memory_epoch,
        question_epoch: 1,
        beat_seq,
        sensor_id: sensor_id.clone(),
        frame_anchor_start: seq,
        frame_anchor_end: seq,
        source_frame_digest: source_digest,
        redaction_receipt_digest: redaction,
        mask_binding_digest,
        egress_extra_mask_digest: ContentDigest::sha256(b"extra-mask-empty"),
        osd_ignore_digest: ObserverWatchContractEntry::empty_osd_ignore_digest(),
        question_contract_digest: ContentDigest::sha256(b"qc:daemon-live-activity:v1"),
        lineage: ObserverLineage {
            tier,
            provider_id: "lan-sys1".to_owned(),
            requested_model: "systemone-v2-2026-10-01".to_owned(),
            resolved_model: "systemone-v2-2026-10-01".to_owned(),
            model_family: "systemone".to_owned(),
            backbone_family: "vision-transformer".to_owned(),
            training_lineage: "systemone-v2".to_owned(),
            preprocess_id: "egress-rgb-v1".to_owned(),
            license_id: "Commercial-API-ToS".to_owned(),
            license_approved: true,
            commercial_use_allowed: true,
            terms_digest: ContentDigest::sha256(b"terms-systemone-v2"),
            unpinned_lab_alias: false,
        },
        provenance,
        knowledge_state: KnowledgeState::Estimated,
        stateful_memory_active: true,
        frames_in_memory_epoch: beat_seq,
        capture: CaptureInterval::point(capture),
        clock_basis: ClockBasis::HostMonotonic,
        source_media_pts_ns: pts,
        capture_monotonic_ns: capture,
        answered_monotonic_ns: answered,
        observation_lag_ns: fss_core::semantic_observer::compute_observation_lag_ns(
            capture, answered,
        )?,
        reasoning_budget_ms: Some(1_000),
        provider_latency_ms: Some(5),
        provider_log_id: Some(format!("req-rc-t19-{beat_seq}")),
        provider_logging_opt_out_requested: true,
        provider_cache_opt_out_requested: true,
        provider_retention_contract: ProviderRetentionClass::OwnerLanNoThirdParty,
        cost_micro_usd: 150,
        input_tokens: 240,
        output_tokens: 32,
        reasoning_tokens: Some(1_024),
        answers: vec![BoundAnswer {
            question_id: "q_scene".to_owned(),
            value: ObserverAnswerValue::Choice {
                selected: choice_label.to_owned(),
                probabilities_ppm: probs,
                confidence_ppm: None,
            },
        }],
        transcript_capsule_digest,
        plane_locks: ObserverPlaneLocks::all_locked(),
    };
    receipt.validate()?;
    Ok(ObserverSupervisorEvent::BeatAccepted {
        sensor_id: sensor_id.as_str().to_owned(),
        beat: ObserverInboundBeat {
            session_id: session_id.to_owned(),
            memory_epoch,
            mask_binding_digest,
            egress_extra_mask_digest: receipt.egress_extra_mask_digest,
            osd_ignore_digest: receipt.osd_ignore_digest,
            billable_micro_usd: 150,
            billable_tokens: 272,
            reasoning_tokens_unbilled: 1_024,
            receipt: Some(receipt),
            advisory_recommended_action: advisory_action.map(str::to_owned),
        },
    })
}

fn synthetic_source_digest(stream_gen: u64, seq: u64, luma: u8) -> ContentDigest {
    let mut raw = Vec::with_capacity(20 + 32 * 32);
    raw.extend_from_slice(b"FSSA");
    raw.extend_from_slice(&stream_gen.to_be_bytes());
    raw.extend_from_slice(&seq.to_be_bytes());
    raw.resize(20 + 32 * 32, 32);
    let (rows, _) = raw[20..].as_chunks_mut::<32>();
    for row in &mut rows[12..24] {
        row[12..24].fill(luma);
    }
    ContentDigest::sha256(&raw)
}

#[test]
fn rc_t19_daemon_supervisor_faults_crash_recovery_invalidation_and_reference_replay() -> TestResult
{
    let dir = TempDir::new("full")?;
    let sensor = SensorId::parse("sensor:front-entry")?;
    let fixture_digest = ContentDigest::sha256(b"rc-t19-daemon-fixture-v1");

    let (mut sup, ctrl) = start_supervisor(dir.path(), &sensor, BASE_UNIX_NS)?;
    let baseline_live_obligations_1 = sup.leaked_obligations();
    let policy_v1 = PrivacyMaskPolicy::new(sensor.clone(), [32, 32], &[[0, 0, 8, 8]])?;
    let _gen1 = sup.declare_privacy_mask(&policy_v1, BASE_UNIX_NS + NS_PER_SEC)?;
    let _ = sup.step_tick(BASE_UNIX_NS + 2 * NS_PER_SEC)?;
    for _ in 0..2 {
        ctrl.push_spec(SyntheticFrameSpec::MotionBurst {
            motion_rect: ImageRect {
                x: 12,
                y: 12,
                width: 12,
                height: 12,
            },
            luma_value: 140,
            extra_payload_bytes: 0,
            is_keyframe: true,
            detections: Vec::new(),
        });
    }
    let _ = sup.step_tick(BASE_UNIX_NS + 3 * NS_PER_SEC)?;
    let _ = sup.step_tick(BASE_UNIX_NS + 4 * NS_PER_SEC)?;
    // The first frame is quiescent. The next poll admits both motion frames.
    let frames = sup.observer_local_observations(&sensor);
    let [_, first, second, ..] = frames.as_slice() else {
        return Err("missing motion frames at local observer".into());
    };
    let stream_gen = first.stream_generation;
    assert_eq!(second.stream_generation, stream_gen);
    assert_eq!(first.mask_epoch, second.mask_epoch);
    assert_eq!(first.mask_binding_digest, second.mask_binding_digest);
    assert_eq!(first.host_receive_ns, second.host_receive_ns);
    assert!(first.pts_ns < second.pts_ns);
    let source_frame_1 = first.source_digest;
    let source_frame_2 = second.source_digest;
    assert_eq!(source_frame_1, synthetic_source_digest(stream_gen, 2, 140));
    assert_eq!(source_frame_2, synthetic_source_digest(stream_gen, 3, 140));
    let active_mem_epoch = sup
        .observer_memory_epoch(&sensor)
        .ok_or("expected active observer memory_epoch")?;

    // Baseline anchor BEFORE observer outcomes.
    let limits = OrientLimits::default();
    let history_0 = DeploymentHistory::read_metadata_bounded(dir.path(), &limits)?;
    let snap_0 = history_0.snapshot_at(history_0.head())?;
    let anchor_0 = snapshot_anchor_token(&snap_0);
    assert!(snap_0.observer_outcomes.is_none());

    // -------------------------------------------------------------------------
    // Case 1: Refusal before positive path — PROV-001 Observed laundering,
    //         unlocked plane lock, and unwitnessed adjudication MUST fail closed.
    // -------------------------------------------------------------------------
    let t0 = Instant::now();
    let zero_digest = ContentDigest::new(fss_core::DigestAlgorithm::Sha256, [0_u8; 32]);
    assert!(
        !sup.submit_observer_adjudication(ObserverAdjudicationRequest {
            request_id: "adj:unwitnessed".to_owned(),
            sensor_id: sensor.as_str().to_owned(),
            case_id: String::new(),
            case_witness_digest: zero_digest,
            world_id: "world:front".to_owned(),
            deadline_ms: 1_000,
            reasoning_budget_ms: 100,
            estimated_cost_micro_usd: 10,
            high_loss: false,
            envelope_digest: ContentDigest::sha256(b"env:unwitnessed"),
            payload_json: "{}".to_owned(),
        })
    );
    let mut forged_observed = build_beat_event(
        &sensor,
        "obs:sess-1",
        active_mem_epoch,
        1,
        FrameInput::Admitted(first, 2),
        ProvenanceClass::Derived,
        None,
        "activity_present",
        None,
        BASE_UNIX_NS + 5 * NS_PER_SEC,
    )?;
    if let ObserverSupervisorEvent::BeatAccepted { ref mut beat, .. } = forged_observed
        && let Some(ref mut r) = beat.receipt
    {
        r.provenance = ProvenanceClass::Observed;
    }
    let mut forged_unlocked = build_beat_event(
        &sensor,
        "obs:sess-1",
        active_mem_epoch,
        1,
        FrameInput::Admitted(first, 2),
        ProvenanceClass::Derived,
        None,
        "activity_present",
        None,
        BASE_UNIX_NS + 5 * NS_PER_SEC,
    )?;
    if let ObserverSupervisorEvent::BeatAccepted { ref mut beat, .. } = forged_unlocked
        && let Some(ref mut r) = beat.receipt
    {
        r.plane_locks.may_trigger_effect_directly = true;
    }
    let _ = sup.consume_observer_events(
        vec![forged_observed, forged_unlocked],
        BASE_UNIX_NS + 5 * NS_PER_SEC,
    )?;
    assert_eq!(sup.observer_outcomes().records.len(), 2);
    assert!(
        sup.observer_outcomes()
            .records
            .iter()
            .all(|r| r.kind == ObserverOutcomeKind::StaleOrLateOutputRejected)
    );
    assert_eq!(sup.leaked_obligations(), baseline_live_obligations_1);
    emit_stage_jsonl(&RcT19StageRow {
        case: "refusal_before_positive_path",
        seed: RC_T19_SEED,
        source_digest: source_frame_1,
        fixture_digest,
        stream_generation: stream_gen,
        memory_epoch: active_mem_epoch,
        mask_epoch: first.mask_epoch,
        expected_disposition: "refused_fail_closed",
        observed_disposition: "refused_fail_closed",
        wall_time_ms: t0.elapsed().as_millis() as u64,
        peak_bytes: u64::try_from(sup.observer_outcomes().encode_v2_framed()?.len())?,
        leaked_obligations: sup
            .leaked_obligations()
            .saturating_sub(baseline_live_obligations_1) as u64,
        exit_identity: "OK",
    })?;

    // -------------------------------------------------------------------------
    // Case 2: Positive derived beat with observer-recommended action + SSO-12
    //         sealed capsule -> anchored Hypothesized event, ZERO effect requests!
    // -------------------------------------------------------------------------
    let t1 = Instant::now();
    let sealed_capsule = ContentDigest::sha256(b"sso12-sealed-transcript-capsule-1");
    let beat_1 = build_beat_event(
        &sensor,
        "obs:sess-1",
        active_mem_epoch,
        1,
        FrameInput::Admitted(first, 2),
        ProvenanceClass::Derived,
        Some(sealed_capsule),
        WITHHELD_BEAT_CANARY,
        Some("trigger_siren_immediately"),
        BASE_UNIX_NS + 6 * NS_PER_SEC,
    )?;
    let persisted_1 =
        sup.consume_observer_events(vec![beat_1.clone()], BASE_UNIX_NS + 6 * NS_PER_SEC)?;
    assert_eq!(persisted_1, 1);
    let beat_rec = sup
        .observer_outcomes()
        .records
        .iter()
        .find(|r| r.kind == ObserverOutcomeKind::BeatDerived)
        .ok_or_else(|| {
            let tags: Vec<String> = sup
                .observer_outcomes()
                .records
                .iter()
                .map(|r| format!("{}:{}:m{}", r.kind.as_str(), r.summary_tag, r.memory_epoch))
                .collect();
            format!("expected BeatDerived record, got records={tags:?}")
        })?
        .clone();
    assert_eq!(beat_rec.source_frame_digest, Some(source_frame_1));
    assert_eq!(beat_rec.stream_generation, Some(stream_gen));
    assert_eq!(beat_rec.mask_epoch, first.mask_epoch);
    assert_eq!(beat_rec.mask_binding_digest, first.mask_binding_digest);
    assert_eq!(beat_rec.provenance, ProvenanceClass::Derived);
    assert_eq!(beat_rec.knowledge_state, KnowledgeState::Estimated);
    assert_eq!(
        beat_rec.transcript_disposition,
        ObserverTranscriptDisposition::SealedCapsule(sealed_capsule)
    );
    assert_eq!(
        beat_rec.observer_recommended_action.as_deref(),
        Some("trigger_siren_immediately")
    );
    assert!(beat_rec.plane_locks.is_all_locked());
    assert!(beat_rec.linked_event_id.is_some());
    // Verify ZERO effect requests exist in deployment history!
    let h_after_beat = DeploymentHistory::read_metadata_bounded(dir.path(), &limits)?;
    let s_after_beat = h_after_beat.snapshot_at(h_after_beat.head())?;
    assert!(s_after_beat.operations.is_empty());
    let linked_ev_id = beat_rec
        .linked_event_id
        .clone()
        .ok_or("missing linked event")?;
    let retained_ev = s_after_beat
        .event(&linked_ev_id)
        .ok_or("linked derived event not found in canonical ledger")?;
    assert_eq!(retained_ev.event.state, EventState::Hypothesized);
    assert!(retained_ev.event.decision_path.abstained);
    assert!(!retained_ev.corroborated());
    assert_eq!(sup.leaked_obligations(), baseline_live_obligations_1);
    emit_stage_jsonl(&RcT19StageRow {
        case: "positive_beat_zero_effect_authority",
        seed: RC_T19_SEED,
        source_digest: source_frame_1,
        fixture_digest,
        stream_generation: stream_gen,
        memory_epoch: active_mem_epoch,
        mask_epoch: first.mask_epoch,
        expected_disposition: "anchored_derived_zero_effects",
        observed_disposition: "anchored_derived_zero_effects",
        wall_time_ms: t1.elapsed().as_millis() as u64,
        peak_bytes: s_after_beat.bytes_read,
        leaked_obligations: sup
            .leaked_obligations()
            .saturating_sub(baseline_live_obligations_1) as u64,
        exit_identity: "OK",
    })?;

    // -------------------------------------------------------------------------
    // Case 3: Duplicate retry + reordered beat (seq 3 then seq 2).
    // -------------------------------------------------------------------------
    let t2 = Instant::now();
    let count_before_dup = sup.observer_outcomes().records.len();
    let dup_persisted = sup.consume_observer_events(vec![beat_1], BASE_UNIX_NS + 7 * NS_PER_SEC)?;
    assert_eq!(dup_persisted, 0);
    assert_eq!(sup.observer_outcomes().records.len(), count_before_dup);
    assert_eq!(sup.observer_deduplicated_retries(), 1);

    let beat_3 = build_beat_event(
        &sensor,
        "obs:sess-1",
        active_mem_epoch,
        3,
        FrameInput::Admitted(second, 3),
        ProvenanceClass::Derived,
        None,
        "parcel_detected",
        None,
        BASE_UNIX_NS + 8 * NS_PER_SEC,
    )?;
    let beat_2_reordered = build_beat_event(
        &sensor,
        "obs:sess-1",
        active_mem_epoch,
        2,
        FrameInput::Admitted(second, 3),
        ProvenanceClass::Derived,
        None,
        "late_reordered_payload",
        None,
        BASE_UNIX_NS + 9 * NS_PER_SEC,
    )?;
    let _ = sup.consume_observer_events(
        vec![beat_3, beat_2_reordered],
        BASE_UNIX_NS + 9 * NS_PER_SEC,
    )?;
    let reordered_rec = sup
        .observer_outcomes()
        .records
        .last()
        .ok_or("missing reordered rejection record")?;
    assert_eq!(
        reordered_rec.kind,
        ObserverOutcomeKind::StaleOrLateOutputRejected
    );
    assert!(
        reordered_rec
            .summary_tag
            .contains("reordered_beat_rejected")
    );
    assert_eq!(sup.leaked_obligations(), baseline_live_obligations_1);
    emit_stage_jsonl(&RcT19StageRow {
        case: "duplicate_and_reordered_beats",
        seed: RC_T19_SEED,
        source_digest: source_frame_2,
        fixture_digest,
        stream_generation: stream_gen,
        memory_epoch: active_mem_epoch,
        mask_epoch: second.mask_epoch,
        expected_disposition: "dedup_and_reorder_rejected",
        observed_disposition: "dedup_and_reorder_rejected",
        wall_time_ms: t2.elapsed().as_millis() as u64,
        peak_bytes: u64::try_from(sup.observer_outcomes().encode_v2_framed()?.len())?,
        leaked_obligations: sup
            .leaked_obligations()
            .saturating_sub(baseline_live_obligations_1) as u64,
        exit_identity: "OK",
    })?;

    // -------------------------------------------------------------------------
    // Case 4: Witnessed-case adjudication (`PROV-006`) + explicit SSO-12 omission.
    // -------------------------------------------------------------------------
    let t3 = Instant::now();
    let case_witness = ContentDigest::sha256(b"case-witness-rc-t19-1");
    let adj_event = ObserverSupervisorEvent::AdjudicationCompleted(ObserverAdjudicationResult {
        request_id: "adj:rc-t19-1".to_owned(),
        memory_epoch: active_mem_epoch,
        sensor_id: sensor.as_str().to_owned(),
        case_id: "case:rc-t19-entry".to_owned(),
        case_witness_digest: case_witness,
        world_id: "world:observer:sensor:front-entry".to_owned(),
        billable_micro_usd: 300,
        billable_tokens: 180,
        reasoning_tokens_unbilled: 4_096,
        accepted: true,
        error_id: None,
        transcript_capsule_digest: None,
        transcript_omission_reason: Some("sso12_raw_reasoning_omitted".to_owned()),
        recommended_action: Some("dispatch_guard_now".to_owned()),
    });
    assert_eq!(
        sup.consume_observer_events(vec![adj_event], BASE_UNIX_NS + 10 * NS_PER_SEC)?,
        1
    );
    let adj_rec = sup
        .observer_outcomes()
        .records
        .iter()
        .find(|r| r.kind == ObserverOutcomeKind::AdjudicationDerived)
        .ok_or("missing AdjudicationDerived record")?;
    assert_eq!(adj_rec.provenance, ProvenanceClass::VendorClaimed);
    assert_eq!(adj_rec.case_id.as_deref(), Some("case:rc-t19-entry"));
    assert_eq!(adj_rec.case_witness_digest, Some(case_witness));
    assert!(adj_rec.plane_locks.is_all_locked());
    assert_eq!(sup.leaked_obligations(), baseline_live_obligations_1);
    emit_stage_jsonl(&RcT19StageRow {
        case: "witnessed_case_adjudication_prov006",
        seed: RC_T19_SEED,
        source_digest: case_witness,
        fixture_digest,
        stream_generation: stream_gen,
        memory_epoch: active_mem_epoch,
        mask_epoch: adj_rec.mask_epoch,
        expected_disposition: "adjudication_anchored_prov006_zero_effects",
        observed_disposition: "adjudication_anchored_prov006_zero_effects",
        wall_time_ms: t3.elapsed().as_millis() as u64,
        peak_bytes: u64::try_from(sup.observer_outcomes().encode_v2_framed()?.len())?,
        leaked_obligations: sup
            .leaked_obligations()
            .saturating_sub(baseline_live_obligations_1) as u64,
        exit_identity: "OK",
    })?;

    // -------------------------------------------------------------------------
    // Case 5: Budget exhaustion + terminal reset + late beat after reset.
    // -------------------------------------------------------------------------
    let t4 = Instant::now();
    let next_mem_epoch = active_mem_epoch.saturating_add(1);
    let _ = sup.consume_observer_events(
        vec![
            ObserverSupervisorEvent::BudgetExceeded {
                sensor_id: sensor.as_str().to_owned(),
                error_id: ERR_OBSERVER_BUDGET_EXCEEDED_001,
                rung: 4,
            },
            ObserverSupervisorEvent::CameraReset {
                sensor_id: sensor.as_str().to_owned(),
                reason: ObserverResetReason::OperatorPrivacyPause,
                memory_epoch: next_mem_epoch,
                mask_epoch: 2,
            },
        ],
        BASE_UNIX_NS + 11 * NS_PER_SEC,
    )?;
    // Late beat arriving for closed active_mem_epoch MUST be rejected without reversing reset.
    let late_beat = build_beat_event(
        &sensor,
        "obs:sess-1",
        active_mem_epoch,
        4,
        FrameInput::Admitted(second, 3),
        ProvenanceClass::Derived,
        None,
        "late_after_terminal",
        None,
        BASE_UNIX_NS + 12 * NS_PER_SEC,
    )?;
    let _ = sup.consume_observer_events(vec![late_beat], BASE_UNIX_NS + 12 * NS_PER_SEC)?;
    let late_rec = sup
        .observer_outcomes()
        .records
        .last()
        .ok_or("missing late beat rejection")?;
    assert_eq!(
        late_rec.kind,
        ObserverOutcomeKind::StaleOrLateOutputRejected
    );
    assert!(
        late_rec
            .summary_tag
            .contains("late_beat_after_terminal_epoch")
    );
    assert!(sup.observer_outcomes().is_epoch_terminally_closed(
        &sensor,
        "obs:sess-1",
        active_mem_epoch
    ));
    assert_eq!(sup.leaked_obligations(), baseline_live_obligations_1);
    emit_stage_jsonl(&RcT19StageRow {
        case: "budget_exhaustion_reset_and_late_beat",
        seed: RC_T19_SEED,
        source_digest: source_frame_2,
        fixture_digest,
        stream_generation: stream_gen,
        memory_epoch: next_mem_epoch,
        mask_epoch: 2,
        expected_disposition: "terminal_preserved_late_rejected",
        observed_disposition: "terminal_preserved_late_rejected",
        wall_time_ms: t4.elapsed().as_millis() as u64,
        peak_bytes: u64::try_from(sup.observer_outcomes().encode_v2_framed()?.len())?,
        leaked_obligations: sup
            .leaked_obligations()
            .saturating_sub(baseline_live_obligations_1) as u64,
        exit_identity: "OK",
    })?;

    // -------------------------------------------------------------------------
    // Case 6: Crash between receipt and publication -> pre-restart read sees
    //         pending crash gap -> restart reconciles into durable CrashRecoveryGap!
    // -------------------------------------------------------------------------
    let t5 = Instant::now();
    sup.inject_next_observer_publish_crash();
    let crash_mem_epoch = next_mem_epoch.saturating_add(1);
    let beat_crash = build_beat_event(
        &sensor,
        "obs:sess-2",
        crash_mem_epoch,
        1,
        FrameInput::Admitted(second, 3),
        ProvenanceClass::Derived,
        None,
        "uncommitted_crash_beat",
        None,
        BASE_UNIX_NS + 13 * NS_PER_SEC,
    )?;
    let crash_res = sup.consume_observer_events(vec![beat_crash], BASE_UNIX_NS + 13 * NS_PER_SEC);
    assert!(crash_res.is_err(), "expected injected publish crash error");
    assert!(
        dir.path()
            .join("state")
            .join(OBSERVER_OUTCOMES_STAGING_FILENAME)
            .exists(),
        "staging file must exist immediately after mid-publication crash"
    );
    // Read-only DeploymentHistory BEFORE restart must surface pending crash gap immediately!
    let pre_restart_hist = DeploymentHistory::read_metadata_bounded(dir.path(), &limits)?;
    let pre_restart_snap = pre_restart_hist.snapshot_at(pre_restart_hist.head())?;
    let pre_restart_orient = orient_deployment(
        &pre_restart_snap,
        &OrientRequest {
            view: AgentView::Brief,
            principal: PrincipalId::parse("principal:local-operator")?,
            budget_tokens: None,
        },
        &limits,
    )?;
    assert!(
        pre_restart_orient
            .capsule()
            .frame
            .knowledge_cells
            .iter()
            .any(|c| c.claim_id() == "claim:observer:crash-gap"),
        "pre-restart read must surface uncommitted crash staging gap"
    );

    // Graceful drain & restart DaemonSupervisor on exact same deployment root.
    let shut1 = sup.shutdown_graceful()?;
    assert_eq!(shut1.leaked_obligations, 0);
    let (mut sup2, ctrl2) = start_supervisor(dir.path(), &sensor, BASE_UNIX_NS + 20 * NS_PER_SEC)?;
    let baseline_live_obligations_2 = sup2.leaked_obligations();
    assert!(
        !dir.path()
            .join("state")
            .join(OBSERVER_OUTCOMES_STAGING_FILENAME)
            .exists(),
        "startup reconciliation must remove reconciled staging file"
    );
    let recovered = sup2
        .observer_outcomes()
        .records
        .iter()
        .find(|r| r.kind == ObserverOutcomeKind::CrashRecoveryGap)
        .ok_or("missing durable crash gap after restart")?;
    assert_eq!(recovered.source_frame_digest, Some(source_frame_2));
    assert_eq!(recovered.memory_epoch, crash_mem_epoch);
    assert_eq!(recovered.mask_epoch, second.mask_epoch);
    assert_eq!(
        recovered.invalidator,
        Some(ObserverOutcomeInvalidator::CrashBetweenReceiptAndPublication)
    );
    emit_stage_jsonl(&RcT19StageRow {
        case: "crash_between_receipt_and_publication",
        seed: RC_T19_SEED,
        source_digest: source_frame_2,
        fixture_digest,
        stream_generation: stream_gen,
        memory_epoch: crash_mem_epoch,
        mask_epoch: second.mask_epoch,
        expected_disposition: "crash_gap_reconciled_across_restart",
        observed_disposition: "crash_gap_reconciled_across_restart",
        wall_time_ms: t5.elapsed().as_millis() as u64,
        peak_bytes: pre_restart_snap.bytes_read,
        leaked_obligations: shut1.leaked_obligations as u64,
        exit_identity: "OK",
    })?;

    // -------------------------------------------------------------------------
    // Case 7: Lower-privilege principal readback BEFORE deletion/revocation ->
    //         authorized principal sees active beat; viewer-readonly gets Redacted!
    // -------------------------------------------------------------------------
    let t6 = Instant::now();
    // Admit a new image through the restarted supervisor before injecting the answer.
    ctrl2.push_spec(SyntheticFrameSpec::MotionBurst {
        motion_rect: ImageRect {
            x: 12,
            y: 12,
            width: 12,
            height: 12,
        },
        luma_value: 174,
        extra_payload_bytes: 0,
        is_keyframe: true,
        detections: Vec::new(),
    });
    sup2.step_tick(BASE_UNIX_NS + 21 * NS_PER_SEC)?;
    let fresh = sup2
        .observer_local_observations(&sensor)
        .into_iter()
        .next()
        .ok_or("missing local frame on restart")?;
    let fresh_beat_digest = fresh.source_digest;
    assert!(fresh.stream_generation > stream_gen);
    assert_eq!(
        fresh_beat_digest,
        synthetic_source_digest(fresh.stream_generation, 1, 174)
    );
    let post_restart_epoch = crash_mem_epoch.saturating_add(1);
    let fresh_beat = build_beat_event(
        &sensor,
        "obs:sess-3",
        post_restart_epoch,
        1,
        FrameInput::Admitted(&fresh, 1),
        ProvenanceClass::Derived,
        None,
        WITHHELD_BEAT_CANARY,
        Some("sound_alarm_advisory"),
        BASE_UNIX_NS + 22 * NS_PER_SEC,
    )?;
    assert_eq!(
        sup2.consume_observer_events(vec![fresh_beat], BASE_UNIX_NS + 22 * NS_PER_SEC)?,
        1
    );
    let recorded = sup2
        .observer_outcomes()
        .records
        .last()
        .ok_or("missing post-restart outcome")?;
    assert_eq!(recorded.kind, ObserverOutcomeKind::BeatDerived);
    assert_eq!(recorded.stream_generation, Some(fresh.stream_generation));
    assert_eq!(recorded.mask_epoch, fresh.mask_epoch);
    assert_eq!(recorded.mask_binding_digest, fresh.mask_binding_digest);
    assert_eq!(recorded.source_frame_digest, Some(fresh_beat_digest));
    assert_eq!(recorded.memory_epoch, post_restart_epoch);
    let hist_mid = DeploymentHistory::read_metadata_bounded(dir.path(), &limits)?;
    let snap_mid = hist_mid.snapshot_at(hist_mid.head())?;
    let op_orient = orient_deployment(
        &snap_mid,
        &OrientRequest {
            view: AgentView::Brief,
            principal: PrincipalId::parse("principal:local-operator")?,
            budget_tokens: None,
        },
        &limits,
    )?;
    let viewer_orient = orient_deployment(
        &snap_mid,
        &OrientRequest {
            view: AgentView::Brief,
            principal: PrincipalId::parse("principal:viewer-readonly")?,
            budget_tokens: None,
        },
        &limits,
    )?;
    assert_eq!(op_orient.anchor_token, viewer_orient.anchor_token);
    assert!(
        op_orient
            .capsule()
            .frame
            .knowledge_cells
            .iter()
            .any(|c| c.disclosable_statement().contains(WITHHELD_BEAT_CANARY)),
        "authorized operator should see active derived beat summary"
    );
    assert!(
        viewer_orient
            .capsule()
            .frame
            .knowledge_cells
            .iter()
            .all(|c| !c.disclosable_statement().contains(WITHHELD_BEAT_CANARY)),
        "lower-privilege principal MUST NOT receive withheld observer beat detail"
    );
    assert!(
        viewer_orient
            .capsule()
            .frame
            .knowledge_cells
            .iter()
            .any(|c| {
                c.knowledge_state() == KnowledgeState::Redacted
                    && c.disclosable_statement() == REDACTED_STATEMENT_MARKER
                    && matches!(
                        c.state_basis(),
                        Some(KnowledgeStateBasis::Redaction(m))
                            if m.reason == RedactionReason::CapabilityProjection
                    )
            }),
        "lower-privilege principal must see explicit CapabilityProjection redaction marker"
    );
    assert_eq!(sup2.leaked_obligations(), baseline_live_obligations_2);
    emit_stage_jsonl(&RcT19StageRow {
        case: "lower_privilege_principal_redaction",
        seed: RC_T19_SEED,
        source_digest: fresh_beat_digest,
        fixture_digest,
        stream_generation: fresh.stream_generation,
        memory_epoch: post_restart_epoch,
        mask_epoch: fresh.mask_epoch,
        expected_disposition: "redacted_with_identical_anchor",
        observed_disposition: "redacted_with_identical_anchor",
        wall_time_ms: t6.elapsed().as_millis() as u64,
        peak_bytes: snap_mid.bytes_read,
        leaked_obligations: sup2
            .leaked_obligations()
            .saturating_sub(baseline_live_obligations_2) as u64,
        exit_identity: "OK",
    })?;

    // -------------------------------------------------------------------------
    // Case 8: Privacy revocation + source deletion invalidation -> even the
    //         authorized principal sees PrivacyProjection redaction + invalidator!
    // -------------------------------------------------------------------------
    let t7 = Instant::now();
    sup2.revoke_observer_provider_secret("lan-sys1", BASE_UNIX_NS + 25 * NS_PER_SEC);
    let _del_receipt = sup2.record_observer_source_deletion(
        &sensor,
        fresh_beat_digest,
        BASE_UNIX_NS + 26 * NS_PER_SEC,
    )?;
    let shut2 = sup2.shutdown_graceful()?;
    assert_eq!(shut2.leaked_obligations, 0);

    // Verify persisted ledger file integrity and versioned decode after restart/shutdown.
    let ledger_bytes = fs::read(dir.path().join("state").join(OBSERVER_OUTCOMES_FILENAME))?;
    let (ver, decoded_ledger) = ObserverOutcomeLedger::decode_framed(&ledger_bytes)?;
    assert_eq!(ver, 2);
    assert!(!decoded_ledger.records.is_empty());
    let hist_final = DeploymentHistory::read_metadata_bounded(dir.path(), &limits)?;
    let snap_final = hist_final.snapshot_at(hist_final.head())?;
    assert!(
        snap_final.operations.is_empty(),
        "ZERO effect requests allowed"
    );

    let op_final = orient_deployment(
        &snap_final,
        &OrientRequest {
            view: AgentView::Brief,
            principal: PrincipalId::parse("principal:local-operator")?,
            budget_tokens: None,
        },
        &limits,
    )?;
    assert!(
        op_final
            .capsule()
            .frame
            .knowledge_cells
            .iter()
            .all(|c| !c.disclosable_statement().contains(WITHHELD_BEAT_CANARY)),
        "deleted/revoked beat detail must be redacted even for authorized operator"
    );
    assert!(
        op_final.capsule().frame.knowledge_cells.iter().any(|c| {
            c.knowledge_state() == KnowledgeState::Redacted
                && matches!(
                    c.state_basis(),
                    Some(KnowledgeStateBasis::Redaction(m))
                        if m.reason == RedactionReason::PrivacyProjection
                )
        }),
        "deletion/revocation must project PrivacyProjection redaction marker"
    );

    // Verify query_deployment and follow_deployment (both Pulse and Brief) since anchor_0!
    let q_res = query_deployment(
        &snap_final,
        &EventQueryRequest {
            filter: EventQueryFilter::default(),
            principal: PrincipalId::parse("principal:local-operator")?,
            max_entries: DEFAULT_QUERY_ENTRIES,
            expected_anchor: None,
            continuation: None,
        },
    )?;
    assert!(!q_res.events.is_empty());
    assert!(q_res.events.iter().all(|row| matches!(
        row.event.state,
        EventState::Hypothesized | EventState::Indeterminate
    )));
    let since_tok = fss_reference::agent_follow::AnchorToken::parse(&anchor_0)
        .ok_or("anchor_0 failed parse")?;
    for view in [AgentView::Brief, AgentView::Pulse] {
        let follow = follow_deployment(
            &hist_final,
            &since_tok,
            &FollowRequest {
                view,
                principal: PrincipalId::parse("principal:local-operator")?,
                max_entries: DEFAULT_FOLLOW_MAX_ENTRIES,
                continuation: None,
            },
        )?;
        assert_eq!(follow.result.anchor_token, q_res.anchor_token);
        assert!(follow.delta.silence_certificate.is_none());
        assert!(!follow.page_items.is_empty());
    }
    emit_stage_jsonl(&RcT19StageRow {
        case: "privacy_revocation_deletion_and_follow_replay",
        seed: RC_T19_SEED,
        source_digest: fresh_beat_digest,
        fixture_digest,
        stream_generation: fresh.stream_generation,
        memory_epoch: post_restart_epoch,
        mask_epoch: fresh.mask_epoch,
        expected_disposition: "invalidated_redacted_non_silent_follow",
        observed_disposition: "invalidated_redacted_non_silent_follow",
        wall_time_ms: t7.elapsed().as_millis() as u64,
        peak_bytes: snap_final.bytes_read,
        leaked_obligations: shut2.leaked_obligations as u64,
        exit_identity: "OK",
    })?;

    // -------------------------------------------------------------------------
    // Case 9: Live priority queue saturation -> durable PrioritySaturationGap,
    //         plus watch-contract rights-lease expiry refusal on both beat and
    //         adjudication consumption!
    // -------------------------------------------------------------------------
    let t8 = Instant::now();
    let sat_dir = TempDir::new("priority-sat-lease")?;
    let mut sat_manifest = build_manifest(sat_dir.path(), &sensor)?;
    if let Some(ref mut obs_cfg) = sat_manifest.semantic_observer
        && let Some(wc) = obs_cfg.watch_contracts.first_mut()
    {
        wc.rights_lease_expires_at_ns = Some(u64::try_from(BASE_UNIX_NS + 10 * NS_PER_SEC)?);
    }
    let (mut sat_sup, _) =
        start_with_manifest(sat_dir.path(), &sensor, BASE_UNIX_NS, sat_manifest)?;
    sat_sup.declare_privacy_mask(&policy_v1, BASE_UNIX_NS + NS_PER_SEC / 2)?;
    let sat_witness = ContentDigest::sha256(b"priority-sat-case-witness");
    let mut submitted = 0_u64;
    for batch in 0..3_u64 {
        for _ in 0..28_u64 {
            let ok = sat_sup.submit_observer_adjudication(ObserverAdjudicationRequest {
                request_id: format!("adj:sat-{submitted}"),
                sensor_id: sensor.as_str().to_owned(),
                case_id: "case:sat-flood".to_owned(),
                case_witness_digest: sat_witness,
                world_id: "world:observer:sensor:front-entry".to_owned(),
                deadline_ms: 1_000,
                reasoning_budget_ms: 0,
                estimated_cost_micro_usd: 1,
                high_loss: false,
                envelope_digest: ContentDigest::sha256(format!("env:sat-{submitted}").as_bytes()),
                payload_json: "{}".to_owned(),
            });
            assert!(
                ok,
                "expected adjudication batch {batch} item {submitted} admitted"
            );
            submitted = submitted.saturating_add(1);
        }
        assert!(sat_sup.step_observer_worker_only(BASE_UNIX_NS + NS_PER_SEC) > 0);
    }
    assert!(
        sat_sup.observer_dropped_event_count() > 0,
        "burst of 84 priority adjudication completions must overflow MAX_PRIORITY_EVENTS (64)"
    );
    let _ = sat_sup.step_tick(BASE_UNIX_NS + 2 * NS_PER_SEC)?;
    assert!(
        sat_sup
            .observer_outcomes()
            .records
            .iter()
            .any(|r| r.kind == ObserverOutcomeKind::PrioritySaturationGap
                && r.invalidator == Some(ObserverOutcomeInvalidator::PriorityQueueSaturated)),
        "step_tick must commit durable PrioritySaturationGap on priority saturation"
    );
    // Advance past rights_lease_expires_at_ns (BASE + 10s -> BASE + 20s) and verify BOTH beat
    // and accepted adjudication are fail-closed refused with LeaseExpired!
    let expired_ns = BASE_UNIX_NS + 20 * NS_PER_SEC;
    let sat_mem_epoch = sat_sup
        .observer_memory_epoch(&sensor)
        .ok_or("missing priority test epoch")?;
    let sat_frame = sat_sup
        .observer_local_observations(&sensor)
        .into_iter()
        .next()
        .ok_or("missing frame before expiry")?;
    assert_eq!(
        sat_frame.source_digest,
        synthetic_source_digest(sat_frame.stream_generation, 1, 32)
    );
    let expired_beat = build_beat_event(
        &sensor,
        "obs:sess-expired",
        sat_mem_epoch,
        1,
        FrameInput::Admitted(&sat_frame, 1),
        ProvenanceClass::Derived,
        None,
        "expired_lease_beat",
        None,
        expired_ns,
    )?;
    let expired_adj = ObserverSupervisorEvent::AdjudicationCompleted(ObserverAdjudicationResult {
        request_id: "adj:expired-lease".to_owned(),
        memory_epoch: sat_mem_epoch,
        sensor_id: sensor.as_str().to_owned(),
        case_id: "case:expired-lease".to_owned(),
        case_witness_digest: sat_witness,
        world_id: "world:observer:sensor:front-entry".to_owned(),
        billable_micro_usd: 10,
        billable_tokens: 10,
        reasoning_tokens_unbilled: 0,
        accepted: true,
        error_id: None,
        transcript_capsule_digest: None,
        transcript_omission_reason: Some("lease_expired_test".to_owned()),
        recommended_action: None,
    });
    let _ = sat_sup.consume_observer_events(vec![expired_beat, expired_adj], expired_ns)?;
    let lease_rejects: Vec<_> = sat_sup
        .observer_outcomes()
        .records
        .iter()
        .filter(|r| {
            r.kind == ObserverOutcomeKind::StaleOrLateOutputRejected
                && r.invalidator == Some(ObserverOutcomeInvalidator::LeaseExpired)
        })
        .collect();
    assert!(
        lease_rejects.len() >= 2,
        "expected both beat and adjudication rejected under LeaseExpired, got {}",
        lease_rejects.len()
    );
    let sat_shut = sat_sup.shutdown_graceful()?;
    assert_eq!(sat_shut.leaked_obligations, 0);
    let sat_hist = DeploymentHistory::read_metadata_bounded(sat_dir.path(), &limits)?;
    let sat_snap = sat_hist.snapshot_at(sat_hist.head())?;
    let sat_orient = orient_deployment(
        &sat_snap,
        &OrientRequest {
            view: AgentView::Brief,
            principal: PrincipalId::parse("principal:local-operator")?,
            budget_tokens: None,
        },
        &limits,
    )?;
    assert!(
        sat_orient
            .capsule()
            .frame
            .knowledge_cells
            .iter()
            .any(|c| c.claim_id() == "claim:observer:summary"
                && c.disclosable_statement()
                    .contains("priority_saturation_gap")),
        "Brief orient must surface durable priority_saturation_gap"
    );
    emit_stage_jsonl(&RcT19StageRow {
        case: "priority_saturation_and_lease_expiry",
        seed: RC_T19_SEED,
        source_digest: sat_witness,
        fixture_digest,
        stream_generation: sat_frame.stream_generation,
        memory_epoch: sat_mem_epoch,
        mask_epoch: sat_frame.mask_epoch,
        expected_disposition: "priority_gap_and_lease_expiry_enforced",
        observed_disposition: "priority_gap_and_lease_expiry_enforced",
        wall_time_ms: t8.elapsed().as_millis() as u64,
        peak_bytes: sat_snap.bytes_read,
        leaked_obligations: sat_shut.leaked_obligations as u64,
        exit_identity: "OK",
    })?;
    Ok(())
}
