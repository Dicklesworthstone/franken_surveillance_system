#![forbid(unsafe_code)]
//! Contract integration tests for `fss-daemon`:
//! 1. Multi-camera (`wyze-39`, `wyze-51`, `unifi-g4-177`) supervision, single upstream session,
//!    OSD masking, independent cluster corroboration + `< 500 ms` `fss-ipc` `SubscribeDeltas`,
//!    and shared-failure-domain honest withholding (`SharedFailureDomainHeld`).
//! 2. Camera disconnect -> immediate `NotObservable` `CoverageGap` + deterministic backoff recovery
//!    into stream generation `2` without bridging the gap.
//! 3. Slow-consumer backpressure shedding with strictly bounded ring RAM.
//! 4. Critical 100%-pinned quota pressure (`ERR-STORAGE-QUOTA-PINNED-001`) pausing ingest cleanly
//!    without evicting held closures.
//! 5. Graceful IPC `Stop` (`request -> drain -> finalize`) with `active_tasks == 0`,
//!    `leaked_obligations == 0`, full Merkle ledger verification, and socket cleanup.
//! 6. Plaintext credential refusal in `site.json` (`ERR-DAEMON-SECRET-IN-MANIFEST-001`).
//! 7. Cold CLI inspection of a distinct incident under standing-rule and queue pressure.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use fss_core::{
    CanonicalDecode, ContentDigest, DeltaPriority, EventState, MeaningfulDeltaClass, PrincipalId,
    ResourcePressure, SensorId, TimestampNs,
};
use fss_daemon::{
    DaemonError, DaemonRuntimeDescriptor, DaemonStartConfig, DaemonSupervisor,
    ERR_DAEMON_CONTROL_APPROVAL_001, ERR_DAEMON_SECRET_IN_MANIFEST_001, PerceptionConfig,
    SensorDisconnectReason, SensorDriver, SensorState, SiteManifest, SyntheticCameraControl,
    SyntheticCameraDriver, SyntheticFrameSpec, query_live_daemon_status, request_live_daemon_stop,
};
use fss_fusion::ScoreCalibration;
use fss_ipc::{
    BoundedControlOp, DeltaEventSummary, DeltaSubscriptionItem, IpcClient, IpcClientConfig,
    IpcRequest, IpcResponse, default_socket_path,
};
use fss_ledger::{EpochLedgerConfig, IncompleteTailPolicy, MerkleEpochLedger};
use fss_pack::{CapacityPressure, ERR_STORAGE_QUOTA_PINNED_001, RetentionCandidate};
use fss_projection_store::{CoverageStatus, ProjectionStore};
use fss_reference::ReferencePolicyAction;
use fss_reference::ingest::live_corroborate::CorroborationOutcome;
use fss_reference::ingest::osd_mask::ImageRect;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let short_label: String = label.chars().take(8).collect();
        // Keep path well below macOS SUN_LEN (104 bytes) for `<root>/run/daemon.sock`.
        let dir =
            PathBuf::from("/tmp").join(format!("fssd-{short_label}-{}-{n}", std::process::id()));
        // Only take cleanup ownership of a directory this test actually created.
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&dir)?;
        Ok(Self(dir))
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

fn make_calibrated_person_table() -> Result<ScoreCalibration, Box<dyn std::error::Error>> {
    // High-confidence bin (800_000..=1_000_000): 95 TP vs 1 FP -> strong positive milliban LLR.
    let cal = ScoreCalibration::from_counts(
        "cal:live-person:v1",
        &[0, 500_000, 800_000],
        &[(2, 80), (15, 19), (95, 1)],
    )?;
    Ok(cal)
}

fn three_camera_manifest_json(root: &Path, ring_cap_bytes: u64, ring_max_frames: usize) -> String {
    let root_str = root.to_string_lossy().replace('\\', "\\\\");
    format!(
        r#"{{
  "schema": "fss.site_manifest.v1",
  "site_id": "site-home-east",
  "deployment_root": "{root_str}",
  "ring_cap_bytes": {ring_cap_bytes},
  "soft_watermark_pct": 75,
  "hard_watermark_pct": 95,
  "pack_target_bytes": 65536,
  "scrub_budget_bytes_per_tick": 1048576,
  "cameras": [
    {{
      "sensor_id": "sensor:wyze-39",
      "adapter": "synthetic",
      "endpoint": "synthetic://wyze-39",
      "secret_id": "secret:wyze:39",
      "priority_tier": "standard",
      "zone_id": "driveway",
      "dimensions": [32, 32],
      "osd_ignore_rects": ["0,0,8,4"],
      "failure_domains": ["wifi:home-2g", "power:circuit-a"],
      "reconnect_min_ms": 200,
      "reconnect_max_ms": 2000,
      "stall_timeout_ms": 5000,
      "ring_max_frames": {ring_max_frames},
      "ring_max_bytes": 32768,
      "gop_frames": 4
    }},
    {{
      "sensor_id": "sensor:wyze-51",
      "adapter": "synthetic",
      "endpoint": "synthetic://wyze-51",
      "secret_id": "secret:wyze:51",
      "priority_tier": "high_consequence_zone",
      "zone_id": "driveway",
      "dimensions": [32, 32],
      "osd_ignore_rects": ["0,0,8,4"],
      "failure_domains": ["wifi:home-2g", "power:circuit-b"],
      "reconnect_min_ms": 200,
      "reconnect_max_ms": 2000,
      "stall_timeout_ms": 5000,
      "ring_max_frames": {ring_max_frames},
      "ring_max_bytes": 32768,
      "gop_frames": 4
    }},
    {{
      "sensor_id": "sensor:unifi-g4-177",
      "adapter": "synthetic",
      "endpoint": "synthetic://unifi-g4-177",
      "secret_id": "secret:unifi:177",
      "priority_tier": "active_investigation",
      "zone_id": "driveway",
      "dimensions": [32, 32],
      "osd_ignore_rects": ["0,0,8,4"],
      "failure_domains": ["poe:switch-1", "power:ups-rack"],
      "reconnect_min_ms": 200,
      "reconnect_max_ms": 2000,
      "stall_timeout_ms": 5000,
      "ring_max_frames": {ring_max_frames},
      "ring_max_bytes": 32768,
      "gop_frames": 4
    }}
  ],
  "topology": {{
    "shared_zones": [
      {{
        "zone_id": "driveway",
        "cameras": ["sensor:wyze-39", "sensor:wyze-51", "sensor:unifi-g4-177"],
        "max_separation_ns": 5000000000
      }}
    ]
  }}
}}"#
    )
}

type DriverMap = BTreeMap<SensorId, Box<dyn SensorDriver>>;
type ControlMap = BTreeMap<String, Arc<SyntheticCameraControl>>;

fn wire_synthetic_drivers(manifest: &SiteManifest) -> (DriverMap, ControlMap) {
    let mut drivers: BTreeMap<SensorId, Box<dyn SensorDriver>> = BTreeMap::new();
    let mut controls = BTreeMap::new();
    for cam in &manifest.cameras {
        let ctrl = SyntheticCameraControl::new(cam.sensor_id.clone());
        let drv: Box<dyn SensorDriver> =
            Box::new(SyntheticCameraDriver::new(cam, Arc::clone(&ctrl)));
        drivers.insert(cam.sensor_id.clone(), drv);
        controls.insert(cam.sensor_id.as_str().to_owned(), ctrl);
    }
    (drivers, controls)
}

fn assert_distinct_camera_sources(event: &fss_core::EventHypothesis, sensors: [&str; 2]) {
    let support: Vec<_> = event
        .evidence
        .iter()
        .filter(|edge| edge.counts_as_support())
        .collect();
    assert_eq!(support.len(), 2, "expected one support edge per camera");
    assert_eq!(
        support
            .iter()
            .map(|edge| edge.identity_digest)
            .collect::<BTreeSet<_>>(),
        sensors
            .map(|sensor| Some(ContentDigest::sha256(sensor.as_bytes())))
            .into_iter()
            .collect::<BTreeSet<_>>(),
        "support must bind the expected source cameras"
    );
    let capsules: BTreeSet<_> = support.iter().map(|edge| edge.capsule_digest).collect();
    assert!(
        !capsules.contains(&None),
        "support must retain source identity"
    );
    assert_eq!(
        capsules.len(),
        2,
        "camera labels must not alias one source capsule"
    );
}

#[test]
fn colliding_camera_names_record_independently_and_reopen_without_losing_sources() -> TestResult {
    use fss_projection_store::FootageQueryFilter;
    use fss_reference::retained_source::native::native_sensor_component;
    use std::collections::BTreeSet;

    let dir = TempDirGuard::new("source-id")?;
    let shared_prefix = "long-camera-name-".repeat(6);
    let names = [
        "sensor:front:door".to_owned(),
        "sensor:front_door".to_owned(),
        "sensor:garage".to_owned(),
        "sensor_garage".to_owned(),
        format!("sensor:{shared_prefix}a"),
        format!("sensor:{shared_prefix}b"),
    ];
    let cameras = names
        .iter()
        .map(|name| {
            format!(
                r#"{{
        "sensor_id":"{name}","adapter":"synthetic","endpoint":"synthetic://camera",
        "zone_id":"yard","dimensions":[32,32],"failure_domains":["power:camera"],
        "reconnect_min_ms":200,"reconnect_max_ms":2000,"stall_timeout_ms":5000,
        "ring_max_frames":64,"ring_max_bytes":32768,"gop_frames":4
    }}"#
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let manifest = SiteManifest::parse_json(&format!(
        r#"{{
        "schema":"fss.site_manifest.v1","site_id":"site-source-identities",
        "deployment_root":"{}","ring_cap_bytes":67108864,"pack_target_bytes":65536,
        "scrub_budget_bytes_per_tick":1048576,"cameras":[{cameras}]
    }}"#,
        dir.path().display()
    ))?;
    let (drivers, controls) = wire_synthetic_drivers(&manifest);
    let t0 = 1_700_000_000_000_000_000_i128;
    let mut cfg = DaemonStartConfig::new(manifest.clone());
    cfg.custom_drivers = drivers;
    cfg.started_at_ns = t0;
    cfg.enable_ipc = false;
    let mut supervisor = DaemonSupervisor::start(cfg)?;
    for tick in 1..=8 {
        supervisor.step_tick(t0 + tick * 100_000_000)?;
    }

    let snap = supervisor.storage().projection().snapshot_latest();
    let recorded = snap.query_footage(&FootageQueryFilter::default(), 512);
    assert!(!recorded.has_more);
    let recorded_sensors: BTreeSet<_> = recorded
        .entries
        .iter()
        .map(|i| i.sensor_id.clone())
        .collect();
    let recorded_streams: BTreeSet<_> = recorded
        .entries
        .iter()
        .map(|i| i.stream_id.clone())
        .collect();
    assert_eq!(recorded_sensors.len(), names.len());
    assert_eq!(recorded_streams.len(), names.len());
    let roots = supervisor
        .storage()
        .pack_store()
        .list_live_roots(None, 512)?;
    assert!(!roots.has_more);
    for camera in &manifest.cameras {
        let view = supervisor
            .camera_views()
            .remove(&camera.sensor_id)
            .ok_or("missing source view")?;
        assert_eq!(view.state, SensorState::Streaming);
        assert_eq!(view.active_sessions, 1);
        assert!(view.frames_ingested >= 8);
        assert!(snap.get_coverage(&camera.sensor_id, "yard").is_some());
        assert!(snap.get_sensor_liveness(&camera.sensor_id).is_some());
        let root_prefix = format!(
            "gop:{}:{}:",
            native_sensor_component(&camera.sensor_id),
            view.stream_generation
        );
        assert!(
            roots
                .entries
                .iter()
                .any(|root| root.record.root_id.starts_with(&root_prefix)),
            "source has no independent retained root"
        );
    }

    // The old colon/underscore alias must neither stop nor rewrite its live sibling.
    let failed = SensorId::parse(&names[0])?;
    let sibling = SensorId::parse(&names[1])?;
    let sibling_coverage = snap
        .get_coverage(&sibling, "yard")
        .ok_or("missing sibling coverage")?
        .clone();
    controls
        .get(&names[0])
        .ok_or("missing source control")?
        .kill_camera(SensorDisconnectReason::NetworkDrop);
    supervisor.step_tick(t0 + 900_000_000)?;
    let after_drop = supervisor.storage().projection().snapshot_latest();
    assert_eq!(
        after_drop
            .get_coverage(&failed, "yard")
            .ok_or("missing gap")?
            .status,
        CoverageStatus::NotObservable
    );
    assert_eq!(
        after_drop
            .get_coverage(&sibling, "yard")
            .ok_or("missing sibling coverage")?
            .status,
        sibling_coverage.status
    );
    assert_eq!(
        supervisor
            .camera_views()
            .get(&sibling)
            .ok_or("missing sibling view")?
            .state,
        SensorState::Streaming
    );
    let shutdown = supervisor.shutdown_graceful()?;
    assert_eq!(shutdown.region_proof.active_tasks, 0);
    assert_eq!(shutdown.region_proof.leaked_obligations, 0);

    let mut cfg = DaemonStartConfig::new(manifest.clone());
    cfg.started_at_ns = t0 + 2_000_000_000;
    cfg.enable_ipc = false;
    let mut reopened = DaemonSupervisor::start(cfg)?;
    let recovered = reopened.storage().projection().snapshot_latest();
    for import in &recorded.entries {
        let retained = recovered
            .get_footage_import(&import.import_id)
            .ok_or("lost source import after reopen")?;
        assert_eq!(retained.sensor_id, import.sensor_id);
        assert_eq!(retained.stream_id, import.stream_id);
    }
    for view in reopened.camera_views().values() {
        assert!(view.stream_generation > 1);
    }
    for tick in 1..=4 {
        reopened.step_tick(t0 + 2_000_000_000 + tick * 100_000_000)?;
    }
    let next = reopened
        .storage()
        .projection()
        .snapshot_latest()
        .query_footage(&FootageQueryFilter::default(), 512);
    assert!(next.entries.len() > recorded.entries.len());
    let shutdown = reopened.shutdown_graceful()?;
    assert_eq!(shutdown.region_proof.active_tasks, 0);
    assert_eq!(shutdown.region_proof.leaked_obligations, 0);
    Ok(())
}

#[test]
fn multi_camera_supervision_corroboration_shared_domain_and_sub_500ms_ipc() -> TestResult {
    let dir = TempDirGuard::new("multi-cam")?;
    let manifest = SiteManifest::parse_json(&three_camera_manifest_json(
        dir.path(),
        64 * 1024 * 1024,
        64,
    ))?;
    let (drivers, controls) = wire_synthetic_drivers(&manifest);

    let perception_cfg = PerceptionConfig {
        default_calibration: Some(make_calibrated_person_table()?),
        ..PerceptionConfig::default()
    };

    let t_base: i128 = 1_700_000_000_000_000_000;
    let mut cfg = DaemonStartConfig::new(manifest.clone());
    cfg.custom_drivers = drivers;
    cfg.perception_config = perception_cfg;
    cfg.started_at_ns = t_base;
    cfg.enable_ipc = true;

    let mut supervisor = DaemonSupervisor::start(cfg)?;

    // Verify exactly 1 upstream session per camera.
    let views = supervisor.camera_views();
    assert_eq!(views.len(), 3);
    for view in views.values() {
        assert_eq!(view.state, SensorState::Connecting);
        assert_eq!(view.active_sessions, 1);
        assert_eq!(view.peak_concurrent_sessions, 1);
        assert_eq!(view.total_connections, 1);
    }
    assert_eq!(supervisor.active_tasks(), 6);
    assert_eq!(supervisor.leaked_obligations(), 6);

    let ctrl_39 = controls.get("sensor:wyze-39").ok_or("missing wyze-39")?;
    let ctrl_51 = controls.get("sensor:wyze-51").ok_or("missing wyze-51")?;
    let ctrl_177 = controls
        .get("sensor:unifi-g4-177")
        .ok_or("missing unifi-g4-177")?;

    // Equal generation, sequence and pixels otherwise produce identical FSSA source bytes.
    // Give each simulated camera distinct encoded padding while preserving identical motion
    // pixels and detector hints, so this test isolates topology rather than source-feed aliasing.
    ctrl_39.set_default_extra_payload_bytes(1);
    ctrl_51.set_default_extra_payload_bytes(2);
    ctrl_177.set_default_extra_payload_bytes(3);

    // Warm up Stage-1 background model with 2 quiescent ticks.
    let _ = supervisor.step_tick(t_base + 100_000_000)?;
    let _ = supervisor.step_tick(t_base + 200_000_000)?;

    // OSD-only changes inside ignore rect (0,0,8,4) must produce ZERO corroborations.
    let osd_rect = ImageRect::new(0, 0, 8, 4)?;
    for ctrl in [ctrl_39, ctrl_51, ctrl_177] {
        ctrl.push_spec(SyntheticFrameSpec::OsdOnlyTick {
            osd_rect,
            luma_value: 240,
            is_keyframe: false,
        });
    }
    let osd_tick = supervisor.step_tick(t_base + 300_000_000)?;
    assert_eq!(osd_tick.corroborated_events, 0);
    assert_eq!(osd_tick.shared_domain_held_events, 0);

    // Shared-WiFi pair (wyze-39 + wyze-51) MUST honestly withhold corroboration (SharedFailureDomainHeld).
    let motion_rect = ImageRect::new(10, 10, 12, 12)?;
    ctrl_39.inject_motion(motion_rect, "person", 920_000, None, 101);
    ctrl_51.inject_motion(motion_rect, "person", 920_000, None, 102);
    let shared_tick = supervisor.step_tick(t_base + 400_000_000)?;
    assert_eq!(shared_tick.corroborated_events, 0);
    assert!(
        shared_tick.shared_domain_held_events >= 1,
        "expected SharedFailureDomainHeld for shared WiFi pair"
    );
    let shared_decision = shared_tick
        .decisions
        .iter()
        .find(|d| {
            matches!(
                d.outcome,
                CorroborationOutcome::SharedFailureDomainHeld { .. }
            )
        })
        .ok_or("missing SharedFailureDomainHeld decision")?;
    if let CorroborationOutcome::SharedFailureDomainHeld {
        shared_domains,
        event,
        policy_action,
        ..
    } = &shared_decision.outcome
    {
        assert_distinct_camera_sources(event, ["sensor:wyze-39", "sensor:wyze-51"]);
        assert!(shared_domains.contains("wifi:home-2g"));
        assert!(
            shared_domains
                .iter()
                .all(|domain| !domain.starts_with("source:")),
            "the shared pair must be held by its WiFi dependency, not duplicated source bytes"
        );
        assert_eq!(event.state, EventState::Indeterminate);
        assert_eq!(*policy_action, ReferencePolicyAction::Hold);
    }

    // Advance past sliding window so next test isolates independent cluster corroboration.
    // Because the 11.6s jump exceeds stall_timeout_ms, take two contiguous ticks to re-establish
    // observed two-sample continuity before attaching the live IPC corroboration subscriber.
    let t_indep = t_base + 12_000_000_000;
    let _ = supervisor.step_tick(t_indep)?;
    let _ = supervisor.step_tick(t_indep + 100_000_000)?;
    for view in supervisor.camera_views().values() {
        assert_eq!(view.state, SensorState::Streaming);
    }

    // Start live fss-ipc SubscribeDeltas client BEFORE triggering independent multi-camera motion.
    let head_before = supervisor.storage().head_snapshot()?.commit_sequence;
    let descriptor = DaemonRuntimeDescriptor::read_from_root(dir.path())?;
    let ipc_root = dir.path().to_path_buf();
    let sub_thread = thread::spawn(
        move || -> Result<(Duration, Vec<(u64, DeltaEventSummary)>), String> {
            let mut client = IpcClient::connect(IpcClientConfig {
                deployment_root: ipc_root,
                deployment_id: descriptor.site_id,
                contract_basis_digest: descriptor.contract_basis_digest,
                principal: PrincipalId::parse("principal:local-agent")
                    .map_err(|e| e.to_string())?,
                capabilities: vec!["CAP-OBSERVE-STATUS-001".to_owned()],
                io_timeout: Duration::from_secs(3),
            })
            .map_err(|e| e.to_string())?;
            let req_id = client.next_request_id();
            let started = Instant::now();
            let mut received = Vec::new();
            let sub = client
                .subscribe_deltas(req_id, head_before, 4)
                .map_err(|e| e.to_string())?;
            for item in sub {
                match item.map_err(|e| e.to_string())? {
                    DeltaSubscriptionItem::Event {
                        commit_sequence,
                        summary_canonical,
                        ..
                    } => {
                        if let Ok(summary) =
                            DeltaEventSummary::from_canonical_bytes(&summary_canonical)
                        {
                            let is_corr = summary.delta_class == MeaningfulDeltaClass::Hypothesis
                                && summary.summary.contains("corroborated");
                            received.push((commit_sequence, summary));
                            if is_corr {
                                break;
                            }
                        }
                    }
                    DeltaSubscriptionItem::End { .. } => break,
                }
            }
            let elapsed = started.elapsed();
            Ok((elapsed, received))
        },
    );

    // Brief yield so subscriber attaches cleanly before event commit.
    thread::sleep(Duration::from_millis(25));

    // Independent clusters: wyze-51 (wifi:home-2g) + unifi-g4-177 (poe:switch-1 + power:ups-rack).
    let emit_instant = Instant::now();
    ctrl_51.inject_motion(motion_rect, "person", 930_000, None, 201);
    ctrl_177.inject_motion(motion_rect, "person", 940_000, None, 202);
    let corr_tick = supervisor.step_tick(t_indep + 200_000_000)?;
    assert!(
        corr_tick.corroborated_events >= 1,
        "independent clusters wyze-51 + unifi-g4-177 must corroborate"
    );
    let corr_decision = corr_tick
        .decisions
        .iter()
        .find(|d| matches!(d.outcome, CorroborationOutcome::Corroborated { .. }))
        .ok_or("missing Corroborated decision")?;
    if let CorroborationOutcome::Corroborated {
        supporting_clusters,
        event,
        policy_action,
        alert_eligible,
        ..
    } = &corr_decision.outcome
    {
        assert_distinct_camera_sources(event, ["sensor:wyze-51", "sensor:unifi-g4-177"]);
        assert!(*supporting_clusters >= 2);
        assert_eq!(event.state, EventState::Corroborated);
        assert_eq!(*policy_action, ReferencePolicyAction::PrepareAlert);
        assert!(*alert_eligible);
    }

    let (sub_elapsed, received) = sub_thread
        .join()
        .map_err(|_| "subscriber thread panicked")?
        .map_err(|e| format!("subscriber failed: {e}"))?;
    let notification_ms = emit_instant.elapsed().as_millis();
    assert!(
        notification_ms < 500,
        "IPC corroboration notification took {notification_ms} ms (>= 500 ms budget)"
    );
    assert!(
        sub_elapsed < Duration::from_millis(600),
        "subscribe_deltas round-trip exceeded budget: {sub_elapsed:?}"
    );
    assert!(
        received.iter().any(|(_, s)| {
            s.delta_class == MeaningfulDeltaClass::Hypothesis
                && s.priority == DeltaPriority::High
                && s.summary.contains("corroborated")
        }),
        "expected High-priority Hypothesis corroboration delta over IPC, got: {received:?}"
    );

    // Model pool loaded weights strictly ONCE (zero reloads across 3 cameras).
    assert_eq!(supervisor.perception().pool_metrics().loads, 1);

    // Structured JSONL telemetry contains required fields and zero secrets.
    let telemetry_lines = supervisor.telemetry_jsonl();
    assert!(!telemetry_lines.is_empty());
    let sensor_line = telemetry_lines
        .iter()
        .find(|line| line.contains("\"schema\":\"fss.daemon_telemetry.v1\""))
        .ok_or("missing sensor JSONL telemetry line")?;
    for required_field in [
        "\"sensor_id\":",
        "\"state\":",
        "\"fps_in\":",
        "\"fps_decode\":",
        "\"ingest_lag_ms\":",
        "\"queue_depth\":",
        "\"dropped_frames\":",
        "\"reconnects\":",
        "\"pack_mb\":",
        "\"pressure\":",
        "\"corroborated_events\":",
        "\"active_tasks\":",
    ] {
        assert!(
            sensor_line.contains(required_field),
            "telemetry line missing {required_field}: {sensor_line}"
        );
    }

    // Verify single upstream session invariant held throughout.
    for view in supervisor.camera_views().values() {
        assert_eq!(view.peak_concurrent_sessions, 1);
    }

    let shutdown = supervisor.shutdown_graceful()?;
    assert_eq!(shutdown.active_tasks, 0);
    assert_eq!(shutdown.leaked_obligations, 0);
    eprintln!(
        "METRIC multi_camera: ipc_corroboration_ms={notification_ms} sub_roundtrip_ms={} drain_ms={} active_tasks={} leaked_obligations={} head_seq={}",
        sub_elapsed.as_millis(),
        shutdown.drain_duration_ms,
        shutdown.active_tasks,
        shutdown.leaked_obligations,
        shutdown.head_commit_sequence,
    );
    Ok(())
}

#[test]
fn camera_disconnect_emits_explicit_gap_and_backoff_recovers_new_generation() -> TestResult {
    let dir = TempDirGuard::new("disconnect")?;
    let manifest = SiteManifest::parse_json(&three_camera_manifest_json(
        dir.path(),
        64 * 1024 * 1024,
        64,
    ))?;
    let (drivers, controls) = wire_synthetic_drivers(&manifest);

    let t0: i128 = 1_700_000_000_000_000_000;
    let mut cfg = DaemonStartConfig::new(manifest);
    cfg.custom_drivers = drivers;
    cfg.started_at_ns = t0;
    cfg.enable_ipc = false;

    let mut supervisor = DaemonSupervisor::start(cfg)?;
    let _ = supervisor.step_tick(t0 + 100_000_000)?;
    let _ = supervisor.step_tick(t0 + 200_000_000)?;

    let wyze_39_id = SensorId::parse("sensor:wyze-39")?;
    let wyze_51_id = SensorId::parse("sensor:wyze-51")?;
    let unifi_177_id = SensorId::parse("sensor:unifi-g4-177")?;
    let ctrl_39 = controls.get("sensor:wyze-39").ok_or("missing wyze-39")?;

    // Kill wyze-39 mid-stream.
    ctrl_39.kill_camera(SensorDisconnectReason::NetworkDrop);
    let drop_tick = supervisor.step_tick(t0 + 300_000_000)?;
    assert!(drop_tick.coverage_gaps_emitted >= 1);

    let views_after_drop = supervisor.camera_views();
    let v39 = views_after_drop.get(&wyze_39_id).ok_or("missing v39")?;
    let v51 = views_after_drop.get(&wyze_51_id).ok_or("missing v51")?;
    let v177 = views_after_drop.get(&unifi_177_id).ok_or("missing v177")?;
    assert_eq!(v39.state, SensorState::GapBackoff);
    assert_eq!(v39.active_sessions, 0);
    assert_eq!(v51.state, SensorState::Streaming);
    assert_eq!(v177.state, SensorState::Streaming);

    // Explicit CoverageGap (`NotObservable`) immediately materialized in MVCC projection.
    let snap = supervisor.storage().projection().snapshot_latest();
    let cov39 = supervisor
        .storage()
        .projection()
        .query_coverage(&snap, Some(&wyze_39_id), None);
    assert_eq!(cov39.len(), 1);
    assert_eq!(cov39[0].status, CoverageStatus::NotObservable);
    assert!(cov39[0].active_gaps >= 1);

    // Before backoff window expires, no zero-delay reconnect storm occurs; other 2 cameras continue.
    let before_ingested_51 = v51.frames_ingested;
    let before_ingested_177 = v177.frames_ingested;
    let _ = supervisor.step_tick(t0 + 350_000_000)?;
    let mid_views = supervisor.camera_views();
    assert_eq!(
        mid_views.get(&wyze_39_id).ok_or("missing v39")?.state,
        SensorState::GapBackoff
    );
    assert!(
        mid_views
            .get(&wyze_51_id)
            .ok_or("missing v51")?
            .frames_ingested
            > before_ingested_51
    );
    assert!(
        mid_views
            .get(&unifi_177_id)
            .ok_or("missing v177")?
            .frames_ingested
            > before_ingested_177
    );

    // Restore camera and advance past bounded backoff window -> fresh generation 2 opens cleanly.
    ctrl_39.restore_camera();
    let rec_tick = supervisor.step_tick(t0 + 1_500_000_000)?;
    assert_eq!(rec_tick.reconnects_completed, 1);

    let recovered_views = supervisor.camera_views();
    let v39_rec = recovered_views.get(&wyze_39_id).ok_or("missing v39")?;
    assert_eq!(v39_rec.state, SensorState::Connecting);
    assert_eq!(v39_rec.stream_generation, 2);
    assert_eq!(v39_rec.active_sessions, 1);
    assert_eq!(v39_rec.peak_concurrent_sessions, 1);
    assert_eq!(v39_rec.total_connections, 2);

    let snap2 = supervisor.storage().projection().snapshot_latest();
    let cov39_rec =
        supervisor
            .storage()
            .projection()
            .query_coverage(&snap2, Some(&wyze_39_id), None);
    assert_eq!(cov39_rec[0].status, CoverageStatus::NotObservable);
    assert!(cov39_rec[0].active_gaps >= 1);

    // A second contiguous frame, rather than successful connect, proves readiness.
    let _ = supervisor.step_tick(t0 + 1_600_000_000)?;
    let ready_views = supervisor.camera_views();
    assert_eq!(
        ready_views.get(&wyze_39_id).ok_or("missing v39")?.state,
        SensorState::Streaming
    );
    let ready_snap = supervisor.storage().projection().snapshot_latest();
    let ready_cov =
        supervisor
            .storage()
            .projection()
            .query_coverage(&ready_snap, Some(&wyze_39_id), None);
    assert_eq!(ready_cov[0].status, CoverageStatus::Covered);
    assert_eq!(ready_cov[0].active_gaps, 0);

    let shutdown = supervisor.shutdown_graceful()?;
    assert_eq!(shutdown.active_tasks, 0);
    assert_eq!(shutdown.leaked_obligations, 0);
    Ok(())
}

#[test]
fn slow_consumer_backpressure_sheds_deterministically_with_bounded_ring_ram() -> TestResult {
    let dir = TempDirGuard::new("backpressure")?;
    let ring_max_frames = 6_usize;
    let manifest = SiteManifest::parse_json(&three_camera_manifest_json(
        dir.path(),
        64 * 1024 * 1024,
        ring_max_frames,
    ))?;
    let (drivers, controls) = wire_synthetic_drivers(&manifest);

    let t0: i128 = 1_700_000_000_000_000_000;
    let mut cfg = DaemonStartConfig::new(manifest);
    cfg.custom_drivers = drivers;
    cfg.started_at_ns = t0;
    cfg.enable_ipc = false;

    let mut supervisor = DaemonSupervisor::start(cfg)?;
    let wyze_39_id = SensorId::parse("sensor:wyze-39")?;
    assert!(supervisor.set_ingest_consumer_paused(&wyze_39_id, true));

    let ctrl_39 = controls.get("sensor:wyze-39").ok_or("missing wyze-39")?;
    for _ in 0..24 {
        ctrl_39.push_spec(SyntheticFrameSpec::Quiescent { is_keyframe: false });
    }
    let burst_tick = supervisor.step_tick(t0 + 100_000_000)?;
    assert!(burst_tick.frames_shed >= 18);
    assert!(burst_tick.coverage_gaps_emitted >= 1);

    let views = supervisor.camera_views();
    let v39 = views.get(&wyze_39_id).ok_or("missing v39")?;
    assert!(v39.ring.dropped_frames >= 18);
    assert!(v39.ring.peak_frames <= ring_max_frames);
    assert!(v39.ring.peak_bytes <= 32_768);
    assert!(v39.ring.pressure >= ResourcePressure::Elevated);

    let shutdown = supervisor.shutdown_graceful()?;
    assert_eq!(shutdown.active_tasks, 0);
    assert_eq!(shutdown.leaked_obligations, 0);
    Ok(())
}

#[test]
fn full_camera_quota_pauses_only_its_recording_and_perception() -> TestResult {
    let dir = TempDirGuard::new("camera-quota-pinned")?;
    let mut manifest = SiteManifest::parse_json(&three_camera_manifest_json(
        dir.path(),
        64 * 1024 * 1024,
        64,
    ))?;
    let target = SensorId::parse("sensor:wyze-39")?;
    let other = SensorId::parse("sensor:wyze-51")?;
    let cap = 8192;
    let camera = manifest
        .cameras
        .iter_mut()
        .find(|cam| cam.sensor_id == target)
        .ok_or("missing target camera")?;
    camera.max_sensor_bytes = Some(cap);
    let (drivers, controls) = wire_synthetic_drivers(&manifest);
    let t0: i128 = 1_700_000_000_000_000_000;
    let mut cfg = DaemonStartConfig::new(manifest);
    cfg.custom_drivers = drivers;
    cfg.started_at_ns = t0;
    cfg.enable_ipc = false;
    let mut supervisor = DaemonSupervisor::start(cfg)?;
    let pinned = RetentionCandidate {
        import_id: "manual:active-obligation".to_owned(),
        sensor_id: target.as_str().to_owned(),
        capture_end_ns: TimestampNs(t0),
        byte_size: cap,
        object_digests: vec![ContentDigest::sha256(b"camera-local-obligation")],
        is_derived_proxy: false,
        held_by: Vec::new(),
        active_obligation_ids: vec!["obligation:export".to_owned()],
        active_event_ids: Vec::new(),
    };
    supervisor
        .storage_mut()
        .register_retention_candidate(pinned)?;
    let first = supervisor.step_tick(t0 + 100_000_000)?;
    assert!(!first.quota_pinned);
    let before = supervisor.camera_views();
    for control in controls.values() {
        control.push_spec(SyntheticFrameSpec::Quiescent { is_keyframe: true });
    }
    let next = supervisor.step_tick(t0 + 200_000_000)?;
    assert!(!next.quota_pinned);
    let current = supervisor.camera_views();
    assert_eq!(
        current[&target].frames_ingested,
        before[&target].frames_ingested
    );
    assert_eq!(
        current[&target].frames_decoded,
        before[&target].frames_decoded
    );
    assert!(current[&other].frames_ingested > before[&other].frames_ingested);
    assert!(supervisor.telemetry_jsonl().iter().any(|line| {
        line.contains(r#""sensor_id":"sensor:wyze-39""#)
            && line.contains(r#""retention_pinned_bytes":8192,"retention_cap_bytes":8192,"retention_quota_pinned":true"#)
    }));

    // Unaccepted source frames still in the pinned camera's bounded ring prevent
    // production of a clean all-cameras shutdown receipt.
    assert!(matches!(
        supervisor.shutdown_graceful(),
        Err(DaemonError::StorageQuotaPinned { .. })
    ));
    Ok(())
}

#[test]
fn disk_critical_pinned_quota_pauses_ingest_without_evicting_holds() -> TestResult {
    let dir = TempDirGuard::new("quota-pinned")?;
    let cap_bytes = 8_192_u64;
    let manifest =
        SiteManifest::parse_json(&three_camera_manifest_json(dir.path(), cap_bytes, 64))?;
    let (drivers, controls) = wire_synthetic_drivers(&manifest);

    let t0: i128 = 1_700_000_000_000_000_000;
    let mut cfg = DaemonStartConfig::new(manifest);
    cfg.custom_drivers = drivers;
    cfg.started_at_ns = t0;
    cfg.enable_ipc = false;

    let mut supervisor = DaemonSupervisor::start(cfg)?;
    let held_import_id = "gop:held-insurance-001".to_owned();
    supervisor
        .storage_mut()
        .register_retention_candidate(RetentionCandidate {
            import_id: held_import_id.clone(),
            sensor_id: "sensor:wyze-39".to_owned(),
            capture_end_ns: TimestampNs(t0),
            byte_size: cap_bytes,
            object_digests: vec![ContentDigest::sha256(b"held-closure-payload")],
            is_derived_proxy: false,
            held_by: vec!["hold:insurance-claim-001".to_owned()],
            active_obligation_ids: Vec::new(),
            active_event_ids: Vec::new(),
        })?;

    // Tick 1 detects 100%-pinned Critical capacity and transitions honestly to paused ingest.
    let tick1 = supervisor.step_tick(t0 + 100_000_000)?;
    assert!(tick1.quota_pinned);
    assert_eq!(tick1.pressure, CapacityPressure::Critical);
    assert!(
        supervisor
            .live_coverage_topology()
            .is_some_and(|topology| topology.not_observable_zones == ["driveway"])
    );
    assert_eq!(
        supervisor.storage().ingest_paused_reason(),
        Some(ERR_STORAGE_QUOTA_PINNED_001)
    );
    assert!(
        supervisor
            .storage()
            .retention_candidates()
            .contains_key(&held_import_id),
        "held closure must NEVER be evicted under quota pressure"
    );

    // Global pressure must invalidate the same perception window as a camera quota.
    // No observation without custody can support a new cross-camera decision.
    let before = supervisor.camera_views();
    let tick2 = supervisor.step_tick(t0 + 200_000_000)?;
    assert!(tick2.quota_pinned);
    assert_eq!(tick2.frames_committed, 0);
    assert!(tick2.decisions.is_empty());
    for (id, view) in supervisor.camera_views() {
        assert_eq!(view.frames_decoded, before[&id].frames_decoded);
    }
    assert!(
        supervisor
            .live_coverage_topology()
            .is_some_and(|topology| topology.not_observable_zones == ["driveway"])
    );
    assert!(
        supervisor
            .storage()
            .retention_candidates()
            .contains_key(&held_import_id)
    );

    // Tick 1 admitted source frames before capacity became pinned. A shutdown cannot
    // certify success while those frames remain buffered and cannot be published.
    let shutdown = supervisor.shutdown_graceful();
    assert!(
        matches!(shutdown, Err(DaemonError::StorageQuotaPinned { .. })),
        "unpublished source custody must prevent a clean shutdown receipt: {shutdown:?}"
    );
    for control in controls.values() {
        assert_eq!(
            control.active_session_count(),
            0,
            "a storage shutdown refusal must still disconnect every source"
        );
    }
    Ok(())
}

#[test]
fn stopped_history_cli_preserves_an_intermediate_withdrawal_and_rejects_stale_pages() -> TestResult
{
    use fss_core::{EventId, json_input::parse};
    use fss_daemon::notification_outbox::{DurableNotificationOutbox, NotificationCandidate};
    use fss_object::HostSpoolIo;

    let dir = TempDirGuard::new("history")?;
    let site = "--live";
    let open = || DurableNotificationOutbox::open(dir.path(), site, Arc::new(HostSpoolIo));
    let mut owner = open()?;
    let id = EventId::parse("-h")?;
    let candidate = |revision: u64, state| NotificationCandidate {
        event_id: id.clone(),
        event_revision: revision,
        event_digest: ContentDigest::sha256(&revision.to_be_bytes()),
        decision_fingerprint: ContentDigest::sha256(b"original decision"),
        state,
        prepare_alert: state == EventState::Corroborated,
        commit_sequence: revision,
        history_root: ContentDigest::sha256(b"history"),
        state_root: ContentDigest::sha256(b"state"),
    };
    owner.observe(candidate(1, EventState::Corroborated))?;
    let middle = candidate(3, EventState::Indeterminate);
    owner.observe(middle.clone())?;
    owner.observe(candidate(4, EventState::Resolved))?;
    let summary = owner.inspect(1)?;
    assert!(!summary.to_json().contains(&middle.event_digest.to_text()));
    let history = |extra: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_fss-daemon"))
            .args(["notification-outbox", "--root"])
            .arg(dir.path())
            .arg(format!("--site-id={site}"))
            .arg(format!("--history-event-id={}", id.as_str()))
            .args(["--max-entries", "1", "--json"])
            .args(extra)
            .output()
    };
    assert!(!history(&[])?.status.success());
    drop(owner);
    let overview = std::process::Command::new(env!("CARGO_BIN_EXE_fss-daemon"))
        .args(["notification-outbox", "--root"])
        .arg(dir.path())
        .arg(format!("--site-id={site}"))
        .output()?;
    assert!(overview.status.success(), "{overview:?}");
    let overview = std::str::from_utf8(&overview.stdout)?;
    assert!(overview.contains(&format!("head=4 head_root={}", summary.head.root.to_text())));
    assert!(overview.contains("first_revision=1 observed_revisions=3 unobserved_revisions=1"));
    assert!(!overview.contains(&middle.event_digest.to_text()));
    let first = history(&[])?;
    assert!(first.status.success(), "{first:?}");
    let page = parse(std::str::from_utf8(&first.stdout)?)?;
    let page = page.object().ok_or("missing history")?;
    assert_eq!(page["next_cursor"].integer(), Some(2));
    assert_eq!(page["total_observations"].integer(), Some(3));
    assert_eq!(page["dispatch_authority"].boolean(), Some(false));
    let root = summary.head.root.to_text();
    let next = [
        "--after-record",
        "2",
        "--head-sequence",
        "4",
        "--head-root",
        &root,
    ];
    let second = history(&next)?;
    assert!(second.status.success(), "{second:?}");
    let second = parse(std::str::from_utf8(&second.stdout)?)?;
    let page = second.object().ok_or("missing second page")?;
    assert_eq!(page["next_cursor"].integer(), Some(3));
    let [entry] = page["observations"].array().ok_or("missing observations")? else {
        return Err("expected only one revision".into());
    };
    let entry = entry.object().ok_or("missing observation")?;
    assert_eq!(entry["unobserved_revisions_before"].integer(), Some(1));
    assert_eq!(
        entry["event"].object().ok_or("missing event")?["event_digest"].text(),
        Some(middle.event_digest.to_text().as_str())
    );
    assert_eq!(
        entry["standing_admission"]
            .object()
            .ok_or("missing status")?["status"]
            .text(),
        Some("unknown")
    );
    let mut owner = open()?;
    assert_eq!(owner.inspect(1)?.head, summary.head);
    let mut other = candidate(5, EventState::Corroborated);
    other.event_id = EventId::parse("event:other")?;
    owner.observe(other)?;
    drop(owner);
    let stale = history(&next)?;
    assert!(!stale.status.success());
    assert!(std::str::from_utf8(&stale.stdout)?.contains("ERR-PRECONDITION-STALE-001"));
    assert!(!std::str::from_utf8(&stale.stdout)?.contains("observations"));
    Ok(())
}

/// RC-T66. Reopen both original writers under their own pins. A one-entry
/// disclosure limit must never become the length of the exported history.
fn verify_stopped_histories(root: &Path, controls: usize, notifications: usize) -> TestResult {
    use fss_core::{BudgetVector, ContextAuthority, OperationId, RootAuthoritySpec};
    use fss_daemon::control::journal::inspect_control_history;
    use fss_daemon::deployment_backup::StoppedDaemonReader;
    use fss_daemon::notification_outbox::inspect_notification_outbox;
    use fss_object::HostSpoolIo;
    use fss_reference::deployment_backup::{
        BackupAccess, BackupAuthority, BackupError, BackupLimits, DaemonHistoryReader,
        STAGE_BACKUP_PUBLISH, STAGE_RESTORE_ACTIVATE, create_backup, inspect_backup,
        prepare_backup, restore_backup,
    };
    use fss_reference::{ADP_REPLAY_ROW_ID, DeploymentLimits, ReplayCx};
    use fss_search::dbsp_provenance::{
        LIVE_SEARCH_CHECKPOINT_FILE, LIVE_SEARCH_DEFAULT_MODEL_GEN, LIVE_SEARCH_DELTAS_FILE,
        LIVE_SEARCH_SUBDIR,
        durable::{decode_checkpoint, encode_checkpoint},
        live_search_dir,
    };

    struct Local<'a>(&'a Path, &'a Path);
    impl BackupAuthority for Local<'_> {
        fn permit(&self, access: BackupAccess<'_>) -> bool {
            match access {
                BackupAccess::ReadDeployment { source } => {
                    source == self.0 || source.starts_with(self.1)
                }
                BackupAccess::WriteBundle { source, bundle, .. } => {
                    source == self.0 && bundle.starts_with(self.1)
                }
                BackupAccess::ReadBundle { bundle, .. } => bundle.starts_with(self.1),
                BackupAccess::RestoreDeployment {
                    bundle,
                    destination,
                    ..
                } => bundle.starts_with(self.1) && destination.starts_with(self.1),
            }
        }

        fn daemon_history_reader(&self) -> Option<&dyn DaemonHistoryReader> {
            Some(&StoppedDaemonReader)
        }
    }

    let site = "site-home-east";
    let control = inspect_control_history(root, site, Arc::new(HostSpoolIo), 1)?;
    let outbox = inspect_notification_outbox(root, site, Arc::new(HostSpoolIo), 1)?;
    assert_eq!(
        (control.total_entries, outbox.total_entries),
        (controls, notifications)
    );
    let scratch = TempDirGuard::new("archive")?;
    let grant = Local(root, scratch.path());
    let context = || -> Result<ReplayCx, Box<dyn std::error::Error>> {
        let authority = ContextAuthority::new_root(RootAuthoritySpec {
            trace_id: "trace:t66".to_owned(),
            operation_id: OperationId::parse("operation:t66-backup")?,
            principal: "principal:fixture".to_owned(),
            capabilities: vec![ADP_REPLAY_ROW_ID.to_owned()],
            deadline: None,
            priority: 10,
            budgets: BudgetVector::builder()
                .bytes(512 * 1024 * 1024)
                .storage_operations(5_000_000)
                .build()?,
            privacy_scope: "privacy:synthetic".to_owned(),
            retention_scope: "retention:synthetic".to_owned(),
            anchor_universe: ContentDigest::sha256(b"rc-t66-histories"),
            generation: 1,
        })?;
        Ok(ReplayCx::from_context_authority(
            &authority,
            scratch.path().to_owned(),
        )?)
    };
    let cx = context()?;
    let limits = BackupLimits::default();
    let deployment = DeploymentLimits::standard();
    let source = prepare_backup(root, deployment, limits, &grant, &cx)?;
    let search = live_search_dir(root);
    let has_search = search.exists();
    assert_eq!(has_search, notifications > 0);
    for list in [
        &source.scope().excluded_roots,
        &source.scope().rebuilt_derived_roots,
    ] {
        assert_eq!(list.iter().any(|p| p == LIVE_SEARCH_SUBDIR), has_search);
    }
    assert!(
        !source
            .files()
            .iter()
            .any(|file| file.relative_path().starts_with(LIVE_SEARCH_SUBDIR))
    );
    let history = source.daemon_history().ok_or("no stopped history")?;
    let summary = history.summary();
    assert_eq!(
        (summary.controls, summary.notifications),
        (controls as u64, notifications as u64)
    );
    let heads: BTreeMap<_, _> = history.journals().map(|(k, _, pin, _)| (k, pin)).collect();
    assert_eq!(heads["control-history"], control.head);
    assert_eq!(heads["notification-outbox"], outbox.head);
    let pin = source.digest();
    let partial = scratch.path().join("partial");
    let cancelled = context()?;
    cancelled.set_cancel_at_checkpoint(STAGE_BACKUP_PUBLISH);
    assert!(matches!(
        create_backup(root, &partial, pin, deployment, limits, &grant, &cancelled),
        Err(BackupError::Cancelled)
    ));
    cancelled.drain_and_finalize();
    assert!(!partial.join("MANIFEST").exists());
    let bundle = scratch.path().join("bundle");
    create_backup(root, &bundle, pin, deployment, limits, &grant, &cx)?;
    let verified = inspect_backup(&bundle, pin, limits, &grant, &cx)?;
    assert_eq!(verified.daemon_history(), Some(history));
    assert!(
        !live_search_dir(&bundle.join(fss_reference::deployment_backup::BACKUP_PAYLOAD_DIRECTORY))
            .exists()
    );
    let aborted = scratch.path().join("aborted");
    let cancelled = context()?;
    cancelled.set_cancel_at_checkpoint(STAGE_RESTORE_ACTIVATE);
    assert!(matches!(
        restore_backup(&bundle, &aborted, pin, limits, &grant, &cancelled),
        Err(BackupError::Cancelled)
    ));
    cancelled.drain_and_finalize();
    assert!(aborted.join("RESTORE_INCOMPLETE").is_file());
    assert!(!aborted.join("LAYOUT").exists());
    let dest = scratch.path().join("restored");
    let restored = restore_backup(&bundle, &dest, pin, limits, &grant, &cx)?;
    assert_eq!(restored.manifest().daemon_history(), Some(history));
    assert!(!heads.keys().any(|name| dest.join(name).exists()));
    let cold = prepare_backup(&dest, deployment, limits, &grant, &cx)?;
    assert_eq!(cold.daemon_history(), Some(history));
    let regenerated = live_search_dir(&dest);
    assert_eq!(regenerated.exists(), has_search);
    if has_search {
        let checkpoint = search.join(LIVE_SEARCH_CHECKPOINT_FILE);
        let raw = std::fs::read(&checkpoint)?;
        let before = decode_checkpoint(&raw).map_err(|_| "source checkpoint")?;
        let after = decode_checkpoint(&std::fs::read(
            regenerated.join(LIVE_SEARCH_CHECKPOINT_FILE),
        )?)
        .map_err(|_| "restored checkpoint")?;
        assert!(!before.docs().is_empty());
        assert_eq!(after.docs(), before.docs());
        assert_eq!(after.model_generation(), LIVE_SEARCH_DEFAULT_MODEL_GEN);
        assert_eq!(
            after.search_high_water(),
            restored.destination_anchor().commit_sequence
        );
        assert_eq!(
            after.authority_root(),
            restored.destination_anchor().state_root
        );
        assert_eq!(after.applied_frame_seq(), 0);
        assert!(!regenerated.join(LIVE_SEARCH_DELTAS_FILE).exists());
        // Real, self-consistent checkpoint bytes with the right high water but the wrong
        // ledger pin must never certify a derived store.
        let mut foreign = before.clone();
        foreign.bind_anchor_metadata(
            before.search_high_water(),
            ContentDigest::sha256(b"foreign"),
            1,
            1,
        );
        std::fs::write(
            &checkpoint,
            encode_checkpoint(&foreign).map_err(|_| "foreign checkpoint")?,
        )?;
        assert!(matches!(
            prepare_backup(root, deployment, limits, &grant, &cx),
            Err(BackupError::Corrupt("search_checkpoint"))
        ));
        std::fs::write(&checkpoint, &raw)?;
        let log = search.join(LIVE_SEARCH_DELTAS_FILE);
        if log.exists() {
            let frames = std::fs::read(&log)?;
            assert!(!frames.is_empty());
            std::fs::write(&log, &frames[..frames.len() - 1])?;
            assert!(matches!(
                prepare_backup(root, deployment, limits, &grant, &cx),
                Err(BackupError::Corrupt("search_deltas"))
            ));
            std::fs::write(&log, frames)?;
        }
        let unknown = regenerated.join("unrecognized");
        std::fs::write(&unknown, b"local only")?;
        assert!(matches!(
            prepare_backup(&dest, deployment, limits, &grant, &cx),
            Err(BackupError::Unsupported("search_entry"))
        ));
    }
    assert_eq!(
        prepare_backup(root, deployment, limits, &grant, &cx)?.digest(),
        pin
    );
    eprintln!(
        "RC-T66 controls={controls} notifications={notifications} review={} manifest_bytes={} pin={pin}",
        summary.review_required,
        source.to_bytes().len()
    );
    cx.drain_and_finalize();
    Ok(())
}

#[test]
fn cold_outbox_cli_recovers_a_distinct_incident_under_rate_and_queue_pressure() -> TestResult {
    use fss_core::json_input::parse;
    use fss_daemon::StandingAlertRule;

    // Eight independent incidents fill 256 slots at 32 rules each. A single
    // one-token rule instead hits its rate limit with room still in the queue.
    for (reason, rules, burst, incidents, pending) in
        [("rate_limited", 1, 1, 2, 1), ("queue_full", 32, 60, 9, 256)]
    {
        let dir = TempDirGuard::new("pressure")?;
        let mut manifest = SiteManifest::parse_json(&three_camera_manifest_json(
            dir.path(),
            64 * 1024 * 1024,
            64,
        ))?;
        for i in 0..rules {
            let raw = parse(&format!(
                r#"{{
                    "rule_id":"rule:pressure:{i}", "target_id":"test-target",
                    "webhook_url":"https://unused.invalid/review",
                    "secret_id":"secret:webhook:pressure", "cooldown_ns":1000000000,
                    "burst_capacity":{burst}, "refill_period_ns":60000000000,
                    "approval_digest":"{}"
                }}"#,
                ContentDigest::sha256(b"initial unapproved configuration").to_text(),
            ))?;
            let mut rule = StandingAlertRule::from_json_value(&raw, i)?;
            rule.approval_digest = rule.commitment_digest();
            manifest.alert_rules.push(rule);
        }
        let generation = manifest.digest().to_text();
        let (drivers, controls) = wire_synthetic_drivers(&manifest);
        let mut cfg = DaemonStartConfig::new(manifest.clone());
        cfg.custom_drivers = drivers;
        cfg.perception_config.default_calibration = Some(make_calibrated_person_table()?);
        let start = 1_700_000_000_000_000_000_i128;
        cfg.started_at_ns = start;
        cfg.enable_ipc = false;
        let mut supervisor = DaemonSupervisor::start(cfg)?;
        let mut committed = BTreeSet::new();
        let mut latest = None;
        for i in 0..incidents {
            let now = start + i128::from(i) * 12_000_000_000;
            supervisor.step_tick(now + 100_000_000)?;
            supervisor.step_tick(now + 200_000_000)?;
            // Use the independent Wi-Fi and wired witnesses from the
            // corroboration contract, with distinct frame bytes and scores.
            for (sensor, track, x, score) in [
                ("sensor:wyze-51", 1, 10, 930_000),
                ("sensor:unifi-g4-177", 2, 11, 940_000),
            ] {
                controls[sensor].inject_motion(
                    ImageRect::new(x, 10, 12, 12)?,
                    "person",
                    score,
                    None,
                    (i + 1) * 100 + track,
                );
            }
            let tick = supervisor.step_tick(now + 300_000_000)?;
            let event = tick
                .decisions
                .iter()
                .filter_map(|d| d.outcome.event())
                .find(|event| event.state == EventState::Corroborated)
                .ok_or_else(|| {
                    format!(
                        "{reason} incident {i} did not corroborate, {} decisions",
                        tick.decisions.len()
                    )
                })?;
            assert!(committed.insert(event.event_id.clone()));
            latest = Some(event.revision_digest().to_text());
        }
        assert_eq!(supervisor.standing_alerts().pending_count(), pending);
        let head = supervisor.notification_outbox(1)?.head;
        assert_eq!(head.sequence, incidents + 1);
        let shutdown = supervisor.shutdown_graceful()?;
        assert_eq!((shutdown.active_tasks, shutdown.leaked_obligations), (0, 0));
        let inspect = || {
            std::process::Command::new(env!("CARGO_BIN_EXE_fss-daemon"))
                .args(["notification-outbox", "--root"])
                .arg(dir.path())
                .args([
                    "--site-id",
                    "site-home-east",
                    "--max-entries",
                    "1",
                    "--json",
                ])
                .output()
        };
        let output = inspect()?;
        assert!(output.status.success() && output.stderr.is_empty());
        assert_eq!(inspect()?, output);
        let text = String::from_utf8(output.stdout)?;
        for private in [
            "secret:webhook:pressure",
            "rule:pressure",
            "unused.invalid",
            "test-target",
        ] {
            assert!(!text.contains(private));
        }
        let response = parse(&text)?;
        let report = response.object().ok_or("missing outbox report")?;
        assert_eq!(report["dispatch_authority"].boolean(), Some(false));
        assert_eq!(
            report["head_root"].text(),
            Some(head.root.to_text().as_str())
        );
        assert_eq!(
            report["omitted_entries"].integer(),
            Some(i128::from(incidents - 1))
        );
        let [entry] = report["entries"].array().ok_or("missing outbox entries")? else {
            return Err("expected just the last incident".into());
        };
        let row = entry.object().ok_or("missing entry")?;
        assert_eq!(row["recovered"].boolean(), Some(true));
        assert_eq!(
            row["latest"].object().ok_or("missing observation")?["event_digest"].text(),
            latest.as_deref()
        );
        let admission = row["standing_admission"]
            .object()
            .ok_or("missing admission")?;
        assert_eq!(
            admission["manifest_digest"].text(),
            Some(generation.as_str())
        );
        assert_eq!(admission["status"].text(), Some("attention_required"));
        assert_eq!(admission["pending_before"].integer(), Some(pending as i128));
        assert_eq!(admission["delivery"].text(), Some("unknown"));
        assert_eq!(admission["severity"].text(), Some("unknown"));
        let outcomes = admission["rules"].array().ok_or("missing decisions")?;
        assert_eq!(outcomes.len(), rules);
        for decision in outcomes {
            assert_eq!(
                decision.object().ok_or("missing outcome")?["outcome"].text(),
                Some(reason)
            );
        }

        // A stopped reader can discover the hold without the ID, even if
        // the first page of the full history contains only admissions.
        let history = |mode: &str| -> Result<_, Box<dyn std::error::Error>> {
            let output = std::process::Command::new(env!("CARGO_BIN_EXE_fss-daemon"))
                .args(["notification-outbox", "--root"])
                .arg(dir.path())
                .args(["--site-id", "site-home-east", "--history", mode])
                .args(["--max-entries", "1", "--json"])
                .output()?;
            assert!(output.status.success(), "{output:?}");
            let body = String::from_utf8(output.stdout)?;
            for private in [
                "manifest_digest",
                "commitment",
                "rule:pressure",
                "unused.invalid",
            ] {
                assert!(!body.contains(private));
            }
            Ok(parse(&body)?)
        };
        let full = history("all")?;
        let full = full.object().ok_or("missing site history")?;
        assert_eq!(full["next_cursor"].integer(), Some(2));
        let held = history("gaps-and-holds")?;
        let held = held.object().ok_or("missing holds")?;
        assert_eq!(held["matched_observations"].integer(), Some(1));
        assert_eq!(
            held["total_observations"].integer(),
            Some(i128::from(incidents))
        );
        assert_eq!(held["head_root"], report["head_root"]);
        assert_eq!(held["dispatch_authority"].boolean(), Some(false));
        let [hit] = held["observations"].array().ok_or("missing holds")? else {
            return Err("expected the single pressured incident".into());
        };
        let hit = hit.object().ok_or("missing incident")?;
        assert_eq!(hit["candidate_id"], row["candidate_id"]);
        let counts = hit["standing_admission"]
            .object()
            .ok_or("missing decision")?;
        assert_eq!(counts["delivery"].text(), Some("unknown"));
        assert_eq!(
            counts["counts"].object().ok_or("missing counts")?[reason].integer(),
            Some(rules as i128)
        );

        // A successor arrives after the announcement stream has gone away.
        // Review while the restarted owner holds custody, with every rule revoked.
        for rule in &mut manifest.alert_rules {
            rule.revoked = true;
        }
        let (drivers, _) = wire_synthetic_drivers(&manifest);
        let mut restart = DaemonStartConfig::new(manifest);
        restart.custom_drivers = drivers;
        restart.started_at_ns = start + 130_000_000_000;
        let owner = DaemonSupervisor::start(restart)?;
        let query = |args: &[&str]| {
            std::process::Command::new(env!("CARGO_BIN_EXE_fss-daemon"))
                .args(["notification-outbox", "--live", "--root"])
                .arg(dir.path())
                .args(args)
                .output()
        };
        let plain = query(&["--json"])?;
        assert!(plain.status.success());
        let plain_text = String::from_utf8(plain.stdout)?;
        assert!(plain_text.contains("fss.daemon_notification_outbox_page.v1"));
        assert!(!plain_text.contains("standing_admission"));
        let live = query(&["--admissions", "--json"])?;
        let live_text = String::from_utf8(live.stdout)?;
        assert!(
            live.status.success() && live.stderr.is_empty(),
            "{live_text}"
        );
        let body = parse(&live_text)?;
        let page = body.object().ok_or("missing live page")?;
        assert_eq!(
            page["schema"].text(),
            Some("fss.daemon_notification_outbox_page.v2")
        );
        assert_eq!(page["head_root"].text(), report["head_root"].text());
        assert_eq!(page["dispatch_authority"].boolean(), Some(false));
        let rows = page["entries"].array().ok_or("missing live entries")?;
        assert_eq!(rows.len(), incidents as usize);
        let mut held = 0;
        for item in rows {
            let entry = item.object().ok_or("missing live entry")?;
            let decision = entry["standing_admission"]
                .object()
                .ok_or("missing standing counts")?;
            assert_eq!(entry["recovered"].boolean(), Some(true));
            assert_eq!(decision["severity"].text(), Some("unknown"));
            assert_eq!(decision["delivery"].text(), Some("unknown"));
            let counts = decision["counts"].object().ok_or("missing outcomes")?;
            assert_eq!(counts.len(), 1);
            if entry["candidate_id"].text() == row["candidate_id"].text() {
                held += 1;
                assert_eq!(decision["status"].text(), Some("attention_required"));
                assert_eq!(counts[reason].integer(), Some(rules as i128));
            } else {
                assert_eq!(decision["status"].text(), Some("queued"));
                assert_eq!(counts["queued"].integer(), Some(rules as i128));
            }
        }
        assert_eq!(held, 1);
        let selected = query(&[
            "--admissions",
            "--filter",
            "attention",
            "--max-entries",
            "1",
            "--json",
        ])?;
        let selection = String::from_utf8(selected.stdout)?;
        assert!(
            selected.status.success() && selected.stderr.is_empty(),
            "{selection}"
        );
        let result = parse(&selection)?;
        let filtered = result.object().ok_or("missing filtered page")?;
        assert_eq!(filtered["head_root"], page["head_root"]);
        assert_eq!(filtered["matched_entries"].integer(), Some(1));
        assert_eq!(filtered["total_entries"], page["total_entries"]);
        assert_eq!(filtered["dispatch_authority"].boolean(), Some(false));
        let [incident] = filtered["entries"]
            .array()
            .ok_or("missing filtered entries")?
        else {
            return Err("expected exactly one latest pressured incident".into());
        };
        assert!(rows.contains(incident));
        assert_eq!(
            incident.object().ok_or("missing incident")?["candidate_id"],
            row["candidate_id"]
        );
        let unknown = query(&["--admissions", "--filter", "unknown", "--json"])?;
        assert!(unknown.status.success());
        assert_eq!(
            parse(&String::from_utf8(unknown.stdout)?)?
                .object()
                .ok_or("missing page")?["matched_entries"]
                .integer(),
            Some(0)
        );
        let human = query(&["--admissions"])?;
        assert!(human.status.success());
        let human_text = String::from_utf8(human.stdout)?;
        assert!(human_text.contains(&format!("{reason}={rules}")));
        for private in [
            "rule:pressure",
            "secret:",
            "test-target",
            "unused.invalid",
            "manifest_digest",
            "commitment",
            &generation,
        ] {
            assert!(
                !live_text.contains(private)
                    && !human_text.contains(private)
                    && !selection.contains(private)
            );
        }
        assert_eq!(owner.standing_alerts().pending_count(), 0);
        assert_eq!(owner.notification_outbox(1)?.head, head);
        let shutdown = owner.shutdown_graceful()?;
        assert_eq!((shutdown.active_tasks, shutdown.leaked_obligations), (0, 0));
        assert_eq!(inspect()?.stdout, text.as_bytes());
        verify_stopped_histories(dir.path(), 0, committed.len())?;
    }
    Ok(())
}

#[test]
fn graceful_ipc_stop_executes_request_drain_finalize_and_verifies_ledger() -> TestResult {
    let dir = TempDirGuard::new("ipc-stop")?;
    let root = dir.path().to_path_buf();
    let manifest =
        SiteManifest::parse_json(&three_camera_manifest_json(&root, 64 * 1024 * 1024, 64))?;
    let (drivers, _controls) = wire_synthetic_drivers(&manifest);

    let mut cfg = DaemonStartConfig::new(manifest);
    cfg.custom_drivers = drivers;
    cfg.enable_ipc = true;

    let supervisor = DaemonSupervisor::start(cfg)?;
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_fss-daemon"))
        .args(["retention-forecast", "sensor:wyze-39", "--root"])
        .arg(&root)
        .arg("--json")
        .output()?;
    assert!(output.status.success());
    let json = String::from_utf8(output.stdout)?;
    let forecast = fss_core::json_input::parse(&json)?;
    let row = forecast
        .object()
        .ok_or("expected retention forecast object")?;
    assert_eq!(row["camera_id"].text(), Some("sensor:wyze-39"));
    assert_eq!(row["state"].text(), Some("no_recordings"));
    assert_eq!(row["retained_windows"].integer(), Some(0));

    let runner = thread::spawn(move || {
        supervisor
            .run_until_stopped(None, Duration::from_millis(15))
            .map_err(|e| e.to_string())
    });

    // Wait briefly for first tick & UDS readiness.
    thread::sleep(Duration::from_millis(60));

    let op_principal = PrincipalId::parse("principal:local-operator")?;
    let (desc, status) = query_live_daemon_status(&root, None, op_principal.clone())?;
    assert_eq!(desc.site_id, "site-home-east");
    assert_eq!(status.cameras.len(), 3);
    assert!(status.head_commit_sequence >= 3);

    // Both known and unknown camera ids must be indistinguishable without an observer grant.
    for capabilities in [Vec::new(), vec!["CAP-AGENT-CAMERA-CONTROL-001".to_owned()]] {
        let mut client = IpcClient::connect(IpcClientConfig {
            deployment_root: root.clone(),
            deployment_id: desc.site_id.clone(),
            contract_basis_digest: desc.contract_basis_digest,
            principal: op_principal.clone(),
            capabilities,
            io_timeout: Duration::from_secs(3),
        })?;
        let request_id = client.next_request_id();
        let live = client.query_live_status(request_id, true, true)?;
        assert!(matches!(live, IpcResponse::Refused { error_id, .. }
            if error_id.as_str() == fss_ipc::ERR_IPC_CAPABILITY_DENIED_001));
        for camera in ["sensor:wyze-39", "sensor:unknown"] {
            let request_id = client.next_request_id();
            let health = client.request(&IpcRequest::QueryCameraHealth {
                request_id,
                camera_id: camera.to_owned(),
            })?;
            assert!(
                matches!(health, IpcResponse::Refused { error_id, retryable: false, .. }
                if error_id.as_str() == fss_ipc::ERR_IPC_CAPABILITY_DENIED_001)
            );
            let request_id = client.next_request_id();
            let response = client.request(&IpcRequest::QueryRetentionForecast {
                request_id,
                camera_id: camera.to_owned(),
            })?;
            assert!(
                matches!(&response, IpcResponse::Refused { error_id, retryable: false, .. }
                    if error_id.as_str() == fss_ipc::ERR_IPC_CAPABILITY_DENIED_001),
                "expected observer capability refusal, got {response:?}"
            );
        }
    }

    // Wrong shutdown approval digest MUST be refused fail-closed.
    let mut bad_client = IpcClient::connect(IpcClientConfig {
        deployment_root: root.clone(),
        deployment_id: desc.site_id.clone(),
        contract_basis_digest: desc.contract_basis_digest,
        principal: op_principal.clone(),
        capabilities: vec!["CAP-OBSERVE-STATUS-001".to_owned()],
        io_timeout: Duration::from_secs(3),
    })?;
    let request_id = bad_client.next_request_id();
    let unknown = bad_client.request(&IpcRequest::QueryRetentionForecast {
        request_id,
        camera_id: "sensor:unknown".to_owned(),
    })?;
    assert!(
        matches!(&unknown, IpcResponse::Refused { error_id, .. }
            if error_id.as_str() == fss_daemon::ERR_DAEMON_UNKNOWN_CAMERA_001),
        "expected authorized unknown-camera refusal, got {unknown:?}"
    );
    let request_id = bad_client.next_request_id();
    let unknown_health = bad_client.request(&IpcRequest::QueryCameraHealth {
        request_id,
        camera_id: "sensor:unknown".to_owned(),
    })?;
    assert!(
        matches!(unknown_health, IpcResponse::Refused { error_id, .. }
        if error_id.as_str() == fss_daemon::ERR_DAEMON_UNKNOWN_CAMERA_001)
    );
    let bad_req = bad_client.next_request_id();
    let bad_resp = bad_client.submit_bounded_control(
        bad_req,
        BoundedControlOp::StopCamera,
        Some(fss_daemon::DAEMON_STOP_TARGET.to_owned()),
        ContentDigest::sha256(b"wrong-approval"),
    )?;
    match bad_resp {
        IpcResponse::Refused { error_id, .. } => {
            assert_eq!(error_id.as_str(), ERR_DAEMON_CONTROL_APPROVAL_001);
        }
        other => return Err(format!("expected refusal for wrong approval, got {other:?}").into()),
    }
    drop(bad_client);

    // Issue authorized graceful stop over fss-ipc UDS.
    let (_stop_desc, op_id, _state) = request_live_daemon_stop(&root, None, op_principal)?;
    assert!(!op_id.as_str().is_empty());

    let shutdown = runner.join().map_err(|_| "daemon thread panicked")??;
    assert_eq!(shutdown.active_tasks, 0);
    assert_eq!(shutdown.leaked_obligations, 0);
    assert!(shutdown.closed_regions >= 8);
    assert!(shutdown.verified_batches >= 3);
    assert!(shutdown.storage_summary.projection_snapshot_bytes > 0);
    assert!(
        !default_socket_path(&root).exists(),
        "daemon.sock must be removed on graceful shutdown"
    );

    // Re-open ledger strictly rejecting incomplete tails to prove zero incomplete tails on disk.
    verify_stopped_histories(&root, 1, 0)?;
    let reopened = MerkleEpochLedger::open(
        root.join("ledger"),
        "site-home-east",
        EpochLedgerConfig::default(),
        IncompleteTailPolicy::Reject,
    )?;
    assert_eq!(reopened.commit_sequence(), shutdown.head_commit_sequence);
    let _ = reopened.verify_full_chain()?;
    Ok(())
}

#[test]
fn plaintext_secret_in_site_manifest_refused_fail_closed() -> TestResult {
    let canary = "manifest-redaction-canary";
    let cases = [
        // 1. Inline RTSP URL userinfo credentials.
        format!(
            r#"{{"schema":"fss.site_manifest.v1","site_id":"site-1","cameras":[{{"sensor_id":"sensor:wyze-51","adapter":"rtsp","endpoint":"rtsp://admin:{canary}@192.168.1.51/stream1"}}]}}"#
        ),
        // 2. Credential-bearing query parameter.
        format!(
            r#"{{"schema":"fss.site_manifest.v1","site_id":"site-1","cameras":[{{"sensor_id":"sensor:onvif-1","adapter":"onvif_http","endpoint":"http://192.168.1.51/mjpg?password={canary}"}}]}}"#
        ),
        // 3. Forbidden plaintext password key.
        format!(
            r#"{{"schema":"fss.site_manifest.v1","site_id":"site-1","cameras":[{{"sensor_id":"sensor:wyze-51","adapter":"rtsp","endpoint":"rtsp://192.168.1.51/stream1","password":"{canary}"}}]}}"#
        ),
    ];

    for (idx, raw) in cases.iter().enumerate() {
        let err = match SiteManifest::parse_json(raw) {
            Ok(_) => return Err(format!("case {idx} should have rejected plaintext secret").into()),
            Err(e) => e,
        };
        assert_eq!(err.error_id(), ERR_DAEMON_SECRET_IN_MANIFEST_001);
        assert!(matches!(err, DaemonError::SecretInManifest { .. }));
        assert!(
            !err.to_string().contains(canary),
            "error message disclosed the synthetic canary in case {idx}"
        );
    }
    Ok(())
}
