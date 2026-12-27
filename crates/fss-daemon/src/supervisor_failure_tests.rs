#![forbid(unsafe_code)]
//! Accepted-control ownership across partial execution, tick failure, and shutdown.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use fss_core::{ContentDigest, OperationId, PrincipalId, SensorId, TimestampNs};
use fss_ipc::{BoundedControlOp, IpcClient, IpcClientConfig, IpcResponse};

use crate::{
    DaemonControlDisposition, DaemonError, DaemonRuntimeDescriptor, DaemonShutdownReport,
    DaemonStartConfig, DaemonSupervisor, SensorDriver, SiteManifest, SyntheticCameraControl,
    SyntheticCameraDriver, control_op_approval_digest,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;
const START_NS: i128 = 1_700_000_000_000_000_000;
const SITE_ID: &str = "site-control-disposition";

#[path = "camera_stop_tests.rs"]
mod camera_stop_tests;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Result<Self, std::io::Error> {
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path =
            PathBuf::from("/tmp").join(format!("fss-ctrl-{}-{sequence}", std::process::id()));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

type SupervisorFixture = (DaemonSupervisor, Vec<Arc<SyntheticCameraControl>>);

/// Inject a decoder geometry change without replacing the supervised source,
/// advancing its generation, or changing the mask and pool registrations.
struct ChangedGeometry {
    inner: Box<dyn SensorDriver>,
    observed: [u32; 2],
}

impl SensorDriver for ChangedGeometry {
    fn connect(&mut self, generation: u64) -> Result<(), crate::SensorDisconnectReason> {
        self.inner.connect(generation)
    }
    fn poll_frame(&mut self, now_ns: i128) -> crate::SensorDriverEvent {
        let mut event = self.inner.poll_frame(now_ns);
        if let crate::SensorDriverEvent::Frame(frame) = &mut event {
            Arc::make_mut(frame).dimensions = self.observed;
        }
        event
    }
    fn disconnect(&mut self) {
        self.inner.disconnect();
    }
    fn active_session_count(&self) -> u32 {
        self.inner.active_session_count()
    }
    fn total_connections(&self) -> u64 {
        self.inner.total_connections()
    }
    fn adapter_kind(&self) -> crate::CameraAdapterKind {
        self.inner.adapter_kind()
    }
}

#[test]
fn geometry_mismatch_is_a_local_gap_before_ring_and_inference() -> TestResult {
    use crate::SensorState;
    for (observed, midstream) in [
        ([0, 32], false),
        ([u32::MAX, 1], false),
        ([160, 128], false),
        ([16, 64], true), // identical pixel count, different mask coordinates
    ] {
        let dir = TempDir::new()?;
        let (mut supervisor, controls) = start_supervisor(&dir, 4)?;
        let sid = SensorId::parse("sensor:a")?;
        let peer = SensorId::parse("sensor:b")?;
        if midstream {
            supervisor.step_tick(START_NS + 100_000_000)?;
            supervisor.step_tick(START_NS + 200_000_000)?;
            assert_eq!(supervisor.sensors[&sid].state, SensorState::Streaming);
        }
        let mut slot = supervisor.sensors.remove(&sid).ok_or("missing camera")?;
        let last = slot.last_observation;
        slot.driver = Box::new(ChangedGeometry {
            inner: slot.driver,
            observed,
        });
        supervisor.sensors.insert(sid.clone(), slot);
        let tick = supervisor.step_tick(START_NS + 300_000_000)?;
        assert!(tick.coverage_gaps_emitted > 0);
        let slot = &supervisor.sensors[&sid];
        assert_eq!(slot.state, SensorState::GapBackoff);
        assert_eq!(slot.last_observation, last);
        assert_eq!(slot.continuity_frames, 0);
        assert!(slot.ring.latest().is_none_or(|f| f.dimensions == [32, 32]));
        assert_eq!(controls[0].active_session_count(), 0);
        assert_eq!(controls[1].active_session_count(), 1);
        assert!(supervisor.sensors[&peer].last_observation.is_some());
        supervisor.shutdown_graceful()?;
    }
    Ok(())
}

fn start_supervisor(
    dir: &TempDir,
    gop_frames: usize,
) -> Result<SupervisorFixture, Box<dyn std::error::Error>> {
    let camera = |name: &str| {
        format!(
            r#"{{
                "sensor_id":"sensor:{name}",
                "adapter":"synthetic",
                "endpoint":"synthetic://{name}",
                "priority_tier":"high_consequence_zone",
                "zone_id":"entry",
                "zones":["entry"],
                "dimensions":[32,32],
                "osd_ignore_rects":["0,0,4,4"],
                "failure_domains":["power:{name}"],
                "reconnect_min_ms":200,
                "reconnect_max_ms":2000,
                "stall_timeout_ms":5000,
                "ring_max_frames":64,
                "ring_max_bytes":32768,
                "gop_frames":{gop_frames}
            }}"#
        )
    };
    let root = crate::telemetry::escape_json(&dir.0.to_string_lossy());
    let manifest = SiteManifest::parse_json(&format!(
        r#"{{
            "schema":"fss.site_manifest.v1",
            "site_id":"{SITE_ID}",
            "deployment_root":"{root}",
            "ring_cap_bytes":67108864,
            "soft_watermark_pct":75,
            "hard_watermark_pct":95,
            "pack_target_bytes":65536,
            "scrub_budget_bytes_per_tick":1048576,
            "retain_hot_ns":86400000000000,
            "cameras":[{},{}]
        }}"#,
        camera("a"),
        camera("b"),
    ))?;
    let mut controls = Vec::new();
    let mut drivers: BTreeMap<SensorId, Box<dyn SensorDriver>> = BTreeMap::new();
    for entry in &manifest.cameras {
        let control = SyntheticCameraControl::new(entry.sensor_id.clone());
        drivers.insert(
            entry.sensor_id.clone(),
            Box::new(SyntheticCameraDriver::new(entry, Arc::clone(&control))),
        );
        controls.push(control);
    }
    let mut config = DaemonStartConfig::new(manifest);
    config.custom_drivers = drivers;
    config.started_at_ns = START_NS;
    config.enable_ipc = true;
    Ok((DaemonSupervisor::start(config)?, controls))
}

#[test]
fn first_idle_counts_only_each_cameras_connected_time() -> TestResult {
    use crate::{SensorState, SyntheticFrameSpec};

    const LIMIT: u64 = 5_000_000_000;
    let earlier = SensorId::parse("sensor:a")?;
    let later = SensorId::parse("sensor:b")?;
    for age in [0, LIMIT - 1, LIMIT, LIMIT + 1] {
        let dir = TempDir::new()?;
        let (mut supervisor, controls) = start_supervisor(&dir, 4)?;
        let sample = std::time::Instant::now() + Duration::from_secs(10);
        let now_ns = START_NS + 10_000_000_000;
        for (sid, connected) in [(&earlier, LIMIT + 1), (&later, age)] {
            let slot = supervisor.sensors.get_mut(sid).ok_or("missing camera")?;
            assert!(slot.initial_connection_at.is_some());
            assert_eq!(slot.entry.stall_timeout_ms, 5_000);
            slot.initial_connection_at = Some(sample - Duration::from_nanos(connected));
        }
        let generation = supervisor.sensors[&later].stream_generation;
        for control in &controls {
            control.push_spec(SyntheticFrameSpec::Stall);
        }
        supervisor.bind_live_start(now_ns, sample);
        assert_eq!(supervisor.last_now_ns, now_ns);
        let report = supervisor.step_tick(now_ns)?;
        assert_eq!(report.frames_received, 0);
        assert_eq!(supervisor.sensors[&earlier].state, SensorState::GapBackoff);
        assert_eq!(controls[0].active_session_count(), 0);
        let slot = &supervisor.sensors[&later];
        let expired = age > LIMIT;
        assert_eq!(slot.state == SensorState::GapBackoff, expired, "age={age}");
        assert_eq!(slot.state == SensorState::Connecting, !expired);
        assert_eq!(slot.reconnects, u64::from(expired));
        assert_eq!(slot.stream_generation, generation);
        assert_eq!(slot.frames_ingested, 0);
        assert!(slot.last_observation.is_none());
        assert!(slot.active_gaps > 0);
        assert_eq!(slot.session_progress_ns, now_ns - i128::from(age));
        assert!(slot.initial_connection_at.is_none());
        if !expired {
            controls[1].push_spec(SyntheticFrameSpec::Stall);
            let past = now_ns + i128::from(LIMIT + 1 - age);
            supervisor.step_tick(past)?;
            assert_eq!(supervisor.sensors[&later].state, SensorState::GapBackoff);
        }
        assert_eq!(controls[1].active_session_count(), 0);
        assert_eq!(supervisor.shutdown_graceful()?.leaked_obligations, 0);
    }
    Ok(())
}

#[test]
fn host_rebase_does_not_reset_elapsed_silence_or_observed_progress() -> TestResult {
    use crate::{SensorDisconnectReason, SensorState, SyntheticFrameSpec};

    let dir = TempDir::new()?;
    let (mut supervisor, controls) = start_supervisor(&dir, 4)?;
    let a = SensorId::parse("sensor:a")?;
    let b = SensorId::parse("sensor:b")?;
    let sample = std::time::Instant::now() + Duration::from_secs(7);
    for slot in supervisor.sensors.values_mut() {
        slot.initial_connection_at = Some(sample - Duration::from_secs(6));
    }
    // After wall-clock rollback a real six seconds of idle time is still late.
    supervisor.bind_live_start(i128::MIN, sample);
    let now = START_NS + 6_000_000_000;
    assert_eq!(supervisor.last_now_ns, now);
    controls[0].push_spec(SyntheticFrameSpec::Stall);
    assert_eq!(supervisor.step_tick(now)?.frames_received, 1);
    assert_eq!(supervisor.sensors[&a].state, SensorState::GapBackoff);
    // B's first frame advances progress. Only a contiguous second frame
    // permits the supervisor to report streaming coverage again.
    assert_eq!(
        supervisor.sensors[&b].last_observation,
        Some(TimestampNs(now))
    );
    assert_eq!(supervisor.sensors[&b].state, SensorState::Connecting);
    assert_eq!(supervisor.step_tick(now + 100_000_000)?.frames_received, 1);
    assert_eq!(supervisor.sensors[&b].state, SensorState::Streaming);
    assert_eq!(supervisor.sensors[&a].state, SensorState::GapBackoff);
    assert_eq!(supervisor.shutdown_graceful()?.leaked_obligations, 0);

    let dir = TempDir::new()?;
    let (mut supervisor, controls) = start_supervisor(&dir, 4)?;
    controls[0].kill_camera(SensorDisconnectReason::NetworkDrop);
    supervisor.step_tick(START_NS + 1)?;
    assert_eq!(supervisor.sensors[&a].state, SensorState::GapBackoff);
    let retry = supervisor.sensors[&a].next_reconnect_ns;
    let observed = supervisor.sensors[&b].last_observation;
    assert_eq!(observed, Some(TimestampNs(START_NS + 1)));
    supervisor.bind_live_start(now, sample);
    assert_eq!(supervisor.sensors[&a].next_reconnect_ns, retry);
    assert_eq!(supervisor.sensors[&b].last_observation, observed);
    assert_eq!(supervisor.sensors[&b].session_progress_ns, START_NS + 1);
    controls[1].push_spec(SyntheticFrameSpec::Stall);
    supervisor.step_tick(now)?;
    assert_eq!(supervisor.sensors[&b].state, SensorState::GapBackoff);
    assert_eq!(supervisor.shutdown_graceful()?.leaked_obligations, 0);
    Ok(())
}

#[test]
fn stale_descriptor_cannot_label_live_status_or_target_a_restarted_daemon() -> TestResult {
    let dir = TempDir::new()?;
    let (supervisor, _) = start_supervisor(&dir, 4)?;
    let current = DaemonRuntimeDescriptor::read_from_root(&dir.0)?;
    let mut stale = current.clone();
    stale.daemon_instance_id = "daemon:previous".to_owned();
    stale.write_atomic(&dir.0)?;
    let principal = PrincipalId::parse("principal:local-operator")?;
    assert!(matches!(
        crate::query_live_daemon_status(&dir.0, None, principal.clone()),
        Err(DaemonError::Ipc(
            fss_ipc::IpcError::HandshakeMismatch { .. }
        ))
    ));
    assert!(matches!(
        crate::request_live_daemon_stop(&dir.0, None, principal.clone()),
        Err(DaemonError::Ipc(
            fss_ipc::IpcError::HandshakeMismatch { .. }
        ))
    ));

    current.write_atomic(&dir.0)?;
    let (observed, _) = crate::query_live_daemon_status(&dir.0, None, principal)?;
    assert_eq!(observed, current);
    supervisor.shutdown_graceful()?;
    Ok(())
}

fn connect(root: &Path) -> Result<IpcClient, Box<dyn std::error::Error>> {
    let descriptor = DaemonRuntimeDescriptor::read_from_root(root)?;
    Ok(IpcClient::connect(IpcClientConfig {
        deployment_root: root.to_path_buf(),
        deployment_id: descriptor.site_id,
        contract_basis_digest: descriptor.contract_basis_digest,
        principal: PrincipalId::parse("principal:local-operator")?,
        capabilities: vec!["CAP-OBSERVE-STATUS-001".to_owned()],
        io_timeout: Duration::from_secs(3),
    })?)
}

fn enqueue(
    client: &mut IpcClient,
    op: BoundedControlOp,
    target: Option<&str>,
) -> Result<OperationId, Box<dyn std::error::Error>> {
    let request_id = client.next_request_id();
    let approval = control_op_approval_digest(SITE_ID, op, target);
    let response =
        client.submit_bounded_control(request_id, op, target.map(str::to_owned), approval)?;
    match response {
        IpcResponse::ControlAccepted { operation_id, .. } => Ok(operation_id),
        other => Err(format!("control was not accepted: {other:?}").into()),
    }
}

fn inject_stop_failure(supervisor: &mut DaemonSupervisor) -> TestResult {
    // The transport disconnect will happen before perception rejects this deliberately
    // missing registration. This injects a partial effect without production test hooks.
    let sid = SensorId::parse("sensor:a")?;
    supervisor
        .sensors
        .get_mut(&sid)
        .ok_or("missing synthetic camera")?
        .entry
        .sensor_id = SensorId::parse("sensor:missing-registration")?;
    Ok(())
}

fn assert_disposition(
    report: &DaemonShutdownReport,
    mut cancelled: Vec<OperationId>,
    mut indeterminate: Vec<OperationId>,
) {
    cancelled.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    indeterminate.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    assert_eq!(report.active_tasks, 0);
    assert_eq!(report.leaked_obligations, 0);
    assert_eq!(
        report.control_disposition.cancelled_before_execution,
        cancelled
    );
    assert_eq!(report.control_disposition.indeterminate, indeterminate);
    assert!(report.control_disposition.verify(report.receipt_digest));
}

#[test]
fn failed_control_preserves_later_commands_and_never_replays_partial_effects() -> TestResult {
    let dir = TempDir::new()?;
    let (mut supervisor, controls) = start_supervisor(&dir, 4)?;
    let mut client = connect(&dir.0)?;
    let scrub = enqueue(&mut client, BoundedControlOp::TriggerScrub, None)?;
    let failed = enqueue(&mut client, BoundedControlOp::StopCamera, Some("sensor:a"))?;
    let later = enqueue(&mut client, BoundedControlOp::StopCamera, Some("sensor:b"))?;
    drop(client);
    inject_stop_failure(&mut supervisor)?;

    let error = supervisor
        .step_tick(START_NS + 100_000_000)
        .err()
        .ok_or("partial control execution should fail")?;
    assert!(matches!(
        &error,
        DaemonError::ControlExecutionIndeterminate { operation_id, .. }
            if operation_id == &failed
    ));
    assert_eq!(error.error_id(), "ERR-EFFECT-INDETERMINATE-001");
    assert_eq!(
        controls
            .iter()
            .map(|control| control.active_session_count())
            .collect::<Vec<_>>(),
        vec![0, 1],
        "the later accepted stop must remain unexecuted"
    );
    let shared = supervisor
        .control_shared
        .as_ref()
        .ok_or("missing controls")?;
    assert_eq!(shared.queued_control_command_count()?, 1);
    assert!(supervisor.is_shutdown_requested());
    assert_eq!(supervisor.pending_scrub_operations, vec![scrub.clone()]);
    assert!(matches!(
        supervisor.step_tick(START_NS + 200_000_000),
        Err(DaemonError::ShutdownRequested)
    ));
    assert_eq!(
        supervisor
            .control_shared
            .as_ref()
            .ok_or("missing controls")?
            .queued_control_command_count()?,
        1,
        "a caller retry must not execute the failed command or consume the tail"
    );

    let report = supervisor.shutdown_graceful()?;
    assert_disposition(&report, vec![scrub, later], vec![failed]);
    assert!(
        controls
            .iter()
            .all(|control| control.active_session_count() == 0)
    );
    Ok(())
}

#[test]
fn run_loop_preserves_control_disposition_after_successful_error_cleanup() -> TestResult {
    let dir = TempDir::new()?;
    let (mut supervisor, controls) = start_supervisor(&dir, 4)?;
    let socket = supervisor
        .ipc_socket_path()
        .ok_or("missing IPC listener")?
        .to_path_buf();
    let mut client = connect(&dir.0)?;
    let failed = enqueue(&mut client, BoundedControlOp::StopCamera, Some("sensor:a"))?;
    let later = enqueue(&mut client, BoundedControlOp::StopCamera, Some("sensor:b"))?;
    drop(client);
    inject_stop_failure(&mut supervisor)?;

    let error = supervisor
        .run_until_stopped(Some(1), Duration::ZERO)
        .err()
        .ok_or("run must retain the failed control")?;
    let DaemonError::RunWithControlDisposition { run, shutdown } = &error else {
        return Err(format!("successful cleanup must retain control receipts: {error}").into());
    };
    assert!(matches!(
        run.as_ref(),
        DaemonError::ControlExecutionIndeterminate { operation_id, .. }
            if operation_id == &failed
    ));
    assert_eq!(error.error_id(), run.error_id());
    assert_eq!(
        std::error::Error::source(&error).map(ToString::to_string),
        Some(run.to_string())
    );
    assert_disposition(shutdown, vec![later], vec![failed]);
    assert!(
        controls
            .iter()
            .all(|control| control.active_session_count() == 0)
    );
    assert!(
        !socket.exists(),
        "failure cleanup must remove the IPC listener"
    );
    Ok(())
}

#[test]
fn requested_shutdown_cancels_all_queued_work_without_executing_a_tick() -> TestResult {
    let dir = TempDir::new()?;
    let (supervisor, controls) = start_supervisor(&dir, 4)?;
    let mut client = connect(&dir.0)?;
    let stop = enqueue(&mut client, BoundedControlOp::StopCamera, Some("sensor:a"))?;
    let scrub = enqueue(&mut client, BoundedControlOp::TriggerScrub, None)?;
    drop(client);
    supervisor.request_shutdown();
    let report = supervisor.run_until_stopped(None, Duration::ZERO)?;
    assert_eq!(report.ticks_executed, 0);
    assert_disposition(&report, vec![stop, scrub], Vec::new());
    assert!(
        controls
            .iter()
            .all(|control| control.active_session_count() == 0)
    );
    let json = report.to_json();
    assert!(json.contains(r#""schema":"fss.daemon_shutdown.v1""#));
    assert!(json.contains(r#""cancellation_reason":"shutdown_before_execution""#));
    assert!(json.contains(r#""durable":false"#));
    Ok(())
}

#[test]
fn source_failure_before_maintenance_retains_unstarted_scrub_on_cleanup_error() -> TestResult {
    let dir = TempDir::new()?;
    let (supervisor, controls) = start_supervisor(&dir, 1)?;
    let mut client = connect(&dir.0)?;
    let scrub = enqueue(&mut client, BoundedControlOp::TriggerScrub, None)?;
    drop(client);
    let socket = supervisor
        .ipc_socket_path()
        .ok_or("missing IPC listener")?
        .to_path_buf();
    // A real conflicting catalog publication fails the first media handoff and its
    // retry during cleanup. Deferred maintenance has not started in either path.
    let foreign_bytes = b"independent catalog publication";
    let foreign_digest = ContentDigest::sha256(foreign_bytes);
    let packs = Arc::clone(supervisor.storage().pack_store());
    packs.append_batch(&[fss_pack::PackObjectInput::new(
        fss_pack::PACK_KIND_METADATA,
        0,
        foreign_bytes,
    )])?;
    packs.publish_root(fss_pack::VirtualRootRecord::new(
        "gop:sensor_a:1:1",
        foreign_digest,
        "independent-publication",
        1,
        foreign_bytes.len() as u64,
        1,
        TimestampNs(START_NS),
        None,
    )?)?;
    drop(packs);

    let error = supervisor
        .run_until_stopped(Some(1), Duration::ZERO)
        .err()
        .ok_or("source publication and cleanup should fail")?;
    let DaemonError::RunAndShutdown { run, shutdown } = &error else {
        return Err(format!("both independent failures must remain inspectable: {error}").into());
    };
    let DaemonError::ShutdownWithControlDisposition {
        cause,
        cancelled_before_execution,
        indeterminate,
    } = shutdown.as_ref()
    else {
        return Err("cleanup failure lost accepted scrub ownership".into());
    };
    assert_eq!(cancelled_before_execution, &vec![scrub]);
    assert!(indeterminate.is_empty());
    assert_eq!(error.error_id(), run.error_id());
    assert!(run.to_string().contains("GOP publication conflicts"));
    assert!(cause.to_string().contains("GOP publication conflicts"));
    assert!(
        controls
            .iter()
            .all(|control| control.active_session_count() == 0)
    );
    assert!(!socket.exists(), "cleanup errors must still close IPC");
    Ok(())
}

#[test]
fn disposition_digest_binds_the_shutdown_and_each_cancellation_class() -> TestResult {
    let parent = ContentDigest::sha256(b"verified-shutdown");
    let a = OperationId::parse("op:ctrl:a")?;
    let b = OperationId::parse("op:ctrl:b")?;
    let c = OperationId::parse("op:ctrl:c")?;
    let receipt = DaemonControlDisposition::new(parent, vec![b.clone(), a.clone()], vec![c]);
    let reordered =
        DaemonControlDisposition::new(parent, vec![a, b], receipt.indeterminate.clone());
    assert_eq!(receipt, reordered, "receipt encoding must be canonical");
    assert_eq!(
        receipt.receipt_digest.bytes(),
        [
            0xce, 0x86, 0x4a, 0x4d, 0x73, 0x41, 0xad, 0x99, 0xa2, 0xb4, 0x27, 0xf6, 0x1f, 0x5a,
            0x7f, 0xce, 0x0f, 0xc7, 0xa1, 0xc9, 0x25, 0xb8, 0xd4, 0x3b, 0x9c, 0x91, 0x4d, 0xb8,
            0x6c, 0xa6, 0x4c, 0x09,
        ],
        "control disposition v1 known-answer vector"
    );
    assert!(receipt.verify(parent));
    let duplicate = OperationId::parse("op:ctrl:duplicate")?;
    let repeated = DaemonControlDisposition::new(
        parent,
        vec![duplicate.clone(), duplicate.clone()],
        Vec::new(),
    );
    assert!(
        !repeated.verify(parent),
        "duplicate operation IDs are not canonical"
    );
    let contradictory =
        DaemonControlDisposition::new(parent, vec![duplicate.clone()], vec![duplicate]);
    assert!(
        !contradictory.verify(parent),
        "one operation cannot be both unstarted and indeterminate"
    );
    assert!(!receipt.verify(ContentDigest::sha256(b"different-shutdown")));
    let mut altered = receipt.clone();
    let operation = altered
        .cancelled_before_execution
        .pop()
        .ok_or("missing test operation")?;
    altered.indeterminate.push(operation);
    assert!(
        !altered.verify(parent),
        "changed disposition must invalidate proof"
    );
    assert_ne!(
        receipt.receipt_digest,
        DaemonControlDisposition::new(parent, receipt.cancelled_before_execution, Vec::new(),)
            .receipt_digest
    );
    Ok(())
}

fn seed_sealed_packs(supervisor: &DaemonSupervisor) -> TestResult {
    let packs = supervisor.storage().pack_store();
    for byte in 0..9_u8 {
        packs.append_batch(&[fss_pack::PackObjectInput::new(
            fss_pack::PACK_KIND_METADATA,
            0,
            &[byte; 32],
        )])?;
        assert!(packs.seal_active_pack()?.is_some());
    }
    Ok(())
}

#[test]
fn requested_sweep_keeps_its_owner_and_late_requests_wait_for_fresh_inventory() -> TestResult {
    use fss_ipc::{ControlPostcondition, RetainedControlProgress};
    let dir = TempDir::new()?;
    let (mut supervisor, _) = start_supervisor(&dir, 64)?;
    seed_sealed_packs(&supervisor)?;
    // Background work before either request must not count towards the requested sweep.
    supervisor.step_tick(START_NS + 1)?;
    let mut client = connect(&dir.0)?;
    let approval = control_op_approval_digest(SITE_ID, BoundedControlOp::TriggerScrub, None);
    let submit = |client: &mut IpcClient, key: &[u8]| {
        let request = client.next_request_id();
        client.submit_idempotent_control(
            request,
            ContentDigest::sha256(key),
            BoundedControlOp::TriggerScrub,
            None,
            approval,
        )
    };
    assert!(matches!(
        submit(&mut client, b"first")?,
        IpcResponse::ControlAccepted { .. }
    ));
    supervisor.step_tick(START_NS + 2)?;
    assert!(matches!(
        submit(&mut client, b"first")?,
        IpcResponse::ControlReplayed {
            progress: RetainedControlProgress::DispatchStarted,
            ..
        }
    ));
    assert!(matches!(
        submit(&mut client, b"late")?,
        IpcResponse::ControlAccepted { .. }
    ));
    supervisor.step_tick(START_NS + 3)?;
    assert!(matches!(
        submit(&mut client, b"late")?,
        IpcResponse::ControlReplayed {
            progress: RetainedControlProgress::NeverStarted,
            ..
        }
    ));
    assert!(matches!(
        submit(&mut client, b"first")?,
        IpcResponse::ControlReplayed {
            progress: RetainedControlProgress::DispatchStarted,
            ..
        }
    ));
    let mut completed_cycles = Vec::new();
    for tick in 4..=14 {
        supervisor.step_tick(START_NS + tick)?;
        let key = if completed_cycles.is_empty() {
            b"first".as_slice()
        } else {
            b"late".as_slice()
        };
        if let IpcResponse::ControlReplayedWithOutcome {
            progress, outcome, ..
        } = submit(&mut client, key)?
        {
            assert_eq!(progress, RetainedControlProgress::SubsystemReturned);
            assert!(outcome.is_verified_success());
            let ControlPostcondition::ScrubPassObserved { cycle_number, .. } =
                outcome.postcondition
            else {
                return Err("expected the native sweep receipt".into());
            };
            completed_cycles.push(cycle_number);
            if completed_cycles.len() == 2 {
                break;
            }
        }
    }
    assert_eq!(completed_cycles.len(), 2);
    assert_eq!(completed_cycles[0] + 1, completed_cycles[1]);
    drop(client);
    supervisor.shutdown_graceful()?;
    Ok(())
}

#[test]
fn shutdown_separates_dispatched_sweep_from_waiting_requests() -> TestResult {
    let dir = TempDir::new()?;
    let (mut supervisor, _) = start_supervisor(&dir, 64)?;
    seed_sealed_packs(&supervisor)?;
    let mut client = connect(&dir.0)?;
    let started = enqueue(&mut client, BoundedControlOp::TriggerScrub, None)?;
    supervisor.step_tick(START_NS + 1)?;
    let waiting = enqueue(&mut client, BoundedControlOp::TriggerScrub, None)?;
    supervisor.step_tick(START_NS + 2)?;
    drop(client);
    assert_disposition(
        &supervisor.shutdown_graceful()?,
        vec![waiting],
        vec![started],
    );
    Ok(())
}

#[test]
fn forced_scrub_retains_one_exact_pass_outcome_and_replays_without_redoing_work() -> TestResult {
    use fss_ipc::{ControlPostcondition, RetainedControlProgress, ScrubObservationVerdict};
    let dir = TempDir::new()?;
    let (mut supervisor, _) = start_supervisor(&dir, 4)?;
    let mut client = connect(&dir.0)?;
    let key = ContentDigest::sha256(b"bounded scrub original operation");
    let approval = control_op_approval_digest(SITE_ID, BoundedControlOp::TriggerScrub, None);
    let submit = |client: &mut IpcClient| {
        let request = client.next_request_id();
        client.submit_idempotent_control(
            request,
            key,
            BoundedControlOp::TriggerScrub,
            None,
            approval,
        )
    };
    assert!(matches!(
        submit(&mut client)?,
        IpcResponse::ControlAccepted { .. }
    ));
    supervisor.step_tick(START_NS + 100_000_000)?;
    let first = match submit(&mut client)? {
        IpcResponse::ControlReplayedWithOutcome {
            progress: RetainedControlProgress::SubsystemReturned,
            outcome,
            ..
        } => outcome,
        response => return Err(format!("missing native scrub outcome: {response:?}").into()),
    };
    let ControlPostcondition::ScrubPassObserved {
        report_digest,
        cycle_number,
        cycle_completed,
        verified_fraction_ppm,
        verdict,
        ..
    } = &first.postcondition
    else {
        return Err("the bounded maintenance pass has no verified report".into());
    };
    assert_eq!(report_digest.algorithm(), fss_core::DigestAlgorithm::Sha256);
    assert!(*cycle_number > 0);
    assert!(*verified_fraction_ppm <= 1_000_000);
    assert_eq!(
        first.is_verified_success(),
        *cycle_completed
            && *verified_fraction_ppm == 1_000_000
            && *verdict == ScrubObservationVerdict::Clean
    );
    let previous_head = supervisor
        .control_shared
        .as_ref()
        .ok_or("control owner")?
        .control_history(1)?
        .ok_or("control history")?
        .head;
    let second = match submit(&mut client)? {
        IpcResponse::ControlReplayedWithOutcome { outcome, .. } => outcome,
        response => return Err(format!("scrub retry has no original outcome: {response:?}").into()),
    };
    assert_eq!(first, second);
    assert_eq!(
        previous_head,
        supervisor
            .control_shared
            .as_ref()
            .ok_or("control owner")?
            .control_history(1)?
            .ok_or("control history")?
            .head
    );
    drop(client);
    supervisor.shutdown_graceful()?;
    Ok(())
}

#[test]
fn original_probe_unavailable_is_durable_and_keyed_retries_do_not_run_detection() -> TestResult {
    use fss_ipc::{ControlPostcondition, ProbeUnavailableReason, RetainedControlProgress};
    let dir = TempDir::new()?;
    let (mut supervisor, _) = start_supervisor(&dir, 4)?;
    let mut client = connect(&dir.0)?;
    let key = ContentDigest::sha256(b"original no-frame probe");
    let approval =
        control_op_approval_digest(SITE_ID, BoundedControlOp::ProbeDetect, Some("sensor:a"));
    let submit = |client: &mut IpcClient| {
        let id = client.next_request_id();
        client.submit_idempotent_control(
            id,
            key,
            BoundedControlOp::ProbeDetect,
            Some("sensor:a".to_owned()),
            approval,
        )
    };
    assert!(matches!(
        submit(&mut client)?,
        IpcResponse::ControlAccepted { .. }
    ));
    // Direct control turn occurs before the first sensor poll; no source frame exists.
    supervisor.process_control_commands_step(START_NS + 1, TimestampNs(START_NS + 1))?;
    let first = match submit(&mut client)? {
        IpcResponse::ControlReplayedWithOutcome {
            progress: RetainedControlProgress::SubsystemReturned,
            outcome,
            ..
        } => outcome,
        other => return Err(format!("probe refusal lost its owner result: {other:?}").into()),
    };
    assert!(matches!(
        first.postcondition,
        ControlPostcondition::ProbeUnavailable {
            reason: ProbeUnavailableReason::NoAdmissibleFrames,
        }
    ));
    assert!(!first.is_verified_success());
    let head = supervisor
        .control_shared
        .as_ref()
        .ok_or("owner")?
        .control_history(1)?
        .ok_or("history")?
        .head;
    // Even if future ticks fill the ring, a keyed retry remains the original no-frame result.
    supervisor.step_tick(START_NS + 100_000_000)?;
    let second = match submit(&mut client)? {
        IpcResponse::ControlReplayedWithOutcome { outcome, .. } => outcome,
        other => return Err(format!("probe replay missing outcome: {other:?}").into()),
    };
    assert_eq!(first, second);
    assert_eq!(
        supervisor
            .control_shared
            .as_ref()
            .ok_or("owner")?
            .control_history(1)?
            .ok_or("history")?
            .head,
        head
    );
    drop(client);
    supervisor.shutdown_graceful()?;
    Ok(())
}

#[test]
fn probe_with_a_retained_frame_refuses_after_source_timeout_before_the_next_poll() -> TestResult {
    use fss_ipc::{ControlPostcondition, ProbeUnavailableReason};
    let dir = TempDir::new()?;
    let (mut supervisor, _) = start_supervisor(&dir, 4)?;
    supervisor.step_tick(START_NS + 100_000_000)?;
    supervisor.step_tick(START_NS + 200_000_000)?;
    let slot = supervisor
        .sensors
        .get(&SensorId::parse("sensor:a")?)
        .ok_or("camera")?;
    let frame = slot
        .ring
        .latest()
        .ok_or("expected a retained camera frame")?;
    let stale_ns = frame.host_receive_ns + i128::from(slot.entry.stall_timeout_ms) * 1_000_000 + 1;
    let mut client = connect(&dir.0)?;
    let op = BoundedControlOp::ProbeDetect;
    let target = Some("sensor:a");
    let approval = control_op_approval_digest(SITE_ID, op, target);
    let key = ContentDigest::sha256(b"probe before stale source poll");
    let submit = |client: &mut IpcClient| {
        let id = client.next_request_id();
        client.submit_idempotent_control(id, key, op, target.map(str::to_owned), approval)
    };
    assert!(matches!(
        submit(&mut client)?,
        IpcResponse::ControlAccepted { .. }
    ));
    supervisor.process_control_commands_step(stale_ns, TimestampNs(stale_ns))?;
    assert!(matches!(
        submit(&mut client)?,
        IpcResponse::ControlReplayedWithOutcome { outcome, .. }
            if matches!(outcome.postcondition, ControlPostcondition::ProbeUnavailable {
                reason: ProbeUnavailableReason::NoAdmissibleFrames,
            })
    ));
    drop(client);
    supervisor.shutdown_graceful()?;
    Ok(())
}
