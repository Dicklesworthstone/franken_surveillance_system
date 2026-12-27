#![forbid(unsafe_code)]
//! Original stop owners retain observed custody, not a present-day reconstruction.

use super::*;
use crate::{CameraAdapterKind, SensorDisconnectReason, SensorDriverEvent, SensorState};
use fss_ipc::{ControlOutcomeReceipt, ControlPostcondition, RetainedControlProgress};

fn keyed_stop(
    client: &mut IpcClient,
    key: ContentDigest,
) -> Result<IpcResponse, Box<dyn std::error::Error>> {
    let id = client.next_request_id();
    Ok(client.submit_idempotent_control(
        id,
        key,
        BoundedControlOp::StopCamera,
        Some("sensor:a".to_owned()),
        control_op_approval_digest(SITE_ID, BoundedControlOp::StopCamera, Some("sensor:a")),
    )?)
}

fn replayed(
    response: IpcResponse,
    recovered: bool,
) -> Result<ControlOutcomeReceipt, Box<dyn std::error::Error>> {
    match response {
        IpcResponse::ControlReplayedWithOutcome {
            outcome,
            recovered: actual,
            progress: RetainedControlProgress::SubsystemReturned,
            ..
        } if recovered == actual => Ok(outcome),
        other => Err(format!("missing historical stop outcome: {other:?}").into()),
    }
}

#[test]
fn stop_receipt_survives_restart_without_stopping_the_reopened_camera() -> TestResult {
    let dir = TempDir::new()?;
    let (mut supervisor, controls) = start_supervisor(&dir, 4)?;
    let mut client = connect(&dir.0)?;
    let key = ContentDigest::sha256(b"stop camera exactly once");
    assert!(matches!(
        keyed_stop(&mut client, key)?,
        IpcResponse::ControlAccepted { .. }
    ));
    let tick = supervisor.step_tick(START_NS + 100_000_000)?;
    assert!(tick.coverage_gaps_emitted >= 1);
    assert_eq!(controls[0].active_session_count(), 0);
    let outcome = replayed(keyed_stop(&mut client, key)?, false)?;
    let ControlPostcondition::CameraStopped {
        already_stopped: false,
        liveness_digest,
        liveness_commit_sequence,
        stream_generation,
    } = &outcome.postcondition
    else {
        return Err("stop did not retain its actual transition".into());
    };
    assert!(*stream_generation > 0);
    let snapshot = supervisor.storage.projection().try_snapshot_latest()?;
    let live = snapshot
        .get_sensor_liveness(&SensorId::parse("sensor:a")?)
        .ok_or("missing offline row")?;
    assert_eq!(
        live.state,
        fss_projection_store::SensorLivenessStatus::Offline
    );
    assert_eq!(*liveness_digest, live.record_digest);
    assert_eq!(*liveness_commit_sequence, live.committed_sequence);
    assert!(outcome.observed_commit_sequence <= snapshot.anchor().commit_sequence);
    let head = supervisor
        .control_shared
        .as_ref()
        .ok_or("control owner")?
        .control_history(1)?
        .ok_or("history")?
        .head;
    assert_eq!(replayed(keyed_stop(&mut client, key)?, false)?, outcome);
    assert_eq!(
        supervisor
            .control_shared
            .as_ref()
            .ok_or("control owner")?
            .control_history(1)?
            .ok_or("history")?
            .head,
        head
    );
    drop(client);
    supervisor.shutdown_graceful()?;

    let (supervisor, controls) = start_supervisor(&dir, 4)?;
    assert_eq!(controls[0].active_session_count(), 1);
    let mut client = connect(&dir.0)?;
    assert_eq!(replayed(keyed_stop(&mut client, key)?, true)?, outcome);
    assert_eq!(controls[0].active_session_count(), 1);
    assert_eq!(
        supervisor
            .control_shared
            .as_ref()
            .ok_or("control owner")?
            .queued_control_command_count()?,
        0
    );
    drop(client);
    supervisor.shutdown_graceful()?;
    Ok(())
}

#[test]
fn distinct_stop_of_already_stopped_camera_does_not_invent_another_gap() -> TestResult {
    let dir = TempDir::new()?;
    let (mut supervisor, controls) = start_supervisor(&dir, 4)?;
    let mut client = connect(&dir.0)?;
    let first_key = ContentDigest::sha256(b"first stop");
    keyed_stop(&mut client, first_key)?;
    supervisor.process_control_commands_step(START_NS + 1, TimestampNs(START_NS + 1))?;
    let first = replayed(keyed_stop(&mut client, first_key)?, false)?;
    let before = supervisor.storage.head_snapshot()?;
    let second_key = ContentDigest::sha256(b"independent second stop");
    keyed_stop(&mut client, second_key)?;
    let (_, gaps) =
        supervisor.process_control_commands_step(START_NS + 2, TimestampNs(START_NS + 2))?;
    let second = replayed(keyed_stop(&mut client, second_key)?, false)?;
    assert_eq!(gaps, 0);
    assert_eq!(controls[0].active_session_count(), 0);
    assert_eq!(
        before.commit_sequence,
        supervisor.storage.head_snapshot()?.commit_sequence
    );
    assert_eq!(first.observed_history_root, second.observed_history_root);
    assert!(matches!(
        second.postcondition,
        ControlPostcondition::CameraStopped {
            already_stopped: true,
            ..
        }
    ));
    drop(client);
    supervisor.shutdown_graceful()?;
    Ok(())
}

struct RefuseFirstDisconnect {
    inner: Box<dyn SensorDriver>,
    refused: bool,
}

#[test]
fn stopping_drains_paused_source_and_publishes_the_final_partial_gop() -> TestResult {
    let dir = TempDir::new()?;
    let (mut supervisor, controls) = start_supervisor(&dir, 8)?;
    let sid = SensorId::parse("sensor:a")?;
    supervisor
        .sensors
        .get_mut(&sid)
        .ok_or("camera")?
        .ingest_paused = true;
    supervisor.step_tick(START_NS + 100_000_000)?;
    let filter = fss_projection_store::FootageQueryFilter {
        sensor: Some(sid.clone()),
        ..Default::default()
    };
    assert!(
        supervisor
            .storage
            .projection()
            .try_snapshot_latest()?
            .query_footage(&filter, 8)
            .entries
            .is_empty()
    );
    let mut client = connect(&dir.0)?;
    let key = ContentDigest::sha256(b"stop and retain partial source tail");
    keyed_stop(&mut client, key)?;
    supervisor.process_control_commands_step(
        START_NS + 200_000_000,
        TimestampNs(START_NS + 200_000_000),
    )?;
    assert_eq!(controls[0].active_session_count(), 0);
    let page = supervisor
        .storage
        .projection()
        .try_snapshot_latest()?
        .query_footage(&filter, 8);
    assert_eq!(
        page.entries.len(),
        1,
        "partial final GOP must be visible without restart"
    );
    assert!(replayed(keyed_stop(&mut client, key)?, false)?.is_verified_success());
    assert_eq!(
        supervisor
            .sensors
            .get(&sid)
            .ok_or("camera")?
            .ingest_cursor
            .next_sequence,
        2
    );
    drop(client);
    supervisor.shutdown_graceful()?;
    Ok(())
}

impl SensorDriver for RefuseFirstDisconnect {
    fn connect(&mut self, generation: u64) -> Result<(), SensorDisconnectReason> {
        self.inner.connect(generation)
    }
    fn poll_frame(&mut self, now_ns: i128) -> SensorDriverEvent {
        self.inner.poll_frame(now_ns)
    }
    fn disconnect(&mut self) {
        if self.refused {
            self.inner.disconnect();
        } else {
            self.refused = true;
        }
    }
    fn active_session_count(&self) -> u32 {
        self.inner.active_session_count()
    }
    fn total_connections(&self) -> u64 {
        self.inner.total_connections()
    }
    fn adapter_kind(&self) -> CameraAdapterKind {
        self.inner.adapter_kind()
    }
}

#[test]
fn disconnect_return_with_a_live_session_never_becomes_verified_stop() -> TestResult {
    let dir = TempDir::new()?;
    let (mut supervisor, controls) = start_supervisor(&dir, 4)?;
    let sid = SensorId::parse("sensor:a")?;
    let mut slot = supervisor.sensors.remove(&sid).ok_or("missing camera")?;
    slot.driver = Box::new(RefuseFirstDisconnect {
        inner: slot.driver,
        refused: false,
    });
    supervisor.sensors.insert(sid.clone(), slot);
    let mut client = connect(&dir.0)?;
    let operation = enqueue(&mut client, BoundedControlOp::StopCamera, Some("sensor:a"))?;
    assert!(matches!(
        supervisor.step_tick(START_NS + 1),
        Err(DaemonError::ControlExecutionIndeterminate { .. })
    ));
    assert_eq!(controls[0].active_session_count(), 1);
    assert_ne!(
        supervisor.sensors.get(&sid).ok_or("missing camera")?.state,
        SensorState::Stopped
    );
    let history = supervisor
        .control_shared
        .as_ref()
        .ok_or("control owner")?
        .control_history(1)?
        .ok_or("history")?;
    assert!(history.entries[0].outcome.is_none());
    assert_eq!(
        history.entries[0].progress,
        RetainedControlProgress::DispatchStarted
    );
    drop(client);
    assert_disposition(
        &supervisor.shutdown_graceful()?,
        Vec::new(),
        vec![operation],
    );
    assert_eq!(controls[0].active_session_count(), 0);
    Ok(())
}

#[test]
fn partial_stop_failure_keeps_missing_outcome_instead_of_inventing_success() -> TestResult {
    let dir = TempDir::new()?;
    let (mut supervisor, _) = start_supervisor(&dir, 4)?;
    let mut client = connect(&dir.0)?;
    let key = ContentDigest::sha256(b"partial stop failure");
    keyed_stop(&mut client, key)?;
    inject_stop_failure(&mut supervisor)?;
    assert!(matches!(
        supervisor.step_tick(START_NS + 1),
        Err(DaemonError::ControlExecutionIndeterminate { .. })
    ));
    let history = supervisor
        .control_shared
        .as_ref()
        .ok_or("owner")?
        .control_history(1)?
        .ok_or("history")?;
    assert!(history.entries[0].outcome.is_none());
    assert_eq!(
        history.entries[0].progress,
        RetainedControlProgress::DispatchStarted
    );
    drop(client);
    supervisor.shutdown_graceful()?;
    Ok(())
}

fn keyed_start(
    client: &mut IpcClient,
    key: ContentDigest,
) -> Result<IpcResponse, Box<dyn std::error::Error>> {
    let id = client.next_request_id();
    Ok(client.submit_idempotent_control(
        id,
        key,
        BoundedControlOp::StartCamera,
        Some("sensor:a".to_owned()),
        control_op_approval_digest(SITE_ID, BoundedControlOp::StartCamera, Some("sensor:a")),
    )?)
}

#[test]
fn start_receipt_verifies_live_transport_and_replays_without_reconnecting() -> TestResult {
    let dir = TempDir::new()?;
    let (mut supervisor, controls) = start_supervisor(&dir, 4)?;
    let sid = SensorId::parse("sensor:a")?;
    let mut client = connect(&dir.0)?;
    let stop_key = ContentDigest::sha256(b"stop before verified start");
    keyed_stop(&mut client, stop_key)?;
    supervisor.process_control_commands_step(START_NS + 1, TimestampNs(START_NS + 1))?;
    assert_eq!(controls[0].active_session_count(), 0);
    let key = ContentDigest::sha256(b"start verified transport");
    assert!(matches!(
        keyed_start(&mut client, key)?,
        IpcResponse::ControlAccepted { .. }
    ));
    supervisor.process_control_commands_step(START_NS + 2, TimestampNs(START_NS + 2))?;
    assert_eq!(controls[0].active_session_count(), 1);
    let outcome = replayed(keyed_start(&mut client, key)?, false)?;
    let ControlPostcondition::CameraStartConnected {
        stream_generation,
        already_active: false,
        liveness_digest,
        liveness_commit_sequence,
    } = outcome.postcondition
    else {
        return Err("expected verified local connection, not a source continuity claim".into());
    };
    assert!(stream_generation > 0);
    let live = supervisor
        .storage
        .projection()
        .try_snapshot_latest()?
        .get_sensor_liveness(&sid)
        .ok_or("missing connection boundary")?
        .clone();
    assert_eq!(live.record_digest, liveness_digest);
    assert_eq!(live.committed_sequence, liveness_commit_sequence);
    assert_ne!(
        live.state,
        fss_projection_store::SensorLivenessStatus::Offline
    );
    let before_connections = controls[0].total_connections();
    let history_head = supervisor
        .control_shared
        .as_ref()
        .ok_or("owner")?
        .control_history(2)?
        .ok_or("history")?
        .head;
    let again = replayed(keyed_start(&mut client, key)?, false)?;
    assert!(matches!(
        again.postcondition,
        ControlPostcondition::CameraStartConnected { .. }
    ));
    assert_eq!(controls[0].total_connections(), before_connections);
    assert_eq!(
        supervisor
            .control_shared
            .as_ref()
            .ok_or("owner")?
            .control_history(2)?
            .ok_or("history")?
            .head,
        history_head
    );
    drop(client);
    supervisor.shutdown_graceful()?;
    Ok(())
}

#[test]
fn already_active_start_is_idempotent_without_new_generation() -> TestResult {
    let dir = TempDir::new()?;
    let (mut supervisor, controls) = start_supervisor(&dir, 4)?;
    let mut client = connect(&dir.0)?;
    let connections = controls[0].total_connections();
    let generation = supervisor
        .sensors
        .get(&SensorId::parse("sensor:a")?)
        .ok_or("camera")?
        .stream_generation;
    let key = ContentDigest::sha256(b"already active start");
    keyed_start(&mut client, key)?;
    supervisor.process_control_commands_step(START_NS + 1, TimestampNs(START_NS + 1))?;
    let observed = replayed(keyed_start(&mut client, key)?, false)?;
    assert!(
        matches!(observed.postcondition, ControlPostcondition::CameraStartConnected {
        stream_generation, already_active: true, ..
    } if stream_generation == generation)
    );
    assert_eq!(controls[0].total_connections(), connections);
    drop(client);
    supervisor.shutdown_graceful()?;
    Ok(())
}
