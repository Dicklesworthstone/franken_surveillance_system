#![forbid(unsafe_code)]
//! Deterministic acquisition readiness and source continuity contracts.
//! Adapter acceptance, first observation, and retained continuity are separate facts.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fss_core::{CaptureInterval, SensorId, StreamId, TimestampNs};
use fss_daemon::{
    BackoffSchedule, CameraAdapterKind, CameraManifestEntry, CameraRuntimeView, DaemonError,
    DaemonStartConfig, DaemonSupervisor, SensorDisconnectReason, SensorDriver, SensorDriverEvent,
    SensorState, SiteManifest, SyntheticCameraControl, SyntheticCameraDriver, SyntheticFrameSpec,
};
use fss_projection_store::{
    CombinerError, CoverageStatus, ProjectedCoverageState, ProjectionStore, SensorLivenessStatus,
};
use fss_reference::ingest::model_pool::{FramePixelInput, ModelPoolError};

type TestError = Box<dyn std::error::Error>;
type TestResult = Result<(), TestError>;

const START_NS: i128 = 1_700_000_000_000_000_000;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Result<Self, TestError> {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = PathBuf::from("/tmp").join(format!("fssd-readiness-{}-{n}", std::process::id()));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Debug)]
enum FrameMutation {
    Normal,
    Sequence(u64),
    Generation(u64),
    Sensor(SensorId),
    Stream(StreamId),
    ReceiveTime(i128),
    Timing {
        received_ns: i128,
        media_pts_ns: i128,
        rtt_jitter_ns: u64,
        node_clock_uncertainty_ns: u64,
        discontinuity: bool,
    },
    OversizedAt(i128),
    Discontinuity,
    MalformedPixels,
}

#[derive(Clone, Debug)]
enum Input {
    Frame(FrameMutation),
    Disconnect,
    SourceEnded,
}

impl Input {
    fn frame() -> Self {
        Self::Frame(FrameMutation::Normal)
    }

    fn at(received_ns: i128, discontinuity: bool) -> Self {
        Self::Frame(FrameMutation::Timing {
            received_ns,
            media_pts_ns: received_ns - START_NS - 9_000_000_000,
            rtt_jitter_ns: 4_000_000,
            node_clock_uncertainty_ns: 1_000_000,
            discontinuity,
        })
    }
}

type InputQueue = Arc<Mutex<VecDeque<Input>>>;

/// Uses the production synthetic payload generator, but emits only explicitly queued frames.
/// This lets tests distinguish a connected idle session from observed usable footage.
struct ReadinessDriver {
    inner: SyntheticCameraDriver,
    control: Arc<SyntheticCameraControl>,
    inputs: InputQueue,
}

impl SensorDriver for ReadinessDriver {
    fn connect(&mut self, generation: u64) -> Result<(), SensorDisconnectReason> {
        self.inner.connect(generation)
    }

    fn poll_frame(&mut self, now_ns: i128) -> SensorDriverEvent {
        let input = match self.inputs.lock() {
            Ok(mut inputs) => inputs.pop_front(),
            Err(_) => {
                return SensorDriverEvent::Disconnected(SensorDisconnectReason::DriverError(
                    "readiness test input queue poisoned".to_owned(),
                ));
            }
        };
        match input {
            None => SensorDriverEvent::Idle,
            Some(Input::Disconnect) => {
                self.inner.disconnect();
                SensorDriverEvent::Disconnected(SensorDisconnectReason::NetworkDrop)
            }
            Some(Input::SourceEnded) => {
                self.inner.disconnect();
                SensorDriverEvent::Disconnected(SensorDisconnectReason::SourceEnded)
            }
            Some(Input::Frame(mutation)) => {
                self.control
                    .push_spec(SyntheticFrameSpec::Quiescent { is_keyframe: true });
                let SensorDriverEvent::Frame(mut frame) = self.inner.poll_frame(now_ns) else {
                    return SensorDriverEvent::Disconnected(SensorDisconnectReason::DriverError(
                        "synthetic frame unavailable".to_owned(),
                    ));
                };
                let frame_mut = Arc::make_mut(&mut frame);
                match mutation {
                    FrameMutation::Normal => {}
                    FrameMutation::Sequence(sequence) => frame_mut.sequence = sequence,
                    FrameMutation::Generation(generation) => {
                        frame_mut.stream_generation = generation;
                    }
                    FrameMutation::Sensor(sensor_id) => frame_mut.sensor_id = sensor_id,
                    FrameMutation::Stream(stream_id) => frame_mut.stream_id = stream_id,
                    FrameMutation::ReceiveTime(received_ns) => {
                        frame_mut.host_receive_ns = received_ns;
                    }
                    FrameMutation::Timing {
                        received_ns,
                        media_pts_ns,
                        rtt_jitter_ns,
                        node_clock_uncertainty_ns,
                        discontinuity,
                    } => {
                        frame_mut.host_receive_ns = received_ns;
                        frame_mut.media_pts_ns = media_pts_ns;
                        frame_mut.rtt_jitter_ns = rtt_jitter_ns;
                        frame_mut.node_clock_uncertainty_ns = node_clock_uncertainty_ns;
                        frame_mut.discontinuity_before = discontinuity;
                    }
                    FrameMutation::OversizedAt(received_ns) => {
                        frame_mut.host_receive_ns = received_ns;
                        frame_mut.pixels = FramePixelInput::Luma {
                            pixels: vec![0; 65536],
                        };
                    }
                    FrameMutation::Discontinuity => frame_mut.discontinuity_before = true,
                    FrameMutation::MalformedPixels => {
                        // Only the derived pixels are invalid; retain the exact source payload.
                        frame_mut.pixels = FramePixelInput::Luma { pixels: vec![0] };
                    }
                }
                SensorDriverEvent::Frame(frame)
            }
        }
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

    fn adapter_kind(&self) -> CameraAdapterKind {
        CameraAdapterKind::Synthetic
    }

    fn update_manifest_entry(&mut self, entry: &CameraManifestEntry) {
        self.inner.update_manifest_entry(entry);
    }
}

struct Fixture {
    supervisor: DaemonSupervisor,
    control: Arc<SyntheticCameraControl>,
    inputs: InputQueue,
    sensor_id: SensorId,
    _dir: TempDir,
}

impl Fixture {
    fn new(ring_max_frames: usize) -> Result<Self, TestError> {
        Self::with_gop_frames(ring_max_frames, 4)
    }

    fn with_gop_frames(ring_max_frames: usize, gop_frames: usize) -> Result<Self, TestError> {
        Self::with_gop_frames_and_ipc(ring_max_frames, gop_frames, false)
    }

    fn with_gop_frames_and_ipc(
        ring_max_frames: usize,
        gop_frames: usize,
        enable_ipc: bool,
    ) -> Result<Self, TestError> {
        Self::open_at(
            TempDir::new()?,
            START_NS,
            ring_max_frames,
            gop_frames,
            enable_ipc,
        )
    }

    fn open_at(
        dir: TempDir,
        start_ns: i128,
        ring_max_frames: usize,
        gop_frames: usize,
        enable_ipc: bool,
    ) -> Result<Self, TestError> {
        let root = dir.0.to_string_lossy();
        let manifest = SiteManifest::parse_json(&format!(
            r#"{{
  "schema": "fss.site_manifest.v1",
  "site_id": "site-readiness",
  "deployment_root": "{root}",
  "ring_cap_bytes": 67108864,
  "pack_target_bytes": 65536,
  "scrub_budget_bytes_per_tick": 1048576,
  "cameras": [{{
    "sensor_id": "sensor:readiness",
    "adapter": "synthetic",
    "endpoint": "synthetic://readiness",
    "zone_id": "yard",
    "dimensions": [32, 32],
    "failure_domains": ["power:readiness"],
    "reconnect_min_ms": 200,
    "reconnect_max_ms": 2000,
    "stall_timeout_ms": 5000,
    "ring_max_frames": {ring_max_frames},
    "ring_max_bytes": 32768,
    "gop_frames": {gop_frames}
  }}]
}}"#
        ))?;
        let entry = manifest.cameras.first().ok_or("missing camera")?;
        let sensor_id = entry.sensor_id.clone();
        let control = SyntheticCameraControl::new(sensor_id.clone());
        let inputs: InputQueue = Arc::new(Mutex::new(VecDeque::new()));
        let driver: Box<dyn SensorDriver> = Box::new(ReadinessDriver {
            inner: SyntheticCameraDriver::new(entry, Arc::clone(&control)),
            control: Arc::clone(&control),
            inputs: Arc::clone(&inputs),
        });
        let mut config = DaemonStartConfig::new(manifest);
        config.custom_drivers = BTreeMap::from([(sensor_id.clone(), driver)]);
        config.started_at_ns = start_ns;
        config.enable_ipc = enable_ipc;
        Ok(Self {
            supervisor: DaemonSupervisor::start(config)?,
            control,
            inputs,
            sensor_id,
            _dir: dir,
        })
    }

    fn queue(&self, inputs: impl IntoIterator<Item = Input>) -> TestResult {
        self.inputs
            .lock()
            .map_err(|_| "input queue poisoned")?
            .extend(inputs);
        Ok(())
    }

    fn view(&self) -> Result<CameraRuntimeView, TestError> {
        self.supervisor
            .camera_views()
            .remove(&self.sensor_id)
            .ok_or_else(|| "camera view missing".into())
    }

    fn coverage(&self) -> Result<ProjectedCoverageState, TestError> {
        let snapshot = self.supervisor.storage().projection().snapshot_latest();
        self.supervisor
            .storage()
            .projection()
            .query_coverage(&snapshot, Some(&self.sensor_id), Some("yard"))
            .into_iter()
            .next()
            .ok_or_else(|| "coverage witness missing".into())
    }

    fn finish(self) -> TestResult {
        let report = self.supervisor.shutdown_graceful()?;
        assert_eq!(report.active_tasks, 0);
        assert_eq!(report.leaked_obligations, 0);
        Ok(())
    }

    fn coverage_history(
        &self,
        after: u64,
        through: u64,
    ) -> Result<Vec<ProjectedCoverageState>, TestError> {
        let projection = self.supervisor.storage().projection();
        let mut history = Vec::new();
        for sequence in after + 1..=through {
            let snapshot = projection.snapshot_at(sequence)?;
            if let Some(coverage) = snapshot.get_coverage(&self.sensor_id, "yard")
                && coverage.committed_sequence == sequence
            {
                let live = snapshot
                    .get_sensor_liveness(&self.sensor_id)
                    .ok_or("missing paired liveness")?;
                assert_eq!(live.committed_sequence, sequence);
                history.push(coverage.clone());
            }
        }
        Ok(history)
    }
}

#[test]
fn restart_without_a_gop_reserves_a_fresh_stream_before_accepting_frames() -> TestResult {
    let mut first = Fixture::new(64)?;
    let stale = first.view()?.stream_generation;
    first.queue([Input::Disconnect])?;
    first.supervisor.step_tick(START_NS + 100_000_000)?;
    first.supervisor.step_tick(START_NS + 1_000_000_000)?;
    let previous = first.view()?.stream_generation;
    assert!(previous > stale);
    // Lose the in-memory ring and region state before a single GOP is published.
    let Fixture {
        supervisor, _dir, ..
    } = first;
    drop(supervisor);
    let mut next = Fixture::open_at(_dir, START_NS + 2_000_000_000, 64, 4, false)?;
    let new_generation = next.view()?.stream_generation;
    assert!(new_generation > previous);
    let opening = next.coverage()?;
    assert_eq!(opening.status, CoverageStatus::NotObservable);
    assert_eq!(
        opening.window,
        CaptureInterval::point(TimestampNs(START_NS + 2_000_000_000))
    );
    next.queue([Input::frame()])?;
    next.supervisor.step_tick(START_NS + 2_100_000_000)?;
    next.queue([Input::frame()])?;
    next.supervisor.step_tick(START_NS + 2_200_000_000)?;
    assert_eq!(next.coverage()?.status, CoverageStatus::Covered);
    // Same sensor/stream/sequence space, but the old lifetime is never admitted.
    next.queue([Input::Frame(FrameMutation::Generation(previous))])?;
    next.supervisor.step_tick(START_NS + 2_300_000_000)?;
    assert_eq!(next.coverage()?.status, CoverageStatus::NotObservable);
    assert_eq!(next.view()?.state, SensorState::GapBackoff);
    next.finish()
}

#[test]
fn one_tick_run_closes_coverage_and_restart_witnesses_only_the_offline_interval() -> TestResult {
    let first = Fixture::new(64)?;
    first.queue([Input::frame(), Input::frame()])?;
    let projection = Arc::clone(first.supervisor.storage().projection());
    let shutdown = first
        .supervisor
        .run_until_stopped(Some(1), Duration::ZERO)?;
    assert_eq!(shutdown.ticks_executed, 1);
    assert_eq!(shutdown.coverage_gaps, 1);
    let snapshot = projection.snapshot_latest();
    let offline = snapshot
        .get_sensor_liveness(&first.sensor_id)
        .ok_or("missing offline boundary")?;
    let loss = snapshot
        .get_coverage(&first.sensor_id, "yard")
        .ok_or("missing coverage boundary")?;
    assert_eq!(offline.state, SensorLivenessStatus::Offline);
    assert_eq!(loss.status, CoverageStatus::NotObservable);
    assert_eq!(loss.active_gaps, 1);
    assert_eq!(loss.committed_sequence, offline.committed_sequence);
    assert_eq!(loss.committed_sequence, shutdown.head_commit_sequence);
    let stopped_at = offline.observed_at_ns;
    let frame_at = offline.last_seen_ns;
    assert!(frame_at > TimestampNs(START_NS) && frame_at < stopped_at);
    assert_eq!(loss.window, CaptureInterval::point(stopped_at));
    drop(snapshot);
    drop(projection);

    let restarted_at = TimestampNs(stopped_at.0 + 3_600_000_000_000);
    let mut restarted = Fixture::open_at(first._dir, restarted_at.0, 64, 4, false)?;
    let awaiting = restarted.coverage()?;
    assert_eq!(awaiting.status, CoverageStatus::NotObservable);
    assert_eq!(
        awaiting.window,
        CaptureInterval::new(stopped_at, restarted_at)?
    );
    let snapshot = restarted
        .supervisor
        .storage()
        .projection()
        .snapshot_latest();
    let pending = snapshot
        .get_sensor_liveness(&restarted.sensor_id)
        .ok_or("missing opening boundary")?;
    assert_eq!(pending.state, SensorLivenessStatus::Unknown);
    assert_eq!(pending.last_seen_ns, frame_at);
    assert_eq!(pending.observed_at_ns, restarted_at);
    assert_eq!(pending.committed_sequence, awaiting.committed_sequence);
    assert_eq!(restarted.view()?.ring.current_frames, 0);
    restarted.queue([Input::frame()])?;
    restarted
        .supervisor
        .step_tick(restarted_at.0 + 10_000_000)?;
    assert_eq!(restarted.coverage()?.status, CoverageStatus::NotObservable);
    restarted.queue([Input::frame()])?;
    restarted
        .supervisor
        .step_tick(restarted_at.0 + 20_000_000)?;
    assert_eq!(restarted.coverage()?.status, CoverageStatus::Covered);
    restarted.finish()
}

#[test]
fn an_idle_restarted_session_and_its_retry_never_advance_last_seen() -> TestResult {
    let mut first = Fixture::new(64)?;
    let frame_at = TimestampNs(START_NS + 100_000_000);
    first.queue([Input::frame(), Input::frame()])?;
    first.supervisor.step_tick(frame_at.0)?;
    first.supervisor.shutdown_graceful()?;

    let opened_at = TimestampNs(START_NS + 60_000_000_000);
    let mut fixture = Fixture::open_at(first._dir, opened_at.0, 64, 4, false)?;
    let liveness = |fixture: &Fixture| {
        fixture
            .supervisor
            .storage()
            .projection()
            .snapshot_latest()
            .get_sensor_liveness(&fixture.sensor_id)
            .cloned()
            .ok_or("missing sensor liveness")
    };
    let timeout = TimestampNs(opened_at.0 + 5_000_000_001);
    let lost = fixture.supervisor.step_tick(timeout.0)?;
    assert_eq!(lost.frames_received, 0);
    assert_eq!(fixture.view()?.state, SensorState::GapBackoff);
    assert_eq!(liveness(&fixture)?.state, SensorLivenessStatus::Offline);
    assert_eq!(liveness(&fixture)?.last_seen_ns, frame_at);
    assert_eq!(
        fixture.coverage()?.window,
        CaptureInterval::new(opened_at, timeout)?
    );

    let retry_at = TimestampNs(timeout.0 + 1_000_000_000);
    let retry = fixture.supervisor.step_tick(retry_at.0)?;
    assert_eq!(retry.reconnects_completed, 1);
    assert_eq!(retry.frames_received, 0);
    assert_eq!(liveness(&fixture)?.state, SensorLivenessStatus::Unknown);
    assert_eq!(liveness(&fixture)?.last_seen_ns, frame_at);
    assert_eq!(
        fixture.coverage()?.window,
        CaptureInterval::new(timeout, retry_at)?
    );

    // A fresh observation may advance last-seen even when the same poll ends in a drop.
    let observed = TimestampNs(retry_at.0 + 100_000_000);
    fixture.queue([Input::frame(), Input::Disconnect])?;
    let tick = fixture.supervisor.step_tick(observed.0)?;
    assert_eq!(tick.frames_received, 1);
    assert_eq!(liveness(&fixture)?.state, SensorLivenessStatus::Offline);
    assert_eq!(liveness(&fixture)?.last_seen_ns, observed);
    fixture.finish()
}

#[test]
fn accepted_idle_session_is_not_covered_and_first_frame_watchdog_still_runs() -> TestResult {
    let mut fixture = Fixture::new(64)?;
    assert_eq!(fixture.view()?.state, SensorState::Connecting);
    assert_eq!(fixture.view()?.active_sessions, 1);
    assert_eq!(fixture.coverage()?.status, CoverageStatus::NotObservable);
    assert!(fixture.coverage()?.active_gaps > 0);

    let idle = fixture.supervisor.step_tick(START_NS + 100_000_000)?;
    assert_eq!(idle.frames_received, 0);
    assert_eq!(fixture.view()?.state, SensorState::Connecting);
    assert_eq!(fixture.coverage()?.status, CoverageStatus::NotObservable);

    let timeout = fixture.supervisor.step_tick(START_NS + 5_000_000_001)?;
    assert_eq!(timeout.coverage_gaps_emitted, 1);
    assert_eq!(fixture.view()?.state, SensorState::GapBackoff);
    assert_eq!(fixture.view()?.active_sessions, 0);
    assert_eq!(fixture.coverage()?.status, CoverageStatus::NotObservable);
    fixture.finish()
}

#[test]
fn readiness_requires_two_retained_samples_and_reconnect_proves_it_again() -> TestResult {
    assert_reconnect_readiness(Input::Disconnect)
}

#[test]
fn source_end_reconnect_requires_two_fresh_frames_and_preserves_the_coverage_gap() -> TestResult {
    assert_reconnect_readiness(Input::SourceEnded)
}

fn assert_reconnect_readiness(disconnect: Input) -> TestResult {
    let mut fixture = Fixture::new(64)?;
    fixture.queue([Input::frame()])?;
    let first = fixture.supervisor.step_tick(START_NS + 100_000_000)?;
    assert_eq!(first.frames_received, 1);
    assert_eq!(fixture.view()?.state, SensorState::Connecting);
    assert_eq!(fixture.coverage()?.status, CoverageStatus::NotObservable);

    fixture.queue([Input::frame()])?;
    let second_at = START_NS + 200_000_000;
    fixture.supervisor.step_tick(second_at)?;
    assert_eq!(fixture.view()?.state, SensorState::Streaming);
    let covered = fixture.coverage()?;
    assert_eq!(covered.status, CoverageStatus::Covered);
    assert_eq!(covered.active_gaps, 0);
    assert_eq!(
        covered.window,
        CaptureInterval::point(TimestampNs(second_at))
    );

    fixture.queue([disconnect])?;
    let ended = fixture.supervisor.step_tick(START_NS + 300_000_000)?;
    assert_eq!(ended.coverage_gaps_emitted, 1);
    assert_eq!(fixture.view()?.state, SensorState::GapBackoff);
    assert_eq!(fixture.view()?.active_sessions, 0);
    assert_eq!(fixture.coverage()?.status, CoverageStatus::NotObservable);

    let reconnect = fixture.supervisor.step_tick(START_NS + 1_000_000_000)?;
    assert_eq!(reconnect.reconnects_completed, 1);
    assert_eq!(reconnect.frames_received, 0);
    assert_eq!(fixture.view()?.stream_generation, 2);
    assert_eq!(fixture.view()?.state, SensorState::Connecting);
    assert_eq!(fixture.coverage()?.status, CoverageStatus::NotObservable);

    fixture.queue([Input::frame()])?;
    fixture.supervisor.step_tick(START_NS + 1_100_000_000)?;
    assert_eq!(fixture.view()?.state, SensorState::Connecting);
    assert_eq!(fixture.coverage()?.status, CoverageStatus::NotObservable);

    fixture.queue([Input::frame()])?;
    let recovered_at = START_NS + 1_200_000_000;
    fixture.supervisor.step_tick(recovered_at)?;
    let recovered = fixture.coverage()?;
    assert_eq!(fixture.view()?.state, SensorState::Streaming);
    assert_eq!(fixture.view()?.peak_concurrent_sessions, 1);
    assert_eq!(fixture.view()?.total_connections, 2);
    assert_eq!(recovered.status, CoverageStatus::Covered);
    assert_eq!(recovered.active_gaps, 0);
    // The new witness cannot retroactively describe the blind reconnect interval.
    assert_eq!(
        recovered.window,
        CaptureInterval::point(TimestampNs(recovered_at))
    );
    fixture.finish()
}

#[test]
fn live_rate_counts_recent_admissions_and_resets_across_gaps() -> TestResult {
    let mut fixture = Fixture::with_gop_frames_and_ipc(64, 4, true)?;
    let principal = fss_core::PrincipalId::parse("principal:local-operator")?;
    let check = |fixture: &mut Fixture, elapsed_ms: i128, expected_milli: u32| -> TestResult {
        let tick = fixture
            .supervisor
            .step_tick(START_NS + elapsed_ms * 1_000_000)?;
        let (desc, live) =
            fss_daemon::query_live_daemon_status(&fixture._dir.0, None, principal.clone())?;
        assert_eq!(live.cameras[0].fps_milli, expected_milli);
        let text = fss_daemon::render_live_status_text(&desc, &live);
        assert!(text.contains("\n  camera=sensor:readiness streaming="));
        assert!(text.contains(&format!(" fps={}.000 ", expected_milli / 1_000)));
        assert_eq!(
            tick.telemetry.sensors[0].fps_in,
            f64::from(expected_milli) / 1_000.0
        );
        Ok(())
    };

    fixture.queue([Input::frame(), Input::frame()])?;
    check(&mut fixture, 100, 0)?; // current 100 ms bucket is incomplete
    check(&mut fixture, 200, 2_000)?;
    fixture.queue([Input::Frame(FrameMutation::Discontinuity)])?;
    check(&mut fixture, 300, 0)?;
    check(&mut fixture, 400, 1_000)?;
    fixture.queue([Input::Disconnect])?;
    check(&mut fixture, 450, 0)?;
    check(&mut fixture, 800, 0)?; // prior generation still inside the time window
    fixture.queue([Input::frame(), Input::frame(), Input::frame()])?;
    check(&mut fixture, 900, 0)?;
    check(&mut fixture, 1_000, 3_000)?;
    check(&mut fixture, 2_000, 0)?; // idle, before the five-second stall timeout
    fixture.finish()
}

#[test]
fn frame_received_before_session_acceptance_is_rejected() -> TestResult {
    let mut fixture = Fixture::new(64)?;
    fixture.queue([Input::Frame(FrameMutation::ReceiveTime(START_NS - 1))])?;
    let tick = fixture.supervisor.step_tick(START_NS + 100_000_000)?;
    assert_eq!(tick.frames_received, 0);
    assert_eq!(fixture.view()?.ring.total_enqueued, 0);
    assert_eq!(fixture.view()?.state, SensorState::GapBackoff);
    assert_eq!(fixture.coverage()?.status, CoverageStatus::NotObservable);
    fixture.finish()
}

#[test]
fn invalid_source_identity_order_or_time_cannot_enter_the_ring() -> TestResult {
    let poll_ns = START_NS + 200_000_000;
    let invalid = [
        (FrameMutation::Generation(99), poll_ns),
        (
            FrameMutation::Sensor(SensorId::parse("sensor:wrong")?),
            poll_ns,
        ),
        (
            FrameMutation::Stream(StreamId::parse("stream:wrong")?),
            poll_ns,
        ),
        (FrameMutation::Sequence(0), poll_ns),
        (FrameMutation::Sequence(1), poll_ns),
        (FrameMutation::ReceiveTime(START_NS), poll_ns),
        (
            FrameMutation::ReceiveTime(START_NS + 150_000_000),
            START_NS + 6_000_000_000,
        ),
        (
            FrameMutation::ReceiveTime(START_NS + 2_000_000_000),
            poll_ns,
        ),
    ];
    for (mutation, now_ns) in invalid {
        let mut fixture = Fixture::new(64)?;
        fixture.queue([Input::frame()])?;
        fixture.supervisor.step_tick(START_NS + 100_000_000)?;
        fixture.queue([Input::Frame(mutation.clone())])?;
        let tick = fixture.supervisor.step_tick(now_ns)?;
        assert_eq!(tick.frames_received, 0, "{mutation:?}");
        assert_eq!(fixture.view()?.ring.total_enqueued, 1, "{mutation:?}");
        assert_eq!(
            fixture.view()?.state,
            SensorState::GapBackoff,
            "{mutation:?}"
        );
        assert_eq!(
            fixture.coverage()?.status,
            CoverageStatus::NotObservable,
            "{mutation:?}"
        );
        fixture.finish()?;
    }
    Ok(())
}

#[test]
fn source_discontinuity_and_sequence_gaps_require_new_continuity() -> TestResult {
    let mut fixture = Fixture::new(64)?;
    fixture.queue([Input::frame(), Input::frame()])?;
    fixture.supervisor.step_tick(START_NS + 100_000_000)?;
    assert_eq!(fixture.coverage()?.status, CoverageStatus::Covered);

    fixture.queue([Input::Frame(FrameMutation::Discontinuity)])?;
    let gap = fixture.supervisor.step_tick(START_NS + 200_000_000)?;
    assert_eq!(gap.coverage_gaps_emitted, 1);
    assert_eq!(fixture.view()?.state, SensorState::Connecting);
    assert_eq!(fixture.coverage()?.status, CoverageStatus::NotObservable);
    assert_eq!(
        fixture.coverage()?.window,
        CaptureInterval::new(
            TimestampNs(START_NS + 95_000_000),
            TimestampNs(START_NS + 201_000_000),
        )?
    );

    fixture.queue([Input::frame()])?;
    fixture.supervisor.step_tick(START_NS + 300_000_000)?;
    assert_eq!(fixture.coverage()?.status, CoverageStatus::Covered);

    fixture.queue([Input::Frame(FrameMutation::Sequence(6))])?;
    let skipped = fixture.supervisor.step_tick(START_NS + 400_000_000)?;
    assert_eq!(skipped.coverage_gaps_emitted, 1);
    assert_eq!(fixture.coverage()?.status, CoverageStatus::NotObservable);

    fixture.queue([Input::Frame(FrameMutation::Sequence(7))])?;
    fixture.supervisor.step_tick(START_NS + 500_000_000)?;
    assert_eq!(fixture.view()?.state, SensorState::Streaming);
    assert_eq!(fixture.coverage()?.status, CoverageStatus::Covered);
    fixture.finish()
}

#[test]
fn every_source_gap_in_a_burst_survives_recovery_and_canonical_rebuild() -> TestResult {
    let mut fixture = Fixture::new(64)?;
    fixture.queue([Input::frame(), Input::frame()])?;
    fixture.supervisor.step_tick(START_NS + 100_000_000)?;
    let before = fixture.coverage()?.committed_sequence;
    fixture.queue([
        Input::at(START_NS + 200_000_000, false),
        Input::at(START_NS + 300_000_000, true),
        Input::at(START_NS + 400_000_000, false),
        Input::at(START_NS + 500_000_000, true),
        Input::at(START_NS + 600_000_000, false),
    ])?;
    let tick = fixture.supervisor.step_tick(START_NS + 1_000_000_000)?;
    assert_eq!(tick.frames_received, 5);
    assert_eq!(tick.coverage_gaps_emitted, 2);
    let recovered = fixture.coverage()?;
    assert_eq!(recovered.status, CoverageStatus::Covered);
    assert_eq!(
        recovered.window,
        CaptureInterval::point(TimestampNs(START_NS + 600_000_000))
    );
    let history = fixture.coverage_history(before, recovered.committed_sequence)?;
    assert_eq!(history.len(), 3);
    for (index, (previous_ms, current_ms)) in [(200, 300), (400, 500)].into_iter().enumerate() {
        let gap = &history[index];
        assert_eq!(gap.status, CoverageStatus::NotObservable);
        assert!(gap.active_gaps > 0);
        assert_eq!(
            gap.window,
            CaptureInterval::new(
                TimestampNs(START_NS + previous_ms * 1_000_000 - 5_000_000),
                TimestampNs(START_NS + current_ms * 1_000_000 + 1_000_000),
            )?
        );
        let snapshot = fixture
            .supervisor
            .storage()
            .projection()
            .snapshot_at(gap.committed_sequence)?;
        let live = snapshot
            .get_sensor_liveness(&fixture.sensor_id)
            .ok_or("missing gap liveness")?;
        assert_eq!(
            live.last_seen_ns,
            TimestampNs(START_NS + current_ms * 1_000_000)
        );
        assert_eq!(live.observed_at_ns, live.last_seen_ns);
    }
    assert_eq!(history[2], recovered);
    fixture.supervisor.shutdown_graceful()?;
    // Destroy only this test's derived snapshot: the canonical batches and custody
    // objects must reconstruct both losses after their final Covered replacement.
    fs::write(
        fixture
            ._dir
            .0
            .join(fss_reference::agent_orient::projection_bridge::PROJECTION_SUBDIR)
            .join("mvcc.snap"),
        b"damaged derived cache",
    )?;
    let reopened = Fixture::open_at(fixture._dir, START_NS + 2_000_000_000, 64, 4, false)?;
    assert_eq!(
        reopened.coverage_history(before, recovered.committed_sequence)?,
        history
    );
    reopened.finish()
}

#[test]
fn source_gap_includes_both_clock_envelopes_without_fabricating_arrival_time() -> TestResult {
    let mut fixture = Fixture::new(64)?;
    fixture.queue([
        Input::at(START_NS + 100_000_000, false),
        Input::Frame(FrameMutation::Timing {
            received_ns: START_NS + 200_000_000,
            media_pts_ns: 900_000_000_000,
            rtt_jitter_ns: 50_000_000,
            node_clock_uncertainty_ns: 100_000_000,
            discontinuity: false,
        }),
    ])?;
    fixture.supervisor.step_tick(START_NS + 200_000_000)?;
    assert_eq!(fixture.coverage()?.status, CoverageStatus::Covered);
    fixture.queue([Input::Frame(FrameMutation::Timing {
        received_ns: START_NS + 250_000_000,
        media_pts_ns: -900_000_000_000,
        rtt_jitter_ns: 400_000_000,
        node_clock_uncertainty_ns: 20_000_000,
        discontinuity: true,
    })])?;
    let tick = fixture.supervisor.step_tick(START_NS + 1_000_000_000)?;
    assert_eq!(tick.coverage_gaps_emitted, 1);
    let gap = fixture.coverage()?;
    assert_eq!(gap.status, CoverageStatus::NotObservable);
    assert_eq!(
        gap.window,
        CaptureInterval::new(
            TimestampNs(START_NS - 170_000_000),
            TimestampNs(START_NS + 300_000_000),
        )?
    );
    let snapshot = fixture.supervisor.storage().projection().snapshot_latest();
    let live = snapshot
        .get_sensor_liveness(&fixture.sensor_id)
        .ok_or("missing liveness")?;
    assert_eq!(live.last_seen_ns, TimestampNs(START_NS + 250_000_000));
    assert_eq!(live.observed_at_ns, live.last_seen_ns);
    fixture.finish()
}

#[test]
fn interleaved_retention_and_source_losses_preserve_order_and_latest_arrival() -> TestResult {
    let mut fixture = Fixture::new(64)?;
    fixture.queue([Input::frame(), Input::frame()])?;
    fixture.supervisor.step_tick(START_NS + 100_000_000)?;
    let before = fixture.coverage()?.committed_sequence;
    fixture.queue([
        Input::Frame(FrameMutation::OversizedAt(START_NS + 200_000_000)),
        Input::at(START_NS + 300_000_000, true),
        Input::Frame(FrameMutation::OversizedAt(START_NS + 400_000_000)),
        Input::at(START_NS + 500_000_000, true),
    ])?;
    let tick = fixture.supervisor.step_tick(START_NS + 1_000_000_000)?;
    assert_eq!(tick.frames_received, 4);
    assert_eq!(tick.frames_shed, 2);
    assert_eq!(tick.coverage_gaps_emitted, 4);
    assert_eq!(fixture.view()?.state, SensorState::Connecting);
    let final_gap = fixture.coverage()?;
    let history = fixture.coverage_history(before, final_gap.committed_sequence)?;
    assert_eq!(
        history.iter().map(|gap| gap.status).collect::<Vec<_>>(),
        vec![
            CoverageStatus::Stale,
            CoverageStatus::NotObservable,
            CoverageStatus::Stale,
            CoverageStatus::NotObservable,
        ]
    );
    for (index, gap) in history.iter().enumerate() {
        let received_at = TimestampNs(START_NS + (index as i128 + 2) * 100_000_000);
        let snapshot = fixture
            .supervisor
            .storage()
            .projection()
            .snapshot_at(gap.committed_sequence)?;
        let live = snapshot
            .get_sensor_liveness(&fixture.sensor_id)
            .ok_or("missing loss liveness")?;
        assert_eq!(live.last_seen_ns, received_at);
        assert_eq!(live.observed_at_ns, received_at);
    }
    fixture.finish()
}

#[test]
fn continuity_only_final_segment_reaches_perception_after_two_losses() -> TestResult {
    let mut fixture = Fixture::new(64)?;
    fixture.queue([
        Input::frame(),
        Input::frame(),
        Input::Frame(FrameMutation::Discontinuity),
        Input::frame(),
        Input::Frame(FrameMutation::Discontinuity),
        Input::frame(),
    ])?;
    let tick = fixture.supervisor.step_tick(START_NS + 100_000_000)?;
    assert_eq!(tick.coverage_gaps_emitted, 2);
    assert_eq!(fixture.coverage()?.status, CoverageStatus::Covered);
    assert_eq!(fixture.view()?.frames_ingested, 6);
    assert_eq!(fixture.view()?.frames_decoded, 2);
    fixture.finish()
}

#[test]
fn continuity_eviction_keeps_retained_samples_out_of_new_perception_memory() -> TestResult {
    let mut fixture = Fixture::new(3)?;
    fixture.queue([
        Input::frame(),
        Input::frame(),
        Input::frame(),
        Input::frame(),
    ])?;
    let tick = fixture.supervisor.step_tick(START_NS + 100_000_000)?;
    assert_eq!(tick.frames_shed, 1);
    assert_eq!(fixture.view()?.frames_ingested, 3);
    assert_eq!(fixture.view()?.frames_decoded, 1);
    assert_ne!(fixture.coverage()?.status, CoverageStatus::Covered);
    fixture.queue([Input::frame(), Input::frame()])?;
    fixture.supervisor.step_tick(START_NS + 200_000_000)?;
    assert_eq!(fixture.view()?.frames_decoded, 3);
    assert_eq!(fixture.coverage()?.status, CoverageStatus::Covered);
    fixture.finish()
}

#[test]
fn same_poll_disconnect_cannot_publish_a_transient_recovery() -> TestResult {
    let mut fixture = Fixture::new(64)?;
    fixture.queue([Input::frame(), Input::frame()])?;
    fixture.supervisor.step_tick(START_NS + 100_000_000)?;
    fixture.queue([Input::Disconnect])?;
    fixture.supervisor.step_tick(START_NS + 200_000_000)?;
    let lost = fixture.coverage()?;

    fixture.queue([Input::frame(), Input::frame(), Input::Disconnect])?;
    let tick = fixture.supervisor.step_tick(START_NS + 1_000_000_000)?;
    assert_eq!(tick.reconnects_completed, 1);
    assert_eq!(tick.frames_received, 2);
    assert_eq!(fixture.view()?.state, SensorState::GapBackoff);
    let still_lost = fixture.coverage()?;
    assert_eq!(still_lost.status, CoverageStatus::NotObservable);
    // Only connection acceptance and the final loss may commit coverage witnesses.
    // A fleeting Covered witness would be an observable false recovery in ledger history.
    assert_eq!(still_lost.generation, lost.generation + 2);
    fixture.finish()
}

#[test]
fn ring_shedding_resets_readiness_until_two_later_samples_are_retained() -> TestResult {
    let mut fixture = Fixture::new(1)?;
    fixture.queue([Input::frame(), Input::frame()])?;
    let shed = fixture.supervisor.step_tick(START_NS + 100_000_000)?;
    assert_eq!(shed.frames_shed, 1);
    assert_eq!(fixture.view()?.state, SensorState::Connecting);
    assert_eq!(fixture.coverage()?.status, CoverageStatus::Stale);

    fixture.queue([Input::frame()])?;
    fixture.supervisor.step_tick(START_NS + 200_000_000)?;
    assert_eq!(fixture.view()?.state, SensorState::Connecting);
    assert_ne!(fixture.coverage()?.status, CoverageStatus::Covered);

    fixture.queue([Input::frame()])?;
    fixture.supervisor.step_tick(START_NS + 300_000_000)?;
    assert_eq!(fixture.view()?.state, SensorState::Streaming);
    assert_eq!(fixture.coverage()?.status, CoverageStatus::Covered);
    fixture.finish()
}

#[test]
fn ring_shedding_does_not_erase_source_sequence_or_identity_high_water() -> TestResult {
    let replays = [
        FrameMutation::Sequence(1),
        FrameMutation::Sequence(2),
        FrameMutation::Stream(StreamId::parse("stream:after-shed")?),
    ];
    for replay in replays {
        let mut fixture = Fixture::new(1)?;
        fixture.queue([Input::frame(), Input::frame()])?;
        let shed = fixture.supervisor.step_tick(START_NS + 100_000_000)?;
        assert_eq!(shed.frames_shed, 1);
        assert_eq!(fixture.view()?.ring.total_enqueued, 2);

        fixture.queue([Input::Frame(replay.clone())])?;
        let tick = fixture.supervisor.step_tick(START_NS + 200_000_000)?;
        assert_eq!(tick.frames_received, 0, "{replay:?}");
        assert_eq!(fixture.view()?.ring.total_enqueued, 2, "{replay:?}");
        assert_eq!(fixture.view()?.state, SensorState::GapBackoff, "{replay:?}");
        assert_eq!(
            fixture.coverage()?.status,
            CoverageStatus::NotObservable,
            "{replay:?}"
        );
        fixture.finish()?;
    }
    Ok(())
}

#[test]
fn accepted_sessions_without_frames_keep_backoff_until_continuity_recovers() -> TestResult {
    let mut fixture = Fixture::new(64)?;
    let mut expected = BackoffSchedule::new(fixture.sensor_id.as_str(), 200, 2000);
    let first_delay_ns = i128::from(expected.next_delay_ms()) * 1_000_000;
    let second_delay_ns = i128::from(expected.next_delay_ms()) * 1_000_000;
    assert!(second_delay_ns > first_delay_ns);

    let first_timeout = START_NS + 5_000_000_001;
    fixture.supervisor.step_tick(first_timeout)?;
    assert_eq!(fixture.view()?.state, SensorState::GapBackoff);
    let first_reconnect = first_timeout + first_delay_ns;
    let early = fixture.supervisor.step_tick(first_reconnect - 1)?;
    assert_eq!(early.reconnects_completed, 0);
    let connected = fixture.supervisor.step_tick(first_reconnect)?;
    assert_eq!(connected.reconnects_completed, 1);
    assert_eq!(fixture.view()?.state, SensorState::Connecting);
    assert_eq!(fixture.view()?.total_connections, 2);
    assert_eq!(fixture.coverage()?.status, CoverageStatus::NotObservable);

    let second_timeout = first_reconnect + 5_000_000_001;
    fixture.supervisor.step_tick(second_timeout)?;
    assert_eq!(fixture.view()?.state, SensorState::GapBackoff);
    let second_reconnect = second_timeout + second_delay_ns;
    let still_waiting = fixture.supervisor.step_tick(second_reconnect - 1)?;
    assert_eq!(
        still_waiting.reconnects_completed, 0,
        "an accepted session without frames must preserve the growing backoff"
    );
    assert_eq!(fixture.view()?.total_connections, 2);
    let connected = fixture.supervisor.step_tick(second_reconnect)?;
    assert_eq!(connected.reconnects_completed, 1);
    assert_eq!(fixture.view()?.state, SensorState::Connecting);
    assert_eq!(fixture.view()?.total_connections, 3);

    // Only surviving two-frame continuity resets the retry exponent.
    fixture.queue([Input::frame(), Input::frame()])?;
    let healthy_at = second_reconnect + 100_000_000;
    fixture.supervisor.step_tick(healthy_at)?;
    assert_eq!(fixture.view()?.state, SensorState::Streaming);
    assert_eq!(fixture.coverage()?.status, CoverageStatus::Covered);
    fixture.queue([Input::Disconnect])?;
    let disconnected_at = healthy_at + 100_000_000;
    fixture.supervisor.step_tick(disconnected_at)?;
    assert_eq!(fixture.view()?.state, SensorState::GapBackoff);
    let early = fixture
        .supervisor
        .step_tick(disconnected_at + first_delay_ns - 1)?;
    assert_eq!(early.reconnects_completed, 0);
    let reset_retry = fixture
        .supervisor
        .step_tick(disconnected_at + first_delay_ns)?;
    assert_eq!(reset_retry.reconnects_completed, 1);
    assert_eq!(fixture.view()?.total_connections, 4);
    assert_eq!(fixture.view()?.state, SensorState::Connecting);
    fixture.finish()
}

#[test]
fn failed_storage_handoff_keeps_unaccepted_ring_frames_without_duplicate_imports() -> TestResult {
    let mut fixture = Fixture::with_gop_frames(64, 1)?;
    let foreign_bytes = b"independent catalog publication";
    let foreign_digest = fss_core::ContentDigest::sha256(foreign_bytes);
    let packs = Arc::clone(fixture.supervisor.storage().pack_store());
    packs.append_batch(&[fss_pack::PackObjectInput::new(
        fss_pack::PACK_KIND_METADATA,
        0,
        foreign_bytes,
    )])?;
    packs.publish_root(fss_pack::VirtualRootRecord::new(
        "gop:sensor_readiness:1:1",
        foreign_digest,
        "independent-publication",
        1,
        foreign_bytes.len() as u64,
        1,
        TimestampNs(START_NS),
        None,
    )?)?;

    fixture.queue([Input::frame(), Input::frame(), Input::frame()])?;
    assert!(
        fixture
            .supervisor
            .step_tick(START_NS + 100_000_000)
            .is_err()
    );
    let after_failure = fixture.view()?;
    assert_eq!(after_failure.ring.total_enqueued, 3);
    assert_eq!(after_failure.frames_ingested, 1);
    assert_eq!(
        after_failure.ring.current_frames, 2,
        "only the frame accepted into canonical custody may leave the ingest ring"
    );
    let committed = fixture.supervisor.storage().head_snapshot()?;

    // The pending first publication fails before storage accepts the next ring frame.
    assert!(
        fixture
            .supervisor
            .step_tick(START_NS + 200_000_000)
            .is_err()
    );
    assert_eq!(fixture.view()?.frames_ingested, 1);
    assert_eq!(fixture.view()?.ring.current_frames, 2);
    let retried = fixture.supervisor.storage().head_snapshot()?;
    assert_eq!(retried.commit_sequence, committed.commit_sequence);
    assert_eq!(retried.history_root, committed.history_root);
    assert!(fixture.supervisor.shutdown_graceful().is_err());
    Ok(())
}

#[test]
fn graceful_shutdown_drains_retained_frames_beyond_the_tick_ingest_budget() -> TestResult {
    let mut fixture = Fixture::with_gop_frames(64, 4)?;
    fixture.queue((0..12).map(|_| Input::frame()))?;
    let tick = fixture.supervisor.step_tick(START_NS + 100_000_000)?;
    assert_eq!(tick.frames_received, 12);
    assert_eq!(fixture.view()?.frames_ingested, 8);
    assert_eq!(fixture.view()?.ring.current_frames, 4);
    let packs = Arc::clone(fixture.supervisor.storage().pack_store());

    let shutdown = fixture.supervisor.shutdown_graceful()?;
    assert_eq!(shutdown.active_tasks, 0);
    assert_eq!(shutdown.leaked_obligations, 0);
    let roots = packs.list_roots(None, 32)?;
    assert!(!roots.has_more);
    let mut retained_frames = 0_u64;
    for entry in roots.entries {
        if entry.record.kind == "media-gop-v2" {
            let bytes = packs.read_verified(&entry.record.root_digest)?;
            let chunk = fss_pack::MediaChunkView::parse(&bytes)?;
            chunk.verify_all_frames()?;
            retained_frames += chunk.frame_count() as u64;
        }
    }
    assert_eq!(
        retained_frames, 12,
        "shutdown must commit the ring remainder before cancelling storage authority"
    );
    Ok(())
}

#[test]
fn failed_supervision_drains_source_frames_and_closes_owned_resources() -> TestResult {
    let fixture = Fixture::with_gop_frames_and_ipc(64, 7, true)?;
    fixture.queue(
        std::iter::once(Input::Frame(FrameMutation::MalformedPixels))
            .chain((1..12).map(|_| Input::frame())),
    )?;
    let packs = Arc::clone(fixture.supervisor.storage().pack_store());
    let socket_path = fixture
        .supervisor
        .ipc_socket_path()
        .ok_or("IPC socket missing")?
        .to_path_buf();
    assert!(socket_path.exists());
    assert_eq!(fixture.control.active_session_count(), 1);

    // The tick commits seven frames, buffers one, and leaves four in the ingest ring.
    // Perception then rejects the derived pixels, after source custody has begun.
    let error = fixture
        .supervisor
        .run_until_stopped(Some(1), Duration::ZERO)
        .err()
        .ok_or("malformed derived pixels must fail supervision")?;
    assert!(matches!(
        error,
        DaemonError::ModelPool(ModelPoolError::InvalidInput(_))
    ));
    assert_eq!(fixture.control.active_session_count(), 0);
    assert!(
        !socket_path.exists(),
        "shutdown must remove the IPC listener"
    );

    let roots = packs.list_roots(None, 32)?;
    assert!(!roots.has_more);
    let mut sequences = Vec::new();
    for entry in roots.entries {
        if entry.record.kind != "media-gop-v2" {
            continue;
        }
        let bytes = packs.read_verified(&entry.record.root_digest)?;
        let chunk = fss_pack::MediaChunkView::parse(&bytes)?;
        for index in 0..chunk.frame_count() {
            let sequence = chunk.frame_entry(index)?.sequence;
            let mut expected = b"FSSA".to_vec();
            expected.extend_from_slice(&1_u64.to_be_bytes());
            expected.extend_from_slice(&sequence.to_be_bytes());
            expected.extend_from_slice(&[32_u8; 32 * 32]);
            assert_eq!(chunk.frame_bytes_verified(index)?, expected.as_slice());
            sequences.push(sequence);
        }
    }
    sequences.sort_unstable();
    assert_eq!(
        sequences,
        (1_u64..=12).collect::<Vec<_>>(),
        "a perception failure must not discard buffered or ring-retained source frames"
    );
    Ok(())
}

#[test]
fn failed_supervision_preserves_the_original_and_shutdown_errors() -> TestResult {
    let fixture = Fixture::with_gop_frames_and_ipc(64, 7, true)?;
    let packs = Arc::clone(fixture.supervisor.storage().pack_store());
    let socket_path = fixture
        .supervisor
        .ipc_socket_path()
        .ok_or("IPC socket missing")?
        .to_path_buf();

    // GOP 1 can publish during the tick. Only the final GOP encounters a real catalog
    // conflict during cleanup, after perception has failed for an independent reason.
    let foreign_bytes = b"independent catalog publication";
    let foreign_digest = fss_core::ContentDigest::sha256(foreign_bytes);
    packs.append_batch(&[fss_pack::PackObjectInput::new(
        fss_pack::PACK_KIND_METADATA,
        0,
        foreign_bytes,
    )])?;
    packs.publish_root(fss_pack::VirtualRootRecord::new(
        "gop:sensor_readiness:1:2",
        foreign_digest,
        "independent-publication",
        1,
        foreign_bytes.len() as u64,
        1,
        TimestampNs(START_NS),
        None,
    )?)?;
    fixture.queue(
        std::iter::once(Input::Frame(FrameMutation::MalformedPixels))
            .chain((1..12).map(|_| Input::frame())),
    )?;

    let error = fixture
        .supervisor
        .run_until_stopped(Some(1), Duration::ZERO)
        .err()
        .ok_or("both supervision and final GOP publication must fail")?;
    let DaemonError::RunAndShutdown { run, shutdown } = &error else {
        return Err(format!("both failures must remain inspectable: {error}").into());
    };
    assert!(matches!(
        run.as_ref(),
        DaemonError::ModelPool(ModelPoolError::InvalidInput(_))
    ));
    assert!(matches!(
        shutdown.as_ref(),
        DaemonError::Combiner(CombinerError::SinkFailure(detail))
            if detail.contains("GOP publication conflicts")
    ));
    assert_eq!(error.error_id(), run.error_id());
    assert_eq!(
        std::error::Error::source(&error).map(ToString::to_string),
        Some(run.to_string())
    );
    let detail = error.to_string();
    assert!(detail.contains(&run.to_string()));
    assert!(detail.contains(&shutdown.to_string()));
    assert_eq!(fixture.control.active_session_count(), 0);
    assert!(
        !socket_path.exists(),
        "a storage cleanup failure must still close the IPC listener"
    );
    let foreign_root = packs
        .get_root("gop:sensor_readiness:1:2")?
        .ok_or("conflicting root disappeared")?;
    assert_eq!(foreign_root.record.root_digest, foreign_digest);
    let foreign_source = packs.read_verified(&foreign_digest)?;
    assert_eq!(foreign_source.as_slice(), foreign_bytes);
    Ok(())
}

#[test]
fn reconnect_hands_off_paused_old_generation_frames_before_resetting_the_ring() -> TestResult {
    let mut fixture = Fixture::with_gop_frames(64, 4)?;
    assert!(
        fixture
            .supervisor
            .set_ingest_consumer_paused(&fixture.sensor_id, true)
    );
    fixture.queue((0..12).map(|_| Input::frame()))?;
    fixture.supervisor.step_tick(START_NS + 100_000_000)?;
    assert_eq!(fixture.view()?.frames_ingested, 0);
    fixture.queue([Input::Disconnect])?;
    fixture.supervisor.step_tick(START_NS + 200_000_000)?;
    assert_eq!(fixture.view()?.ring.current_frames, 12);

    let reconnect = fixture.supervisor.step_tick(START_NS + 1_000_000_000)?;
    assert_eq!(reconnect.reconnects_completed, 1);
    assert_eq!(reconnect.frames_committed, 12);
    assert_eq!(fixture.view()?.stream_generation, 2);
    assert_eq!(fixture.view()?.frames_ingested, 12);
    assert_eq!(fixture.view()?.ring.current_frames, 0);
    let packs = fixture.supervisor.storage().pack_store();
    let roots = packs.list_roots(None, 32)?;
    assert!(!roots.has_more);
    let mut retained_frames = 0_u64;
    for entry in roots.entries {
        if entry.record.kind == "media-gop-v2" {
            let bytes = packs.read_verified(&entry.record.root_digest)?;
            let chunk = fss_pack::MediaChunkView::parse(&bytes)?;
            chunk.verify_all_frames()?;
            assert!(chunk.stream_id().ends_with(":g1"));
            retained_frames += chunk.frame_count() as u64;
        }
    }
    assert_eq!(retained_frames, 12);
    fixture.finish()
}

#[test]
fn failed_old_generation_handoff_blocks_reconnect_without_clearing_source() -> TestResult {
    let mut fixture = Fixture::with_gop_frames(64, 4)?;
    assert!(
        fixture
            .supervisor
            .set_ingest_consumer_paused(&fixture.sensor_id, true)
    );
    fixture.queue((0..12).map(|_| Input::frame()))?;
    fixture.supervisor.step_tick(START_NS + 100_000_000)?;
    fixture.queue([Input::Disconnect])?;
    fixture.supervisor.step_tick(START_NS + 200_000_000)?;

    let foreign_bytes = b"reconnect catalog conflict";
    let foreign_digest = fss_core::ContentDigest::sha256(foreign_bytes);
    let packs = Arc::clone(fixture.supervisor.storage().pack_store());
    packs.append_batch(&[fss_pack::PackObjectInput::new(
        fss_pack::PACK_KIND_METADATA,
        0,
        foreign_bytes,
    )])?;
    packs.publish_root(fss_pack::VirtualRootRecord::new(
        "gop:sensor_readiness:1:1",
        foreign_digest,
        "independent-publication",
        1,
        foreign_bytes.len() as u64,
        1,
        TimestampNs(START_NS),
        None,
    )?)?;

    assert!(
        fixture
            .supervisor
            .step_tick(START_NS + 1_000_000_000)
            .is_err()
    );
    assert_eq!(fixture.view()?.state, SensorState::GapBackoff);
    assert_eq!(fixture.view()?.stream_generation, 1);
    assert_eq!(fixture.view()?.total_connections, 1);
    assert_eq!(fixture.view()?.frames_ingested, 4);
    assert_eq!(fixture.view()?.ring.current_frames, 8);
    let committed = fixture.supervisor.storage().head_snapshot()?;

    assert!(
        fixture
            .supervisor
            .step_tick(START_NS + 1_100_000_000)
            .is_err()
    );
    assert_eq!(fixture.view()?.stream_generation, 1);
    assert_eq!(fixture.view()?.total_connections, 1);
    assert_eq!(fixture.view()?.ring.current_frames, 8);
    assert_eq!(
        fixture.supervisor.storage().head_snapshot()?.history_root,
        committed.history_root
    );
    assert!(fixture.supervisor.shutdown_graceful().is_err());
    Ok(())
}

#[test]
fn pinned_capacity_defers_reconnect_without_discarding_the_old_ring() -> TestResult {
    let mut fixture = Fixture::with_gop_frames(64, 4)?;
    assert!(
        fixture
            .supervisor
            .set_ingest_consumer_paused(&fixture.sensor_id, true)
    );
    fixture
        .supervisor
        .storage_mut()
        .register_retention_candidate(fss_pack::RetentionCandidate {
            import_id: "gop:readiness-held-capacity".to_owned(),
            sensor_id: fixture.sensor_id.as_str().to_owned(),
            capture_end_ns: TimestampNs(START_NS),
            byte_size: 67_108_864,
            object_digests: vec![fss_core::ContentDigest::sha256(b"held-capacity")],
            is_derived_proxy: false,
            held_by: vec!["hold:readiness-capacity".to_owned()],
            active_obligation_ids: Vec::new(),
            active_event_ids: Vec::new(),
        })?;
    fixture.queue((0..12).map(|_| Input::frame()))?;
    assert!(
        fixture
            .supervisor
            .step_tick(START_NS + 100_000_000)?
            .quota_pinned
    );
    fixture.queue([Input::Disconnect])?;
    fixture.supervisor.step_tick(START_NS + 200_000_000)?;

    let deferred = fixture.supervisor.step_tick(START_NS + 1_000_000_000)?;
    assert!(deferred.quota_pinned);
    assert_eq!(deferred.reconnects_completed, 0);
    assert_eq!(fixture.view()?.state, SensorState::GapBackoff);
    assert_eq!(fixture.view()?.stream_generation, 1);
    assert_eq!(fixture.view()?.total_connections, 1);
    assert_eq!(fixture.view()?.frames_ingested, 0);
    assert_eq!(fixture.view()?.ring.current_frames, 12);
    assert!(matches!(
        fixture.supervisor.shutdown_graceful(),
        Err(fss_daemon::DaemonError::StorageQuotaPinned { .. })
    ));
    Ok(())
}
