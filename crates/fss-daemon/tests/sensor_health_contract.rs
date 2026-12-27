#![forbid(unsafe_code)]
//! Visual degradation excludes coverage/cognition while preserving exact source custody.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use fss_core::{CaptureInterval, ContentDigest, SensorId, TimestampNs};
use fss_daemon::{
    CameraAdapterKind, CameraHealthStatus, DaemonStartConfig, DaemonSupervisor,
    SensorDisconnectReason, SensorDriver, SensorDriverEvent, SensorHealthPolicy, SensorHealthState,
    SiteManifest, SyntheticCameraControl, SyntheticCameraDriver, SyntheticDetectionHint,
    SyntheticFrameSpec,
};
use fss_projection_store::{CoverageStatus, ProjectedCoverageState, ProjectionStore};
use fss_reference::ingest::model_pool::FramePixelInput;
use fss_reference::ingest::osd_mask::ImageRect;
use fss_reference::ingest::sensor_health::HealthFinding;

type TestError = Box<dyn std::error::Error>;
type TestResult = Result<(), TestError>;
const START_NS: i128 = 1_700_000_000_000_000_000;

#[path = "sensor_health_contract/intervals.rs"]
mod intervals;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Result<Self, TestError> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let base = if std::env::temp_dir().as_os_str().len() > 40
            && std::path::Path::new("/tmp").is_dir()
        {
            PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let path = base.join(format!("fss-hlth-{}-{id}", std::process::id()));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Input {
    spec: SyntheticFrameSpec,
    malformed_decoded_pixels: bool,
    sender_pts: Option<i128>,
    timing: Option<(u64, u64)>,
    discontinuity: bool,
}

impl From<SyntheticFrameSpec> for Input {
    fn from(spec: SyntheticFrameSpec) -> Self {
        Self {
            spec,
            malformed_decoded_pixels: false,
            sender_pts: None,
            timing: None,
            discontinuity: false,
        }
    }
}

type Inputs = Arc<Mutex<VecDeque<Input>>>;

struct Driver {
    inner: SyntheticCameraDriver,
    control: Arc<SyntheticCameraControl>,
    inputs: Inputs,
    source_digests: Arc<Mutex<Vec<ContentDigest>>>,
}

impl SensorDriver for Driver {
    fn connect(&mut self, generation: u64) -> Result<(), SensorDisconnectReason> {
        self.inner.connect(generation)
    }

    fn poll_frame(&mut self, now_ns: i128) -> SensorDriverEvent {
        let input = self
            .inputs
            .lock()
            .ok()
            .and_then(|mut queue| queue.pop_front());
        let Some(input) = input else {
            return SensorDriverEvent::Idle;
        };
        self.control.push_spec(input.spec);
        let mut event = self.inner.poll_frame(now_ns);
        if let SensorDriverEvent::Frame(frame) = &mut event {
            let frame = Arc::make_mut(frame);
            // Inject a decode defect without changing the real source envelope or its digest.
            if input.malformed_decoded_pixels {
                frame.pixels = FramePixelInput::Luma { pixels: vec![0] };
            }
            frame.discontinuity_before |= input.discontinuity;
            if let Some(pts) = input.sender_pts {
                frame.media_pts_ns = pts;
            }
            if let Some((jitter, uncertainty)) = input.timing {
                frame.rtt_jitter_ns = jitter;
                frame.node_clock_uncertainty_ns = uncertainty;
            }
            if let Ok(mut digests) = self.source_digests.lock() {
                digests.push(frame.source_digest);
            }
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
    fn adapter_kind(&self) -> CameraAdapterKind {
        CameraAdapterKind::Synthetic
    }
}

struct Fixture {
    supervisor: DaemonSupervisor,
    inputs: Inputs,
    source_digests: Arc<Mutex<Vec<ContentDigest>>>,
    sensor_id: SensorId,
    now: i128,
    _dir: TempDir,
}

impl Fixture {
    fn new(enabled: bool) -> Result<Self, TestError> {
        Self::new_with_ipc(enabled, false)
    }

    fn new_with_ipc(enabled: bool, enable_ipc: bool) -> Result<Self, TestError> {
        Self::with_source(enabled, enable_ipc, false)
    }

    fn with_source(enabled: bool, enable_ipc: bool, rtp: bool) -> Result<Self, TestError> {
        Self::with_policy(
            enabled.then_some(SensorHealthPolicy::ConservativeV1),
            enable_ipc,
            rtp,
        )
    }

    fn with_policy(
        policy: Option<SensorHealthPolicy>,
        enable_ipc: bool,
        rtp: bool,
    ) -> Result<Self, TestError> {
        let (adapter, endpoint, timeout_ms) = if rtp {
            ("rtsp", "rtsp://127.0.0.1/health", 200)
        } else {
            ("synthetic", "synthetic://health", 5000)
        };
        let dir = TempDir::new()?;
        let root = dir.0.to_string_lossy();
        let manifest = SiteManifest::parse_json(&format!(
            r#"{{
            "schema":"fss.site_manifest.v1","site_id":"site-health",
            "deployment_root":"{root}","ring_cap_bytes":67108864,
            "pack_target_bytes":65536,"scrub_budget_bytes_per_tick":1048576,
            "cameras":[{{"sensor_id":"sensor:health","adapter":"{adapter}",
                "endpoint":"{endpoint}","zone_id":"yard","dimensions":[32,32],
                "failure_domains":["power:health"],"reconnect_min_ms":200,
                "reconnect_max_ms":2000,"stall_timeout_ms":{timeout_ms},"ring_max_frames":64,
                "ring_max_bytes":262144,"gop_frames":1}}]
        }}"#
        ))?;
        let entry = manifest.cameras.first().ok_or("missing camera")?;
        let sensor_id = entry.sensor_id.clone();
        let control = SyntheticCameraControl::new(sensor_id.clone());
        let inputs = Arc::new(Mutex::new(VecDeque::new()));
        let source_digests = Arc::new(Mutex::new(Vec::new()));
        let driver: Box<dyn SensorDriver> = Box::new(Driver {
            inner: SyntheticCameraDriver::new(entry, Arc::clone(&control)),
            control,
            inputs: Arc::clone(&inputs),
            source_digests: Arc::clone(&source_digests),
        });
        let mut config = DaemonStartConfig::new(manifest);
        config.custom_drivers = BTreeMap::from([(sensor_id.clone(), driver)]);
        config.started_at_ns = START_NS;
        config.enable_ipc = enable_ipc;
        config.sensor_health_policy = policy;
        Ok(Self {
            supervisor: DaemonSupervisor::start(config)?,
            inputs,
            source_digests,
            sensor_id,
            now: START_NS,
            _dir: dir,
        })
    }

    fn step(&mut self, frames: impl IntoIterator<Item = Input>) -> TestResult {
        self.inputs
            .lock()
            .map_err(|_| "input queue poisoned")?
            .extend(frames);
        self.now += 100_000_000;
        self.supervisor.step_tick(self.now)?;
        Ok(())
    }

    fn coverage(&self) -> Result<ProjectedCoverageState, TestError> {
        let projection = self.supervisor.storage().projection();
        projection
            .query_coverage(
                &projection.snapshot_latest(),
                Some(&self.sensor_id),
                Some("yard"),
            )
            .into_iter()
            .next()
            .ok_or_else(|| "missing coverage".into())
    }

    fn health(&self) -> Result<CameraHealthStatus, TestError> {
        self.supervisor
            .camera_views()
            .remove(&self.sensor_id)
            .and_then(|view| view.sensor_health)
            .ok_or_else(|| "missing health status".into())
    }

    fn acquire(&mut self) -> TestResult {
        self.step((0..8).map(|n| textured(n).into()))?;
        assert_eq!(self.coverage()?.status, CoverageStatus::Covered);
        assert_eq!(self.coverage()?.health_conflicts, 0);
        Ok(())
    }

    fn assert_all_sources_retained(&self) -> TestResult {
        let expected: BTreeSet<_> = self
            .source_digests
            .lock()
            .map_err(|_| "source digest queue poisoned")?
            .iter()
            .copied()
            .collect();
        let packs = self.supervisor.storage().pack_store();
        let roots = packs.list_roots(None, 4096)?;
        assert!(!roots.has_more);
        let mut actual = BTreeSet::new();
        for entry in roots.entries {
            if entry.record.kind == "media-gop-v2" {
                let bytes = packs.read_verified(&entry.record.root_digest)?;
                let chunk = fss_pack::MediaChunkView::parse(&bytes)?;
                for index in 0..chunk.frame_count() {
                    actual.insert(ContentDigest::sha256(chunk.frame_bytes_verified(index)?));
                }
            }
        }
        assert_eq!(
            actual, expected,
            "health screening must preserve every exact source payload"
        );
        Ok(())
    }

    fn finish(self) -> TestResult {
        let report = self.supervisor.shutdown_graceful()?;
        assert_eq!(report.active_tasks, 0);
        assert_eq!(report.leaked_obligations, 0);
        Ok(())
    }
}

fn textured(n: u32) -> SyntheticFrameSpec {
    SyntheticFrameSpec::MotionBurst {
        motion_rect: ImageRect {
            x: (n % 2) * 16,
            y: 0,
            width: 16,
            height: 32,
        },
        luma_value: 180 + (n % 40) as u8,
        extra_payload_bytes: 0,
        is_keyframe: true,
        detections: vec![SyntheticDetectionHint {
            class_label: "person".to_owned(),
            score_ppm: 950_000,
            foot_px: None,
            zone_id: None,
            track_id: u64::from(n) + 1,
        }],
    }
}

fn flat(value: u8) -> SyntheticFrameSpec {
    SyntheticFrameSpec::OsdOnlyTick {
        osd_rect: ImageRect {
            x: 0,
            y: 0,
            width: 32,
            height: 32,
        },
        luma_value: value,
        is_keyframe: true,
    }
}

// SyntheticCameraDriver assigns 4 ms of jitter and 1 ms of clock uncertainty.
// Check these independently of the production capture interval calculation.
fn synthetic_exclusion(first: TimestampNs, last: i128) -> Result<CaptureInterval, TestError> {
    Ok(CaptureInterval::new(
        TimestampNs(first.0 - 5_000_000),
        TimestampNs(last + 1_000_000),
    )?)
}

#[test]
fn frozen_images_with_advancing_source_sequences_hold_coverage_and_preserve_custody() -> TestResult
{
    let mut fixture = Fixture::new(true)?;
    fixture.acquire()?;
    for _ in 0..8 {
        fixture.step([textured(20).into()])?;
    }
    assert_eq!(fixture.coverage()?.status, CoverageStatus::NotObservable);
    assert_eq!(fixture.coverage()?.health_conflicts, 1);
    assert!(
        fixture
            .health()?
            .findings
            .contains(&HealthFinding::ExactFrameRepetition)
    );
    let views = fixture.supervisor.camera_views();
    assert_eq!(views[&fixture.sensor_id].active_sessions, 1);
    assert_eq!(views[&fixture.sensor_id].frames_ingested, 16);
    fixture.assert_all_sources_retained()?;
    fixture.finish()
}

#[test]
fn stalled_rtp_clock_with_changing_images_withdraws_coverage_and_keeps_recording() -> TestResult {
    // Inject a driver supplying the network frame contract; no socket is opened.
    let mut fixture = Fixture::with_source(false, false, true)?;
    let input = |n, pts| {
        let mut frame: Input = textured(n).into();
        frame.sender_pts = Some(pts);
        frame
    };
    fixture.step([input(1, 10)])?;
    fixture.step([input(2, 10)])?;
    assert_eq!(fixture.coverage()?.status, CoverageStatus::NotObservable);
    fixture.step([input(3, 20)])?;
    let first_stalled = TimestampNs(fixture.now);
    assert_eq!(fixture.coverage()?.status, CoverageStatus::Covered);
    fixture.step([input(4, 15)])?; // A normal bounded B-picture inversion.
    fixture.step([input(5, 20)])?;
    assert_eq!(fixture.coverage()?.status, CoverageStatus::Covered);
    fixture.step([input(6, 20)])?;
    let lost = fixture.coverage()?;
    assert_eq!(lost.status, CoverageStatus::NotObservable);
    assert_eq!(lost.health_conflicts, 1);
    assert_eq!(
        lost.window,
        synthetic_exclusion(first_stalled, fixture.now)?
    );
    let before = fixture.supervisor.camera_views()[&fixture.sensor_id].frames_decoded;
    fixture.step([input(7, 21)])?;
    assert_eq!(fixture.coverage()?.status, CoverageStatus::NotObservable);
    assert_eq!(
        fixture.supervisor.camera_views()[&fixture.sensor_id].frames_decoded,
        before
    );
    fixture.step([input(8, 22)])?;
    let recovered = fixture.coverage()?;
    assert_eq!(recovered.status, CoverageStatus::Covered);
    assert_eq!(
        recovered.window,
        CaptureInterval::point(TimestampNs(fixture.now))
    );
    assert_eq!(
        fixture.supervisor.camera_views()[&fixture.sensor_id].frames_decoded,
        before + 1
    );
    assert_eq!(
        fixture.supervisor.camera_views()[&fixture.sensor_id].active_sessions,
        1
    );
    fixture.assert_all_sources_retained()?;
    fixture.finish()
}

#[test]
fn frozen_run_and_recovery_warmup_are_one_retained_blind_interval() -> TestResult {
    let mut fixture = Fixture::new(true)?;
    fixture.acquire()?;
    fixture.step([textured(20).into()])?;
    let first_repeat = TimestampNs(fixture.now);
    for _ in 1..8 {
        fixture.step([textured(20).into()])?;
    }
    let held = fixture.coverage()?;
    assert_eq!(held.status, CoverageStatus::NotObservable);
    assert_eq!(held.window, synthetic_exclusion(first_repeat, fixture.now)?);
    let current = fixture.supervisor.storage().projection().snapshot_latest();
    assert_eq!(
        current
            .get_sensor_liveness(&fixture.sensor_id)
            .ok_or("missing liveness")?
            .last_seen_ns,
        TimestampNs(fixture.now),
        "withdrawing the repeated prefix must not backdate source liveness"
    );
    for n in 30..38 {
        fixture.step([textured(n).into()])?;
    }
    let recovered = fixture.coverage()?;
    assert_eq!(recovered.status, CoverageStatus::Covered);
    assert_eq!(
        recovered.window,
        CaptureInterval::point(TimestampNs(fixture.now))
    );
    let projection = fixture.supervisor.storage().projection();
    let at_release = projection.snapshot_at(recovered.committed_sequence - 1)?;
    let blind = at_release
        .get_coverage(&fixture.sensor_id, "yard")
        .ok_or("missing hold")?;
    assert_eq!(blind.status, CoverageStatus::NotObservable);
    assert_eq!(
        blind.window,
        synthetic_exclusion(first_repeat, fixture.now)?
    );
    fixture.assert_all_sources_retained()?;
    fixture.finish()
}

#[test]
fn disconnect_during_visual_hold_seals_clipped_prefix_and_entire_unrecovered_period() -> TestResult
{
    let mut fixture = Fixture::new(true)?;
    fixture.acquire()?;
    fixture.step([flat(0).into()])?;
    let first_dark = TimestampNs(fixture.now);
    fixture.step([flat(0).into()])?;
    fixture.step([flat(0).into()])?;
    assert_eq!(
        fixture.coverage()?.window,
        synthetic_exclusion(first_dark, fixture.now)?
    );
    fixture.step([textured(30).into()])?;
    let last_source = TimestampNs(fixture.now);
    fixture.step([SyntheticFrameSpec::Disconnect(SensorDisconnectReason::NetworkDrop).into()])?;
    let lost = fixture.coverage()?;
    assert_eq!(lost.status, CoverageStatus::NotObservable);
    assert_eq!(
        lost.window,
        CaptureInterval::new(
            TimestampNs(first_dark.0 - 5_000_000),
            TimestampNs(fixture.now)
        )?
    );
    let current = fixture.supervisor.storage().projection().snapshot_latest();
    assert_eq!(
        current
            .get_sensor_liveness(&fixture.sensor_id)
            .ok_or("missing liveness")?
            .last_seen_ns,
        last_source
    );
    fixture.finish()
}

#[test]
fn extreme_clipping_and_contrast_collapse_hold_until_eight_fresh_clear_frames() -> TestResult {
    for (value, finding) in [
        (0, HealthFinding::PersistentDarkField),
        (255, HealthFinding::PersistentBrightField),
        (128, HealthFinding::ContrastCollapse),
    ] {
        let mut fixture = Fixture::new(true)?;
        fixture.acquire()?;
        fixture.step([textured(8).into()])?;
        assert!(fixture.supervisor.perception().corroborator().window_len() > 0);
        fixture.step((0..3).map(|_| flat(value).into()))?;
        assert_eq!(fixture.coverage()?.status, CoverageStatus::NotObservable);
        assert!(fixture.health()?.findings.contains(&finding));
        assert_eq!(
            fixture.supervisor.perception().corroborator().window_len(),
            0,
            "excluded prior tracks must not match future camera observations"
        );
        let decoded_before = fixture.supervisor.camera_views()[&fixture.sensor_id].frames_decoded;
        fixture.step((20..27).map(|n| textured(n).into()))?;
        assert_eq!(fixture.health()?.state, SensorHealthState::Held);
        assert_eq!(fixture.coverage()?.status, CoverageStatus::NotObservable);
        fixture.step([textured(27).into()])?;
        assert_eq!(fixture.health()?.state, SensorHealthState::Clear);
        assert_eq!(fixture.coverage()?.status, CoverageStatus::Covered);
        assert_eq!(fixture.coverage()?.health_conflicts, 0);
        assert_eq!(
            fixture.supervisor.camera_views()[&fixture.sensor_id].frames_decoded,
            decoded_before + 1,
            "only the final recovery frame can enter perception"
        );
        fixture.assert_all_sources_retained()?;
        fixture.finish()?;
    }
    Ok(())
}

#[test]
fn source_gap_and_reconnect_require_new_screen_history() -> TestResult {
    let mut fixture = Fixture::new(true)?;
    fixture.acquire()?;
    let mut gap: Input = textured(8).into();
    gap.discontinuity = true;
    fixture.step([gap])?;
    assert_eq!(fixture.health()?.consecutive_clear_frames, 1);
    assert_eq!(fixture.coverage()?.status, CoverageStatus::NotObservable);
    fixture.step((9..16).map(|n| textured(n).into()))?;
    assert_eq!(fixture.coverage()?.status, CoverageStatus::Covered);
    fixture.step([SyntheticFrameSpec::Disconnect(SensorDisconnectReason::NetworkDrop).into()])?;
    fixture.now += 1_000_000_000;
    fixture.step([])?;
    assert_eq!(
        fixture.supervisor.camera_views()[&fixture.sensor_id].stream_generation,
        2
    );
    fixture.step((30..37).map(|n| textured(n).into()))?;
    assert_eq!(fixture.health()?.consecutive_clear_frames, 7);
    assert_eq!(fixture.coverage()?.status, CoverageStatus::NotObservable);
    fixture.step([textured(37).into()])?;
    assert_eq!(fixture.coverage()?.status, CoverageStatus::Covered);
    fixture.assert_all_sources_retained()?;
    fixture.finish()
}

#[test]
fn malformed_decoded_input_fails_closed_without_mutating_encoded_source() -> TestResult {
    let mut fixture = Fixture::new(true)?;
    fixture.acquire()?;
    let mut malformed: Input = textured(8).into();
    malformed.malformed_decoded_pixels = true;
    fixture.step([malformed])?;
    assert_eq!(fixture.coverage()?.status, CoverageStatus::NotObservable);
    assert_eq!(fixture.health()?.refusal, Some("invalid_image"));
    fixture.assert_all_sources_retained()?;
    fixture.step((20..27).map(|n| textured(n).into()))?;
    assert_eq!(fixture.coverage()?.status, CoverageStatus::NotObservable);
    fixture.step([textured(27).into()])?;
    assert_eq!(fixture.coverage()?.status, CoverageStatus::Covered);
    fixture.finish()
}

#[test]
fn policy_is_explicit_and_a_warming_screen_never_certifies_coverage() -> TestResult {
    let mut enabled = Fixture::new(true)?;
    enabled.step([textured(0).into(), textured(1).into()])?;
    assert_eq!(enabled.coverage()?.status, CoverageStatus::NotObservable);
    assert_eq!(enabled.health()?.state, SensorHealthState::Warming);
    enabled.finish()?;
    let mut disabled = Fixture::new(false)?;
    disabled.step([flat(0).into(), flat(0).into()])?;
    assert_eq!(disabled.coverage()?.status, CoverageStatus::Covered);
    assert!(
        disabled.supervisor.camera_views()[&disabled.sensor_id]
            .sensor_health
            .is_none()
    );
    assert!(SensorHealthPolicy::parse("healthy").is_err());
    disabled.finish()
}

#[test]
fn frozen_startup_never_becomes_ready_even_with_high_confidence_detection_hints() -> TestResult {
    let mut fixture = Fixture::new(true)?;
    fixture.step((0..8).map(|_| textured(0).into()))?;
    assert_eq!(fixture.coverage()?.status, CoverageStatus::NotObservable);
    assert_eq!(fixture.health()?.state, SensorHealthState::Held);
    assert_eq!(
        fixture.supervisor.camera_views()[&fixture.sensor_id].frames_decoded,
        0
    );
    assert_eq!(
        fixture.supervisor.perception().corroborator().window_len(),
        0
    );
    fixture.assert_all_sources_retained()?;
    fixture.finish()
}

#[test]
fn same_poll_clear_screen_then_terminal_loss_cannot_emit_coverage_recovery() -> TestResult {
    let mut fixture = Fixture::new(true)?;
    let frames = (0..8)
        .map(|n| textured(n).into())
        .chain([SyntheticFrameSpec::Disconnect(SensorDisconnectReason::NetworkDrop).into()]);
    fixture.step(frames)?;
    assert_eq!(fixture.coverage()?.status, CoverageStatus::NotObservable);
    assert_eq!(fixture.health()?.state, SensorHealthState::Warming);
    assert_eq!(
        fixture.supervisor.camera_views()[&fixture.sensor_id].frames_decoded,
        0
    );
    fixture.assert_all_sources_retained()?;
    fixture.finish()
}

#[test]
fn several_health_transitions_in_one_poll_all_retain_their_witnesses() -> TestResult {
    let mut fixture = Fixture::new(true)?;
    fixture.acquire()?;
    let generation_before = fixture.coverage()?.generation;
    let burst = (0..3)
        .map(|_| flat(0).into())
        .chain((20..28).map(|n| textured(n).into()))
        .chain((0..3).map(|_| flat(255).into()));
    fixture.step(burst)?;
    assert_eq!(
        fixture.coverage()?.generation,
        generation_before + 3,
        "dark hold, advisory clear, and bright hold must each have a durable witness"
    );
    assert_eq!(fixture.coverage()?.status, CoverageStatus::NotObservable);
    assert_eq!(fixture.coverage()?.health_conflicts, 1);
    assert!(
        fixture
            .health()?
            .findings
            .contains(&HealthFinding::PersistentBrightField)
    );
    assert_eq!(
        fixture.supervisor.perception().corroborator().window_len(),
        0
    );
    fixture.step([])?;
    fixture.assert_all_sources_retained()?;
    fixture.finish()
}

#[test]
fn operator_reads_last_completed_visual_assessment_through_live_ipc() -> TestResult {
    let mut fixture = Fixture::new_with_ipc(true, true)?;
    let query = |fixture: &Fixture| -> Result<fss_ipc::CameraHealthSnapshot, TestError> {
        let (_, row) = fss_daemon::query_camera_health(
            &fixture._dir.0,
            None,
            fss_core::PrincipalId::parse("principal:local-operator")?,
            fixture.sensor_id.as_str(),
        )?;
        assert_eq!(row.assessed_at_ns, fixture.now);
        assert_eq!(
            row.stream_generation,
            fixture.supervisor.camera_views()[&fixture.sensor_id].stream_generation
        );
        Ok(row)
    };
    let first = query(&fixture)?;
    assert_eq!(
        first.screen.ok_or("missing startup screen")?.state,
        "warming"
    );

    fixture.acquire()?;
    let clear = query(&fixture)?;
    assert_eq!(clear.transport_state, "streaming");
    assert_eq!(clear.screen.ok_or("missing clear screen")?.state, "clear");
    fixture.step((0..3).map(|_| flat(0).into()))?;
    let held = query(&fixture)?;
    let screen = held.screen.as_ref().ok_or("missing held screen")?;
    assert_eq!(screen.state, "held");
    assert!(screen.findings.iter().any(|f| f == "persistent_dark_field"));
    assert_eq!(
        screen.observation_digest,
        fixture.health()?.observation_digest
    );
    assert_eq!(
        query(&fixture)?,
        held,
        "a repeated read must not advance screening"
    );
    fixture.step((0..8).map(|n| textured(n).into()))?;
    assert_eq!(
        query(&fixture)?
            .screen
            .ok_or("missing recovered screen")?
            .state,
        "clear"
    );
    fixture.finish()
}

#[test]
fn optical_policy_surfaces_optical_findings_through_live_ipc() -> TestResult {
    let mut fixture =
        Fixture::with_policy(Some(SensorHealthPolicy::ConservativeOpticalV1), true, false)?;
    // Three distinct mid-grey flat frames trigger SevereBlur without dark/bright clipping,
    // exact frame repetition, or contrast collapse (no prior textured frame).
    fixture.step([flat(120).into(), flat(121).into(), flat(122).into()])?;
    let (_, row) = fss_daemon::query_camera_health(
        &fixture._dir.0,
        None,
        fss_core::PrincipalId::parse("principal:local-operator")?,
        fixture.sensor_id.as_str(),
    )?;
    let screen = row.screen.as_ref().ok_or("missing optical screen")?;
    assert_eq!(screen.policy, "conservative-optical-v1");
    assert_eq!(screen.state, "held");
    assert_eq!(screen.findings, vec!["severe_blur".to_owned()]);
    fixture.finish()
}
