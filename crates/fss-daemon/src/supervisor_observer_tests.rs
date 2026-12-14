#![forbid(unsafe_code)]
//! RC25 admission through ordinary source polling and retained privacy authority.
//!
//! The supervisor, synthetic source, native policy lookup, perception and live media
//! firewall are real. Only the final transport is replaced by a synchronous witness;
//! native source custody is checked by the sole supervisor handoff before queueing.
//! These tests do not qualify a remote service.

use std::collections::BTreeMap;
use std::fs;
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use fss_core::semantic_observer::{ObserverExecutionTier, ObserverResetReason, RateCard};
use fss_core::{ContentDigest, RuntimeGrant, SensorId, TimestampNs};
use fss_pack::{PACK_KIND_METADATA, PackObjectInput, PackReadBudget};
use fss_reference::ingest::osd_mask::ImageRect;
use fss_reference::ingest::privacy_mask::{MASK_FILL_LUMA, PrivacyMaskPolicy};
use fss_reference::observer_net::firewall::{EgressFirewallPolicy, PreEgressRedactionReceipt};

use crate::observer_manifest::{
    DailyScheduleWindow, ObserverOperatingMode, ObserverProviderEntry, ObserverProviderPricing,
    ObserverSiteConfig,
};
use crate::observer_supervisor::{
    LiveCameraRedactionBinding, LiveCameraRedactionRegistry, LiveObserverLazyEncoder,
    MaskEpochBarrier, ObserverBackendError, ObserverBackendFactory, ObserverBackendSession,
    ObserverEncodedPayload, ObserverInboundBeat, ObserverLazyEncoder, ObserverProducerDisposition,
    ObserverSessionManager, ObserverSupervisorEvent, ObserverWorkerLease, PreRollRawSlot,
    PreRollSlotKey,
};
use crate::storage::privacy::MAX_PRIVACY_READ_BYTES;
use crate::{
    DaemonError, DaemonStartConfig, DaemonSupervisor, SensorDriver, SiteManifest,
    SyntheticCameraControl, SyntheticCameraDriver, SyntheticFrameSpec,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const START_NS: i128 = 1_700_000_000_000_000_000;
const FIRST_TICK_NS: i128 = START_NS + 100_000_000;
const SOURCE_LUMA: u8 = 173;
const RGB_FRAME_BYTES: usize = 32 * 32 * 3;
// Luma admission accounts for the original N bytes plus its 3N-byte RGB expansion.
const RESERVED_FRAME_BYTES: usize = 32 * 32 * 4;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> std::io::Result<Self> {
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "fss-supervisor-observer-{}-{sequence}",
            std::process::id(),
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone)]
struct SentFrame {
    sensor_id: String,
    key: PreRollSlotKey,
    pts_ns: i128,
    mask_epoch: u64,
    masked_rgb: Vec<u8>,
    receipt: PreEgressRedactionReceipt,
    encoded_bytes: usize,
    opt_out_requested: bool,
}

#[derive(Default)]
struct TransportWitness {
    opened_sensors: Vec<String>,
    attempted_sensors: Vec<String>,
    frames: Vec<SentFrame>,
}

struct WitnessFactory {
    witness: Arc<Mutex<TransportWitness>>,
    fail_sensor: Option<String>,
}

impl ObserverBackendFactory for WitnessFactory {
    fn frame_cost_bound(
        &self,
        provider: &ObserverProviderEntry,
    ) -> Result<Option<u64>, ObserverBackendError> {
        // The injected owner hardware explicitly declares zero cost. Production
        // providers must still obtain their own configured rate-card admission.
        if provider.tier != ObserverExecutionTier::OwnerHostedLanSidecar {
            return Err(ObserverBackendError::Fatal("fixture_non_lan_provider".to_owned()));
        }
        Ok(Some(0))
    }

    fn open_session(
        &mut self,
        _provider: &ObserverProviderEntry,
        sensor_id: &str,
        session_id: &str,
        _memory_epoch: u64,
        _lease: Option<&ObserverWorkerLease>,
        _deadline_ms: u32,
        cancel: &dyn Fn() -> bool,
    ) -> Result<Box<dyn ObserverBackendSession>, ObserverBackendError> {
        if cancel() {
            return Err(ObserverBackendError::Fatal("fixture_cancelled".to_owned()));
        }
        self.witness.lock().map_err(|_| {
            ObserverBackendError::Fatal("fixture_witness_poisoned".to_owned())
        })?.opened_sensors.push(sensor_id.to_owned());
        Ok(Box::new(WitnessSession {
            sensor_id: sensor_id.to_owned(),
            session_id: session_id.to_owned(),
            witness: Arc::clone(&self.witness),
            fail: self.fail_sensor.as_deref() == Some(sensor_id),
        }))
    }
}

struct WitnessSession {
    sensor_id: String,
    session_id: String,
    witness: Arc<Mutex<TransportWitness>>,
    fail: bool,
}

impl ObserverBackendSession for WitnessSession {
    fn session_id(&self) -> &str {
        &self.session_id
    }

    fn abort_handle(&self) -> Option<TcpStream> {
        None
    }

    fn push_encoded(
        &mut self,
        slot: &PreRollRawSlot,
        payload: ObserverEncodedPayload,
        mask_barrier: &MaskEpochBarrier,
        expected_epoch: u64,
        _deadline_ms: u32,
    ) -> Result<u64, ObserverBackendError> {
        if expected_epoch != mask_barrier.load_epoch() {
            return Err(ObserverBackendError::StaleMaskEpoch);
        }
        let redacted = payload.redacted_frame.as_ref().ok_or_else(|| {
            ObserverBackendError::Fatal("fixture_requires_live_redaction".to_owned())
        })?;
        redacted.receipt().validate().map_err(|_| {
            ObserverBackendError::Fatal("fixture_invalid_redaction_receipt".to_owned())
        })?;
        let mut witness = self.witness.lock().map_err(|_| {
            ObserverBackendError::Fatal("fixture_witness_poisoned".to_owned())
        })?;
        witness.attempted_sensors.push(self.sensor_id.clone());
        if self.fail {
            return Err(ObserverBackendError::Transient("fixture_camera_unavailable".to_owned()));
        }
        let encoded_bytes = payload.encoded_byte_len();
        witness.frames.push(SentFrame {
            sensor_id: self.sensor_id.clone(),
            key: slot.key,
            pts_ns: slot.pts_ns,
            mask_epoch: slot.mask_epoch,
            masked_rgb: slot.masked_downscaled_rgb.to_vec(),
            receipt: redacted.receipt().clone(),
            encoded_bytes,
            opt_out_requested: payload.opt_out_requested,
        });
        Ok(encoded_bytes as u64)
    }

    fn poll_beat(&mut self) -> Result<Option<ObserverInboundBeat>, ObserverBackendError> {
        Ok(None)
    }

    fn close_graceful(&mut self, _reason: ObserverResetReason, _drain_ms: u64) {}
}

struct CountedLiveEncoder {
    inner: LiveObserverLazyEncoder,
    calls: Arc<AtomicUsize>,
}

impl ObserverLazyEncoder for CountedLiveEncoder {
    fn encode(&mut self, slot: &PreRollRawSlot) -> Result<ObserverEncodedPayload, String> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.inner.encode(slot)
    }

    fn encode_for_sensor(
        &mut self,
        sensor_id: &str,
        slot: &PreRollRawSlot,
    ) -> Result<ObserverEncodedPayload, String> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.inner.encode_for_sensor(sensor_id, slot)
    }
}

fn manifest(sensor_names: &[&str]) -> TestResult<SiteManifest> {
    let cameras = sensor_names.iter().map(|name| format!(
        r#"{{"sensor_id":"sensor:{name}","adapter":"synthetic",
            "endpoint":"synthetic://{name}","zone_id":"yard",
            "dimensions":[32,32],"failure_domains":["power:{name}"],
            "ring_max_frames":64,"ring_max_bytes":262144,"gop_frames":1}}"#,
    )).collect::<Vec<_>>().join(",");
    let contracts = sensor_names.iter().map(|name| format!(
        r#"{{"contract_id":"wc:{name}","sensor_id":"sensor:{name}",
            "mode":"continuous_always_on","provider_chain":["lan"],
            "target_fps_millihz":1000,"rights_lease_expires_at_ns":{}}}"#,
        START_NS + 60_000_000_000,
    )).collect::<Vec<_>>().join(",");
    Ok(SiteManifest::parse_json(&format!(
        r#"{{"schema":"fss.site_manifest.v1","site_id":"site-observer-source",
            "ring_cap_bytes":67108864,"pack_target_bytes":65536,
            "scrub_budget_bytes_per_tick":1048576,"retain_hot_ns":86400000000000,
            "cameras":[{cameras}],
            "semantic_observers":[{{"provider_id":"lan","driver_id":"lan.systemone.v1",
                "endpoint":"https://127.0.0.1:9443/v1/eval","model":"owner-model-2026",
                "tier":"owner_hosted_lan_sidecar","revoked":false}}],
            "watch_contracts":[{contracts}]}}"#,
    ))?)
}

struct Rig {
    dir: TempDir,
    supervisor: DaemonSupervisor,
    controls: BTreeMap<SensorId, Arc<SyntheticCameraControl>>,
    registry: LiveCameraRedactionRegistry,
    witness: Arc<Mutex<TransportWitness>>,
    encoder_calls: Arc<AtomicUsize>,
}

impl Rig {
    fn new(manifest: SiteManifest) -> TestResult<Self> {
        let dir = TempDir::new()?;
        let mut controls = BTreeMap::new();
        let mut drivers: BTreeMap<SensorId, Box<dyn SensorDriver>> = BTreeMap::new();
        for camera in &manifest.cameras {
            let control = SyntheticCameraControl::new(camera.sensor_id.clone());
            drivers.insert(camera.sensor_id.clone(), Box::new(SyntheticCameraDriver::new(
                camera, Arc::clone(&control),
            )));
            controls.insert(camera.sensor_id.clone(), control);
        }
        let observer_config = manifest.semantic_observer.clone();
        let mut config = DaemonStartConfig::new(manifest);
        config.root_override = Some(dir.0.clone());
        config.custom_drivers = drivers;
        config.started_at_ns = START_NS;
        config.enable_ipc = false;
        let mut rig = Self {
            dir,
            supervisor: DaemonSupervisor::start(config)?,
            controls,
            registry: LiveCameraRedactionRegistry::new(),
            witness: Arc::new(Mutex::new(TransportWitness::default())),
            encoder_calls: Arc::new(AtomicUsize::new(0)),
        };
        if observer_config.is_some() {
            rig.replace_manager(observer_config, None)?;
        }
        Ok(rig)
    }

    fn replace_manager(
        &mut self,
        config: Option<ObserverSiteConfig>,
        fail_sensor: Option<&str>,
    ) -> TestResult {
        // No camera tick has run when the live manager is replaced. Shut its idle
        // worker down before opening the deterministic core's shared budget files.
        let idle = std::mem::replace(
            &mut self.supervisor.observer_manager,
            ObserverSessionManager::disabled(self.dir.0.clone()),
        );
        idle.shutdown();
        self.supervisor.observer_manager = ObserverSessionManager::new_sync(
            self.dir.0.clone(), config, START_NS,
            Box::new(WitnessFactory {
                witness: Arc::clone(&self.witness),
                fail_sensor: fail_sensor.map(str::to_owned),
            }),
            Box::new(CountedLiveEncoder {
                inner: LiveObserverLazyEncoder::new(self.registry.clone()),
                calls: Arc::clone(&self.encoder_calls),
            }),
            None,
        )?;
        assert!(self.supervisor.observer_manager.bind_source_cancellation(
            self.supervisor.regions.observer_cancel_signal(),
        ));
        Ok(())
    }

    fn append_policy(&self, policy: &PrivacyMaskPolicy) -> TestResult {
        self.supervisor.storage.pack_store().append_batch(&[PackObjectInput::new(
            PACK_KIND_METADATA, 0, &policy.to_bytes(),
        )])?;
        Ok(())
    }

    fn declare_policy(&self, sensor: &SensorId, digest: ContentDigest) -> TestResult {
        self.supervisor.storage.declare_privacy_policy_for_test(
            &self.supervisor.regions, sensor, digest,
        )?;
        Ok(())
    }

    fn install_policy(&self, sensor: &SensorId) -> TestResult<PrivacyMaskPolicy> {
        let policy = PrivacyMaskPolicy::new(sensor.clone(), [32, 32], &[[0, 0, 8, 8]])?;
        self.install_exact_policy(sensor, &policy)?;
        Ok(policy)
    }

    fn install_exact_policy(&self, sensor: &SensorId, policy: &PrivacyMaskPolicy) -> TestResult {
        self.append_policy(policy)?;
        self.declare_policy(sensor, policy.digest())?;
        let bindings = self.supervisor.storage.resolve_privacy_bindings(
            std::slice::from_ref(sensor),
            &PackReadBudget::new(MAX_PRIVACY_READ_BYTES),
            self.supervisor.regions.storage_pack_cx(),
            self.supervisor.regions.region_tree(),
        )?;
        let binding = bindings.get(sensor).ok_or("retained mask binding missing")?.clone();
        self.registry.set_binding(sensor.as_str(), LiveCameraRedactionBinding::new(
            binding, EgressFirewallPolicy::default(),
        ));
        Ok(())
    }

    fn push_frames(&self, sensor: &SensorId, count: usize) -> TestResult {
        let control = self.controls.get(sensor).ok_or("synthetic camera missing")?;
        for _ in 0..count {
            control.push_spec(SyntheticFrameSpec::OsdOnlyTick {
                osd_rect: ImageRect { x: 0, y: 0, width: 32, height: 32 },
                luma_value: SOURCE_LUMA,
                is_keyframe: true,
            });
        }
        Ok(())
    }

    fn finish(self) -> TestResult {
        let report = self.supervisor.shutdown_graceful()?;
        assert_eq!(report.active_tasks, 0);
        assert_eq!(report.leaked_obligations, 0);
        assert!(self.controls.values().all(|control| control.active_session_count() == 0));
        Ok(())
    }
}

fn ready_tick(rig: &mut Rig, sensors: &[SensorId], now_ns: i128, count: usize) -> TestResult {
    for sensor in sensors {
        rig.push_frames(sensor, count)?;
    }
    let tick = rig.supervisor.step_tick(now_ns)?;
    let expected_frames = (sensors.len() * count) as u64;
    assert!(tick.frames_received >= expected_frames);
    assert!(tick.frames_committed >= expected_frames);
    assert!(!rig.supervisor.is_shutdown_requested());
    Ok(())
}

fn admit_latest(rig: &mut Rig, sensors: &[SensorId]) -> TestResult<i128> {
    for step in 0..3 {
        let now = FIRST_TICK_NS + step * 100_000_000;
        ready_tick(rig, sensors, now, if step == 0 { 2 } else { 1 })?;
        if rig.supervisor.observer_producer_status().frames_submitted > 0 {
            return Ok(now);
        }
    }
    Err("ordinary masked source ticks did not reach observer admission".into())
}

#[test]
fn ordinary_tick_submits_the_exact_masked_input_and_keeps_source_pixels_unchanged() -> TestResult {
    let sensor = SensorId::parse("sensor:a")?;
    let mut rig = Rig::new(manifest(&["a"])?)?;
    let policy = rig.install_policy(&sensor)?;
    rig.supervisor.regions.observer_cx()
        .require_grant_for(RuntimeGrant::ReadMedia, sensor.as_str())?;
    rig.supervisor.regions.observer_cx().require_grant_for(
        RuntimeGrant::ModelInfer, "https://127.0.0.1:9443/v1/eval",
    )?;
    let admitted_at = admit_latest(&mut rig, std::slice::from_ref(&sensor))?;
    let source = rig.supervisor.sensors.get(&sensor).ok_or("camera missing")?
        .ring.latest().ok_or("source frame missing")?;
    assert!(source.pixels.as_bytes().iter().all(|&pixel| pixel == SOURCE_LUMA));
    assert_eq!(source.source_digest, ContentDigest::sha256(&source.encoded_payload));
    let witness = rig.witness.lock().map_err(|_| "witness poisoned")?;
    assert_eq!(witness.frames.len(), 1);
    let frame = &witness.frames[0];
    assert_eq!(frame.sensor_id, sensor.as_str());
    assert_eq!(frame.key.source_frame_digest, source.source_digest);
    assert_eq!(frame.key.source_frame_sequence, source.sequence);
    assert_eq!(frame.key.stream_generation, source.stream_generation);
    assert_eq!(frame.key.source_dims, (32, 32));
    assert_eq!(frame.pts_ns, source.host_receive_ns);
    assert_eq!(frame.pts_ns, admitted_at);
    assert_eq!(frame.masked_rgb.len(), RGB_FRAME_BYTES);
    for y in 0..32 {
        for x in 0..32 {
            let expected = if x < 8 && y < 8 { MASK_FILL_LUMA } else { SOURCE_LUMA };
            let offset = (y * 32 + x) * 3;
            assert_eq!(&frame.masked_rgb[offset..offset + 3], &[expected; 3]);
        }
    }
    assert_eq!(frame.receipt.source_frame_digest, source.source_digest);
    assert_eq!(frame.receipt.sensor_id, sensor);
    assert_eq!(frame.receipt.mask_binding_digest, frame.key.mask_binding_digest);
    assert_eq!(frame.receipt.original_width, 32);
    assert_eq!(frame.receipt.original_height, 32);
    assert_eq!(frame.receipt.masked_area_ppm, 62_500);
    assert!(frame.encoded_bytes > 0);
    assert!(frame.mask_epoch > 0);
    assert!(frame.opt_out_requested);
    assert_eq!(rig.encoder_calls.load(Ordering::Relaxed), 1);
    drop(witness);
    assert_eq!(rig.supervisor.storage.pack_store().read_verified(&policy.digest())?, policy.to_bytes());
    let status = rig.supervisor.observer_producer_status();
    assert_eq!(status.frames_submitted, 1);
    assert_eq!(status.source_custody_omissions, 0);
    assert_eq!(status.retained_source_submissions, 1);
    assert_eq!(status.pending_frames, 0);
    assert_eq!(status.pending_bytes, 0);
    assert_eq!(status.last_disposition, Some(ObserverProducerDisposition::Submitted));
    assert_eq!(rig.supervisor.observer_status_snapshot(2, true, None).total_frames_sent, 1);
    rig.finish()
}

#[test]
fn source_sampling_is_bounded_before_encoding_and_capture_still_advances() -> TestResult {
    let sensor = SensorId::parse("sensor:a")?;
    let mut rig = Rig::new(manifest(&["a"])?)?;
    rig.install_policy(&sensor)?;
    let first = admit_latest(&mut rig, std::slice::from_ref(&sensor))?;
    let initial = rig.supervisor.observer_producer_status();
    // Six faster source polls remain inside one declared 1 Hz observer interval.
    for step in 1..=6 {
        ready_tick(&mut rig, std::slice::from_ref(&sensor), first + step * 100_000_000, 1)?;
        let status = rig.supervisor.observer_producer_status();
        assert_eq!(status.frames_submitted, initial.frames_submitted);
        assert_eq!(status.last_disposition, Some(ObserverProducerDisposition::NotDue));
        assert_eq!(status.pending_bytes, 0);
        assert_eq!(rig.encoder_calls.load(Ordering::Relaxed), 1);
    }
    ready_tick(&mut rig, std::slice::from_ref(&sensor), first + 1_000_000_000, 1)?;
    let status = rig.supervisor.observer_producer_status();
    assert_eq!(status.frames_submitted, 2);
    assert_eq!(status.source_custody_omissions, 0);
    assert_eq!(status.retained_source_submissions, 2);
    assert!(status.frames_considered >= 8);
    assert!(status.peak_pending_bytes <= RESERVED_FRAME_BYTES as u64);
    assert_eq!(rig.encoder_calls.load(Ordering::Relaxed), 2);
    assert_eq!(rig.witness.lock().map_err(|_| "witness poisoned")?.frames.len(), 2);
    rig.finish()
}

#[test]
fn noisy_failing_camera_does_not_starve_another_camera_or_grow_source_queue() -> TestResult {
    let a = SensorId::parse("sensor:a")?;
    let b = SensorId::parse("sensor:b")?;
    let mut rig = Rig::new(manifest(&["a", "b"])?)?;
    rig.install_policy(&a)?;
    rig.install_policy(&b)?;
    let config = rig.supervisor.manifest.semantic_observer.clone();
    rig.replace_manager(config, Some(a.as_str()))?;
    let first = admit_latest(&mut rig, &[a.clone(), b.clone()])?;
    let mut previous = rig.supervisor.observer_producer_status();
    for step in 1..=4 {
        rig.push_frames(&a, 32)?;
        rig.push_frames(&b, 2)?;
        let report = rig.supervisor.step_tick(first + step * 1_000_000_000)?;
        assert!(report.frames_received >= 34);
        assert!(report.frames_committed >= 34);
        assert!(rig.supervisor.observer_inputs.is_empty(),
            "closed source GOPs must leave no hidden custody-pending input backlog");
        let status = rig.supervisor.observer_producer_status();
        assert!(status.frames_considered - previous.frames_considered <= 2,
            "one camera's source burst must yield at most its latest retained input");
        assert!(status.frames_submitted - previous.frames_submitted <= 2);
        assert!(status.pending_frames <= 4);
        assert!(status.pending_bytes <= (4 * RESERVED_FRAME_BYTES) as u64);
        assert!(status.peak_pending_bytes <= (4 * RESERVED_FRAME_BYTES) as u64);
        let witness = rig.witness.lock().map_err(|_| "witness poisoned")?;
        assert!(witness.attempted_sensors.iter().any(|sensor| sensor == a.as_str()));
        let b_frames: Vec<_> = witness.frames.iter().filter(|frame| frame.sensor_id == b.as_str()).collect();
        assert_eq!(b_frames.len(), step as usize + 1,
            "a failed first camera must not prevent the second camera's independent progress");
        assert!(witness.frames.iter().all(|frame| frame.sensor_id == b.as_str()));
        drop(witness);
        previous = status;
    }
    rig.finish()
}

#[test]
fn shutdown_request_prevents_another_source_tick_or_observer_payload() -> TestResult {
    let sensor = SensorId::parse("sensor:a")?;
    let mut rig = Rig::new(manifest(&["a"])?)?;
    rig.install_policy(&sensor)?;
    let first = admit_latest(&mut rig, std::slice::from_ref(&sensor))?;
    let before = rig.supervisor.observer_producer_status();
    let encodes = rig.encoder_calls.load(Ordering::Relaxed);
    rig.supervisor.request_shutdown();
    rig.push_frames(&sensor, 2)?;
    assert!(matches!(rig.supervisor.step_tick(first + 1_000_000_000),
        Err(DaemonError::ShutdownRequested)));
    assert_eq!(rig.supervisor.observer_producer_status(), before);
    assert_eq!(rig.encoder_calls.load(Ordering::Relaxed), encodes);
    rig.finish()
}

#[test]
fn canonical_cancellation_drops_idle_production_preroll_before_encoding() -> TestResult {
    let sensor = SensorId::parse("sensor:a")?;
    let mut manifest = manifest(&["a"])?;
    manifest.semantic_observer.as_mut().ok_or("observer config missing")?
        .watch_contracts[0].mode = ObserverOperatingMode::MotionTriggeredBurst;
    let mut rig = Rig::new(manifest)?;
    // A fully masked, constant scene has no visible detection or motion wake.
    // It exercises idle derivative retention without claiming an observable image.
    let policy = PrivacyMaskPolicy::new(sensor.clone(), [32, 32], &[[0, 0, 32, 32]])?;
    rig.install_exact_policy(&sensor, &policy)?;
    // The first frame establishes the real motion baseline while the camera is
    // still Connecting; the following identical frames reach Streaming idle.
    ready_tick(&mut rig, std::slice::from_ref(&sensor), START_NS + 50_000_000, 1)?;
    assert_eq!(rig.supervisor.observer_producer_status().frames_submitted, 0);
    let admitted_at = admit_latest(&mut rig, std::slice::from_ref(&sensor))?;
    let before = rig.supervisor.observer_producer_status();
    assert_eq!(before.frames_submitted, 1);
    assert_eq!(before.retained_source_submissions, 1);
    assert!(rig.supervisor.observer_inputs.is_empty(),
        "this cancellation must exercise worker pre-roll after native custody completed");
    assert_eq!(before.pending_frames, 1);
    assert_eq!(before.pending_bytes, RESERVED_FRAME_BYTES as u64);
    assert_eq!(rig.encoder_calls.load(Ordering::Relaxed), 0,
        "identical quiet frames must remain unencoded in idle pre-roll");
    assert!(rig.witness.lock().map_err(|_| "witness poisoned")?.frames.is_empty());

    // Cancel canonical authority after admission, without using the manager's
    // shutdown method or constructing an observer input directly.
    rig.supervisor.regions.request_shutdown(TimestampNs(admitted_at + 1))?;
    assert!(rig.supervisor.regions.observer_cx()
        .is_cancel_requested(rig.supervisor.regions.region_tree())?);
    rig.supervisor.observer_manager.try_step_nonblocking(admitted_at + 1);
    let after = rig.supervisor.observer_producer_status();
    assert_eq!(after.pending_frames, 0);
    assert_eq!(after.pending_bytes, 0);
    assert_eq!(after.frames_submitted, before.frames_submitted);
    assert_eq!(rig.encoder_calls.load(Ordering::Relaxed), 0);
    assert!(rig.witness.lock().map_err(|_| "witness poisoned")?.frames.is_empty());

    // Cancellation also withdraws storage authority. Shutdown must still close
    // cameras and workers while reporting refused recorder-boundary publication.
    let shutdown = rig.supervisor.shutdown_graceful();
    assert!(shutdown.is_err());
    assert!(rig.controls.values().all(|control| control.active_session_count() == 0));
    Ok(())
}

#[test]
fn ordinary_motion_wake_preserves_quiet_preroll_then_sends_the_fresh_source_frame() -> TestResult {
    let sensor = SensorId::parse("sensor:a")?;
    let mut manifest = manifest(&["a"])?;
    manifest.semantic_observer.as_mut().ok_or("observer config missing")?
        .watch_contracts[0].mode = ObserverOperatingMode::MotionTriggeredBurst;
    manifest.semantic_observer.as_mut().ok_or("observer config missing")?
        .providers[0].deadline_ms = 4_000;
    let mut rig = Rig::new(manifest)?;
    // The retained mask leaves a visible strip large enough for the firewall and
    // a real motion wake; the first ordinary poll establishes its quiet baseline.
    let policy = PrivacyMaskPolicy::new(sensor.clone(), [32, 32], &[[0, 0, 24, 32]])?;
    rig.install_exact_policy(&sensor, &policy)?;
    ready_tick(&mut rig, std::slice::from_ref(&sensor), START_NS + 50_000_000, 1)?;
    let quiet_at = admit_latest(&mut rig, std::slice::from_ref(&sensor))?;
    let quiet = rig.supervisor.sensors.get(&sensor).ok_or("camera missing")?
        .ring.latest().ok_or("quiet source missing")?;
    assert_eq!(rig.supervisor.observer_producer_status().pending_frames, 1);
    assert_eq!(rig.encoder_calls.load(Ordering::Relaxed), 0);
    assert!(rig.witness.lock().map_err(|_| "witness poisoned")?.frames.is_empty());

    rig.controls.get(&sensor).ok_or("synthetic camera missing")?.inject_motion(
        ImageRect { x: 24, y: 0, width: 8, height: 32 },
        "person", 990_000, Some([28.0, 24.0]), 41,
    );
    let wake_at = quiet_at + 1_000_000_000;
    let report = rig.supervisor.step_tick(wake_at)?;
    assert!(report.frames_received > 0 && report.frames_committed > 0);
    let wake = rig.supervisor.sensors.get(&sensor).ok_or("camera missing")?
        .ring.latest().ok_or("wake source missing")?;
    assert!(wake.sequence > quiet.sequence);
    assert_ne!(wake.source_digest, quiet.source_digest);
    assert_eq!(rig.supervisor.observer_producer_status().frames_submitted, 2);
    // The ordinary worker's pacing admits the second pre-roll item on a later
    // turn. Neither frame is injected through the observer's raw-input API.
    rig.supervisor.observer_manager.try_step_nonblocking(wake_at + 1_000_000_000);
    let witness = rig.witness.lock().map_err(|_| "witness poisoned")?;
    assert_eq!(witness.frames.len(), 2, "a wake must not evict its preceding quiet frame");
    assert_eq!(witness.frames[0].key.source_frame_sequence, quiet.sequence);
    assert_eq!(witness.frames[0].key.source_frame_digest, quiet.source_digest);
    assert_eq!(witness.frames[0].pts_ns, quiet_at);
    assert_eq!(witness.frames[1].key.source_frame_sequence, wake.sequence);
    assert_eq!(witness.frames[1].key.source_frame_digest, wake.source_digest);
    assert_eq!(witness.frames[1].pts_ns, wake_at);
    assert_eq!(witness.frames[0].key.mask_binding_digest, witness.frames[1].key.mask_binding_digest);
    drop(witness);
    assert_eq!(rig.encoder_calls.load(Ordering::Relaxed), 2);
    let status = rig.supervisor.observer_producer_status();
    assert_eq!(status.pending_frames, 0);
    assert_eq!(status.pending_bytes, 0);
    rig.finish()
}

#[test]
fn expired_rights_or_closed_schedule_reset_live_work_once_then_empty_steps_are_idle() -> TestResult {
    let sensor = SensorId::parse("sensor:a")?;
    for scheduled in [false, true] {
        let mut manifest = manifest(&["a"])?;
        let watch = &mut manifest.semantic_observer.as_mut()
            .ok_or("observer config missing")?.watch_contracts[0];
        let (boundary, reason) = if scheduled {
            let minute_ns = 60_000_000_000_i128;
            let absolute_minute = START_NS.div_euclid(minute_ns);
            let start_minute = u16::try_from(absolute_minute.rem_euclid(1440))?;
            watch.schedule = Some(DailyScheduleWindow {
                start_minute,
                end_minute: (start_minute + 1) % 1440,
                utc_offset_minutes: 0,
            });
            watch.rights_lease_expires_at_ns = Some((START_NS + 120_000_000_000) as u64);
            ((absolute_minute + 1) * minute_ns, ObserverResetReason::SessionClosed)
        } else {
            let expiry = START_NS + 2_000_000_000;
            watch.rights_lease_expires_at_ns = Some(expiry as u64);
            (expiry, ObserverResetReason::FootageRightsExpired)
        };
        let mut rig = Rig::new(manifest)?;
        rig.install_policy(&sensor)?;
        admit_latest(&mut rig, std::slice::from_ref(&sensor))?;
        let before = rig.supervisor.observer_status_snapshot(1, false, None)
            .cameras.into_iter().find(|camera| camera.sensor_id == sensor.as_str())
            .ok_or("observer camera status missing")?;
        assert_eq!(before.frames_sent, 1);
        assert!(before.connected);
        assert!(rig.supervisor.observer_manager.try_step_nonblocking(boundary) > 0);
        let events = rig.supervisor.observer_manager.drain_events_nonblocking();
        let resets = events.iter().filter(|event| matches!(event,
            ObserverSupervisorEvent::CameraReset { sensor_id, reason: actual, .. }
                if sensor_id == sensor.as_str() && *actual == reason)).count();
        assert_eq!(resets, 1);
        let after = rig.supervisor.observer_status_snapshot(2, false, None)
            .cameras.into_iter().find(|camera| camera.sensor_id == sensor.as_str())
            .ok_or("observer camera status missing")?;
        assert_eq!(after.reset_count, before.reset_count + 1);
        assert_eq!(after.memory_epoch, before.memory_epoch + 1);
        assert!(!after.connected);
        for step in 1..=4 {
            assert_eq!(rig.supervisor.observer_manager.try_step_nonblocking(boundary + step), 0,
                "an empty inactive camera must stop reporting work");
            assert!(rig.supervisor.observer_manager.drain_events_nonblocking().is_empty(),
                "an empty inactive camera must stop publishing reset events");
            let stable = rig.supervisor.observer_status_snapshot(3, false, None)
                .cameras.into_iter().find(|camera| camera.sensor_id == sensor.as_str())
                .ok_or("observer camera status missing")?;
            assert_eq!(stable.reset_count, after.reset_count);
            assert_eq!(stable.memory_epoch, after.memory_epoch);
            assert_eq!(stable.frames_sent, after.frames_sent);
        }
        rig.finish()?;
    }
    Ok(())
}

#[test]
fn native_retention_revokes_idle_observer_source_before_encoding_and_new_sources_recover() -> TestResult {
    let sensor = SensorId::parse("sensor:a")?;
    let mut config = manifest(&["a"])?;
    config.retain_hot_ns = 1_000_000_000;
    let observers = config.semantic_observer.as_mut().ok_or("observer config missing")?;
    observers.watch_contracts[0].mode = ObserverOperatingMode::MotionTriggeredBurst;
    observers.providers[0].deadline_ms = 5_000;
    let mut rig = Rig::new(config)?;
    let policy = PrivacyMaskPolicy::new(sensor.clone(), [32, 32], &[[0, 0, 32, 32]])?;
    rig.install_exact_policy(&sensor, &policy)?;

    // Ordinary camera polling, masking, privacy publication and exact source proof
    // put a quiet derivative in the worker's pre-roll. It is not a raw test input.
    ready_tick(&mut rig, std::slice::from_ref(&sensor), START_NS + 50_000_000, 1)?;
    let admitted_at = admit_latest(&mut rig, std::slice::from_ref(&sensor))?;
    let source = rig.supervisor.sensors.get(&sensor).ok_or("camera missing")?
        .ring.latest().ok_or("retained source missing")?;
    let before = rig.supervisor.observer_producer_status();
    assert_eq!(before.frames_submitted, 1);
    assert_eq!(before.pending_frames, 1);
    assert!(rig.supervisor.observer_inputs.is_empty());
    assert_eq!(rig.encoder_calls.load(Ordering::Relaxed), 0);

    // Deletion happens inside the native storage owner while the request deadline,
    // source age, watch, credentials and canonical observer region are still valid.
    let retired_at = admitted_at + 2_000_000_000;
    let maintenance = rig.supervisor.storage.run_maintenance_tick(
        rig.supervisor.regions.storage_pack_cx(),
        rig.supervisor.regions.region_tree(),
        TimestampNs(retired_at),
        false,
    )?;
    assert!(maintenance.evicted_imports > 0, "the source must actually be retired");
    assert!(rig.supervisor.storage.verify_snapshot_source(
        &source,
        crate::CameraAdapterKind::Synthetic,
        rig.supervisor.regions.storage_pack_cx(),
        rig.supervisor.regions.region_tree(),
    )?.is_none());
    assert!(!rig.supervisor.regions.observer_cx()
        .is_cancel_requested(rig.supervisor.regions.region_tree())?);

    rig.supervisor.observer_manager.try_step_nonblocking(retired_at);
    let after = rig.supervisor.observer_producer_status();
    assert_eq!(after.pending_frames, 0);
    assert_eq!(after.pending_bytes, 0);
    assert_eq!(after.frames_expired, before.frames_expired,
        "source deletion, rather than the request deadline, must revoke the ticket");
    assert_eq!(rig.encoder_calls.load(Ordering::Relaxed), 0);
    assert!(rig.witness.lock().map_err(|_| "witness poisoned")?.frames.is_empty());
    assert!(rig.supervisor.observer_manager.drain_events_nonblocking().iter().any(|event| {
        matches!(event, ObserverSupervisorEvent::FrameRefused { sensor_id, .. }
            if sensor_id == sensor.as_str())
    }));

    // The deletion fence is not a permanent camera hold. A new retained source can
    // obtain a new token, without reusing the retired frame or its old proof.
    ready_tick(&mut rig, std::slice::from_ref(&sensor), retired_at + 100_000_000, 1)?;
    let recovered = rig.supervisor.observer_producer_status();
    assert_eq!(recovered.frames_submitted, before.frames_submitted + 1);
    assert_eq!(recovered.pending_frames, 1);
    assert_eq!(rig.encoder_calls.load(Ordering::Relaxed), 0);
    rig.finish()
}

#[test]
fn manifest_price_expiry_discards_quiet_production_preroll_before_encoding() -> TestResult {
    let sensor = SensorId::parse("sensor:a")?;
    let price_until = START_NS + 500_000_000;
    let mut config = manifest(&["a"])?;
    let observers = config.semantic_observer.as_mut().ok_or("observer config missing")?;
    observers.watch_contracts[0].mode = ObserverOperatingMode::MotionTriggeredBurst;
    observers.providers[0].deadline_ms = 5_000;
    // The declared zero marginal price matches this owner-LAN witness factory.
    // Its finite validity must still bound a real production ticket.
    observers.providers[0].pricing = Some(ObserverProviderPricing {
        pricing_id: "owner-lan-price-expiry".to_owned(),
        valid_from_ns: START_NS as u64,
        valid_until_ns: price_until as u64,
        rate_card: RateCard::FreeLocal,
    });
    let rights_until = observers.watch_contracts[0].rights_lease_expires_at_ns
        .ok_or("footage rights expiry missing")?;
    let operation_deadline_ms = observers.providers[0].deadline_ms;
    let mut rig = Rig::new(config)?;
    let policy = PrivacyMaskPolicy::new(sensor.clone(), [32, 32], &[[0, 0, 32, 32]])?;
    rig.install_exact_policy(&sensor, &policy)?;

    // Build the baseline and retained source through ordinary camera ticks. A
    // constant fully masked image remains in quiet pre-roll without a motion wake.
    ready_tick(&mut rig, std::slice::from_ref(&sensor), START_NS + 50_000_000, 1)?;
    let admitted_at = admit_latest(&mut rig, std::slice::from_ref(&sensor))?;
    assert!(admitted_at < price_until);
    assert!(price_until < i128::from(rights_until));
    assert!(price_until < admitted_at + i128::from(operation_deadline_ms) * 1_000_000);
    let source = rig.supervisor.sensors.get(&sensor).ok_or("camera missing")?
        .ring.latest().ok_or("retained source missing")?;
    let before = rig.supervisor.observer_producer_status();
    assert_eq!(before.frames_submitted, 1);
    assert_eq!(before.retained_source_submissions, 1);
    assert_eq!(before.pending_frames, 1);
    assert_eq!(before.pending_bytes, RESERVED_FRAME_BYTES as u64);
    assert!(rig.supervisor.observer_inputs.is_empty(),
        "the expiry must exercise worker pre-roll after native source custody completed");
    assert_eq!(rig.encoder_calls.load(Ordering::Relaxed), 0);

    rig.supervisor.observer_manager.try_step_nonblocking(price_until - 1);
    let still_valid = rig.supervisor.observer_producer_status();
    assert_eq!(still_valid.pending_frames, 1,
        "a current price must preserve the quiet production frame until its boundary");
    assert_eq!(still_valid.pending_bytes, before.pending_bytes);
    assert_eq!(still_valid.frames_expired, before.frames_expired);
    assert!(!rig.supervisor.regions.observer_cx()
        .is_cancel_requested(rig.supervisor.regions.region_tree())?);
    assert!(rig.supervisor.storage.verify_snapshot_source(
        &source,
        crate::CameraAdapterKind::Synthetic,
        rig.supervisor.regions.storage_pack_cx(),
        rig.supervisor.regions.region_tree(),
    )?.is_some(), "the exact native source must remain retained at price expiry");

    // Advance only the worker clock: no replacement frame, source deletion,
    // privacy reset, raw observer input, or synthetic motion releases this slot.
    rig.supervisor.observer_manager.try_step_nonblocking(price_until);
    let expired = rig.supervisor.observer_producer_status();
    assert_eq!(expired.frames_submitted, before.frames_submitted);
    assert_eq!(expired.pending_frames, 0);
    assert_eq!(expired.pending_bytes, 0);
    assert_eq!(expired.frames_expired, before.frames_expired + 1,
        "the manifest price boundary must expire the ticket before its operation deadline");
    assert_eq!(rig.encoder_calls.load(Ordering::Relaxed), 0);
    let witness = rig.witness.lock().map_err(|_| "witness poisoned")?;
    assert!(witness.opened_sensors.is_empty());
    assert!(witness.attempted_sensors.is_empty());
    assert!(witness.frames.is_empty());
    drop(witness);
    assert!(rig.supervisor.observer_manager.drain_events_nonblocking().iter().any(|event| {
        matches!(event, ObserverSupervisorEvent::FrameRefused { sensor_id, .. }
            if sensor_id == sensor.as_str())
    }));
    rig.finish()
}
