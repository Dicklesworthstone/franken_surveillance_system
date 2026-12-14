#![forbid(unsafe_code)]
//! Source-bound masked handoff and ordinary supervisor tick admission.
//!
//! Semantic plane: `"support"`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use fss_core::StreamId;
use fss_core::semantic_observer::{ObserverExecutionTier, ObserverResetReason};
use fss_pack::{MediaCodec, PACK_KIND_METADATA, PackObjectInput};
use fss_reference::ingest::model_pool::FramePixelInput;
use fss_reference::ingest::privacy_mask::{
    MASK_FILL_LUMA, PrivacyMaskPolicy, RetainedMaskPolicy,
};
use fss_reference::observer_cognition::local_fmpk::LOCAL_FMPK_DRIVER_ID;
use fss_reference::observer_net::firewall::{EgressCoverageGate, EgressMediaGate};

use super::*;
use crate::observer_manifest::{ObserverBudgetConfig, ObserverProviderEntry, ObserverSiteConfig};
use crate::observer_supervisor::{
    MaskEpochBarrier, ObserverBackendError, ObserverBackendFactory, ObserverBackendSession,
    ObserverEncodedPayload, ObserverInboundBeat, ObserverSessionManager, ObserverWorkerLease,
    PreRollRawSlot,
};
use crate::{
    DaemonStartConfig, PerceptionConfig, PerceptionEngine, SensorDriver, SiteManifest,
    SyntheticCameraControl, SyntheticCameraDriver, SyntheticFrameSpec,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const START_NS: i128 = 1_700_000_000_000_000_000;
type CapturedFrames = Arc<Mutex<Vec<(PreRollSlotKey, Vec<u8>)>>>;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> std::io::Result<Self> {
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "fss-supervisor-observer-input-{}-{sequence}", std::process::id(),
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

fn manifest() -> TestResult<SiteManifest> {
    Ok(SiteManifest::parse_json(r#"{
        "schema":"fss.site_manifest.v1", "site_id":"observer-input-test",
        "cameras":[
            {"sensor_id":"sensor:a", "adapter":"synthetic", "endpoint":"synthetic://a",
             "zone_id":"entry", "dimensions":[32,32], "failure_domains":["power:a"],
             "gop_frames":1},
            {"sensor_id":"sensor:b", "adapter":"synthetic", "endpoint":"synthetic://b",
             "zone_id":"entry", "dimensions":[32,32], "failure_domains":["power:b"],
             "gop_frames":1}
        ],
        "topology":{"shared_zones":[
            {"zone_id":"entry", "cameras":["sensor:a","sensor:b"],
             "max_separation_ns":5000000000}
        ]}
    }"#)?)
}

fn mask() -> TestResult<MaskBinding> {
    let policy = PrivacyMaskPolicy::new(
        SensorId::parse("sensor:a")?, [32, 32], &[[0, 0, 16, 32]],
    )?;
    Ok(MaskBinding::Policy(Box::new(RetainedMaskPolicy {
        digest: policy.digest(),
        policy,
        generation: 1,
    })))
}

fn frame(sequence: u64, channels: u8) -> TestResult<CameraFrame> {
    let encoded_payload = format!("observer-input-test:{sequence}").into_bytes();
    let pixels = vec![80; 32 * 32 * usize::from(channels)];
    Ok(CameraFrame {
        sensor_id: SensorId::parse("sensor:a")?,
        stream_generation: 1,
        stream_id: StreamId::parse("stream:observer-input:1")?,
        sequence,
        media_pts_ns: i128::from(sequence) * 100_000_000,
        host_receive_ns: START_NS + i128::from(sequence) * 100_000_000,
        rtt_jitter_ns: 0,
        node_clock_uncertainty_ns: 0,
        codec: MediaCodec::Mjpeg,
        is_keyframe: true,
        discontinuity_before: false,
        dimensions: [32, 32],
        source_digest: ContentDigest::sha256(&encoded_payload),
        encoded_payload,
        pixels: if channels == 1 {
            FramePixelInput::Luma { pixels }
        } else {
            FramePixelInput::Rgb { pixels }
        },
        zone_id: "entry".to_owned(),
        synthetic_detections: Vec::new(),
    })
}

fn engine(binding: MaskBinding) -> TestResult<PerceptionEngine> {
    let mut engine = PerceptionEngine::new(&manifest()?, PerceptionConfig::default())?;
    engine.synchronize_privacy(&BTreeMap::from([
        (SensorId::parse("sensor:a")?, binding),
        (SensorId::parse("sensor:b")?, MaskBinding::NoPolicy),
    ]))?;
    Ok(engine)
}

fn contract() -> ObserverWatchContractEntry {
    ObserverWatchContractEntry {
        contract_id: "observer-input-watch".to_owned(),
        sensor_id: "sensor:a".to_owned(),
        mode: ObserverOperatingMode::LocalOnly,
        provider_chain: vec!["local-input-test".to_owned()],
        allow_tier_escalation_to_cloud: false,
        min_dwell_before_failback_secs: 120,
        target_fps_millihz: 1_000,
        heartbeat_interval_ms: 1_000,
        idle_quiesce_secs: 30,
        max_gap_for_memory_ns: 10_000_000_000,
        pre_roll_max_frames: 0,
        pre_roll_max_bytes: 0,
        pre_roll_frame_budget_bytes: 64 * 1024,
        schedule: None,
        extra_mask_digests: Vec::new(),
        osd_ignore_digest: ObserverWatchContractEntry::empty_osd_ignore_digest(),
        high_loss: false,
        revoked: false,
        rights_lease_expires_at_ns: Some((START_NS + 60_000_000_000) as u64),
    }
}

fn admission() -> ObserverFrameAdmission {
    ObserverFrameAdmission {
        mask_epoch: 1,
        watch_contract: contract(),
        provider_id: "local-input-test".to_owned(),
        estimated_cost_micro_usd: 0,
        deadline_ms: 1_000,
        credential_expires_at_ns: None,
    }
}

fn handoff(channels: u8) -> TestResult<(CameraFrame, PrivacyMaskedFrame, PerceptionTickOutcome)> {
    let source = frame(1, channels)?;
    let selected = BTreeSet::from([(source.sensor_id.clone(), source.sequence)]);
    let (outcome, mut handoff) = engine(mask()?)?.process_frames_with_observer_handoff(
        &[Arc::new(source.clone())], &selected,
    )?;
    Ok((
        source,
        handoff.pop().ok_or("missing masked handoff")?,
        outcome.ok_or("missing perception outcome")?,
    ))
}

#[test]
fn observer_handoff_reuses_both_masked_input_formats_without_changing_perception() -> TestResult {
    for channels in [1, 3] {
        let (source, masked, outcome) = handoff(channels)?;
        assert_eq!(masked.receipt, outcome.privacy_receipts[0]);
        assert_eq!(
            ContentDigest::sha256(masked.pixels.as_slice()),
            masked.receipt.masked_pixels_digest,
        );
        let control = engine(mask()?)?.process_frames(&[Arc::new(source.clone())])?
            .ok_or("control outcome")?;
        assert_eq!(control.batch_receipt.batch_digest, outcome.batch_receipt.batch_digest);
        assert_eq!(control.receipt_digest, outcome.receipt_digest);
        let input = prepare_observer_input(masked, &source, &mask()?, &admission(), false)?;
        assert_eq!(input.key.source_frame_digest, source.source_digest);
        assert_eq!(input.key.source_frame_sequence, source.sequence);
        assert_eq!(input.pts_ns, source.host_receive_ns);
        assert_eq!(input.key.source_dims, (32, 32));
        assert_eq!(input.masked_downscaled_rgb.len(), 32 * 32 * 3);
        for row in 0..32 {
            let row = &input.masked_downscaled_rgb[row * 32 * 3..(row + 1) * 32 * 3];
            assert!(row[..16 * 3].iter().all(|value| *value == MASK_FILL_LUMA));
            assert!(row[16 * 3..].iter().all(|value| *value == 80));
        }
        assert!(source.pixels.as_bytes().iter().all(|value| *value == 80));
        assert_eq!(ContentDigest::sha256(&source.encoded_payload), source.source_digest);
    }
    Ok(())
}

#[test]
fn no_policy_never_produces_an_observer_derivative() -> TestResult {
    let source = Arc::new(frame(1, 1)?);
    let selected = BTreeSet::from([(source.sensor_id.clone(), source.sequence)]);
    let (outcome, handoff) = engine(MaskBinding::NoPolicy)?
        .process_frames_with_observer_handoff(&[source], &selected)?;
    assert!(outcome.is_some(), "ordinary perception remains available");
    assert!(handoff.is_empty(), "NoPolicy is not a redaction receipt");
    Ok(())
}

#[test]
fn observer_handoff_has_an_independent_total_frame_bound() -> TestResult {
    let frames: Vec<_> = (1..=24)
        .map(|sequence| frame(sequence, 1).map(Arc::new))
        .collect::<TestResult<_>>()?;
    let selected = frames.iter()
        .map(|frame| (frame.sensor_id.clone(), frame.sequence))
        .collect();
    let (outcome, handoff) = engine(mask()?)?
        .process_frames_with_observer_handoff(&frames, &selected)?;
    assert!(outcome.is_some());
    assert_eq!(handoff.len(), MAX_OBSERVER_HANDOFF_FRAMES);
    assert!(handoff.iter().map(|frame| frame.pixels.len() * 3).sum::<usize>()
        <= MAX_OBSERVER_HANDOFF_BYTES);
    assert!(frames.iter().all(|frame| {
        frame.pixels.as_bytes().iter().all(|value| *value == 80)
    }));
    Ok(())
}

#[test]
fn changed_pixels_source_or_mask_generation_refuse_before_enqueue() -> TestResult {
    let (source, mut masked, _) = handoff(1)?;
    masked.pixels[0] ^= 1;
    assert_eq!(
        prepare_observer_input(masked, &source, &mask()?, &admission(), false).err(),
        Some("observer_mask_receipt_mismatch"),
    );
    let (mut source, masked, _) = handoff(3)?;
    source.stream_generation += 1;
    assert_eq!(
        prepare_observer_input(masked, &source, &mask()?, &admission(), false).err(),
        Some("observer_mask_receipt_mismatch"),
    );
    let (source, masked, _) = handoff(1)?;
    let mut changed = mask()?;
    if let MaskBinding::Policy(policy) = &mut changed {
        policy.generation += 1;
    }
    assert_eq!(
        prepare_observer_input(masked, &source, &changed, &admission(), false).err(),
        Some("observer_mask_receipt_mismatch"),
    );
    Ok(())
}

#[test]
fn unsupported_masks_investigation_and_byte_limits_do_not_create_observer_input() -> TestResult {
    let (source, masked, _) = handoff(1)?;
    let mut limited = admission();
    limited.watch_contract.pre_roll_frame_budget_bytes = 1_024;
    assert_eq!(
        prepare_observer_input(masked, &source, &mask()?, &limited, false).err(),
        Some("observer_frame_budget_exhausted"),
    );
    let (source, masked, _) = handoff(1)?;
    let mut extra = admission();
    extra.watch_contract.extra_mask_digests.push(ContentDigest::sha256(b"unapplied-mask"));
    assert_eq!(
        prepare_observer_input(masked, &source, &mask()?, &extra, false).err(),
        Some("observer_extra_mask_material_unavailable"),
    );
    let mut investigation = admission();
    investigation.watch_contract.mode = ObserverOperatingMode::InvestigationOnDemand;
    assert_eq!(
        validate_supported_contract(&investigation),
        Err("observer_investigation_inactive"),
    );
    assert!(rgb_byte_len([0, 32]).is_none());
    assert!(rgb_byte_len([u32::MAX, u32::MAX]).is_none());
    Ok(())
}

struct LocalTestFactory {
    pushes: Arc<AtomicU64>,
}

struct LocalTestSession {
    session_id: String,
    pushes: Arc<AtomicU64>,
}

impl ObserverBackendFactory for LocalTestFactory {
    fn frame_cost_bound(
        &self,
        provider: &ObserverProviderEntry,
    ) -> Result<Option<u64>, ObserverBackendError> {
        Ok((provider.tier == ObserverExecutionTier::LocalPureRustFmpk
            && provider.driver_id == LOCAL_FMPK_DRIVER_ID).then_some(0))
    }

    fn open_session(
        &mut self,
        provider: &ObserverProviderEntry,
        _sensor_id: &str,
        session_id: &str,
        _memory_epoch: u64,
        _lease: Option<&ObserverWorkerLease>,
        _deadline_ms: u32,
        cancel: &dyn Fn() -> bool,
    ) -> Result<Box<dyn ObserverBackendSession>, ObserverBackendError> {
        if cancel() || provider.tier != ObserverExecutionTier::LocalPureRustFmpk {
            return Err(ObserverBackendError::Fatal("test_local_session_refused".to_owned()));
        }
        Ok(Box::new(LocalTestSession {
            session_id: session_id.to_owned(),
            pushes: Arc::clone(&self.pushes),
        }))
    }
}

impl ObserverBackendSession for LocalTestSession {
    fn session_id(&self) -> &str {
        &self.session_id
    }

    fn abort_handle(&self) -> Option<TcpStream> {
        None
    }

    fn push_encoded(
        &mut self,
        _slot: &PreRollRawSlot,
        payload: ObserverEncodedPayload,
        barrier: &MaskEpochBarrier,
        expected_epoch: u64,
        _deadline_ms: u32,
    ) -> Result<u64, ObserverBackendError> {
        if barrier.load_epoch() != expected_epoch {
            return Err(ObserverBackendError::StaleMaskEpoch);
        }
        if payload.redacted_frame.is_none() {
            return Err(ObserverBackendError::Fatal("test_redaction_required".to_owned()));
        }
        self.pushes.fetch_add(1, Ordering::AcqRel);
        Ok(0)
    }

    fn poll_beat(&mut self) -> Result<Option<ObserverInboundBeat>, ObserverBackendError> {
        Ok(None)
    }

    fn close_graceful(&mut self, _reason: ObserverResetReason, _drain_ms: u64) {}
}

fn observer_config() -> ObserverSiteConfig {
    ObserverSiteConfig {
        providers: vec![ObserverProviderEntry {
            provider_id: "local-input-test".to_owned(),
            driver_id: LOCAL_FMPK_DRIVER_ID.to_owned(),
            endpoint: "local://input-test".to_owned(),
            model: ContentDigest::sha256(b"scripted-local-input-test").to_string(),
            tier: ObserverExecutionTier::LocalPureRustFmpk,
            secret_ref: None,
            tls_ca_bundle_path: None,
            allow_provider_logging: false,
            is_respan_gateway: false,
            prefer_binary_ws: false,
            deadline_ms: 1_000,
            reasoning_budget_ms: 0,
            revoked: false,
            pricing: None,
        }],
        budget: ObserverBudgetConfig::default(),
        watch_contracts: vec![contract()],
    }
}

fn supervisor(
    dir: &TempDir,
    with_mask: bool,
) -> TestResult<(
    DaemonSupervisor,
    CapturedFrames,
    Arc<AtomicU64>,
    Vec<Arc<SyntheticCameraControl>>,
)> {
    supervisor_with_startup_observers(dir, with_mask, Some(observer_config()))
}

fn supervisor_with_startup_observers(
    dir: &TempDir,
    with_mask: bool,
    startup_observers: Option<ObserverSiteConfig>,
) -> TestResult<(
    DaemonSupervisor,
    CapturedFrames,
    Arc<AtomicU64>,
    Vec<Arc<SyntheticCameraControl>>,
)> {
    let mut manifest = manifest()?;
    manifest.deployment_root = dir.0.clone();
    // Region grants must come from a finite, declared startup lease.
    // Installing a scripted worker never manufactures observer authority.
    manifest.semantic_observer = startup_observers;
    let mut drivers: BTreeMap<SensorId, Box<dyn SensorDriver>> = BTreeMap::new();
    let mut controls = Vec::new();
    for entry in &manifest.cameras {
        let control = SyntheticCameraControl::new(entry.sensor_id.clone());
        controls.push(Arc::clone(&control));
        drivers.insert(
            entry.sensor_id.clone(),
            Box::new(SyntheticCameraDriver::new(entry, control)),
        );
    }
    let mut start = DaemonStartConfig::new(manifest);
    start.custom_drivers = drivers;
    start.started_at_ns = START_NS;
    start.enable_ipc = false;
    let mut supervisor = DaemonSupervisor::start(start)?;
    let binding = if with_mask { mask()? } else { MaskBinding::NoPolicy };
    if let MaskBinding::Policy(retained) = &binding {
        supervisor.storage.pack_store().append_batch(&[PackObjectInput::new(
            PACK_KIND_METADATA, 0, &retained.policy.to_bytes(),
        )])?;
        supervisor.storage.declare_privacy_policy_for_test(
            &supervisor.regions, retained.policy.sensor_id(), retained.digest,
        )?;
    }
    let captures: CapturedFrames = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&captures);
    let pushes = Arc::new(AtomicU64::new(0));
    let encoder = Box::new(move |slot: &PreRollRawSlot| {
        let firewall = EgressFirewallPolicy::default();
        let redacted = EgressMediaGate::prepare(
            SensorId::parse("sensor:a").map_err(|error| error.to_string())?,
            slot.masked_downscaled_rgb.as_slice(),
            slot.key.source_dims.0,
            slot.key.source_dims.1,
            slot.key.source_frame_digest,
            EgressCoverageGate::PrivacyMasked,
            &binding,
            slot.mask_epoch,
            &firewall,
        ).map_err(|error| error.error_code().to_owned())?;
        captured.lock().map_err(|_| "capture_lock".to_owned())?
            .push((slot.key, slot.masked_downscaled_rgb.to_vec()));
        Ok(ObserverEncodedPayload {
            jpeg_bytes: Zeroizing::new(redacted.as_redacted_jpeg_for_preview().to_vec()),
            redacted_frame: Some(redacted),
            opt_out_requested: true,
        })
    });
    // Establish ordinary source continuity before installing the scripted local worker.
    supervisor.step_tick(START_NS + 100_000_000)?;
    supervisor.observer_manager = ObserverSessionManager::new_sync(
        dir.0.clone(), Some(observer_config()), START_NS,
        Box::new(LocalTestFactory { pushes: Arc::clone(&pushes) }),
        encoder, None,
    )?;
    assert!(supervisor.observer_manager.bind_source_cancellation(
        supervisor.regions.observer_cancel_signal(),
    ));
    Ok((supervisor, captures, pushes, controls))
}

#[test]
fn ordinary_tick_admits_one_opted_in_masked_source_and_keeps_probes_out() -> TestResult {
    let dir = TempDir::new()?;
    let (mut supervisor, captures, pushes, _controls) = supervisor(&dir, true)?;
    let tick = supervisor.step_tick(START_NS + 200_000_000)?;
    assert!(tick.frames_received >= 2);
    assert!(tick.frames_committed >= 2);
    assert!(tick.perception_privacy_refusal.is_none());
    assert_eq!(pushes.load(Ordering::Acquire), 1);
    let sensor = SensorId::parse("sensor:a")?;
    let source = supervisor.sensors.get(&sensor).ok_or("sensor")?
        .ring.latest().ok_or("source")?;
    let original = source.pixels.as_bytes().to_vec();
    let mut expected_rgb = match &source.pixels {
        FramePixelInput::Luma { pixels } => pixels.iter()
            .flat_map(|value| [*value; 3]).collect(),
        FramePixelInput::Rgb { pixels } => pixels.clone(),
    };
    mask()?.apply_rgb(&mut expected_rgb, source.dimensions)?;
    {
        let captured = captures.lock().map_err(|_| "capture lock")?;
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].0.source_frame_digest, source.source_digest);
        assert_eq!(captured[0].0.stream_generation, source.stream_generation);
        assert_eq!(captured[0].1, expected_rgb);
    }
    assert_eq!(source.pixels.as_bytes(), original);
    supervisor.run_privacy_perception(&[Arc::clone(&source)], true)?;
    supervisor.observer_manager.try_step_nonblocking(START_NS + 200_000_000);
    assert_eq!(pushes.load(Ordering::Acquire), 1, "retained probes cannot create a new feed");
    let status = supervisor.observer_manager.status_snapshot(1, true, None);
    assert_eq!(status.total_bytes_sent, 0);
    assert!(status.egress_audit_records.is_empty(), "local inference is not network egress");
    Ok(())
}

#[test]
fn ordinary_tick_cannot_enable_observers_outside_the_startup_sensor_or_model_scope() -> TestResult {
    for changed_model in [false, true] {
        let dir = TempDir::new()?;
        let startup = changed_model.then(observer_config);
        let (mut supervisor, captures, pushes, _controls) =
            supervisor_with_startup_observers(&dir, true, startup)?;
        let mut current = observer_config();
        if changed_model {
            current.providers[0].model = ContentDigest::sha256(b"ungranted-replacement").to_text();
        }
        // A later enable or replacement may update the manifest and manager, but
        // cannot broaden the region's exact startup resource scopes.
        supervisor.manifest.semantic_observer = Some(current.clone());
        supervisor.observer_manager.on_manifest_reloaded(
            Some(&current), START_NS + 150_000_000,
        );
        supervisor.observer_manager.try_step_nonblocking(START_NS + 150_000_000);
        let sensor = SensorId::parse("sensor:a")?;
        let selected = supervisor.observer_manager.frame_admission(
            sensor.as_str(), START_NS + 200_000_000,
        )?;
        assert_eq!(
            supervisor.require_observer_authority(&sensor, &selected),
            Err(if changed_model {
                "observer_model_scope_refused"
            } else {
                "observer_media_scope_refused"
            }),
        );
        let tick = supervisor.step_tick(START_NS + 200_000_000)?;
        assert!(tick.frames_received >= 2);
        assert!(tick.frames_committed >= 2);
        assert!(tick.perception_privacy_refusal.is_none());
        assert!(supervisor.observer_inputs.is_empty());
        assert_eq!(pushes.load(Ordering::Acquire), 0);
        assert!(captures.lock().map_err(|_| "capture lock")?.is_empty());
    }
    Ok(())
}

#[test]
fn pending_inputs_erase_before_custody_reads_after_observer_cancellation() -> TestResult {
    let dir = TempDir::new()?;
    let (mut supervisor, captures, pushes, _controls) = supervisor(&dir, true)?;
    let sensor = SensorId::parse("sensor:a")?;
    supervisor.sensors.get_mut(&sensor).ok_or("sensor")?.entry.gop_frames = 3;
    supervisor.step_tick(START_NS + 200_000_000)?;
    assert!(!supervisor.observer_inputs.is_empty());
    supervisor.regions.request_shutdown(fss_core::TimestampNs(START_NS + 200_000_001))?;
    assert_eq!(
        supervisor.require_observer_authority(&sensor, &admission()),
        Err("observer_authority_cancelled"),
    );
    supervisor.retry_pending_observer_frames();
    assert!(supervisor.observer_inputs.is_empty());
    assert_eq!(pushes.load(Ordering::Acquire), 0);
    assert!(captures.lock().map_err(|_| "capture lock")?.is_empty());
    Ok(())
}

#[test]
fn ordinary_tick_without_a_retained_mask_keeps_ingesting_but_never_encodes() -> TestResult {
    let dir = TempDir::new()?;
    let (mut supervisor, captures, pushes, _controls) = supervisor(&dir, false)?;
    let tick = supervisor.step_tick(START_NS + 200_000_000)?;
    assert!(tick.frames_received >= 2);
    assert!(tick.frames_committed >= 2);
    assert!(tick.perception_privacy_refusal.is_none());
    assert_eq!(pushes.load(Ordering::Acquire), 0);
    assert!(captures.lock().map_err(|_| "capture lock")?.is_empty());
    Ok(())
}

#[test]
fn ordinary_tick_refuses_expired_or_oversized_watch_without_harming_second_camera() -> TestResult {
    for expired in [false, true] {
        let dir = TempDir::new()?;
        let (mut supervisor, captures, pushes, _controls) = supervisor(&dir, true)?;
        let mut config = observer_config();
        if expired {
            config.watch_contracts[0].rights_lease_expires_at_ns =
                Some((START_NS + 150_000_000) as u64);
        } else {
            config.watch_contracts[0].pre_roll_frame_budget_bytes = 1_024;
        }
        supervisor.observer_manager.on_manifest_reloaded(
            Some(&config), START_NS + 150_000_000,
        );
        supervisor.observer_manager.try_step_nonblocking(START_NS + 150_000_000);
        let tick = supervisor.step_tick(START_NS + 200_000_000)?;
        assert!(tick.frames_received >= 2);
        assert!(tick.frames_committed >= 2);
        assert!(tick.perception_privacy_refusal.is_none());
        assert_eq!(pushes.load(Ordering::Acquire), 0);
        assert!(captures.lock().map_err(|_| "capture lock")?.is_empty());
    }
    Ok(())
}

#[test]
fn pending_source_survives_gop_closure_while_the_newest_frame_is_still_unretained() -> TestResult {
    let dir = TempDir::new()?;
    let (mut supervisor, captures, pushes, controls) = supervisor(&dir, true)?;
    let sensor = SensorId::parse("sensor:a")?;
    supervisor.sensors.get_mut(&sensor).ok_or("sensor")?.entry.gop_frames = 3;
    supervisor.step_tick(START_NS + 200_000_000)?;
    assert_eq!(pushes.load(Ordering::Acquire), 0);
    let pending = supervisor.observer_inputs.pending.get(&sensor).ok_or("pending frame")?;
    let expected_sequence = pending.source.sequence;
    let expected_digest = pending.source.source_digest;
    assert!(pending.resident_bytes > pending.masked.pixels.len());
    // Closing [2,3,4] and starting [5] in the same tick reproduces the native
    // keyframe boundary: the newest input is not in the newly published GOP.
    for _ in 0..3 {
        controls[0].push_spec(SyntheticFrameSpec::Quiescent { is_keyframe: false });
    }
    supervisor.step_tick(START_NS + 300_000_000)?;
    assert_eq!(pushes.load(Ordering::Acquire), 1);
    assert!(supervisor.observer_inputs.is_empty());
    let captured = captures.lock().map_err(|_| "capture lock")?;
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].0.source_frame_sequence, expected_sequence);
    assert_eq!(captured[0].0.source_frame_digest, expected_digest);
    let latest = supervisor.sensors.get(&sensor).ok_or("sensor")?
        .ring.latest().ok_or("latest source")?;
    assert!(latest.sequence > expected_sequence);
    assert_ne!(latest.source_digest, expected_digest);
    Ok(())
}

#[test]
fn an_idle_tick_retries_published_pending_source_without_a_new_perception_epoch() -> TestResult {
    let dir = TempDir::new()?;
    let (mut supervisor, captures, pushes, controls) = supervisor(&dir, true)?;
    let sensor = SensorId::parse("sensor:a")?;
    supervisor.sensors.get_mut(&sensor).ok_or("sensor")?.entry.gop_frames = 3;
    supervisor.step_tick(START_NS + 200_000_000)?;
    assert!(!supervisor.observer_inputs.is_empty());
    // Simulate the existing source owner completing publication between ticks.
    // The observer path itself never requests this flush.
    supervisor.storage.flush_camera_gop(
        &sensor, crate::CameraAdapterKind::Synthetic,
        supervisor.regions.storage_ledger_cx(), supervisor.regions.region_tree(),
    )?;
    for control in controls {
        control.push_spec(SyntheticFrameSpec::Stall);
    }
    let tick = supervisor.step_tick(START_NS + 300_000_000)?;
    assert_eq!(tick.frames_received, 0);
    assert_eq!(pushes.load(Ordering::Acquire), 1);
    assert_eq!(captures.lock().map_err(|_| "capture lock")?.len(), 1);
    assert!(supervisor.observer_inputs.is_empty());
    Ok(())
}

#[test]
fn gop_custody_wait_can_exceed_request_deadline_before_a_fresh_request_is_admitted() -> TestResult {
    let dir = TempDir::new()?;
    let (mut supervisor, captures, pushes, controls) = supervisor(&dir, true)?;
    let sensor = SensorId::parse("sensor:a")?;
    supervisor.sensors.get_mut(&sensor).ok_or("sensor")?.entry.gop_frames = 3;
    let captured_at = START_NS + 200_000_000;
    supervisor.step_tick(captured_at)?;
    assert_eq!(pushes.load(Ordering::Acquire), 0);
    let pending = supervisor.observer_inputs.pending.get(&sensor).ok_or("pending source")?;
    let expected_sequence = pending.source.sequence;
    let expected_digest = pending.source.source_digest;
    let request_ns = i128::from(pending.admission.deadline_ms) * 1_000_000;
    let publish_at = captured_at + request_ns + 300_000_000;
    assert!(publish_at - captured_at < MAX_OBSERVER_PENDING_AGE_NS);
    assert!(publish_at - captured_at < pending.admission.watch_contract.max_gap_for_memory_ns);

    // Ordinary non-keyframe capture closes [2,3,4] and starts [5]. No observer
    // request existed during the wait, so its deadline starts after source proof.
    for _ in 0..3 {
        controls[0].push_spec(SyntheticFrameSpec::Quiescent { is_keyframe: false });
    }
    let tick = supervisor.step_tick(publish_at)?;
    assert!(tick.frames_committed >= 3);
    assert!(tick.perception_privacy_refusal.is_none());
    assert_eq!(pushes.load(Ordering::Acquire), 1);
    assert!(supervisor.observer_inputs.is_empty());
    let captured = captures.lock().map_err(|_| "capture lock")?;
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].0.source_frame_sequence, expected_sequence);
    assert_eq!(captured[0].0.source_frame_digest, expected_digest);
    let latest = supervisor.sensors.get(&sensor).ok_or("sensor")?
        .ring.latest().ok_or("latest source")?;
    assert!(latest.sequence > expected_sequence);
    assert_ne!(latest.source_digest, expected_digest);
    Ok(())
}

#[test]
fn pending_inputs_drop_on_generation_expiry_or_revocation_before_observer_inference() -> TestResult {
    for refusal in ["generation", "expiry", "revocation"] {
        let dir = TempDir::new()?;
        let (mut supervisor, captures, pushes, _controls) = supervisor(&dir, true)?;
        let sensor = SensorId::parse("sensor:a")?;
        supervisor.sensors.get_mut(&sensor).ok_or("sensor")?.entry.gop_frames = 3;
        supervisor.step_tick(START_NS + 200_000_000)?;
        assert!(!supervisor.observer_inputs.is_empty());
        match refusal {
            "generation" => {
                supervisor.sensors.get_mut(&sensor).ok_or("sensor")?.stream_generation += 1;
            }
            "expiry" => supervisor.last_now_ns += MAX_OBSERVER_PENDING_AGE_NS + 1,
            _ => {
                let mut config = observer_config();
                config.watch_contracts[0].revoked = true;
                supervisor.observer_manager.on_manifest_reloaded(
                    Some(&config), supervisor.last_now_ns,
                );
            }
        }
        supervisor.retry_pending_observer_frames();
        assert!(supervisor.observer_inputs.is_empty(), "{refusal}");
        assert_eq!(pushes.load(Ordering::Acquire), 0, "{refusal}");
        assert!(captures.lock().map_err(|_| "capture lock")?.is_empty(), "{refusal}");
    }
    Ok(())
}
