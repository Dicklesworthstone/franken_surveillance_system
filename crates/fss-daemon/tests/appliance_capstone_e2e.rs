#![forbid(unsafe_code)]
#![recursion_limit = "256"]
#![cfg_attr(not(test), deny(clippy::unreachable))]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `RC-22` (`fss-rc-bridge-epic-tzu2o.10`) — Capstone Whole-System Appliance Vertical Qualification.
//!
//! Composes ALL five tracks of `RC-EPIC` in one deterministic, mock-free pure-Rust integration
//! suite:
//! - Stage 2: True-`asupersync 0.7.0` `LabRuntime` clean region lifecycle (`request -> drain -> finalize`),
//!   `Arc<MaskedFrameView>` zero-leak privacy spine (`INV-017`), live `SensorRegimeMonitor` BOCPD
//!   blackout detection in `< 5 s`, unified pure-Rust RFC 8446 TLS 1.3 loopback handshake, and
//!   default-off `INV-008` audio verification.
//! - Stage 3: `MondrianConformalCalibrator` (`cal:conformal:v1`) wired to live BOCPD regime freeze,
//!   anytime-valid `StreamingThreatEProcess` + milliban `SequentialEProcess`, `INV-074` unsigned
//!   promotion refusal, live DBSP `LiveCoverageTopologyTracker` blind-spot/SPOF cut recomputation
//!   in `< 2 ms`, SSI `DeterministicCommitCombiner` blocking `retention-delete` racing an active
//!   `evidence-hold` (`INV-012`), pairwise-disjoint vs shared-domain corroboration (`INV-055`),
//!   dropped-ACK `Indeterminate` terminal effect pin (`FORMAL-003`), and live `BTI-008` daemon
//!   twin handoff.
//! - Stage 4 & 5: `AgentStoreIndex` scaling past 250+ roots with cursor pagination, `LeaseRegistry`
//!   PTZ lease fence exclusivity + post-revoke refusal (`FORMAL-004`), and `ArchiveDeletionCatalog`
//!   held-evidence deletion refusal + unheld graph-complete deletion closure (`FORMAL-006`).
//!
//! Emits exact 15-field `RC-22` structured JSONL records to `$FSS_TEST_LOG_DIR/rc22_capstone_<run_id>.jsonl`.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use asupersync::lab::{LabConfig, LabRuntime};
use asupersync::types::Budget as AsupersyncBudget;
use fss_codec_jpeg_encode::{EncodeBudget, EncodeConfig, EncodeLimits, PixelFormat, encode_jpeg};
use fss_codec_mjpeg::color::{RgbDecodeLimits, decode_rgb_v1};
use fss_codec_mjpeg::{ComponentInterpretation, DecodeBudget};
use fss_core::effect::{EffectAuthority, EffectIntent, EffectJournal, EffectState, PreparedEffect};
use fss_core::{
    CaptureInterval, ContentDigest, EffectState as CoreEffectState, EvidenceDelta, IdempotencyKey,
    ObjectId, ObjectRevision, ObligationId, ObligationState, OperationId, Plane, SensorId,
    StreamId, TimestampNs,
};
use fss_daemon::perception::LiveCoverageTopologyTracker;
use fss_daemon::twin_handoff::evaluate_daemon_twin_handoff;
use fss_daemon::{
    CameraFrame, DaemonError, DaemonShutdownReport, DaemonStartConfig, DaemonSupervisor,
    SensorDriver, SensorRegimeKind, SensorRegimeMonitor, SiteManifest, SyntheticCameraControl,
    SyntheticCameraDriver, SyntheticFrameSpec, escape_json,
};
use fss_fusion::{
    Calibration, CalibrationFoldSource, Coverage, EProcessConfig,
    ERR_INV074_SILENT_PROMOTION_REFUSED, EvidenceItem, FusionPolicy, FusionQuery,
    HeldoutIdentityManifest, IlluminationRegime, LabeledCalibrationSample, LlrInterval,
    LoggedDecisionRecord, MondrianConformalCalibrator, MondrianConformalVerdict, MondrianSliceKey,
    Observability, PolicyPromotionGate, RegimeShiftSignal, ScoreCalibration, SequentialEProcess,
    Severity, StreamingThreatEProcess, WeatherRegime, evaluate_off_policy_shadow,
};
use fss_ledger::{
    CombiningRoundOutcome, CommitIntent, ConflictKind, DeterministicCommitCombiner,
    EpochLedgerConfig, IncompleteTailPolicy, IntentAuthorityContext, IntentOutcome,
    MerkleEpochLedger, PositiveWitness, ReceiptProofBudget, SemanticWitness,
};
use fss_object::closure::CustodyLevel;
use fss_object::deletion_closure::{
    ArchiveDeletionCatalog, DeletionArtifactClass, DeletionAuthorityContext,
    DeletionClosureExecutor, DeletionClosureState, DeletionGraphNode,
};
use fss_pack::{MediaCodec, PACK_KIND_METADATA, PackConfig, PackStore};
use fss_projection_store::agent_index::{
    AgentStoreIndex, AgentStoreIndexConfig, IndexedLearningProposal, IndexedSession,
    LearningProposalStatus, SessionJournalEvent, SessionLifecycle,
};
use fss_projection_store::combiner::{
    CommitCombiner, CommitCombinerConfig, LedgerPackProjectionSink,
};
use fss_projection_store::{
    FAMILY_SENSOR_LIVENESS, MvccProjectionStore, OwnedPackObject, ProjectionRecordPayload,
    ProjectionStoreConfig, SensorLivenessPayload, SensorLivenessStatus,
};
use fss_reference::ingest::live_corroborate::{
    BoundedCaptureInterval, CameraTopologyEntry, ClockBasis, CorroborationOutcome,
    LiveCorroborationConfig, LiveCorroborationDecision, LiveCorroborationEngine, LiveObservation,
    SharedZoneOverlap, SiteTopologyRegistry,
};
use fss_reference::ingest::model_pool::FramePixelInput;
use fss_reference::ingest::privacy_mask::enforce::{ColorimetrySpec, SealedRawFrame};
use fss_reference::ingest::privacy_mask::{MaskBinding, PrivacyMaskPolicy, RetainedMaskPolicy};
use fss_reference::net::tls13::{
    CertBuilderParams, Ed25519SigningKey, Tls13Stream, TlsTrustPolicy, build_ed25519_x509_der,
};
use fss_runtime::lease::LeaseRegistry;
use fss_vault::LabEntropy;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
static DIR_SEQ: AtomicU64 = AtomicU64::new(1);
const BASE_NS: i128 = 1_765_600_000_000_000_000;
const BASE_UNIX_S: i64 = 1_765_600_000;

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> TestResult<Self> {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("fss-rc22-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn current_rss_bytes() -> u64 {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb: u64 = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            return kb.saturating_mul(1024);
        }
    }
    0
}

fn current_binary_digest() -> String {
    let Ok(exe) = std::env::current_exe() else {
        return ContentDigest::sha256(b"unknown-exe").to_text();
    };
    match fs::read(exe) {
        Ok(bytes) => ContentDigest::sha256(&bytes).to_text(),
        Err(_) => ContentDigest::sha256(b"unreadable-exe").to_text(),
    }
}

struct CapstoneRecord<'a> {
    stage: &'a str,
    step_id: &'a str,
    plane: &'a str,
    latency_ms: u64,
    input_digest: &'a str,
    output_digest: &'a str,
    outcome: &'a str,
    error_code: &'a str,
}

fn emit_capstone_jsonl(rec: &CapstoneRecord<'_>) -> TestResult {
    let Ok(dir) = std::env::var("FSS_TEST_LOG_DIR") else {
        return Ok(());
    };
    if dir.trim().is_empty() {
        return Ok(());
    }
    let run_id = std::env::var("FSS_TEST_RUN_ID").unwrap_or_else(|_| "local".to_owned());
    fs::create_dir_all(&dir)?;
    let path = Path::new(&dir).join(format!("rc22_capstone_{run_id}.jsonl"));
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let rss = current_rss_bytes();
    let bin_dig = current_binary_digest();
    let line = format!(
        "{{\"ts_ms\":{ts_ms},\"run_id\":\"{}\",\"stage\":\"{}\",\"step_id\":\"{}\",\
         \"correlation_id\":\"corr-rc22-{}-{}\",\"plane\":\"{}\",\"seed\":22,\
         \"binary_digest\":\"{}\",\"latency_ms\":{},\"rss_bytes\":{rss},\
         \"obligations_open\":0,\"input_digest\":\"{}\",\"output_digest\":\"{}\",\
         \"outcome\":\"{}\",\"error_code\":\"{}\"}}\n",
        escape_json(&run_id),
        escape_json(rec.stage),
        escape_json(rec.step_id),
        escape_json(rec.stage),
        escape_json(rec.step_id),
        escape_json(rec.plane),
        escape_json(&bin_dig),
        rec.latency_ms,
        escape_json(rec.input_digest),
        escape_json(rec.output_digest),
        escape_json(rec.outcome),
        escape_json(rec.error_code),
    );
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    f.write_all(line.as_bytes())?;
    Ok(())
}

fn build_manifest(root: &Path, site_id: &str) -> TestResult<(SiteManifest, String)> {
    let root_esc = escape_json(&root.to_string_lossy());
    let json = format!(
        r#"{{
            "schema":"fss.site_manifest.v1",
            "site_id":"{site_id}",
            "deployment_root":"{root_esc}",
            "ring_cap_bytes":67108864,
            "soft_watermark_pct":75,
            "hard_watermark_pct":95,
            "pack_target_bytes":65536,
            "scrub_budget_bytes_per_tick":1048576,
            "retain_hot_ns":86400000000000,
            "cameras":[
                {{"sensor_id":"sensor:cam-front","adapter":"synthetic","endpoint":"synthetic://0","zone_id":"zone:entry","zones":["zone:entry"],"dimensions":[32,32],"failure_domains":["power:bus-0"],"ring_max_frames":16,"ring_max_bytes":65536,"gop_frames":2,"reconnect_min_ms":5,"reconnect_max_ms":20}}
            ]
        }}"#,
    );
    Ok((SiteManifest::parse_json(&json)?, json))
}

fn make_liveness_delta(
    delta_id: &str,
    object_id: ObjectId,
    sensor: &str,
    prior_generation: Option<u64>,
    new_generation: u64,
    ts: i128,
) -> TestResult<(OwnedPackObject, EvidenceDelta)> {
    let payload = ProjectionRecordPayload::SensorLiveness(SensorLivenessPayload {
        sensor_id: SensorId::parse(sensor)?,
        state: SensorLivenessStatus::Online,
        last_seen_ns: TimestampNs(ts),
        observed_at_ns: TimestampNs(ts),
    });
    let bytes = payload.encode_bytes()?;
    let digest = ContentDigest::sha256(&bytes);
    let obj = OwnedPackObject::with_digest(PACK_KIND_METADATA, 0, bytes, digest);
    let delta = EvidenceDelta {
        delta_id: delta_id.to_owned(),
        family: FAMILY_SENSOR_LIVENESS.to_owned(),
        object_id,
        prior_generation,
        new_generation,
        validity: CaptureInterval {
            earliest: TimestampNs(ts),
            latest: TimestampNs(ts + 1_000),
        },
        plane: Plane::Authority,
        payload_digest: digest,
        witness_digest: None,
        operation_id: None,
    };
    Ok((obj, delta))
}

fn synthetic_camera_frame(
    sid: &SensorId,
    seq: u64,
    ts_ns: i128,
    luma_val: u8,
) -> TestResult<CameraFrame> {
    Ok(CameraFrame {
        sensor_id: sid.clone(),
        stream_generation: 1,
        stream_id: StreamId::parse("stream:rc22:cam1")?,
        sequence: seq,
        media_pts_ns: ts_ns,
        host_receive_ns: ts_ns,
        rtt_jitter_ns: 0,
        node_clock_uncertainty_ns: 0,
        codec: MediaCodec::Mjpeg,
        is_keyframe: seq % 2 == 0,
        discontinuity_before: false,
        dimensions: [32, 32],
        encoded_payload: Vec::new(),
        pixels: FramePixelInput::Luma {
            pixels: vec![luma_val; 32 * 32],
        },
        source_digest: ContentDigest::sha256(&seq.to_le_bytes()),
        zone_id: "zone:entry".to_owned(),
        synthetic_detections: Vec::new(),
    })
}

#[test]
fn rc22_stage2_asupersync_privacy_spine_bocpd_tls13_and_audio_closure() -> TestResult {
    // 1. True-Asupersync 0.7.0 LabRuntime running real DaemonSupervisor (`obligations_open == 0`).
    let t0 = Instant::now();
    let tmp = TempDir::new("stage2-asupersync")?;
    let (manifest, manifest_json) = build_manifest(tmp.path(), "site:rc22-capstone")?;
    // Verify INV-008: companion audio capture track setup is OFF by default!
    assert!(
        !manifest.cameras[0].setup_companion_tracks,
        "INV-008 violated: camera companion audio tracks must default to false"
    );

    let cam = manifest.cameras[0].clone();
    let ctrl = SyntheticCameraControl::new(cam.sensor_id.clone());
    for step in 0_u64..4 {
        ctrl.push_spec(SyntheticFrameSpec::Quiescent {
            is_keyframe: step % 2 == 0,
        });
    }
    let mut custom_drivers: BTreeMap<SensorId, Box<dyn SensorDriver>> = BTreeMap::new();
    custom_drivers.insert(
        cam.sensor_id.clone(),
        Box::new(SyntheticCameraDriver::new(&cam, Arc::clone(&ctrl))),
    );
    let mut start_cfg = DaemonStartConfig::new(manifest);
    start_cfg.root_override = Some(tmp.path().to_path_buf());
    start_cfg.started_at_ns = BASE_NS;
    start_cfg.enable_ipc = false;
    start_cfg.daemon_instance_id = Some("daemon:rc22:capstone".to_owned());
    start_cfg.custom_drivers = custom_drivers;

    let supervisor = DaemonSupervisor::start(start_cfg)?;
    let mut lab = LabRuntime::new(LabConfig::new(22));
    let root_region = lab.state.create_root_region(AsupersyncBudget::INFINITE);
    let report_slot: Arc<Mutex<Option<Result<DaemonShutdownReport, DaemonError>>>> =
        Arc::new(Mutex::new(None));
    let out_slot = Arc::clone(&report_slot);
    let (tid, _) = lab
        .state
        .create_task(root_region, AsupersyncBudget::INFINITE, async move {
            let res = match asupersync::Cx::current() {
                Some(cx) => {
                    supervisor
                        .run_until_stopped_async(&cx, Some(4), Duration::ZERO)
                        .await
                }
                None => Err(DaemonError::io(
                    "rc22_lab_cx",
                    std::io::Error::other("missing ambient asupersync::Cx"),
                )),
            };
            if let Ok(mut g) = out_slot.lock() {
                *g = Some(res);
            }
        })?;
    lab.scheduler.lock().schedule(tid, 0);
    let _steps = lab.run_until_quiescent();
    assert!(
        lab.is_quiescent(),
        "LabRuntime must reach quiescence cleanly"
    );
    assert!(
        lab.check_invariants().is_empty(),
        "LabRuntime invariants violated: {:?}",
        lab.check_invariants()
    );
    let shutdown_report = report_slot
        .lock()
        .map_err(|_| "mutex poisoned")?
        .take()
        .ok_or("daemon task did not complete")??;
    assert_eq!(shutdown_report.ticks_executed, 4);

    emit_capstone_jsonl(&CapstoneRecord {
        stage: "stage_2_ingest",
        step_id: "asupersync_lab_daemon_lifecycle_and_audio_off",
        plane: "authority",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &ContentDigest::sha256(manifest_json.as_bytes()).to_text(),
        output_digest: &shutdown_report.receipt_digest.to_text(),
        outcome: "pass",
        error_code: "",
    })?;

    // 2. Arc<MaskedFrameView> zero-leak privacy spine across JPEG encode/decode (`INV-017`).
    let t_mask = Instant::now();
    let dims = [160_u32, 120_u32];
    let mask_rect = [0_u32, 0_u32, 80_u32, 60_u32];
    let sensor = SensorId::parse("sensor:rc22-privacy")?;
    let policy = PrivacyMaskPolicy::new(sensor.clone(), dims, &[mask_rect])?;
    let binding = MaskBinding::Policy(Box::new(RetainedMaskPolicy {
        digest: policy.digest(),
        policy,
        generation: 1,
    }));
    let mut raw_rgb = vec![0_u8; (dims[0] * dims[1] * 3) as usize];
    for y in 0..dims[1] as usize {
        for x in 0..dims[0] as usize {
            let idx = (y * dims[0] as usize + x) * 3;
            if x < mask_rect[2] as usize && y < mask_rect[3] as usize {
                raw_rgb[idx..idx + 3].copy_from_slice(&[255, 0, 255]); // bright magenta canary
            } else {
                raw_rgb[idx..idx + 3].copy_from_slice(&[80, 100, 90]);
            }
        }
    }
    let src_digest = ContentDigest::sha256(&raw_rgb);
    let masked = SealedRawFrame::from_rgb(
        sensor,
        src_digest,
        1,
        ColorimetrySpec::Bt709Full,
        dims,
        1,
        BASE_NS,
        raw_rgb,
    )?
    .seal_through_privacy_mask(&binding, 1)?;
    let enc_limits = EncodeLimits::default();
    let enc_cfg = EncodeConfig {
        quality: 85,
        format: PixelFormat::Rgb,
    };
    let mut enc_budget = EncodeBudget::new(enc_limits.work_bound(PixelFormat::Rgb));
    let rgb = masked.masked_rgb();
    let encoded = encode_jpeg(
        dims[0],
        dims[1],
        rgb,
        masked.masked_rgb_digest().bytes(),
        enc_cfg,
        &enc_limits,
        &mut enc_budget,
    )?;
    let jpeg = encoded.into_bytes();
    let jpeg_dig = ContentDigest::sha256(&jpeg);
    let dec_limits = RgbDecodeLimits::default();
    let mut dec_budget = DecodeBudget::new(dec_limits.rgb_work_bound());
    let decoded = decode_rgb_v1(
        &jpeg,
        jpeg_dig.bytes(),
        ComponentInterpretation::YCbCr,
        dec_limits,
        &mut dec_budget,
    )?;
    let leaks = decoded
        .pixels()
        .as_chunks::<3>()
        .0
        .iter()
        .filter(|px| px[0] > 200 && px[1] < 40 && px[2] > 200)
        .count();
    assert_eq!(
        leaks, 0,
        "INV-017 violated: {leaks} magenta canary pixels leaked"
    );

    emit_capstone_jsonl(&CapstoneRecord {
        stage: "stage_2_ingest",
        step_id: "masked_frame_view_zero_leak_canary",
        plane: "authority",
        latency_ms: u64::try_from(t_mask.elapsed().as_millis()).unwrap_or(0),
        input_digest: &src_digest.to_text(),
        output_digest: &jpeg_dig.to_text(),
        outcome: "pass",
        error_code: "",
    })?;

    // 3. Live BOCPD blackout detection in < 5 s virtual time (`is_event_evidence == false`).
    let t_bocpd = Instant::now();
    let bocpd_sid = SensorId::parse("sensor:rc22-bocpd")?;
    let mut mon = SensorRegimeMonitor::new(&bocpd_sid)?;
    let mut ts = BASE_NS;
    let mut prev = None;
    for seq in 1_u64..=14 {
        ts += 100_000_000;
        let frame = synthetic_camera_frame(&bocpd_sid, seq, ts, 160)?;
        let evs = mon.observe_frame(&frame, Some(frame.pixels.as_bytes()), prev, true);
        assert!(
            evs.is_empty(),
            "baseline emitted false BOCPD shift at seq={seq}"
        );
        prev = Some(ts);
    }
    let fault_start = ts;
    let mut detected_bps = 0_u16;
    for seq in 15_u64..=24 {
        ts += 100_000_000;
        let frame = synthetic_camera_frame(&bocpd_sid, seq, ts, 8)?;
        let evs = mon.observe_frame(&frame, Some(frame.pixels.as_bytes()), prev, true);
        prev = Some(ts);
        if let Some(ev) = evs.iter().find(|e| e.kind == SensorRegimeKind::Luminance) {
            assert!(!ev.hypothesis.is_event_evidence);
            detected_bps = ev.hypothesis.change_point_prob_bps;
            break;
        }
    }
    assert!(
        detected_bps > 0 && (ts - fault_start) <= 5_000_000_000,
        "BOCPD failed to detect optical blackout in < 5 s"
    );

    emit_capstone_jsonl(&CapstoneRecord {
        stage: "stage_2_ingest",
        step_id: "bocpd_optical_blackout_under_5s",
        plane: "cognition",
        latency_ms: u64::try_from(t_bocpd.elapsed().as_millis()).unwrap_or(0),
        input_digest: &ContentDigest::sha256(b"luma:160->8").to_text(),
        output_digest: &ContentDigest::sha256(format!("bps={detected_bps}").as_bytes()).to_text(),
        outcome: "pass",
        error_code: "",
    })?;

    // 4. Unified pure-Rust RFC 8446 TLS 1.3 loopback handshake verification.
    let t_tls = Instant::now();
    let ca_sk = Ed25519SigningKey::from_seed([0x21_u8; 32]);
    let ca_vk = ca_sk.verifying_key();
    let ca_der = build_ed25519_x509_der(
        &CertBuilderParams {
            serial: 0x01_22_01,
            subject_cn: "FSS RC22 Lab CA",
            issuer_cn: "FSS RC22 Lab CA",
            not_before_unix_s: BASE_UNIX_S - 86_400,
            not_after_unix_s: BASE_UNIX_S + 86_400 * 365,
            is_ca: true,
            san_dns: &[],
            san_ips: &[],
        },
        &ca_vk,
        &ca_sk,
    );
    let leaf_sk = Ed25519SigningKey::from_seed([0x42_u8; 32]);
    let leaf_vk = leaf_sk.verifying_key();
    let leaf_der = build_ed25519_x509_der(
        &CertBuilderParams {
            serial: 0x01_22_11,
            subject_cn: "127.0.0.1",
            issuer_cn: "FSS RC22 Lab CA",
            not_before_unix_s: BASE_UNIX_S - 86_400,
            not_after_unix_s: BASE_UNIX_S + 86_400 * 30,
            is_ca: false,
            san_dns: &[],
            san_ips: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        },
        &leaf_vk,
        &ca_sk,
    );
    let cert_chain = vec![leaf_der.clone(), ca_der.clone()];
    let trust = TlsTrustPolicy::from_ca_certs_der(vec![ca_der]);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let addr = listener.local_addr()?;
    let srv = thread::spawn(move || -> Result<Vec<u8>, String> {
        let (tcp, _) = listener.accept().map_err(|e| e.to_string())?;
        let mut entropy = LabEntropy::from_seed([0x22_u8; 32]);
        let mut tls = Tls13Stream::accept_server_with_alpn(
            tcp,
            &cert_chain,
            &leaf_sk,
            &mut entropy,
            Some(b"fss-capstone/1"),
        )
        .map_err(|e| e.to_string())?;
        let mut buf = [0_u8; 16];
        tls.read_exact(&mut buf).map_err(|e| e.to_string())?;
        tls.write_all(b"RC22-TLS13-OK!")
            .map_err(|e| e.to_string())?;
        Ok(buf.to_vec())
    });
    let client_tcp = TcpStream::connect(addr)?;
    let mut client_entropy = LabEntropy::from_seed([0x23_u8; 32]);
    let mut client_tls = Tls13Stream::connect_client_with_alpn(
        client_tcp,
        "127.0.0.1",
        &trust,
        TimestampNs(BASE_NS),
        &mut client_entropy,
        &[b"fss-capstone/1"],
    )?;
    client_tls.write_all(b"HELLO-RC22-TLS13")?;
    let mut reply = [0_u8; 14];
    client_tls.read_exact(&mut reply)?;
    assert_eq!(&reply, b"RC22-TLS13-OK!");
    let got = srv
        .join()
        .map_err(|_| "tls server panicked")?
        .map_err(|e| format!("tls server failed: {e}"))?;
    assert_eq!(&got, b"HELLO-RC22-TLS13");

    emit_capstone_jsonl(&CapstoneRecord {
        stage: "stage_2_ingest",
        step_id: "pure_rust_tls13_loopback_handshake",
        plane: "authority",
        latency_ms: u64::try_from(t_tls.elapsed().as_millis()).unwrap_or(0),
        input_digest: &ContentDigest::sha256(&leaf_der).to_text(),
        output_digest: &ContentDigest::sha256(&reply).to_text(),
        outcome: "pass",
        error_code: "",
    })?;
    Ok(())
}

#[test]
fn rc22_stage3_conformal_eprocess_dbsp_ssi_alerts_and_twin_handoff() -> TestResult {
    // 1. Mondrian conformal (`cal:conformal:v1`) + BOCPD freeze + sequential e-process + INV-074 gate.
    let t0 = Instant::now();
    let model_gen =
        "yolox_nano@sha256:2222222222222222222222222222222222222222222222222222222222222222";
    let slice = MondrianSliceKey::new(
        "source:front",
        IlluminationRegime::NightIr,
        WeatherRegime::Rain,
        "zone:entry",
    )?;
    let mut cal_samples = Vec::new();
    for i in 0..40_usize {
        let nc = 100_000 + ((i as u32) * 10_000);
        cal_samples.push(LabeledCalibrationSample {
            episode_id: format!("rc22-cal-{i:03}"),
            actor_session_id: format!("rc22-sess-{}", i / 5),
            source_digest: ContentDigest::sha256(format!("rc22-media-{i}").as_bytes()),
            fold_source: CalibrationFoldSource::CalibrationUniform,
            slice: slice.clone(),
            model_generation: model_gen.to_owned(),
            score_ppm: 1_000_000 - nc,
            nonconformity_ppm: nc,
            is_true_event: i % 4 == 0,
        });
    }
    let cal = MondrianConformalCalibrator::build_checked(
        "cal:conformal:v1:rc22",
        model_gen,
        100_000,
        20,
        &cal_samples,
        &HeldoutIdentityManifest::default(),
    )?;
    let ok_v = cal.evaluate_slice(&slice, model_gen, 200_000, None)?;
    assert!(matches!(ok_v, MondrianConformalVerdict::Admitted { .. }));
    let shift = RegimeShiftSignal {
        shifted: true,
        change_prob_bps: 9_300,
        map_run_length: 2,
        reason: "blackout_shift".to_owned(),
    };
    let frozen_v = cal.evaluate_slice(&slice, model_gen, 200_000, Some(&shift))?;
    assert!(matches!(
        frozen_v,
        MondrianConformalVerdict::RegimeShiftFrozen { .. }
    ));

    // Streaming e-process rapid confirmation on threat vs INV-074 unsigned proposal refusal.
    let mut eproc = StreamingThreatEProcess::new(0.15, 2.0, 0.05)?;
    for _ in 0..8 {
        eproc.observe(0.88)?;
    }
    assert!(
        eproc.alerted(),
        "streaming threat e-process must confirm sustained threat"
    );

    let shadow_recs = vec![
        LoggedDecisionRecord {
            episode_id: "s1".to_owned(),
            logging_propensity: 0.5,
            target_prob: 0.2,
            observed_alert: true,
            is_true_event: false,
            dm_logged_fa: 0.9,
            dm_target_fa: 0.2,
            dm_logged_tp: 0.0,
            dm_target_tp: 0.0,
        },
        LoggedDecisionRecord {
            episode_id: "s2".to_owned(),
            logging_propensity: 0.5,
            target_prob: 0.8,
            observed_alert: true,
            is_true_event: true,
            dm_logged_fa: 0.0,
            dm_target_fa: 0.0,
            dm_logged_tp: 0.9,
            dm_target_tp: 0.8,
        },
    ];
    let shadow_est = evaluate_off_policy_shadow(&shadow_recs)?;
    let proposal = PolicyPromotionGate::propose_from_shadow_eval(
        "prop-rc22-001",
        "ep-rc22-001",
        "policy:rc22-candidate",
        &shadow_est,
        vec!["ev:rc22-shadow".to_owned()],
    )?;
    let inv074_err = PolicyPromotionGate::attempt_activate(&proposal, None, None)
        .err()
        .ok_or("INV-074 must refuse unsigned promotion")?;
    assert_eq!(inv074_err.code(), ERR_INV074_SILENT_PROMOTION_REFUSED);

    emit_capstone_jsonl(&CapstoneRecord {
        stage: "stage_3_cognition",
        step_id: "mondrian_conformal_eprocess_and_inv074",
        plane: "cognition",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &cal.digest().to_text(),
        output_digest: &shadow_est.estimate_digest.to_text(),
        outcome: "pass",
        error_code: "",
    })?;

    // 2. Live DBSP blind-spot/SPOF cut recomputation in < 2 ms matching batch oracle bit-for-bit!
    let t_dbsp = Instant::now();
    let mut tracker = LiveCoverageTopologyTracker::new("site:rc22-capstone");
    let before = vec![
        ("sensor:cam-1".to_owned(), "zone:entry".to_owned(), true),
        ("sensor:cam-2".to_owned(), "zone:entry".to_owned(), true),
        ("sensor:cam-2".to_owned(), "zone:driveway".to_owned(), true),
    ];
    let _ = tracker.reconcile_live_sensors(&before)?;
    // Simulate cam-1 disconnect -> zone:entry becomes single-observer SPOF dominated by cam-2!
    let after = vec![
        ("sensor:cam-1".to_owned(), "zone:entry".to_owned(), false),
        ("sensor:cam-2".to_owned(), "zone:entry".to_owned(), true),
        ("sensor:cam-2".to_owned(), "zone:driveway".to_owned(), true),
    ];
    let t_update = Instant::now();
    let snap = tracker
        .reconcile_live_sensors(&after)?
        .ok_or("missing DBSP topology snapshot")?
        .clone();
    let update_us = u64::try_from(t_update.elapsed().as_micros()).unwrap_or(u64::MAX);
    assert!(
        update_us < 2_000,
        "DBSP blind-spot recomputation exceeded 2 ms budget: {update_us} us"
    );
    let oracle = LiveCoverageTopologyTracker::recompute_batch_oracle(
        "site:rc22-capstone",
        snap.generation,
        &after,
    )?;
    assert_eq!(snap.output_digest, oracle.output_digest);
    assert_eq!(snap.min_cut_output_digest, oracle.min_cut_output_digest);
    let sole_entry = snap
        .single_observer_zones
        .iter()
        .find(|(z, _)| z == "zone:entry")
        .map(|(_, s)| s.as_str());
    assert_eq!(sole_entry, Some("sensor:cam-2"));

    emit_capstone_jsonl(&CapstoneRecord {
        stage: "stage_3_cognition",
        step_id: "dbsp_blind_spot_cut_under_2ms",
        plane: "cognition",
        latency_ms: u64::try_from(t_dbsp.elapsed().as_millis()).unwrap_or(0),
        input_digest: &ContentDigest::sha256(b"cam-1-disconnect").to_text(),
        output_digest: &snap.output_digest.to_text(),
        outcome: "pass",
        error_code: "",
    })?;

    // 3. SSI DeterministicCommitCombiner blocks retention-delete racing active evidence-hold (`INV-012`).
    let t_ssi = Instant::now();
    let ssi_dir = TempDir::new("stage3-ssi")?;
    let pack = Arc::new(PackStore::open(
        ssi_dir.path().join("packs"),
        PackConfig::default(),
    )?);
    let ledger = MerkleEpochLedger::open(
        ssi_dir.path().join("ledger"),
        "site:rc22-ssi",
        EpochLedgerConfig::default(),
        IncompleteTailPolicy::Truncate,
    )?;
    let genesis = ledger.head_anchor().clone();
    let genesis_hist = ledger.history_root();
    let projection = Arc::new(MvccProjectionStore::open_empty(
        ssi_dir.path().join("mvcc"),
        &genesis,
        ProjectionStoreConfig::default(),
    )?);
    let sink = LedgerPackProjectionSink::new(ledger, Arc::clone(&pack), Arc::clone(&projection));
    let combiner = CommitCombiner::new(sink, CommitCombinerConfig::default())?;
    let mut ssi = DeterministicCommitCombiner::new();
    let obj_hold = ObjectId::parse("object:evidence-hold:rc22")?;
    let obj_del = ObjectId::parse("object:retention-delete:rc22")?;
    let (p_h1, d_h1) = make_liveness_delta("h1", obj_hold.clone(), "sensor:cam-1", None, 1, 1_000)?;
    let (p_d1, d_d1) = make_liveness_delta("d1", obj_del.clone(), "sensor:cam-2", None, 1, 1_000)?;
    let seed_out = combiner.submit_ssi_round(
        &mut ssi,
        vec![CommitIntent {
            intent_id: "intent:seed".to_owned(),
            basis_anchor: genesis,
            basis_history_root: genesis_hist,
            read_witnesses: Vec::new(),
            writes: vec![d_h1.clone(), d_d1.clone()],
            child_roots: vec![d_h1.payload_digest, d_d1.payload_digest],
            authority: IntentAuthorityContext::active(1, 1, [Plane::Authority]),
        }],
        &[p_h1, p_d1],
        ReceiptProofBudget::default(),
        false,
    )?;
    let (anchor_1, hist_1) = match seed_out {
        CombiningRoundOutcome::Committed {
            new_anchor,
            new_history_root,
            ..
        } => (new_anchor, new_history_root),
        other => return Err(format!("expected seed Committed, got {other:?}").into()),
    };
    let (p_h2, d_h2) =
        make_liveness_delta("h2", obj_hold.clone(), "sensor:cam-1", Some(1), 2, 2_000)?;
    let (p_d2, d_d2) =
        make_liveness_delta("d2", obj_del.clone(), "sensor:cam-2", Some(1), 2, 2_000)?;
    let rev_h1 = ObjectRevision {
        generation: 1,
        family: d_h1.family.clone(),
        plane: d_h1.plane,
        payload_digest: d_h1.payload_digest,
        validity: d_h1.validity,
    };
    let rev_d1 = ObjectRevision {
        generation: 1,
        family: d_d1.family.clone(),
        plane: d_d1.plane,
        payload_digest: d_d1.payload_digest,
        validity: d_d1.validity,
    };
    let hold_intent = CommitIntent {
        intent_id: "intent:legal-hold".to_owned(),
        basis_anchor: anchor_1.clone(),
        basis_history_root: hist_1,
        read_witnesses: vec![SemanticWitness::Positive(PositiveWitness::seal(
            anchor_1.clone(),
            hist_1,
            obj_del,
            rev_d1,
            1,
            None,
        )?)],
        writes: vec![d_h2.clone()],
        child_roots: vec![d_h2.payload_digest],
        authority: IntentAuthorityContext::active(1, 1, [Plane::Authority]),
    };
    let del_intent = CommitIntent {
        intent_id: "intent:retention-delete".to_owned(),
        basis_anchor: anchor_1.clone(),
        basis_history_root: hist_1,
        read_witnesses: vec![SemanticWitness::Positive(PositiveWitness::seal(
            anchor_1, hist_1, obj_hold, rev_h1, 1, None,
        )?)],
        writes: vec![d_d2.clone()],
        child_roots: vec![d_d2.payload_digest],
        authority: IntentAuthorityContext::active(1, 1, [Plane::Authority]),
    };
    let race = combiner.submit_ssi_round(
        &mut ssi,
        vec![hold_intent, del_intent],
        &[p_h2, p_d2],
        ReceiptProofBudget::default(),
        false,
    )?;
    let CombiningRoundOutcome::Committed { outcomes, .. } = race else {
        return Err("expected SSI round Committed with 1 winner + 1 write-skew abort".into());
    };
    let committed = outcomes
        .values()
        .filter(|o| matches!(o, IntentOutcome::Committed(_)))
        .count();
    let aborted_skew = outcomes
        .values()
        .filter(|o| {
            matches!(
                o,
                IntentOutcome::Aborted(w)
                    if matches!(
                        w.kind,
                        ConflictKind::PositiveReadStale | ConflictKind::SsiDangerousWriteSkew
                    )
            )
        })
        .count();
    assert_eq!((committed, aborted_skew), (1, 1));

    emit_capstone_jsonl(&CapstoneRecord {
        stage: "stage_3_cognition",
        step_id: "ssi_hold_blocks_concurrent_retention_delete",
        plane: "authority",
        latency_ms: u64::try_from(t_ssi.elapsed().as_millis()).unwrap_or(0),
        input_digest: &hist_1.to_text(),
        output_digest: &ContentDigest::sha256(b"committed=1,ssi_aborted=1").to_text(),
        outcome: "pass",
        error_code: "",
    })?;

    // 4. Shared-failure-domain refusal vs pairwise-disjoint corroboration + dropped-ACK Indeterminate.
    let t_alert = Instant::now();
    let run_corrob = |domains: &[&[&str]]| -> TestResult<LiveCorroborationDecision> {
        let mut topo = SiteTopologyRegistry::new("site:rc22-corrob");
        for (idx, doms) in domains.iter().enumerate() {
            topo.register_camera(CameraTopologyEntry {
                sensor_id: format!("sensor:cam-{idx}"),
                failure_domains: doms.iter().map(|d| (*d).to_owned()).collect(),
                homography: None,
                zones: BTreeSet::from(["zone:front".to_owned()]),
            });
        }
        topo.add_shared_zone(SharedZoneOverlap {
            zone_id: "zone:front".to_owned(),
            cameras: BTreeSet::from(["sensor:cam-0".to_owned(), "sensor:cam-1".to_owned()]),
            max_separation_ns: 1_000,
        });
        let mut cfg = LiveCorroborationConfig::default_config()?;
        cfg.fusion = cfg.fusion.with_calibration(
            "person",
            ScoreCalibration::from_counts("cal:rc22", &[0, 500_000], &[(1, 999), (999, 1)])?,
        );
        let mut eng = LiveCorroborationEngine::new(topo, cfg)?;
        let mk = |idx: usize| -> TestResult<LiveObservation> {
            Ok(LiveObservation {
                sensor_id: format!("sensor:cam-{idx}"),
                stream_id: "stream:main".to_owned(),
                zone_id: "zone:front".to_owned(),
                track_id: 1,
                foot_px: None,
                class_label: "person".to_owned(),
                score_ppm: 950_000,
                bounded_capture: BoundedCaptureInterval::new(
                    100,
                    110,
                    ClockBasis::AuthenticatedNtp,
                )?,
                source_capsule_digest: ContentDigest::sha256(format!("src:{idx}").as_bytes()),
                model_receipt_digest: ContentDigest::sha256(format!("mdl:{idx}").as_bytes()),
                cascade_receipt_digest: ContentDigest::sha256(format!("csc:{idx}").as_bytes()),
            })
        };
        let _ = eng.ingest_observation(mk(0)?)?;
        let decisions = eng.ingest_observation(mk(1)?)?;
        let [decision] = decisions.as_slice() else {
            return Err("expected single LiveCorroborationDecision".into());
        };
        Ok(decision.clone())
    };
    let shared_dec = run_corrob(&[
        &["poe:switch-1", "model:yolox"],
        &["poe:switch-1", "model:mobilenet"],
    ])?;
    assert!(
        !matches!(
            shared_dec.outcome,
            CorroborationOutcome::Corroborated { .. }
        ),
        "INV-055 violated: shared PoE switch allowed multi-sensor corroboration"
    );
    let disjoint_dec = run_corrob(&[
        &["poe:switch-a", "model:yolox"],
        &["poe:switch-b", "model:mobilenet"],
    ])?;
    assert!(
        matches!(
            disjoint_dec.outcome,
            CorroborationOutcome::Corroborated { .. }
        ),
        "expected pairwise-disjoint 2-camera detections to corroborate: {:?}",
        disjoint_dec.outcome
    );

    // Dropped webhook ACK -> EffectState::Indeterminate terminal pin (`FORMAL-003`).
    let mut journal = EffectJournal::new();
    let auth = EffectAuthority::new("principal:owner", "effect:alert.notify", Some(22))?;
    let op_id = OperationId::parse("op-rc22-lost-ack")?;
    let prepared = PreparedEffect::new(
        EffectIntent::new(
            op_id.clone(),
            IdempotencyKey::parse("idem-rc22-lost-ack")?,
            "alert.notify",
            ContentDigest::sha256(b"alert-payload"),
            ContentDigest::sha256(b"corroborated-belief"),
        )?,
        ObligationId::parse("obl-rc22-lost-ack")?,
        "provider_delivery_observed",
        TimestampNs(1_000),
    )?;
    let _ = journal.prepare_effect(prepared, auth)?;
    let _ = journal.transition(
        &op_id,
        EffectState::Committed,
        TimestampNs(2_000),
        None,
        None,
    )?;
    let indet = journal.mark_indeterminate(&op_id, TimestampNs(3_000), "webhook_ack_timeout")?;
    assert_eq!(indet.state, EffectState::Indeterminate);

    // Milliban SequentialEProcess corroboration check + BTI-008 live daemon twin handoff.
    let mut seq_ep = SequentialEProcess::new("hyp:rc22", EProcessConfig::default())?;
    let fpol = FusionPolicy {
        generation: "policy:rc22:v1".to_owned(),
        alert_threshold: 1_800,
        retain_threshold: -200,
        reject_threshold: -1_000,
        min_independent_support: 2,
        urgent_single_domain_threshold: None,
        max_wait_ns: 5_000_000_000,
        look_penalty_per_doubling: 301,
        operator_confirmation_available: true,
    };
    let sev = Severity {
        expected_harm: 100,
        false_alert_cost: 10,
        delay_cost_per_second: 5,
        reversible: false,
    };
    let (_, ep_out) = seq_ep.observe_step(&FusionQuery {
        hypothesis: "hyp:rc22".to_owned(),
        kind: "person_entry".to_owned(),
        prior: LlrInterval::new(0, 0)?,
        evidence: vec![
            EvidenceItem {
                id: "obs-1".to_owned(),
                sensor: "sensor:cam-0".to_owned(),
                failure_domains: BTreeSet::from(["domain:a".to_owned()]),
                observability: Observability::Observed,
                calibration: Calibration::Calibrated {
                    llr: LlrInterval::new(1_000, 1_100)?,
                    generation: "cal:rc22:1".to_owned(),
                },
            },
            EvidenceItem {
                id: "obs-2".to_owned(),
                sensor: "sensor:cam-1".to_owned(),
                failure_domains: BTreeSet::from(["domain:b".to_owned()]),
                observability: Observability::Observed,
                calibration: Calibration::Calibrated {
                    llr: LlrInterval::new(1_000, 1_100)?,
                    generation: "cal:rc22:2".to_owned(),
                },
            },
        ],
        coverage: Coverage::Complete,
        severity: sev,
        policy: fpol,
        looks: 1,
        now_ns: 1_000,
        opportunities: Vec::new(),
        probes: Vec::new(),
    })?;
    assert!(ep_out.crossed_alert_threshold);
    let twin = evaluate_daemon_twin_handoff(TimestampNs(BASE_NS), 22, "site:rc22-capstone", None)?;
    assert!(twin.verified && twin.regimes_verified == 10);

    emit_capstone_jsonl(&CapstoneRecord {
        stage: "stage_3_cognition",
        step_id: "disjoint_corroboration_indeterminate_ack_and_twin_handoff",
        plane: "effect",
        latency_ms: u64::try_from(t_alert.elapsed().as_millis()).unwrap_or(0),
        input_digest: &ep_out.step_digest.to_text(),
        output_digest: &twin.forecast_digest,
        outcome: "pass",
        error_code: "",
    })?;
    Ok(())
}

#[test]
fn rc22_stage4_and_5_agent_index_scale_ptz_lease_and_deletion_closure() -> TestResult {
    // 1. AgentStoreIndex scaling past 250+ roots with cursor pagination & zero lost state.
    let t0 = Instant::now();
    let idx_dir = TempDir::new("stage4-agent-index")?;
    let (mut index, _) = AgentStoreIndex::open(idx_dir.path(), AgentStoreIndexConfig::default())?;
    let session_ev = SessionJournalEvent::OpenSession(IndexedSession {
        session_id: "sess:rc22:primary".to_owned(),
        mission_id: "mission:rc22-capstone".to_owned(),
        principal_id: "principal:owner".to_owned(),
        lifecycle: SessionLifecycle::Active,
        lease_expires_at_ns: TimestampNs(BASE_NS + 3_600_000_000_000),
        workspace_revision: 1,
        opened_at_ns: TimestampNs(BASE_NS),
        updated_at_ns: TimestampNs(BASE_NS),
        last_seq: 0,
    });
    index.append_session_events_batch(&[session_ev])?;

    let learning_batch: Vec<IndexedLearningProposal> = (0_u64..260)
        .map(|i| IndexedLearningProposal {
            proposal_id: format!("prop:rc22:{i:04}"),
            root_id: format!("root:rc22:{i:04}"),
            experience_id: format!("exp:rc22:{i:04}"),
            source_episode_id: format!("ep:rc22:{i:04}"),
            session_id: "sess:rc22:primary".to_owned(),
            mission_id: "mission:rc22-capstone".to_owned(),
            class_label: "policy_review_candidate".to_owned(),
            publication_root: ContentDigest::sha256(format!("pub-root:{i}").as_bytes()),
            experience_digest: ContentDigest::sha256(format!("exp-dig:{i}").as_bytes()),
            proposal_digest: ContentDigest::sha256(&i.to_le_bytes()),
            payload_bytes: 512,
            status: LearningProposalStatus::PendingReview,
            transition_receipt_digest: None,
            created_at_ns: TimestampNs(BASE_NS + i128::from(i) * 1_000),
            review_after_ns: TimestampNs(BASE_NS + 86_400_000_000_000),
            expires_at_ns: TimestampNs(BASE_NS + 2_592_000_000_000_000),
            last_seq: 0,
        })
        .collect();
    index.record_learning_proposals_batch(&learning_batch)?;
    let p1 = index.list_learning_page(None, 100);
    assert_eq!(p1.entries.len(), 100);
    let p2 = index.list_learning_page(p1.next_cursor.as_deref(), 100);
    assert_eq!(p2.entries.len(), 100);
    let p3 = index.list_learning_page(p2.next_cursor.as_deref(), 100);
    assert_eq!(p3.entries.len(), 60);
    assert!(p3.next_cursor.is_none());

    // 2. Leased ONVIF PTZ move (`FORMAL-004` single-writer exclusivity & post-revoke stale refusal).
    let mut leases = LeaseRegistry::new();
    let lease = leases.acquire(
        "ptz:source:front",
        "holder:agent-1",
        Some(10_000),
        TimestampNs(1_000),
    )?;
    leases.check_fence("ptz:source:front", lease.fence, TimestampNs(2_000))?;
    assert!(
        leases
            .acquire(
                "ptz:source:front",
                "holder:agent-2",
                Some(10_000),
                TimestampNs(2_500)
            )
            .is_err()
    );
    leases.revoke(&lease.id)?;
    assert!(
        leases
            .check_fence("ptz:source:front", lease.fence, TimestampNs(3_000))
            .is_err()
    );

    emit_capstone_jsonl(&CapstoneRecord {
        stage: "stage_4_agentic",
        step_id: "agent_store_index_260_roots_and_ptz_lease",
        plane: "authority",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &ContentDigest::sha256(b"260-learning-roots+ptz-lease").to_text(),
        output_digest: &ContentDigest::sha256(format!("fence={}", lease.fence).as_bytes())
            .to_text(),
        outcome: "pass",
        error_code: "",
    })?;

    // 3. Graph-complete remote deletion closure (`FORMAL-006` held preserved, unheld removed).
    let t_del = Instant::now();
    let mut catalog = ArchiveDeletionCatalog::new();
    let root_unheld = ContentDigest::sha256(b"rc22-root-unheld");
    let thumb_unheld = ContentDigest::sha256(b"rc22-thumb-unheld");
    let root_held = ContentDigest::sha256(b"rc22-root-held");
    catalog.insert(DeletionGraphNode {
        digest: thumb_unheld,
        class: DeletionArtifactClass::SourceChunk,
        byte_len: 1024,
        custody: CustodyLevel::Durable,
        active_holds: BTreeSet::new(),
        dependencies: BTreeSet::new(),
        hidden_reference_aliases: BTreeSet::new(),
        reachable: true,
        simulate_surviving_hidden_ref: None,
    });
    catalog.insert(DeletionGraphNode {
        digest: root_unheld,
        class: DeletionArtifactClass::Manifest,
        byte_len: 256,
        custody: CustodyLevel::Durable,
        active_holds: BTreeSet::new(),
        dependencies: BTreeSet::from([thumb_unheld]),
        hidden_reference_aliases: BTreeSet::new(),
        reachable: true,
        simulate_surviving_hidden_ref: None,
    });
    catalog.insert(DeletionGraphNode {
        digest: root_held,
        class: DeletionArtifactClass::Manifest,
        byte_len: 256,
        custody: CustodyLevel::Durable,
        active_holds: BTreeSet::from(["hold:rc22-legal".to_owned()]),
        dependencies: BTreeSet::new(),
        hidden_reference_aliases: BTreeSet::new(),
        reachable: true,
        simulate_surviving_hidden_ref: None,
    });
    let del_auth = DeletionAuthorityContext::approved(
        ContentDigest::sha256(b"rc22-basis"),
        22,
        1,
        ContentDigest::sha256(b"owner-approval:rc22-delete"),
    );

    // Held root plan MUST report BlockedByHoldOrSharedReference (`is_blocked() == true`)!
    let held_plan = DeletionClosureExecutor::plan_closure(
        &catalog,
        root_held,
        &del_auth,
        Vec::new(),
        TimestampNs(BASE_NS),
        false,
    )?;
    assert!(
        held_plan.is_blocked(),
        "FORMAL-006 violated: held root was not blocked"
    );

    // Unheld root + reachable child plan executes to UnreachabilityVerified!
    let unheld_plan = DeletionClosureExecutor::plan_closure(
        &catalog,
        root_unheld,
        &del_auth,
        Vec::new(),
        TimestampNs(BASE_NS + 100),
        false,
    )?;
    assert!(!unheld_plan.is_blocked());
    let receipt = DeletionClosureExecutor::execute_and_verify(
        &mut catalog,
        &unheld_plan,
        &del_auth,
        &BTreeSet::new(),
        TimestampNs(BASE_NS + 200),
        false,
    )?;
    assert_eq!(receipt.state, DeletionClosureState::UnreachabilityVerified);
    assert!(catalog.tombstone_for(&root_unheld).is_some());
    // Held root MUST remain untouched!
    assert!(catalog.get(&root_held).is_some());

    let _ = (CoreEffectState::Verified, ObligationState::Verified);

    emit_capstone_jsonl(&CapstoneRecord {
        stage: "stage_5_archival",
        step_id: "graph_complete_deletion_closure_and_hold_protection",
        plane: "authority",
        latency_ms: u64::try_from(t_del.elapsed().as_millis()).unwrap_or(0),
        input_digest: &root_unheld.to_text(),
        output_digest: &receipt.compute_digest()?.to_text(),
        outcome: "pass",
        error_code: "",
    })?;
    Ok(())
}
