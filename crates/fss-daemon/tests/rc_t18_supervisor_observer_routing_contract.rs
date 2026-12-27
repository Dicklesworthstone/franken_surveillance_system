#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `RC-25` (`fss-rc-bridge-epic-tzu2o.30`) & `RC-T18` (`fss-rc-bridge-epic-tzu2o.31`):
//! End-to-end verification of real `DaemonSupervisor` post-privacy-mask frame routing into
//! scoped semantic observer sessions, ADR-0017 execution tiers (`LocalOnly` default with zero
//! network backend / zero background threads), fail-closed refusals before positive paths,
//! loopback HTTP-MJPEG -> ordinary `DaemonSupervisor` -> TLS 1.3 `SystemOne` receiver with
//! exact `source_digest` verification (zero direct manager calls), multi-camera bounded queue
//! isolation, and mid-pre-roll + mid-in-flight revocation sink epoch fences.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use fss_codec_jpeg_encode::{EncodeBudget, EncodeConfig, EncodeLimits, PixelFormat, encode_jpeg};
use fss_codec_mjpeg::color::{RgbDecodeLimits, decode_rgb};
use fss_codec_mjpeg::{ComponentInterpretation, DecodeBudget};
use fss_core::semantic_observer::{ObserverExecutionTier, ObserverResetReason, RateCard};
use fss_core::{ContentDigest, SensorId};
use fss_daemon::observer_manifest::{
    DEFAULT_DAEMON_OBSERVER_DEADLINE_MS, DEFAULT_HEARTBEAT_INTERVAL_MS, DEFAULT_IDLE_QUIESCE_SECS,
    DEFAULT_MAX_GAP_FOR_MEMORY_NS, DEFAULT_MIN_DWELL_FAILBACK_SECS, DailyScheduleWindow,
    ObserverBudgetConfig, ObserverOperatingMode, ObserverProviderEntry, ObserverSiteConfig,
    ObserverWatchContractEntry,
};
use fss_daemon::observer_supervisor::{
    LiveObserverBackendConfig, ObserverAdmissionDisposition, ObserverMaskedFrameHandle,
    ObserverSessionManager,
};
use fss_daemon::{
    ColorimetrySpec, DaemonStartConfig, DaemonSupervisor, SealedRawFrame, SensorHealthPolicy,
    SiteManifest, SyntheticCameraControl, SyntheticCameraDriver, SyntheticFrameSpec, escape_json,
};
use fss_reference::ingest::osd_mask::ImageRect;
use fss_reference::ingest::privacy_mask::{
    MaskBinding, PrivacyMaskPolicy, RetainedMaskPolicy, binding_digest,
};
use fss_reference::net::tls13::{Tls13Stream, TlsTrustPolicy};
use fss_reference::notify::ed25519::Ed25519SigningKey;
use fss_reference::notify::x509::{CertBuilderParams, build_ed25519_x509_der, parse_x509_der};
use fss_reference::observer_net::firewall::{EgressFirewallPolicy, assert_no_metadata_markers};
use fss_reference::observer_net::systemone::{SYSTEMONE_LAN_DRIVER_ID, SYSTEMONE_RESPAN_DRIVER_ID};
use fss_vault::LabEntropy;
use zeroize::Zeroizing;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

const NS_PER_SEC: i128 = 1_000_000_000;
const BASE_UNIX_S: i64 = 1_760_000_000; // 2025-10-09T16:53:20Z (minute 1013 UTC)
const BASE_UNIX_NS: i128 = (BASE_UNIX_S as i128) * NS_PER_SEC;
const SEED_BASE: u64 = 2_026_121_218;
const SECRET_CANARY: &str = "RC_T18_SECRET_CANARY_NEVER_LOG_7721";

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> TestResult<Self> {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("fss-rc-t18-{tag}-{}-{seq}", std::process::id()));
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

struct StageRecord<'a> {
    case: &'a str,
    seed: u64,
    source_digest: ContentDigest,
    fixture_digest: ContentDigest,
    stream_generation: u64,
    mask_epoch: u64,
    memory_epoch: u64,
    expected_disposition: &'a str,
    observed_disposition: &'a str,
    wall_time_ms: u64,
    peak_bytes: u64,
    delivery_age_ns: u64,
    frames_dropped_queue: u64,
    frames_dropped_stale_mask: u64,
    leaked_obligations: u64,
    exit_identity: &'a str,
}

struct RcT18Logger {
    path: PathBuf,
    replay_command: String,
}

impl RcT18Logger {
    fn open(suite_tag: &str) -> TestResult<Self> {
        let dir = std::env::var_os("FSS_RC_T18_LOG_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::temp_dir().join(format!("fss-rc-t18-logs-{}", std::process::id()))
            });
        fs::create_dir_all(&dir)?;
        let replay_command = std::env::var("FSS_RC_T18_REPLAY_CMD")
            .unwrap_or_else(|_| "scripts/e2e/rc_t18_contract.sh HEAD".to_owned());
        let path = dir.join(format!("rc_t18_{suite_tag}_{}.jsonl", std::process::id()));
        Ok(Self {
            path,
            replay_command,
        })
    }

    fn emit(&self, rec: &StageRecord<'_>) -> TestResult {
        let line = format!(
            "{{\"case\":\"{}\",\"seed\":{},\"source_digest\":\"{}\",\"fixture_digest\":\"{}\",\"stream_generation\":{},\"mask_epoch\":{},\"memory_epoch\":{},\"expected_disposition\":\"{}\",\"observed_disposition\":\"{}\",\"wall_time_ms\":{},\"peak_bytes\":{},\"delivery_age_ns\":{},\"frames_dropped_queue\":{},\"frames_dropped_stale_mask\":{},\"leaked_obligations\":{},\"exit_identity\":\"{}\",\"replay_command\":\"{}\"}}\n",
            escape_json(rec.case),
            rec.seed,
            escape_json(&rec.source_digest.to_text()),
            escape_json(&rec.fixture_digest.to_text()),
            rec.stream_generation,
            rec.mask_epoch,
            rec.memory_epoch,
            escape_json(rec.expected_disposition),
            escape_json(rec.observed_disposition),
            rec.wall_time_ms,
            rec.peak_bytes,
            rec.delivery_age_ns,
            rec.frames_dropped_queue,
            rec.frames_dropped_stale_mask,
            rec.leaked_obligations,
            escape_json(rec.exit_identity),
            escape_json(&self.replay_command),
        );
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        f.write_all(line.as_bytes())?;
        Ok(())
    }
}

struct LoopbackPki {
    ca_der: Vec<u8>,
    leaf_der: Vec<u8>,
    leaf_seed: [u8; 32],
    leaf_spki: ContentDigest,
}

fn build_loopback_pki(seed_base: u8) -> TestResult<LoopbackPki> {
    let ca_sk = Ed25519SigningKey::from_seed([seed_base; 32]);
    let ca_vk = ca_sk.verifying_key();
    let leaf_seed = [seed_base.wrapping_add(1); 32];
    let leaf_sk = Ed25519SigningKey::from_seed(leaf_seed);
    let leaf_vk = leaf_sk.verifying_key();
    let ca_der = build_ed25519_x509_der(
        &CertBuilderParams {
            serial: 1,
            issuer_cn: "FSS RC-T18 Loopback CA",
            subject_cn: "FSS RC-T18 Loopback CA",
            san_dns: &[],
            san_ips: &[],
            not_before_unix_s: BASE_UNIX_S - 3600,
            not_after_unix_s: BASE_UNIX_S + 86_400,
            is_ca: true,
        },
        &ca_vk,
        &ca_sk,
    );
    let leaf_der = build_ed25519_x509_der(
        &CertBuilderParams {
            serial: 2,
            issuer_cn: "FSS RC-T18 Loopback CA",
            subject_cn: "127.0.0.1",
            san_dns: &["localhost"],
            san_ips: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            not_before_unix_s: BASE_UNIX_S - 3600,
            not_after_unix_s: BASE_UNIX_S + 86_400,
            is_ca: false,
        },
        &leaf_vk,
        &ca_sk,
    );
    let leaf_spki = parse_x509_der(&leaf_der)?.spki_sha256;
    Ok(LoopbackPki {
        ca_der,
        leaf_der,
        leaf_seed,
        leaf_spki,
    })
}

fn read_tls_http_request<S: Read + Write>(tls: &mut Tls13Stream<S>) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 4096];
    let mut expected_total: Option<usize> = None;
    loop {
        let n = tls
            .read_application_data(&mut chunk)
            .map_err(|e| format!("tls read failed: {e}"))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if expected_total.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let head = String::from_utf8_lossy(&buf[..pos]);
            let mut cl = 0_usize;
            for line in head.lines() {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    cl = v.trim().parse::<usize>().unwrap_or(0);
                }
            }
            expected_total = Some(pos + 4 + cl);
        }
        if let Some(total) = expected_total
            && buf.len() >= total
        {
            break;
        }
    }
    Ok(buf)
}

fn extract_json_string_field(body: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let start = body.find(&needle)? + needle.len();
    let rest = &body[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

fn decode_base64_std(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length".to_owned());
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for chunk in bytes.as_chunks::<4>().0 {
        let mut vals = [0_u8; 4];
        let mut pad = 0_usize;
        for (i, &b) in chunk.iter().enumerate() {
            vals[i] = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' => {
                    pad += 1;
                    0
                }
                _ => return Err("invalid base64 byte".to_owned()),
            };
        }
        out.push((vals[0] << 2) | (vals[1] >> 4));
        if pad < 2 {
            out.push((vals[1] << 4) | (vals[2] >> 2));
        }
        if pad < 1 {
            out.push((vals[2] << 6) | vals[3]);
        }
    }
    Ok(out)
}

#[derive(Clone, Debug)]
struct CapturedSubmission {
    source_frame_digest: Option<String>,
    mask_binding_digest: Option<String>,
    jpeg_metadata_stripped: bool,
    masked_region_zero_canary_leak: bool,
    jpeg_len: usize,
}

fn inspect_systemone_request(raw_http: &[u8]) -> Result<CapturedSubmission, String> {
    let sep = raw_http
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "missing HTTP header terminator".to_owned())?;
    let body = std::str::from_utf8(&raw_http[sep + 4..])
        .map_err(|_| "non-UTF8 HTTP JSON body".to_owned())?;
    let source_frame_digest = extract_json_string_field(body, "source_frame_digest");
    let mask_binding_digest = extract_json_string_field(body, "mask_binding_digest");
    let data_b64 = extract_json_string_field(body, "data_base64")
        .ok_or_else(|| "missing data_base64 asset in SystemOne request".to_owned())?;
    let jpeg = decode_base64_std(&data_b64)?;
    let jpeg_metadata_stripped = assert_no_metadata_markers(&jpeg).is_ok();
    let mut dec_budget = DecodeBudget::new(10_000_000);
    let decoded = decode_rgb(
        &jpeg,
        ContentDigest::sha256(&jpeg).bytes(),
        ComponentInterpretation::YCbCr,
        RgbDecodeLimits::default(),
        &mut dec_budget,
    )
    .map_err(|e| format!("failed decoding redacted JPEG at receiver: {e:?}"))?;
    let [dw, dh] = decoded.dimensions();
    let w = dw as usize;
    let h = dh as usize;
    let pixels = decoded.pixels();
    // Privacy mask covers top-left quadrant [0..w/2, 0..h/2]. Verify inner core [2..w/2-2, 2..h/2-2]
    // has zero bright red canary leakage (R never exceeds 64).
    let mut masked_region_zero_canary_leak = w >= 8 && h >= 8;
    if masked_region_zero_canary_leak {
        let max_x = (w / 2).saturating_sub(2);
        let max_y = (h / 2).saturating_sub(2);
        for y in 2..max_y {
            for x in 2..max_x {
                let idx = (y * w + x) * 3;
                let r = pixels[idx];
                let g = pixels[idx + 1];
                let b = pixels[idx + 2];
                if r > 64 || g > 64 || b > 64 {
                    masked_region_zero_canary_leak = false;
                    break;
                }
            }
            if !masked_region_zero_canary_leak {
                break;
            }
        }
    }
    Ok(CapturedSubmission {
        source_frame_digest,
        mask_binding_digest,
        jpeg_metadata_stripped,
        masked_region_zero_canary_leak,
        jpeg_len: jpeg.len(),
    })
}

fn encode_canary_masked_test_jpeg(width: u32, height: u32, bg_rgb: [u8; 3]) -> TestResult<Vec<u8>> {
    let mut rgb = Vec::with_capacity((width * height * 3) as usize);
    for y in 0..height {
        for x in 0..width {
            if x < width / 2 && y < height / 2 {
                // Bright red canary inside privacy-masked quadrant; must NEVER survive redaction!
                rgb.extend_from_slice(&[240, 12, 12]);
            } else {
                rgb.extend_from_slice(&[
                    bg_rgb[0].wrapping_add(((x * 3) % 32) as u8),
                    bg_rgb[1].wrapping_add(((y * 5) % 32) as u8),
                    bg_rgb[2],
                ]);
            }
        }
    }
    let sha = ContentDigest::sha256(&rgb).bytes();
    let cfg = EncodeConfig {
        quality: 85,
        format: PixelFormat::Rgb,
    };
    let limits = EncodeLimits::default();
    let mut budget = EncodeBudget::new(10_000_000);
    let encoded = encode_jpeg(width, height, &rgb, sha, cfg, &limits, &mut budget)?;
    Ok(encoded.into_bytes())
}

fn make_provider(
    provider_id: &str,
    driver_id: &str,
    endpoint: &str,
    tier: ObserverExecutionTier,
    revoked: bool,
    deadline_ms: u32,
) -> ObserverProviderEntry {
    ObserverProviderEntry {
        provider_id: provider_id.to_owned(),
        driver_id: driver_id.to_owned(),
        endpoint: endpoint.to_owned(),
        model: "vision-lan-2026".to_owned(),
        tier,
        secret_ref: (tier == ObserverExecutionTier::ExternalCloudApi)
            .then(|| format!("secret:observer:{provider_id}")),
        tls_ca_bundle_path: None,
        allow_provider_logging: false,
        is_respan_gateway: false,
        prefer_binary_ws: false,
        deadline_ms,
        reasoning_budget_ms: 0,
        revoked,
    }
}

fn make_watch_contract(
    contract_id: &str,
    sensor_id: &str,
    mode: ObserverOperatingMode,
    provider_chain: Vec<String>,
    fw_policy: &EgressFirewallPolicy,
    pre_roll_max_frames: usize,
) -> ObserverWatchContractEntry {
    ObserverWatchContractEntry {
        contract_id: contract_id.to_owned(),
        sensor_id: sensor_id.to_owned(),
        mode,
        provider_chain,
        allow_tier_escalation_to_cloud: false,
        min_dwell_before_failback_secs: DEFAULT_MIN_DWELL_FAILBACK_SECS,
        target_fps_millihz: 10_000,
        heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
        idle_quiesce_secs: DEFAULT_IDLE_QUIESCE_SECS,
        max_gap_for_memory_ns: DEFAULT_MAX_GAP_FOR_MEMORY_NS,
        pre_roll_max_frames,
        pre_roll_max_bytes: pre_roll_max_frames.max(1) * 32 * 32 * 3,
        pre_roll_frame_budget_bytes: 32 * 32 * 3,
        schedule: None,
        extra_mask_digests: Vec::new(),
        osd_ignore_digest: fw_policy.osd_ignore_digest(),
        high_loss: false,
        revoked: false,
        rights_lease_expires_at_ns: None,
    }
}

fn make_sealed_handle(
    sensor: &SensorId,
    binding: &MaskBinding,
    mask_epoch: u64,
    seq: u64,
    privacy_receipt_digest: Option<ContentDigest>,
    sensor_held: bool,
) -> TestResult<ObserverMaskedFrameHandle> {
    make_stream_handle(
        sensor,
        binding,
        mask_epoch,
        seq,
        privacy_receipt_digest,
        sensor_held,
        1,
    )
}

fn make_stream_handle(
    sensor: &SensorId,
    binding: &MaskBinding,
    mask_epoch: u64,
    seq: u64,
    privacy_receipt_digest: Option<ContentDigest>,
    sensor_held: bool,
    stream_generation: u64,
) -> TestResult<ObserverMaskedFrameHandle> {
    let source_digest =
        ContentDigest::sha256(format!("rc-t18-frame:{}:{seq}", sensor.as_str()).as_bytes());
    let raw = SealedRawFrame::from_luma(
        sensor.clone(),
        source_digest,
        1,
        ColorimetrySpec::Bt709Limited,
        [32, 32],
        seq,
        BASE_UNIX_NS + (seq as i128) * NS_PER_SEC,
        vec![0x77; 32 * 32],
    )?;
    let media_pts_ns = i128::from(seq) * 40_000_000;
    let masked_view = raw.seal_for_stream(binding, mask_epoch, stream_generation, media_pts_ns)?;
    Ok(ObserverMaskedFrameHandle {
        sensor_id: sensor.clone(),
        stream_generation,
        frame_sequence: seq,
        host_receive_ns: BASE_UNIX_NS + (seq as i128) * NS_PER_SEC,
        source_digest,
        dimensions: (32, 32),
        mask_binding_digest: binding.digest(),
        mask_epoch,
        privacy_receipt_digest,
        masked_view,
        motion_or_detection_wake: true,
        sensor_held,
    })
}

fn base_single_cam_manifest(
    root: &Path,
    site_id: &str,
    sensor_id: &str,
    adapter: &str,
    endpoint: &str,
) -> TestResult<SiteManifest> {
    let root_str = root.to_string_lossy().replace('\\', "\\\\");
    let json = format!(
        r#"{{
  "schema": "fss.site_manifest.v1",
  "site_id": "{site_id}",
  "deployment_root": "{root_str}",
  "ring_cap_bytes": 67108864,
  "soft_watermark_pct": 75,
  "hard_watermark_pct": 95,
  "pack_target_bytes": 65536,
  "scrub_budget_bytes_per_tick": 1048576,
  "cameras": [
    {{
      "sensor_id": "{sensor_id}",
      "adapter": "{adapter}",
      "endpoint": "{endpoint}",
      "priority_tier": "high_consequence_zone",
      "zone_id": "entry",
      "dimensions": [32, 32],
      "failure_domains": ["poe:switch-1"],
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
}}"#
    );
    Ok(SiteManifest::parse_json(&json)?)
}

fn base_two_cam_manifest(root: &Path, site_id: &str) -> TestResult<SiteManifest> {
    let root_str = root.to_string_lossy().replace('\\', "\\\\");
    let json = format!(
        r#"{{
  "schema": "fss.site_manifest.v1",
  "site_id": "{site_id}",
  "deployment_root": "{root_str}",
  "ring_cap_bytes": 67108864,
  "soft_watermark_pct": 75,
  "hard_watermark_pct": 95,
  "pack_target_bytes": 65536,
  "scrub_budget_bytes_per_tick": 1048576,
  "cameras": [
    {{
      "sensor_id": "sensor:cam-1-slow",
      "adapter": "synthetic",
      "endpoint": "synthetic://cam-1-slow",
      "priority_tier": "high_consequence_zone",
      "zone_id": "entry",
      "dimensions": [32, 32],
      "failure_domains": ["poe:switch-1"],
      "reconnect_min_ms": 200,
      "reconnect_max_ms": 2000,
      "stall_timeout_ms": 10000,
      "ring_max_frames": 32,
      "ring_max_bytes": 262144,
      "gop_frames": 2
    }},
    {{
      "sensor_id": "sensor:cam-2-fast",
      "adapter": "synthetic",
      "endpoint": "synthetic://cam-2-fast",
      "priority_tier": "high_consequence_zone",
      "zone_id": "yard",
      "dimensions": [32, 32],
      "failure_domains": ["poe:switch-2"],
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
}}"#
    );
    Ok(SiteManifest::parse_json(&json)?)
}

#[test]
fn continuity_frame_identity_survives_masking_and_reconnect() -> TestResult {
    let dir = TempDir::new("sealed-identity")?;
    let sensor = SensorId::parse("sensor:front-entry")?;
    let watch = make_watch_contract(
        "wc:identity",
        sensor.as_str(),
        ObserverOperatingMode::LocalOnly,
        vec![],
        &EgressFirewallPolicy::default(),
        4,
    );
    let mut mgr = ObserverSessionManager::start_live(
        None,
        dir.path().to_path_buf(),
        Some(ObserverSiteConfig {
            providers: vec![],
            budget: ObserverBudgetConfig::default(),
            watch_contracts: vec![watch],
        }),
        BASE_UNIX_NS,
        LiveObserverBackendConfig::for_clock(BASE_UNIX_NS),
    )?;
    let epoch = mgr.current_mask_epoch(sensor.as_str()).ok_or("no epoch")?;
    let valid = make_sealed_handle(&sensor, &MaskBinding::NoPolicy, epoch, 1, None, false)?;
    let raw = |sequence| {
        SealedRawFrame::from_luma(
            sensor.clone(),
            valid.source_digest,
            1,
            ColorimetrySpec::Bt709Limited,
            [32, 32],
            sequence,
            valid.host_receive_ns,
            vec![0x77; 32 * 32],
        )
    };
    assert!(
        raw(1)?
            .seal_for_stream(&MaskBinding::NoPolicy, epoch, 0, 0)
            .is_err()
    );
    assert!(
        raw(0)?
            .seal_for_stream(&MaskBinding::NoPolicy, epoch, 1, 0)
            .is_err()
    );
    let mut unbound = valid.clone();
    unbound.masked_view = raw(1)?.seal_through_privacy_mask(&MaskBinding::NoPolicy, epoch)?;
    let mut sequence = valid.clone();
    sequence.frame_sequence += 1;
    let mut timestamp = valid.clone();
    timestamp.host_receive_ns -= 1;
    let mut generation = valid.clone();
    generation.stream_generation += 1;
    let dispositions = [sequence, timestamp, generation, unbound].map(|handle| {
        mgr.admit_masked_frame_nonblocking(&handle, BASE_UNIX_NS + NS_PER_SEC, false)
    });
    assert_eq!(
        dispositions,
        [ObserverAdmissionDisposition::FrameIdentityMismatch; 4]
    );
    assert!(mgr.local_session_observations(sensor.as_str()).is_empty());
    assert_eq!(
        mgr.admit_masked_frame_nonblocking(&valid, BASE_UNIX_NS + NS_PER_SEC, false),
        ObserverAdmissionDisposition::AdmittedLocalSession
    );
    mgr.on_stream_reconnected(sensor.as_str(), 2, BASE_UNIX_NS + 2 * NS_PER_SEC);
    let next_epoch = mgr.current_mask_epoch(sensor.as_str()).ok_or("no epoch")?;
    let stale = make_sealed_handle(&sensor, &MaskBinding::NoPolicy, next_epoch, 1, None, false)?;
    let now = BASE_UNIX_NS + 2 * NS_PER_SEC;
    assert_eq!(
        mgr.admit_masked_frame_nonblocking(&stale, now, false),
        ObserverAdmissionDisposition::FrameIdentityMismatch
    );
    assert!(mgr.local_session_observations(sensor.as_str()).is_empty());
    let current = make_stream_handle(
        &sensor,
        &MaskBinding::NoPolicy,
        next_epoch,
        1,
        None,
        false,
        2,
    )?;
    assert_eq!(current.source_digest, stale.source_digest);
    assert_eq!(current.masked_view.metadata().calibration_generation, 1);
    assert_eq!(
        mgr.admit_masked_frame_nonblocking(&current, now, false),
        ObserverAdmissionDisposition::AdmittedLocalSession
    );
    let local = mgr.local_session_observations(sensor.as_str());
    assert_eq!(local.len(), 1);
    assert_eq!(local[0].stream_generation, 2);
    assert_eq!(local[0].pts_ns, 40_000_000);
    assert_eq!(local[0].host_receive_ns, BASE_UNIX_NS + NS_PER_SEC);
    // Duplicate or delayed reconnect notifications cannot erase new memory.
    let reset = mgr.reset_handle();
    for generation in [2, 1] {
        mgr.on_stream_reconnected(sensor.as_str(), generation, now + 1);
        assert_eq!(mgr.current_mask_epoch(sensor.as_str()), Some(next_epoch));
        assert_eq!(mgr.local_session_observations(sensor.as_str()).len(), 1);
    }
    assert!(reset.current_clock_ns() > now);
    let metrics = mgr
        .camera_routing_metrics(sensor.as_str())
        .ok_or("missing metrics")?;
    assert_eq!(metrics.frames_refused_admission, 5);
    assert_eq!(metrics.frames_submitted_local, 2);
    assert_eq!(metrics.frames_submitted_remote, 0);
    assert_eq!(metrics.queued_bytes, 0);
    assert_eq!(mgr.status_snapshot(0, false, None).total_bytes_sent, 0);
    mgr.on_privacy_refusal(std::slice::from_ref(&sensor), now + 2);
    assert!(reset.current_clock_ns() >= now + 2);
    let refused = mgr.current_mask_epoch(sensor.as_str()).ok_or("no epoch")?;
    let frame = make_stream_handle(&sensor, &MaskBinding::NoPolicy, refused, 2, None, false, 2)?;
    assert_eq!(
        mgr.admit_masked_frame_nonblocking(&frame, now, false),
        ObserverAdmissionDisposition::HeldOrScheduleClosed
    );
    assert!(mgr.local_session_observations(sensor.as_str()).is_empty());
    mgr.on_privacy_bindings_resolved(
        &BTreeMap::from([(sensor.clone(), MaskBinding::NoPolicy)]),
        now,
    );
    assert_eq!(
        mgr.admit_masked_frame_nonblocking(&frame, now, false),
        ObserverAdmissionDisposition::StaleMaskEpoch
    );
    let live_epoch = mgr.current_mask_epoch(sensor.as_str()).ok_or("no epoch")?;
    let fresh = make_stream_handle(
        &sensor,
        &MaskBinding::NoPolicy,
        live_epoch,
        3,
        None,
        false,
        2,
    )?;
    assert_eq!(
        mgr.admit_masked_frame_nonblocking(&fresh, now, false),
        ObserverAdmissionDisposition::AdmittedLocalSession
    );
    Ok(())
}

#[test]
fn continuity_http_snapshot_then_mode_drift_then_registered_stream() -> TestResult {
    use fss_daemon::SensorState;
    use fss_projection_store::{CoverageStatus, ProjectionStore};

    let dir = TempDir::new("http-mode-drift")?;
    let sensor = SensorId::parse("sensor:mode")?;
    let peer = TcpListener::bind("127.0.0.1:0")?;
    peer.set_nonblocking(true)?;
    let mut manifest = base_single_cam_manifest(
        dir.path(),
        "site-mode",
        sensor.as_str(),
        "onvif_http",
        &format!("http://{}/mjpeg", peer.local_addr()?),
    )?;
    manifest.semantic_observer = Some(ObserverSiteConfig {
        providers: vec![],
        budget: ObserverBudgetConfig::default(),
        watch_contracts: vec![make_watch_contract(
            "wc:mode",
            sensor.as_str(),
            ObserverOperatingMode::LocalOnly,
            vec![],
            &EgressFirewallPolicy::default(),
            4,
        )],
    });
    let mut config = DaemonStartConfig::new(manifest);
    config.started_at_ns = BASE_UNIX_NS;
    config.enable_ipc = false;
    config.handle_os_signals = false;
    let mut sup = DaemonSupervisor::start(config)?;
    let coverage = |sup: &DaemonSupervisor| {
        sup.storage()
            .projection()
            .snapshot_latest()
            .get_coverage(&sensor, "entry")
            .map(|witness| witness.status)
    };
    // Connect and flush the bounded GET before accepting on the same thread.
    let respond = |body: &[u8], multipart: bool| -> TestResult<std::net::TcpStream> {
        let (mut socket, addr) = peer.accept()?;
        assert!(addr.ip().is_loopback());
        socket.set_nonblocking(false)?;
        socket.set_read_timeout(Some(Duration::from_secs(2)))?;
        socket.set_write_timeout(Some(Duration::from_secs(2)))?;
        let mut get = [0_u8; 21];
        socket.read_exact(&mut get)?;
        assert_eq!(&get, b"GET /mjpeg HTTP/1.1\r\n");
        let mut wire = if multipart {
            b"HTTP/1.1 200 OK\r\nContent-Type: multipart/x-mixed-replace; boundary=fss\r\n\r\n"
                .to_vec()
        } else {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes()
        };
        wire.extend_from_slice(body);
        socket.write_all(&wire)?;
        Ok(socket)
    };
    let good = encode_canary_masked_test_jpeg(32, 32, [80, 140, 210])?;
    let changed = encode_canary_masked_test_jpeg(48, 32, [80, 140, 210])?;
    let now = BASE_UNIX_NS + NS_PER_SEC;
    sup.step_tick(now)?;
    let first_socket = respond(&good, false)?;
    assert_eq!(sup.step_tick(now + 1)?.frames_received, 1);
    let first = sup.camera_views()[&sensor].clone();
    assert_eq!(first.frames_ingested, 1);
    assert_eq!(first.frames_decoded, 1);
    assert_eq!(first.active_sessions, 0);
    assert_eq!(coverage(&sup), Some(CoverageStatus::NotObservable));
    let local = sup.observer_local_observations(&sensor);
    assert_eq!(local.len(), 1);
    assert_eq!(local[0].source_digest, ContentDigest::sha256(&good));
    drop(first_socket);
    assert_eq!(sup.step_tick(now + 2)?.coverage_gaps_emitted, 1);
    assert!(sup.observer_local_observations(&sensor).is_empty());

    let retry = now + 3 * NS_PER_SEC;
    assert_eq!(sup.step_tick(retry)?.reconnects_completed, 1);
    let changed_socket = respond(&changed, false)?;
    let refused = sup.step_tick(retry + 1)?;
    assert_eq!(
        (refused.frames_received, refused.coverage_gaps_emitted),
        (0, 1)
    );
    let quarantined = sup.camera_views()[&sensor].clone();
    assert_eq!(quarantined.state, SensorState::GapBackoff);
    assert_eq!(quarantined.stream_generation, first.stream_generation + 1);
    assert_eq!(
        (quarantined.frames_ingested, quarantined.frames_decoded),
        (1, 1)
    );
    assert_eq!(coverage(&sup), Some(CoverageStatus::NotObservable));
    assert!(sup.observer_local_observations(&sensor).is_empty());
    drop(changed_socket);

    let resumed = retry + 3 * NS_PER_SEC;
    assert_eq!(sup.step_tick(resumed)?.reconnects_completed, 1);
    let mut body = b"--fss\r\n".to_vec();
    for _ in 0..2 {
        write!(
            body,
            "Content-Type: image/jpeg\r\nContent-Length: {}\r\n\r\n",
            good.len()
        )?;
        body.extend_from_slice(&good);
        body.extend_from_slice(b"\r\n--fss\r\n");
    }
    let live_socket = respond(&body, true)?;
    assert_eq!(sup.step_tick(resumed + 1)?.frames_received, 2);
    let recovered = sup.camera_views()[&sensor].clone();
    assert_eq!(recovered.stream_generation, first.stream_generation + 2);
    assert_eq!(recovered.state, SensorState::Streaming);
    assert_eq!(
        (recovered.frames_ingested, recovered.frames_decoded),
        (3, 3)
    );
    assert_eq!(coverage(&sup), Some(CoverageStatus::Covered));
    let live = sup.observer_local_observations(&sensor);
    assert_eq!(live.len(), 2);
    assert!(
        live.iter()
            .all(|o| o.stream_generation == recovered.stream_generation
                && o.source_digest == local[0].source_digest)
    );
    assert_eq!(
        sup.observer_routing_metrics(&sensor)
            .ok_or("no metrics")?
            .frames_submitted_remote,
        0
    );
    assert_eq!(sup.shutdown_graceful()?.leaked_obligations, 0);
    drop(live_socket);
    Ok(())
}

#[test]
fn test_01_refusals_before_positive_path_zero_unauthorized_bytes_and_no_stale_handles() -> TestResult
{
    let logger = RcT18Logger::open("refusals")?;
    let fixture_digest = ContentDigest::sha256(b"rc-t18:refusal-matrix:v1");
    let sensor = SensorId::parse("sensor:refusal-cam")?;
    let fw_policy = EgressFirewallPolicy::default();
    let policy = PrivacyMaskPolicy::new(sensor.clone(), [32, 32], &[[0, 0, 16, 16]])?;
    let binding_policy = MaskBinding::Policy(Box::new(RetainedMaskPolicy {
        digest: policy.digest(),
        policy,
        generation: 1,
    }));
    let receipt_digest = Some(ContentDigest::sha256(b"rc-t18-privacy-receipt-1"));

    // 1. Disabled
    {
        let t0 = Instant::now();
        let dir = TempDir::new("ref-disabled")?;
        let mut mgr = ObserverSessionManager::disabled(dir.path().to_path_buf());
        let handle = make_sealed_handle(&sensor, &binding_policy, 1, 1, receipt_digest, false)?;
        let disp = mgr.admit_masked_frame_nonblocking(&handle, BASE_UNIX_NS, false);
        assert_eq!(disp, ObserverAdmissionDisposition::Disabled);
        assert_eq!(mgr.status_snapshot(1, false, None).total_bytes_sent, 0);
        assert!(mgr.local_session_observations(sensor.as_str()).is_empty());
        logger.emit(&StageRecord {
            case: "refusal_disabled",
            seed: SEED_BASE + 1,
            source_digest: handle.source_digest,
            fixture_digest,
            stream_generation: 1,
            mask_epoch: 1,
            memory_epoch: 1,
            expected_disposition: "disabled",
            observed_disposition: disp.as_str(),
            wall_time_ms: t0.elapsed().as_millis() as u64,
            peak_bytes: 0,
            delivery_age_ns: 0,
            frames_dropped_queue: 0,
            frames_dropped_stale_mask: 0,
            leaked_obligations: 0,
            exit_identity: "EXIT-OK-000",
        })?;
    }

    // 2. No grant (LAN primary revoked + cloud fallback without allow_tier_escalation_to_cloud)
    {
        let t0 = Instant::now();
        let dir = TempDir::new("ref-nogrant")?;
        let p_lan = make_provider(
            "lan-revoked",
            SYSTEMONE_LAN_DRIVER_ID,
            "https://127.0.0.1:4443/v1/eval",
            ObserverExecutionTier::OwnerHostedLanSidecar,
            true,
            DEFAULT_DAEMON_OBSERVER_DEADLINE_MS,
        );
        let p_cloud = make_provider(
            "cloud-ungranted",
            SYSTEMONE_RESPAN_DRIVER_ID,
            "https://api.example.invalid/v1/eval",
            ObserverExecutionTier::ExternalCloudApi,
            false,
            DEFAULT_DAEMON_OBSERVER_DEADLINE_MS,
        );
        let wc = make_watch_contract(
            "wc:nogrant",
            sensor.as_str(),
            ObserverOperatingMode::ContinuousAlwaysOn,
            vec!["lan-revoked".to_owned(), "cloud-ungranted".to_owned()],
            &fw_policy,
            4,
        );
        let mut mgr = ObserverSessionManager::start_live(
            None,
            dir.path().to_path_buf(),
            Some(ObserverSiteConfig {
                providers: vec![p_lan, p_cloud],
                budget: ObserverBudgetConfig {
                    session_cap_micro_usd: 10_000,
                    ..ObserverBudgetConfig::default()
                },
                watch_contracts: vec![wc],
            }),
            BASE_UNIX_NS,
            LiveObserverBackendConfig::for_clock(BASE_UNIX_NS).with_rate_card(
                "cloud-ungranted",
                RateCard::PerFrame {
                    micro_usd_per_frame: 100,
                    min_billable_session_secs: 1,
                },
            ),
        )?;
        // Stage a secret canary lease to prove zero secret leaks in logs/status!
        let _ = mgr.install_vault_lease(
            "cloud-ungranted",
            Zeroizing::new(SECRET_CANARY.as_bytes().to_vec()),
            1,
            BASE_UNIX_NS,
            60 * NS_PER_SEC,
        );
        let mut bm = BTreeMap::new();
        bm.insert(sensor.clone(), binding_policy.clone());
        mgr.on_privacy_bindings_resolved(&bm, BASE_UNIX_NS);
        let handle = make_sealed_handle(&sensor, &binding_policy, 1, 2, receipt_digest, false)?;
        let disp = mgr.admit_masked_frame_nonblocking(&handle, BASE_UNIX_NS, false);
        assert_eq!(disp, ObserverAdmissionDisposition::NoGrant);
        assert_eq!(mgr.status_snapshot(2, false, None).total_bytes_sent, 0);
        let metrics = mgr
            .camera_routing_metrics(sensor.as_str())
            .ok_or("missing camera metrics")?;
        assert_eq!(metrics.frames_submitted_remote, 0);
        assert_eq!(metrics.frames_refused_admission, 1);
        logger.emit(&StageRecord {
            case: "refusal_no_grant",
            seed: SEED_BASE + 2,
            source_digest: handle.source_digest,
            fixture_digest,
            stream_generation: 1,
            mask_epoch: 1,
            memory_epoch: 1,
            expected_disposition: "no_grant",
            observed_disposition: disp.as_str(),
            wall_time_ms: t0.elapsed().as_millis() as u64,
            peak_bytes: metrics.peak_queued_bytes,
            delivery_age_ns: metrics.last_delivery_age_ns,
            frames_dropped_queue: metrics.frames_dropped_queue,
            frames_dropped_stale_mask: metrics.frames_dropped_stale_mask,
            leaked_obligations: 0,
            exit_identity: "EXIT-OK-000",
        })?;
    }

    // 3. Revoked watch contract
    {
        let t0 = Instant::now();
        let dir = TempDir::new("ref-revoked")?;
        let mut wc = make_watch_contract(
            "wc:revoked",
            sensor.as_str(),
            ObserverOperatingMode::LocalOnly,
            Vec::new(),
            &fw_policy,
            4,
        );
        wc.revoked = true;
        let mut mgr = ObserverSessionManager::start_live(
            None,
            dir.path().to_path_buf(),
            Some(ObserverSiteConfig {
                providers: Vec::new(),
                budget: ObserverBudgetConfig::default(),
                watch_contracts: vec![wc],
            }),
            BASE_UNIX_NS,
            LiveObserverBackendConfig::for_clock(BASE_UNIX_NS),
        )?;
        let handle = make_sealed_handle(&sensor, &binding_policy, 1, 3, receipt_digest, false)?;
        let disp = mgr.admit_masked_frame_nonblocking(&handle, BASE_UNIX_NS, false);
        assert_eq!(disp, ObserverAdmissionDisposition::Revoked);
        assert!(mgr.local_session_observations(sensor.as_str()).is_empty());
        assert_eq!(mgr.status_snapshot(3, false, None).total_bytes_sent, 0);
        logger.emit(&StageRecord {
            case: "refusal_revoked",
            seed: SEED_BASE + 3,
            source_digest: handle.source_digest,
            fixture_digest,
            stream_generation: 1,
            mask_epoch: 1,
            memory_epoch: 1,
            expected_disposition: "revoked",
            observed_disposition: disp.as_str(),
            wall_time_ms: t0.elapsed().as_millis() as u64,
            peak_bytes: 0,
            delivery_age_ns: 0,
            frames_dropped_queue: 0,
            frames_dropped_stale_mask: 0,
            leaked_obligations: 0,
            exit_identity: "EXIT-OK-000",
        })?;
    }

    // 4. Expired footage-rights lease (also wipes any prior local observation and bumps mask_epoch!)
    {
        let t0 = Instant::now();
        let dir = TempDir::new("ref-expired-lease")?;
        let mut wc = make_watch_contract(
            "wc:lease-exp",
            sensor.as_str(),
            ObserverOperatingMode::LocalOnly,
            Vec::new(),
            &fw_policy,
            4,
        );
        wc.rights_lease_expires_at_ns = Some((BASE_UNIX_NS + 10 * NS_PER_SEC) as u64);
        let mut mgr = ObserverSessionManager::start_live(
            None,
            dir.path().to_path_buf(),
            Some(ObserverSiteConfig {
                providers: Vec::new(),
                budget: ObserverBudgetConfig::default(),
                watch_contracts: vec![wc],
            }),
            BASE_UNIX_NS,
            LiveObserverBackendConfig::for_clock(BASE_UNIX_NS),
        )?;
        let h_ok = make_sealed_handle(&sensor, &binding_policy, 1, 4, receipt_digest, false)?;
        assert_eq!(
            mgr.admit_masked_frame_nonblocking(&h_ok, BASE_UNIX_NS, false),
            ObserverAdmissionDisposition::AdmittedLocalSession
        );
        assert_eq!(mgr.local_session_observations(sensor.as_str()).len(), 1);
        let h_exp = make_sealed_handle(&sensor, &binding_policy, 1, 5, receipt_digest, false)?;
        let disp =
            mgr.admit_masked_frame_nonblocking(&h_exp, BASE_UNIX_NS + 15 * NS_PER_SEC, false);
        assert_eq!(disp, ObserverAdmissionDisposition::ExpiredLease);
        assert!(
            mgr.local_session_observations(sensor.as_str()).is_empty(),
            "expired lease must release stale local handles immediately"
        );
        let new_epoch = mgr.current_mask_epoch(sensor.as_str()).unwrap_or(0);
        assert!(new_epoch >= 2, "expired lease must bump mask_epoch");
        assert_eq!(mgr.status_snapshot(4, false, None).total_bytes_sent, 0);
        logger.emit(&StageRecord {
            case: "refusal_expired_lease",
            seed: SEED_BASE + 4,
            source_digest: h_exp.source_digest,
            fixture_digest,
            stream_generation: 1,
            mask_epoch: new_epoch,
            memory_epoch: 2,
            expected_disposition: "expired_lease",
            observed_disposition: disp.as_str(),
            wall_time_ms: t0.elapsed().as_millis() as u64,
            peak_bytes: 0,
            delivery_age_ns: 0,
            frames_dropped_queue: 0,
            frames_dropped_stale_mask: 0,
            leaked_obligations: 0,
            exit_identity: "EXIT-OK-000",
        })?;
    }

    // 5. Missing redaction receipt (`MaskBinding::NoPolicy` on remote tier + missing receipt on policy)
    {
        let t0 = Instant::now();
        let dir = TempDir::new("ref-missing-receipt")?;
        let p_lan = make_provider(
            "lan-mask-req",
            SYSTEMONE_LAN_DRIVER_ID,
            "https://127.0.0.1:4444/v1/eval",
            ObserverExecutionTier::OwnerHostedLanSidecar,
            false,
            DEFAULT_DAEMON_OBSERVER_DEADLINE_MS,
        );
        let wc = make_watch_contract(
            "wc:mask-req",
            sensor.as_str(),
            ObserverOperatingMode::ContinuousAlwaysOn,
            vec!["lan-mask-req".to_owned()],
            &fw_policy,
            4,
        );
        let mut mgr = ObserverSessionManager::start_live(
            None,
            dir.path().to_path_buf(),
            Some(ObserverSiteConfig {
                providers: vec![p_lan],
                budget: ObserverBudgetConfig::default(),
                watch_contracts: vec![wc],
            }),
            BASE_UNIX_NS,
            LiveObserverBackendConfig::for_clock(BASE_UNIX_NS),
        )?;
        let mut bm_none = BTreeMap::new();
        bm_none.insert(sensor.clone(), MaskBinding::NoPolicy);
        mgr.on_privacy_bindings_resolved(&bm_none, BASE_UNIX_NS);
        let h_no_policy = make_sealed_handle(&sensor, &MaskBinding::NoPolicy, 1, 6, None, false)?;
        let disp = mgr.admit_masked_frame_nonblocking(&h_no_policy, BASE_UNIX_NS, false);
        assert_eq!(disp, ObserverAdmissionDisposition::MissingRedactionReceipt);
        // Also verify Policy binding with omitted privacy_receipt_digest refuses!
        let mut bm_pol = BTreeMap::new();
        bm_pol.insert(sensor.clone(), binding_policy.clone());
        mgr.on_privacy_bindings_resolved(&bm_pol, BASE_UNIX_NS + NS_PER_SEC);
        let ep = mgr.current_mask_epoch(sensor.as_str()).unwrap_or(0);
        let h_no_rcpt = make_sealed_handle(&sensor, &binding_policy, ep, 7, None, false)?;
        assert_eq!(
            mgr.admit_masked_frame_nonblocking(&h_no_rcpt, BASE_UNIX_NS + NS_PER_SEC, false),
            ObserverAdmissionDisposition::MissingRedactionReceipt
        );
        assert_eq!(mgr.status_snapshot(5, false, None).total_bytes_sent, 0);
        logger.emit(&StageRecord {
            case: "refusal_missing_redaction_receipt",
            seed: SEED_BASE + 5,
            source_digest: h_no_policy.source_digest,
            fixture_digest,
            stream_generation: 1,
            mask_epoch: ep,
            memory_epoch: 2,
            expected_disposition: "missing_redaction_receipt",
            observed_disposition: disp.as_str(),
            wall_time_ms: t0.elapsed().as_millis() as u64,
            peak_bytes: 0,
            delivery_age_ns: 0,
            frames_dropped_queue: 0,
            frames_dropped_stale_mask: 0,
            leaked_obligations: 0,
            exit_identity: "EXIT-OK-000",
        })?;
    }

    // 6. Rotated mask_epoch
    {
        let t0 = Instant::now();
        let dir = TempDir::new("ref-rotated-epoch")?;
        let p_lan = make_provider(
            "lan-rot",
            SYSTEMONE_LAN_DRIVER_ID,
            "https://127.0.0.1:4445/v1/eval",
            ObserverExecutionTier::OwnerHostedLanSidecar,
            false,
            DEFAULT_DAEMON_OBSERVER_DEADLINE_MS,
        );
        let wc = make_watch_contract(
            "wc:rot",
            sensor.as_str(),
            ObserverOperatingMode::ContinuousAlwaysOn,
            vec!["lan-rot".to_owned()],
            &fw_policy,
            4,
        );
        let mut mgr = ObserverSessionManager::start_live(
            None,
            dir.path().to_path_buf(),
            Some(ObserverSiteConfig {
                providers: vec![p_lan],
                budget: ObserverBudgetConfig::default(),
                watch_contracts: vec![wc],
            }),
            BASE_UNIX_NS,
            LiveObserverBackendConfig::for_clock(BASE_UNIX_NS),
        )?;
        let mut bm = BTreeMap::new();
        bm.insert(sensor.clone(), binding_policy.clone());
        mgr.on_privacy_bindings_resolved(&bm, BASE_UNIX_NS);
        // Frame sealed at epoch 1, then epoch rotates to 2 before admission!
        let handle = make_sealed_handle(&sensor, &binding_policy, 1, 8, receipt_digest, false)?;
        let reset = mgr.reset_handle();
        let rotated =
            reset.trigger_camera_reset(sensor.as_str(), ObserverResetReason::PrivacyMaskChanged);
        assert!(rotated.is_some());
        let disp = mgr.admit_masked_frame_nonblocking(&handle, BASE_UNIX_NS, false);
        assert_eq!(disp, ObserverAdmissionDisposition::StaleMaskEpoch);
        let metrics = mgr
            .camera_routing_metrics(sensor.as_str())
            .ok_or("missing metrics")?;
        assert_eq!(metrics.frames_dropped_stale_mask, 1);
        assert_eq!(mgr.status_snapshot(6, false, None).total_bytes_sent, 0);
        logger.emit(&StageRecord {
            case: "refusal_rotated_epoch",
            seed: SEED_BASE + 6,
            source_digest: handle.source_digest,
            fixture_digest,
            stream_generation: 1,
            mask_epoch: mgr.current_mask_epoch(sensor.as_str()).unwrap_or(0),
            memory_epoch: 2,
            expected_disposition: "stale_mask_epoch",
            observed_disposition: disp.as_str(),
            wall_time_ms: t0.elapsed().as_millis() as u64,
            peak_bytes: metrics.peak_queued_bytes,
            delivery_age_ns: 0,
            frames_dropped_queue: 0,
            frames_dropped_stale_mask: metrics.frames_dropped_stale_mask,
            leaked_obligations: 0,
            exit_identity: "EXIT-OK-000",
        })?;
    }

    // 7. Held camera, closed schedule window, and inactive InvestigationOnDemand
    {
        let t0 = Instant::now();
        let dir = TempDir::new("ref-held-sched")?;
        let p_lan = make_provider(
            "lan-held",
            SYSTEMONE_LAN_DRIVER_ID,
            "https://127.0.0.1:4446/v1/eval",
            ObserverExecutionTier::OwnerHostedLanSidecar,
            false,
            DEFAULT_DAEMON_OBSERVER_DEADLINE_MS,
        );
        let mut wc = make_watch_contract(
            "wc:held",
            sensor.as_str(),
            ObserverOperatingMode::InvestigationOnDemand,
            vec!["lan-held".to_owned()],
            &fw_policy,
            4,
        );
        // Closed schedule window at BASE_UNIX_S (16:53 UTC -> outside 01:00-02:00 UTC)
        wc.schedule = Some(DailyScheduleWindow::parse("01:00-02:00", 0)?);
        let mut mgr = ObserverSessionManager::start_live(
            None,
            dir.path().to_path_buf(),
            Some(ObserverSiteConfig {
                providers: vec![p_lan],
                budget: ObserverBudgetConfig::default(),
                watch_contracts: vec![wc],
            }),
            BASE_UNIX_NS,
            LiveObserverBackendConfig::for_clock(BASE_UNIX_NS),
        )?;
        let h_held = make_sealed_handle(&sensor, &binding_policy, 1, 9, receipt_digest, true)?;
        let disp_held = mgr.admit_masked_frame_nonblocking(&h_held, BASE_UNIX_NS, true);
        assert_eq!(
            disp_held,
            ObserverAdmissionDisposition::HeldOrScheduleClosed
        );
        let h_sched = make_sealed_handle(&sensor, &binding_policy, 1, 10, receipt_digest, false)?;
        let disp_sched = mgr.admit_masked_frame_nonblocking(&h_sched, BASE_UNIX_NS, true);
        assert_eq!(
            disp_sched,
            ObserverAdmissionDisposition::HeldOrScheduleClosed
        );
        assert_eq!(mgr.status_snapshot(7, false, None).total_bytes_sent, 0);
        logger.emit(&StageRecord {
            case: "refusal_held_or_schedule_closed",
            seed: SEED_BASE + 7,
            source_digest: h_held.source_digest,
            fixture_digest,
            stream_generation: 1,
            mask_epoch: 1,
            memory_epoch: 1,
            expected_disposition: "held_or_schedule_closed",
            observed_disposition: disp_held.as_str(),
            wall_time_ms: t0.elapsed().as_millis() as u64,
            peak_bytes: 0,
            delivery_age_ns: 0,
            frames_dropped_queue: 0,
            frames_dropped_stale_mask: 0,
            leaked_obligations: 0,
            exit_identity: "EXIT-OK-000",
        })?;
    }

    // 8. Unpriced cloud (ExternalCloudApi without positive monetary cap or rate card)
    {
        let t0 = Instant::now();
        let dir = TempDir::new("ref-unpriced")?;
        let p_cloud = make_provider(
            "cloud-unpriced",
            SYSTEMONE_RESPAN_DRIVER_ID,
            "https://api.example.invalid/v1/eval",
            ObserverExecutionTier::ExternalCloudApi,
            false,
            DEFAULT_DAEMON_OBSERVER_DEADLINE_MS,
        );
        let wc = make_watch_contract(
            "wc:unpriced",
            sensor.as_str(),
            ObserverOperatingMode::ContinuousAlwaysOn,
            vec!["cloud-unpriced".to_owned()],
            &fw_policy,
            4,
        );
        let mut mgr = ObserverSessionManager::start_live(
            None,
            dir.path().to_path_buf(),
            Some(ObserverSiteConfig {
                providers: vec![p_cloud],
                budget: ObserverBudgetConfig {
                    session_cap_micro_usd: 0,
                    daily_cap_micro_usd: 0,
                    monthly_cap_micro_usd: 0,
                    ..ObserverBudgetConfig::default()
                },
                watch_contracts: vec![wc],
            }),
            BASE_UNIX_NS,
            LiveObserverBackendConfig::for_clock(BASE_UNIX_NS),
        )?;
        let mut bm = BTreeMap::new();
        bm.insert(sensor.clone(), binding_policy.clone());
        mgr.on_privacy_bindings_resolved(&bm, BASE_UNIX_NS);
        let handle = make_sealed_handle(&sensor, &binding_policy, 1, 11, receipt_digest, false)?;
        let disp = mgr.admit_masked_frame_nonblocking(&handle, BASE_UNIX_NS, false);
        assert_eq!(
            disp,
            ObserverAdmissionDisposition::UnpricedOrBudgetExhausted
        );
        assert_eq!(mgr.status_snapshot(8, false, None).total_bytes_sent, 0);
        logger.emit(&StageRecord {
            case: "refusal_unpriced_or_budget_exhausted",
            seed: SEED_BASE + 8,
            source_digest: handle.source_digest,
            fixture_digest,
            stream_generation: 1,
            mask_epoch: 1,
            memory_epoch: 1,
            expected_disposition: "unpriced_or_budget_exhausted",
            observed_disposition: disp.as_str(),
            wall_time_ms: t0.elapsed().as_millis() as u64,
            peak_bytes: 0,
            delivery_age_ns: 0,
            frames_dropped_queue: 0,
            frames_dropped_stale_mask: 0,
            leaked_obligations: 0,
            exit_identity: "EXIT-OK-000",
        })?;
    }

    // 9. Slow consumer (bounded per-camera queue saturation without blocking!)
    {
        let t0 = Instant::now();
        let dir = TempDir::new("ref-slow-consumer")?;
        let p_lan = make_provider(
            "lan-slow",
            SYSTEMONE_LAN_DRIVER_ID,
            "https://127.0.0.1:4447/v1/eval",
            ObserverExecutionTier::OwnerHostedLanSidecar,
            false,
            DEFAULT_DAEMON_OBSERVER_DEADLINE_MS,
        );
        let wc = make_watch_contract(
            "wc:slow",
            sensor.as_str(),
            ObserverOperatingMode::ContinuousAlwaysOn,
            vec!["lan-slow".to_owned()],
            &fw_policy,
            2,
        );
        let mut mgr = ObserverSessionManager::start_live(
            None,
            dir.path().to_path_buf(),
            Some(ObserverSiteConfig {
                providers: vec![p_lan],
                budget: ObserverBudgetConfig::default(),
                watch_contracts: vec![wc],
            }),
            BASE_UNIX_NS,
            LiveObserverBackendConfig::for_clock(BASE_UNIX_NS),
        )?;
        let mut bm = BTreeMap::new();
        bm.insert(sensor.clone(), binding_policy.clone());
        mgr.on_privacy_bindings_resolved(&bm, BASE_UNIX_NS);
        // Sync mode without stepping simulates a slow consumer: 2 slots fill, 3rd drops cleanly!
        let h1 = make_sealed_handle(&sensor, &binding_policy, 1, 12, receipt_digest, false)?;
        let h2 = make_sealed_handle(&sensor, &binding_policy, 1, 13, receipt_digest, false)?;
        let h3 = make_sealed_handle(&sensor, &binding_policy, 1, 14, receipt_digest, false)?;
        assert_eq!(
            mgr.admit_masked_frame_nonblocking(&h1, BASE_UNIX_NS, false),
            ObserverAdmissionDisposition::AdmittedRemoteQueue
        );
        assert_eq!(
            mgr.admit_masked_frame_nonblocking(&h2, BASE_UNIX_NS + NS_PER_SEC, false),
            ObserverAdmissionDisposition::AdmittedRemoteQueue
        );
        let disp3 = mgr.admit_masked_frame_nonblocking(&h3, BASE_UNIX_NS + 2 * NS_PER_SEC, false);
        assert_eq!(disp3, ObserverAdmissionDisposition::DroppedQueueFull);
        let metrics = mgr
            .camera_routing_metrics(sensor.as_str())
            .ok_or("missing slow consumer metrics")?;
        assert_eq!(metrics.frames_dropped_queue, 1);
        assert!(metrics.peak_queued_bytes > 0);
        assert!(metrics.peak_queued_bytes <= metrics.max_queued_bytes);
        logger.emit(&StageRecord {
            case: "refusal_slow_consumer",
            seed: SEED_BASE + 9,
            source_digest: h3.source_digest,
            fixture_digest,
            stream_generation: 1,
            mask_epoch: 1,
            memory_epoch: 1,
            expected_disposition: "dropped_queue_full",
            observed_disposition: disp3.as_str(),
            wall_time_ms: t0.elapsed().as_millis() as u64,
            peak_bytes: metrics.peak_queued_bytes,
            delivery_age_ns: metrics.last_delivery_age_ns,
            frames_dropped_queue: metrics.frames_dropped_queue,
            frames_dropped_stale_mask: metrics.frames_dropped_stale_mask,
            leaked_obligations: 0,
            exit_identity: "EXIT-OK-000",
        })?;
    }

    // 10. Cooperative cancellation (shutdown_graceful drains & refuses subsequent work with 0 leaked obligations)
    {
        let t0 = Instant::now();
        let dir = TempDir::new("ref-cancel")?;
        let wc = make_watch_contract(
            "wc:cancel",
            sensor.as_str(),
            ObserverOperatingMode::LocalOnly,
            Vec::new(),
            &fw_policy,
            4,
        );
        let mut mgr = ObserverSessionManager::start_live(
            None,
            dir.path().to_path_buf(),
            Some(ObserverSiteConfig {
                providers: Vec::new(),
                budget: ObserverBudgetConfig::default(),
                watch_contracts: vec![wc],
            }),
            BASE_UNIX_NS,
            LiveObserverBackendConfig::for_clock(BASE_UNIX_NS),
        )?;
        let h_pre = make_sealed_handle(&sensor, &binding_policy, 1, 15, receipt_digest, false)?;
        assert_eq!(
            mgr.admit_masked_frame_nonblocking(&h_pre, BASE_UNIX_NS, false),
            ObserverAdmissionDisposition::AdmittedLocalSession
        );
        mgr.request_cancel_and_drain();
        assert!(
            mgr.local_session_observations(sensor.as_str()).is_empty(),
            "shutdown must clear local session handles"
        );
        let h_post = make_sealed_handle(&sensor, &binding_policy, 1, 16, receipt_digest, false)?;
        let disp = mgr.admit_masked_frame_nonblocking(&h_post, BASE_UNIX_NS + NS_PER_SEC, false);
        assert_eq!(disp, ObserverAdmissionDisposition::Disabled);
        assert_eq!(mgr.status_snapshot(10, false, None).total_bytes_sent, 0);
        logger.emit(&StageRecord {
            case: "refusal_cancellation",
            seed: SEED_BASE + 10,
            source_digest: h_post.source_digest,
            fixture_digest,
            stream_generation: 1,
            mask_epoch: mgr.current_mask_epoch(sensor.as_str()).unwrap_or(1),
            memory_epoch: 1,
            expected_disposition: "disabled",
            observed_disposition: disp.as_str(),
            wall_time_ms: t0.elapsed().as_millis() as u64,
            peak_bytes: 0,
            delivery_age_ns: 0,
            frames_dropped_queue: 0,
            frames_dropped_stale_mask: 0,
            leaked_obligations: 0,
            exit_identity: "EXIT-OK-000",
        })?;
    }

    Ok(())
}

#[test]
fn test_02_local_only_one_tick_reaches_one_session_and_preserves_base_ingest_and_detector()
-> TestResult {
    let logger = RcT18Logger::open("local_only")?;
    let t0 = Instant::now();
    let sensor = SensorId::parse("sensor:porch-local")?;
    let fw_policy = EgressFirewallPolicy::default();
    let fixture_digest = ContentDigest::sha256(b"rc-t18:local-only-parity:v1");

    let dir_disabled = TempDir::new("local-disabled")?;
    let dir_local = TempDir::new("local-enabled")?;
    let dir_held = TempDir::new("local-held")?;

    let manifest_disabled = base_single_cam_manifest(
        dir_disabled.path(),
        "site-rc-t18-local",
        sensor.as_str(),
        "synthetic",
        "synthetic://porch-local",
    )?;
    let mut manifest_local = base_single_cam_manifest(
        dir_local.path(),
        "site-rc-t18-local",
        sensor.as_str(),
        "synthetic",
        "synthetic://porch-local",
    )?;
    manifest_local.semantic_observer = Some(ObserverSiteConfig {
        providers: Vec::new(),
        budget: ObserverBudgetConfig::default(),
        watch_contracts: vec![make_watch_contract(
            "wc:local-porch",
            sensor.as_str(),
            ObserverOperatingMode::LocalOnly,
            Vec::new(),
            &fw_policy,
            4,
        )],
    });

    let mut manifest_held = manifest_local.clone();
    manifest_held.deployment_root = dir_held.path().to_path_buf();

    let frame_spec = SyntheticFrameSpec::Quiescent { is_keyframe: true };

    let ctrl_disabled = SyntheticCameraControl::new(sensor.clone());
    ctrl_disabled.push_spec(frame_spec.clone());
    let cam_entry_disabled = manifest_disabled.cameras[0].clone();
    let mut cfg_disabled = DaemonStartConfig::new(manifest_disabled);
    cfg_disabled.started_at_ns = BASE_UNIX_NS;
    cfg_disabled.enable_ipc = false;
    cfg_disabled.custom_drivers.insert(
        sensor.clone(),
        Box::new(SyntheticCameraDriver::new(
            &cam_entry_disabled,
            ctrl_disabled,
        )),
    );

    let ctrl_local = SyntheticCameraControl::new(sensor.clone());
    ctrl_local.push_spec(frame_spec);
    let cam_entry_local = manifest_local.cameras[0].clone();
    let mut cfg_local = DaemonStartConfig::new(manifest_local);
    cfg_local.started_at_ns = BASE_UNIX_NS;
    cfg_local.enable_ipc = false;
    cfg_local.custom_drivers.insert(
        sensor.clone(),
        Box::new(SyntheticCameraDriver::new(&cam_entry_local, ctrl_local)),
    );

    let mut sup_disabled = DaemonSupervisor::start(cfg_disabled)?;
    let mut sup_local = DaemonSupervisor::start(cfg_local)?;
    assert!(
        !sup_local.observer_has_background_worker(),
        "ADR-0017: LocalOnly must spawn zero background threads and require no network backend"
    );

    let tick_disabled = sup_disabled.step_tick(BASE_UNIX_NS + NS_PER_SEC)?;
    let tick_local = sup_local.step_tick(BASE_UNIX_NS + NS_PER_SEC)?;

    // Preserve base ingest and detector output identically.
    assert_eq!(tick_local.frames_received, tick_disabled.frames_received);
    assert_eq!(tick_local.frames_committed, tick_disabled.frames_committed);
    assert_eq!(
        tick_local.corroborated_events,
        tick_disabled.corroborated_events
    );
    assert_eq!(tick_local.decisions.len(), tick_disabled.decisions.len());
    assert_eq!(tick_local.frames_received, 1);

    // Exactly 1 local session observation reached on 1 eligible tick, zero remote bytes.
    assert!(sup_disabled.observer_routing_metrics(&sensor).is_none());
    let metrics = sup_local
        .observer_routing_metrics(&sensor)
        .ok_or("missing LocalOnly routing metrics")?;
    assert_eq!(metrics.frames_submitted_local, 1);
    assert_eq!(metrics.frames_submitted_remote, 0);
    assert_eq!(metrics.local_session_observations, 1);
    assert_eq!(
        metrics.last_disposition,
        Some(ObserverAdmissionDisposition::AdmittedLocalSession)
    );
    let obs = sup_local.observer_local_observations(&sensor);
    assert_eq!(obs.len(), 1);
    let expected_source_digest = obs[0].source_digest;
    assert_eq!(obs[0].mask_binding_digest, binding_digest(None));
    assert_eq!(
        sup_local
            .observer_status_snapshot(1, false, None)
            .total_bytes_sent,
        0
    );

    // Revocation immediately releases stale LocalOnly state.
    let reset_epochs = sup_local.trigger_observer_reset(
        sensor.as_str(),
        ObserverResetReason::PolicyRevokedOrDeleted,
        BASE_UNIX_NS + 2 * NS_PER_SEC,
    );
    assert!(reset_epochs.is_some());
    assert!(
        sup_local.observer_local_observations(&sensor).is_empty(),
        "revocation must clear LocalOnly session handles immediately"
    );

    // Verify a held camera (`SensorHealthPolicy::ConservativeV1` with identical-frame repetition hold
    // after 8 identical frames) yields typed non-observation on subsequent held ticks.
    let ctrl_held = SyntheticCameraControl::new(sensor.clone());
    for _ in 0..10_u64 {
        ctrl_held.push_spec(SyntheticFrameSpec::Quiescent { is_keyframe: true });
    }
    let cam_entry_held = manifest_held.cameras[0].clone();
    let mut cfg_held = DaemonStartConfig::new(manifest_held);
    cfg_held.started_at_ns = BASE_UNIX_NS;
    cfg_held.enable_ipc = false;
    cfg_held.sensor_health_policy = Some(SensorHealthPolicy::ConservativeV1);
    cfg_held.custom_drivers.insert(
        sensor.clone(),
        Box::new(SyntheticCameraDriver::new(&cam_entry_held, ctrl_held)),
    );
    let mut sup_held = DaemonSupervisor::start(cfg_held)?;
    for i in 0..10_i128 {
        let _ = sup_held.step_tick(BASE_UNIX_NS + (i + 1) * NS_PER_SEC)?;
    }
    let held_metrics = sup_held
        .observer_routing_metrics(&sensor)
        .ok_or("missing held camera metrics")?;
    assert!(
        held_metrics.frames_submitted_local < 10,
        "optical hold must withhold held ticks from observer admission"
    );

    let report_disabled = sup_disabled.shutdown_graceful()?;
    let report_local = sup_local.shutdown_graceful()?;
    let report_held = sup_held.shutdown_graceful()?;
    let leaked = report_disabled.leaked_obligations
        + report_local.leaked_obligations
        + report_held.leaked_obligations;
    assert_eq!(leaked, 0);
    assert_eq!(report_local.active_tasks, 0);

    logger.emit(&StageRecord {
        case: "local_only_one_tick_and_base_preservation",
        seed: SEED_BASE + 11,
        source_digest: expected_source_digest,
        fixture_digest,
        stream_generation: 1,
        mask_epoch: reset_epochs.map_or(1, |(_, m)| m),
        memory_epoch: reset_epochs.map_or(1, |(mem, _)| mem),
        expected_disposition: "admitted_local_session",
        observed_disposition: metrics
            .last_disposition
            .map_or("none", ObserverAdmissionDisposition::as_str),
        wall_time_ms: t0.elapsed().as_millis() as u64,
        peak_bytes: metrics.peak_queued_bytes,
        delivery_age_ns: metrics.last_delivery_age_ns,
        frames_dropped_queue: metrics.frames_dropped_queue,
        frames_dropped_stale_mask: metrics.frames_dropped_stale_mask,
        leaked_obligations: leaked as u64,
        exit_identity: "EXIT-OK-000",
    })?;
    Ok(())
}

#[test]
fn test_03_loopback_mjpeg_stream_into_ordinary_daemon_reaches_tls13_receiver_with_source_digest_match()
-> TestResult {
    let logger = RcT18Logger::open("loopback_stream")?;
    let t0 = Instant::now();
    let sensor = SensorId::parse("sensor:cam-loop")?;
    let fw_policy = EgressFirewallPolicy::default();
    let pki = build_loopback_pki(0x41)?;
    let trust = TlsTrustPolicy::from_pinned_leaf_spki(pki.leaf_spki);

    let jpeg1 = encode_canary_masked_test_jpeg(32, 32, [30, 140, 210])?;
    let jpeg2 = encode_canary_masked_test_jpeg(32, 32, [60, 180, 90])?;
    let jpeg3 = encode_canary_masked_test_jpeg(32, 32, [190, 140, 40])?;
    let expected_digests = [
        ContentDigest::sha256(&jpeg1).to_text(),
        ContentDigest::sha256(&jpeg2).to_text(),
        ContentDigest::sha256(&jpeg3).to_text(),
    ];
    let fixture_digest = ContentDigest::sha256(
        format!(
            "{}:{}:{}",
            ContentDigest::sha256(&jpeg1).to_text(),
            ContentDigest::sha256(&jpeg2).to_text(),
            ContentDigest::sha256(&jpeg3).to_text(),
        )
        .as_bytes(),
    );

    // 1. Real loopback HTTP/1.1 multipart MJPEG camera stream.
    let cam_listener = TcpListener::bind("127.0.0.1:0")?;
    let cam_addr = cam_listener.local_addr()?;
    let stop_cam = Arc::new(AtomicBool::new(false));
    let stop_cam_srv = Arc::clone(&stop_cam);
    let cam_frames = vec![jpeg1.clone(), jpeg2.clone(), jpeg3.clone()];

    // 2. Real pure-Rust RFC 8446 TLS 1.3 SystemOne observer receiver.
    let obs_listener = TcpListener::bind("127.0.0.1:0")?;
    let obs_addr = obs_listener.local_addr()?;
    obs_listener.set_nonblocking(true)?;
    let stop_obs = Arc::new(AtomicBool::new(false));
    let stop_obs_srv = Arc::clone(&stop_obs);
    let captured: Arc<Mutex<Vec<CapturedSubmission>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_srv = Arc::clone(&captured);
    let chain = vec![pki.leaf_der.clone(), pki.ca_der.clone()];
    let leaf_seed = pki.leaf_seed;

    let dir = TempDir::new("loopback-e2e")?;
    let mut manifest = base_single_cam_manifest(
        dir.path(),
        "site-rc-t18-loopback",
        sensor.as_str(),
        "onvif_http",
        &format!("http://{cam_addr}/mjpeg"),
    )?;
    manifest.semantic_observer = Some(ObserverSiteConfig {
        providers: vec![make_provider(
            "lan-tls-loopback",
            SYSTEMONE_LAN_DRIVER_ID,
            &format!("https://{obs_addr}/v1/eval"),
            ObserverExecutionTier::OwnerHostedLanSidecar,
            false,
            DEFAULT_DAEMON_OBSERVER_DEADLINE_MS,
        )],
        budget: ObserverBudgetConfig::default(),
        watch_contracts: vec![make_watch_contract(
            "wc:loopback",
            sensor.as_str(),
            ObserverOperatingMode::ContinuousAlwaysOn,
            vec!["lan-tls-loopback".to_owned()],
            &fw_policy,
            4,
        )],
    });

    std::thread::scope(|scope| -> TestResult {
        let cam_server = scope.spawn(move || -> Result<(), String> {
            cam_listener
                .set_nonblocking(true)
                .map_err(|e| e.to_string())?;
            let deadline = Instant::now() + Duration::from_secs(10);
            while !stop_cam_srv.load(Ordering::Acquire) && Instant::now() < deadline {
                match cam_listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let mut req = [0_u8; 1024];
                        let _ = stream.read(&mut req);
                        let header = "HTTP/1.1 200 OK\r\nContent-Type: multipart/x-mixed-replace; boundary=frame\r\nConnection: close\r\n\r\n";
                        if stream.write_all(header.as_bytes()).is_err() {
                            continue;
                        }
                        // Send each source once. The third part delimits the
                        // second while the producer stays connected. Repeating
                        // this stream during TLS setup can saturate the queue
                        // and replace the disposition we are trying to verify.
                        for frame in &cam_frames {
                            write!(
                                stream,
                                "--frame\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\n\r\n",
                                frame.len()
                            )
                            .map_err(|e| e.to_string())?;
                            stream.write_all(frame).map_err(|e| e.to_string())?;
                            stream.write_all(b"\r\n").map_err(|e| e.to_string())?;
                            stream.flush().map_err(|e| e.to_string())?;
                            std::thread::sleep(Duration::from_millis(80));
                        }
                        while !stop_cam_srv.load(Ordering::Acquire) && Instant::now() < deadline {
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        let _ = stream.write_all(b"--frame--\r\n");
                        let _ = stream.flush();
                        break;
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(err) => return Err(err.to_string()),
                }
            }
            Ok(())
        });

        let obs_server = scope.spawn(move || -> Result<(), String> {
            let mut call_idx = 0_u8;
            let deadline = Instant::now() + Duration::from_secs(12);
            while !stop_obs_srv.load(Ordering::Acquire) && Instant::now() < deadline {
                match obs_listener.accept() {
                    Ok((tcp, _)) => {
                        let _ = tcp.set_nonblocking(false);
                        let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                        let mut rng = LabEntropy::from_seed([0x30_u8.wrapping_add(call_idx); 32]);
                        call_idx = call_idx.wrapping_add(1);
                        let sk = Ed25519SigningKey::from_seed(leaf_seed);
                        let Ok(mut tls) = Tls13Stream::accept_server(tcp, &chain, &sk, &mut rng)
                        else {
                            continue;
                        };
                        let Ok(raw_req) = read_tls_http_request(&mut tls) else {
                            continue;
                        };
                        let parsed = inspect_systemone_request(&raw_req)?;
                        if let Ok(mut guard) = captured_srv.lock() {
                            guard.push(parsed);
                        }
                        let body = r#"{"model":"vision-lan-2026","answers":{"q_activity":{"type":"noul","yes":0.91,"no":0.09}},"usage":{"input_tokens":320,"output_tokens":24,"reasoning_tokens":0,"latency_ms":5}}"#;
                        let wire = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = tls.write_application_data(wire.as_bytes());
                        let _ = tls.close_notify();
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(err) => return Err(err.to_string()),
                }
            }
            Ok(())
        });

        let mut cfg = DaemonStartConfig::new(manifest);
        cfg.started_at_ns = BASE_UNIX_NS;
        cfg.enable_ipc = false;
        cfg.observer_backend_config = Some(
            LiveObserverBackendConfig::for_clock(BASE_UNIX_NS)
                .with_tls_trust("lan-tls-loopback", trust),
        );

        let mut supervisor = DaemonSupervisor::start(cfg)?;
        let mask_policy = PrivacyMaskPolicy::new(sensor.clone(), [32, 32], &[[0, 0, 16, 16]])?;
        let mask_gen = supervisor.declare_privacy_mask(&mask_policy, BASE_UNIX_NS)?;
        assert_eq!(mask_gen, 1);

        // Drive ONLY ordinary DaemonSupervisor::step_tick — ZERO direct ObserverSessionManager calls!
        let mut now_ns = BASE_UNIX_NS;
        let wait_deadline = Instant::now() + Duration::from_secs(8);
        while Instant::now() < wait_deadline {
            now_ns += 200_000_000;
            let _ = supervisor.step_tick(now_ns)?;
            let count = captured.lock().map(|g| g.len()).unwrap_or(0);
            if count >= 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(40));
        }

        let metrics = supervisor
            .observer_routing_metrics(&sensor)
            .ok_or("missing loopback routing metrics")?;
        let snap = supervisor.observer_status_snapshot(1, true, None);
        let report = supervisor.shutdown_graceful()?;
        stop_cam.store(true, Ordering::Release);
        stop_obs.store(true, Ordering::Release);

        cam_server
            .join()
            .map_err(|_| "camera server panicked")?
            .map_err(|e| format!("camera server error: {e}"))?;
        obs_server
            .join()
            .map_err(|_| "observer server panicked")?
            .map_err(|e| format!("observer server error: {e}"))?;

        let subs = captured
            .lock()
            .map_err(|_| "captured mutex poisoned")?
            .clone();
        assert!(
            subs.len() >= 2,
            "expected >= 2 masked submissions at TLS 1.3 receiver via ordinary daemon ticks, saw {}",
            subs.len()
        );
        assert!(subs.len() <= expected_digests.len());
        for (sub, expected) in subs.iter().zip(&expected_digests) {
            assert!(
                sub.jpeg_metadata_stripped,
                "egress JPEG must have zero EXIF/XMP/COM markers"
            );
            assert!(
                sub.masked_region_zero_canary_leak,
                "privacy-masked quadrant must contain zero canary pixels at receiver"
            );
            assert!(sub.jpeg_len > 0);
            assert_eq!(
                sub.mask_binding_digest.as_deref(),
                Some(
                    MaskBinding::Policy(Box::new(RetainedMaskPolicy {
                        digest: mask_policy.digest(),
                        policy: mask_policy.clone(),
                        generation: 1,
                    }))
                    .digest()
                    .to_text()
                    .as_str()
                )
            );
            assert_eq!(sub.source_frame_digest.as_ref(), Some(expected));
        }
        assert_eq!(metrics.frames_dropped_queue, 0);
        assert_eq!(
            metrics.last_disposition,
            Some(ObserverAdmissionDisposition::AdmittedRemoteQueue)
        );
        assert!(metrics.frames_submitted_remote >= 2);
        assert!(metrics.peak_queued_bytes > 0);
        assert_eq!(report.active_tasks, 0);
        assert_eq!(report.leaked_obligations, 0);
        let cam_snap = snap
            .cameras
            .first()
            .ok_or("missing camera status snapshot")?;

        logger.emit(&StageRecord {
            case: "loopback_stream_source_digest_match",
            seed: SEED_BASE + 12,
            source_digest: ContentDigest::sha256(&jpeg1),
            fixture_digest,
            stream_generation: 1,
            mask_epoch: cam_snap.mask_epoch,
            memory_epoch: cam_snap.memory_epoch,
            expected_disposition: "admitted_remote_queue",
            observed_disposition: metrics
                .last_disposition
                .map_or("none", ObserverAdmissionDisposition::as_str),
            wall_time_ms: t0.elapsed().as_millis() as u64,
            peak_bytes: metrics.peak_queued_bytes,
            delivery_age_ns: metrics.max_delivery_age_ns,
            frames_dropped_queue: metrics.frames_dropped_queue,
            frames_dropped_stale_mask: metrics.frames_dropped_stale_mask,
            leaked_obligations: report.leaked_obligations as u64,
            exit_identity: "EXIT-OK-000",
        })?;
        Ok(())
    })
}

#[test]
fn test_04_two_camera_queue_isolation_and_preroll_plus_inflight_revocation_sink_fences()
-> TestResult {
    let logger = RcT18Logger::open("isolation_and_revocation")?;
    let fw_policy = EgressFirewallPolicy::default();
    // Reconstruct the synthetic source independently of the daemon and provider.
    let source_digest = |seq: u64, luma: &[u8]| {
        let mut payload = Vec::with_capacity(20 + luma.len());
        payload.extend_from_slice(b"FSSA");
        payload.extend_from_slice(&1_u64.to_be_bytes());
        payload.extend_from_slice(&seq.to_be_bytes());
        payload.extend_from_slice(luma);
        ContentDigest::sha256(&payload)
    };
    let quiet = [32_u8; 32 * 32];

    // =========================================================================
    // Part A: Two-camera queue isolation in ONE ordinary DaemonSupervisor
    // =========================================================================
    {
        let t0 = Instant::now();
        let pki = build_loopback_pki(0x51)?;
        let trust = TlsTrustPolicy::from_pinned_leaf_spki(pki.leaf_spki);
        let slow_sensor = SensorId::parse("sensor:cam-1-slow")?;
        let fast_sensor = SensorId::parse("sensor:cam-2-fast")?;

        let slow_listener = TcpListener::bind("127.0.0.1:0")?;
        let slow_addr = slow_listener.local_addr()?;
        slow_listener.set_nonblocking(true)?;
        let fast_listener = TcpListener::bind("127.0.0.1:0")?;
        let fast_addr = fast_listener.local_addr()?;
        fast_listener.set_nonblocking(true)?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_slow = Arc::clone(&stop);
        let stop_fast = Arc::clone(&stop);
        let fast_captured: Arc<Mutex<Vec<CapturedSubmission>>> = Arc::new(Mutex::new(Vec::new()));
        let fast_captured_srv = Arc::clone(&fast_captured);
        let (slow_entered_tx, slow_entered_rx) = mpsc::channel::<()>();
        let (slow_release_tx, slow_release_rx) = mpsc::channel::<()>();

        let dir = TempDir::new("two-cam-iso")?;
        let mut manifest = base_two_cam_manifest(dir.path(), "site-rc-t18-two-cam")?;
        manifest.semantic_observer = Some(ObserverSiteConfig {
            providers: vec![
                make_provider(
                    "prov-slow",
                    SYSTEMONE_LAN_DRIVER_ID,
                    &format!("https://{slow_addr}/v1/eval"),
                    ObserverExecutionTier::OwnerHostedLanSidecar,
                    false,
                    2_000,
                ),
                make_provider(
                    "prov-fast",
                    SYSTEMONE_LAN_DRIVER_ID,
                    &format!("https://{fast_addr}/v1/eval"),
                    ObserverExecutionTier::OwnerHostedLanSidecar,
                    false,
                    2_000,
                ),
            ],
            budget: ObserverBudgetConfig::default(),
            watch_contracts: vec![
                make_watch_contract(
                    "wc:cam-1-slow",
                    slow_sensor.as_str(),
                    ObserverOperatingMode::ContinuousAlwaysOn,
                    vec!["prov-slow".to_owned()],
                    &fw_policy,
                    2, // Tight per-camera cap = 2 so flooding slow camera saturates ONLY its own queue!
                ),
                make_watch_contract(
                    "wc:cam-2-fast",
                    fast_sensor.as_str(),
                    ObserverOperatingMode::ContinuousAlwaysOn,
                    vec!["prov-fast".to_owned()],
                    &fw_policy,
                    4,
                ),
            ],
        });

        let chain_s = vec![pki.leaf_der.clone(), pki.ca_der.clone()];
        let chain_f = chain_s.clone();
        let leaf_seed = pki.leaf_seed;

        let ctrl_slow = SyntheticCameraControl::new(slow_sensor.clone());
        let ctrl_fast = SyntheticCameraControl::new(fast_sensor.clone());
        let cam_entry_slow = manifest.cameras[0].clone();
        let cam_entry_fast = manifest.cameras[1].clone();

        std::thread::scope(|scope| -> TestResult {
            let slow_srv = scope.spawn(move || -> Result<(), String> {
                let mut call_idx = 0_u8;
                let deadline = Instant::now() + Duration::from_secs(12);
                while !stop_slow.load(Ordering::Acquire) && Instant::now() < deadline {
                    match slow_listener.accept() {
                        Ok((tcp, _)) => {
                            let _ = tcp.set_nonblocking(false);
                            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                            let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                            let mut rng = LabEntropy::from_seed([0x60_u8.wrapping_add(call_idx); 32]);
                            let sk = Ed25519SigningKey::from_seed(leaf_seed);
                            let Ok(mut tls) =
                                Tls13Stream::accept_server(tcp, &chain_s, &sk, &mut rng)
                            else {
                                continue;
                            };
                            if call_idx == 0 {
                                let raw = read_tls_http_request(&mut tls)?;
                                inspect_systemone_request(&raw)?;
                                slow_entered_tx.send(()).map_err(|e| e.to_string())?;
                                slow_release_rx
                                    .recv_timeout(Duration::from_secs(4))
                                    .map_err(|_| "slow receiver was not released during the test")?;
                            } else if read_tls_http_request(&mut tls).is_err() {
                                continue;
                            }
                            call_idx = call_idx.wrapping_add(1);
                            let body = r#"{"model":"vision-lan-2026","answers":{"q_activity":{"type":"noul","yes":0.7,"no":0.3}},"usage":{"input_tokens":100,"output_tokens":10}}"#;
                            let wire = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = tls.write_application_data(wire.as_bytes());
                            let _ = tls.close_notify();
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(e) => return Err(e.to_string()),
                    }
                }
                Ok(())
            });

            let fast_srv = scope.spawn(move || -> Result<(), String> {
                let mut call_idx = 0_u8;
                let deadline = Instant::now() + Duration::from_secs(12);
                while !stop_fast.load(Ordering::Acquire) && Instant::now() < deadline {
                    match fast_listener.accept() {
                        Ok((tcp, _)) => {
                            let _ = tcp.set_nonblocking(false);
                            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                            let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                            let mut rng = LabEntropy::from_seed([0x80_u8.wrapping_add(call_idx); 32]);
                            call_idx = call_idx.wrapping_add(1);
                            let sk = Ed25519SigningKey::from_seed(leaf_seed);
                            let Ok(mut tls) =
                                Tls13Stream::accept_server(tcp, &chain_f, &sk, &mut rng)
                            else {
                                continue;
                            };
                            let Ok(raw) = read_tls_http_request(&mut tls) else {
                                continue;
                            };
                            let parsed = inspect_systemone_request(&raw)?;
                            fast_captured_srv.lock().map_err(|_| "fast capture poisoned")?.push(parsed);
                            let body = r#"{"model":"vision-lan-2026","answers":{"q_activity":{"type":"noul","yes":0.95,"no":0.05}},"usage":{"input_tokens":100,"output_tokens":10}}"#;
                            let wire = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = tls.write_application_data(wire.as_bytes());
                            let _ = tls.close_notify();
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(e) => return Err(e.to_string()),
                    }
                }
                Ok(())
            });

            let mut cfg = DaemonStartConfig::new(manifest);
            cfg.started_at_ns = BASE_UNIX_NS;
            cfg.enable_ipc = false;
            cfg.observer_backend_config = Some(
                LiveObserverBackendConfig::for_clock(BASE_UNIX_NS)
                    .with_tls_trust("prov-slow", trust.clone())
                    .with_tls_trust("prov-fast", trust),
            );
            cfg.custom_drivers.insert(
                slow_sensor.clone(),
                Box::new(SyntheticCameraDriver::new(
                    &cam_entry_slow,
                    Arc::clone(&ctrl_slow),
                )),
            );
            cfg.custom_drivers.insert(
                fast_sensor.clone(),
                Box::new(SyntheticCameraDriver::new(
                    &cam_entry_fast,
                    Arc::clone(&ctrl_fast),
                )),
            );

            let mut supervisor = DaemonSupervisor::start(cfg)?;
            let mask_slow =
                PrivacyMaskPolicy::new(slow_sensor.clone(), [32, 32], &[[0, 0, 16, 16]])?;
            let mask_fast =
                PrivacyMaskPolicy::new(fast_sensor.clone(), [32, 32], &[[0, 0, 16, 16]])?;
            let _ = supervisor.declare_privacy_mask(&mask_slow, BASE_UNIX_NS)?;
            let _ = supervisor.declare_privacy_mask(&mask_fast, BASE_UNIX_NS)?;

            // Push frame 1 on cam-1-slow (stall cam-2-fast on tick 1) so worker blocks inside slow_srv!
            let mut now_ns = BASE_UNIX_NS + 200_000_000;
            ctrl_slow.push_spec(SyntheticFrameSpec::Quiescent { is_keyframe: true });
            ctrl_fast.push_spec(SyntheticFrameSpec::Stall);
            let _ = supervisor.step_tick(now_ns)?;
            slow_entered_rx
                .recv_timeout(Duration::from_secs(5))
                .map_err(|_| "slow observer receiver was never reached")?;

            // Submit both bursts in the same poll. Separate storage ticks for
            // the fast camera can outlast the slow receiver's hold under load.
            for _ in 0..6 {
                ctrl_slow.push_spec(SyntheticFrameSpec::Quiescent { is_keyframe: true });
            }
            for _ in 0..3 {
                ctrl_fast.push_spec(SyntheticFrameSpec::Quiescent { is_keyframe: true });
            }
            now_ns += 150_000_000;
            let tick = supervisor.step_tick(now_ns)?;
            slow_release_tx.send(())?;
            assert_eq!(tick.frames_received, 9);
            let wait_fast = Instant::now() + Duration::from_secs(6);
            while Instant::now() < wait_fast {
                now_ns += 150_000_000;
                ctrl_slow.push_spec(SyntheticFrameSpec::Stall);
                ctrl_fast.push_spec(SyntheticFrameSpec::Stall);
                let _ = supervisor.step_tick(now_ns)?;
                if fast_captured.lock().map(|g| g.len()).unwrap_or(0) >= 3 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(30));
            }

            let slow_metrics = supervisor
                .observer_routing_metrics(&slow_sensor)
                .ok_or("missing slow metrics")?;
            let fast_metrics = supervisor
                .observer_routing_metrics(&fast_sensor)
                .ok_or("missing fast metrics")?;
            let report = supervisor.shutdown_graceful()?;
            stop.store(true, Ordering::Release);
            slow_srv
                .join()
                .map_err(|_| "slow server panicked")?
                .map_err(|e| format!("slow server error: {e}"))?;
            fast_srv
                .join()
                .map_err(|_| "fast server panicked")?
                .map_err(|e| format!("fast server error: {e}"))?;

            assert!(
                slow_metrics.frames_dropped_queue >= 3,
                "saturated cam-1-slow must drop excess frames at its per-camera queue cap, saw {}",
                slow_metrics.frames_dropped_queue
            );
            assert!(slow_metrics.peak_queued_bytes <= slow_metrics.max_queued_bytes);
            assert!(fast_metrics.peak_queued_bytes <= fast_metrics.max_queued_bytes);
            assert_eq!(fast_metrics.frames_submitted_remote, 3);
            assert_eq!(
                fast_metrics.frames_dropped_queue, 0,
                "full cam-1-slow queue must never cause cam-2-fast queue drops"
            );
            let fast_subs = fast_captured
                .lock()
                .map_err(|_| "fast_captured poisoned")?
                .clone();
            // The receive tick is identical for all three. Their strictly increasing camera
            // timestamps must survive the privacy seal, pre-roll and delivery queue.
            assert_eq!(
                fast_subs.len(),
                3,
                "cam-2-fast lost a distinct presentation"
            );
            for (seq, sub) in (1_u64..).zip(&fast_subs) {
                assert!(sub.jpeg_metadata_stripped);
                assert_eq!(
                    sub.source_frame_digest.as_deref(),
                    Some(source_digest(seq, &quiet).to_text().as_str())
                );
            }
            assert_eq!(report.active_tasks, 0);
            assert_eq!(report.leaked_obligations, 0);

            let pair = StageRecord {
                case: "two_camera_queue_isolation",
                seed: SEED_BASE + 13,
                source_digest: source_digest(2, &quiet),
                fixture_digest: ContentDigest::sha256(b"rc-t18:two-camera-isolation:v4"),
                stream_generation: 1,
                mask_epoch: 1,
                memory_epoch: 1,
                expected_disposition: "admitted_remote_queue",
                observed_disposition: fast_metrics
                    .last_disposition
                    .map_or("none", ObserverAdmissionDisposition::as_str),
                wall_time_ms: t0.elapsed().as_millis() as u64,
                peak_bytes: slow_metrics
                    .peak_queued_bytes
                    .max(fast_metrics.peak_queued_bytes),
                delivery_age_ns: fast_metrics.max_delivery_age_ns,
                frames_dropped_queue: slow_metrics.frames_dropped_queue,
                frames_dropped_stale_mask: slow_metrics.frames_dropped_stale_mask,
                leaked_obligations: report.leaked_obligations as u64,
                exit_identity: "EXIT-OK-000",
            };
            logger.emit(&pair)?;
            // Record the two final offers separately. A shared maximum cannot
            // tell the reviewer which camera paid for the queue pressure.
            for (case, last_seq, metrics, expected) in [
                ("two_camera_slow", 7, &slow_metrics, "dropped_queue_full"),
                ("two_camera_fast", 3, &fast_metrics, "admitted_remote_queue"),
            ] {
                let observed = metrics
                    .last_disposition
                    .map_or("none", ObserverAdmissionDisposition::as_str);
                assert_eq!(observed, expected);
                logger.emit(&StageRecord {
                    case,
                    source_digest: source_digest(last_seq, &quiet),
                    expected_disposition: expected,
                    observed_disposition: observed,
                    peak_bytes: metrics.peak_queued_bytes,
                    delivery_age_ns: metrics.max_delivery_age_ns,
                    frames_dropped_queue: metrics.frames_dropped_queue,
                    frames_dropped_stale_mask: metrics.frames_dropped_stale_mask,
                    ..pair
                })?;
            }
            Ok(())
        })?;
    }

    // =========================================================================
    // Part B: Mid-pre-roll revocation (MotionTriggeredBurst ring cleared before wake)
    // =========================================================================
    {
        let t0 = Instant::now();
        let pki = build_loopback_pki(0x71)?;
        let trust = TlsTrustPolicy::from_pinned_leaf_spki(pki.leaf_spki);
        let sensor = SensorId::parse("sensor:cam-preroll")?;
        let obs_listener = TcpListener::bind("127.0.0.1:0")?;
        let obs_addr = obs_listener.local_addr()?;
        obs_listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let captured: Arc<Mutex<Vec<CapturedSubmission>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_srv = Arc::clone(&captured);
        let chain = vec![pki.leaf_der.clone(), pki.ca_der.clone()];
        let leaf_seed = pki.leaf_seed;

        let dir = TempDir::new("preroll-revoke")?;
        let mut manifest = base_single_cam_manifest(
            dir.path(),
            "site-rc-t18-preroll",
            sensor.as_str(),
            "synthetic",
            "synthetic://cam-preroll",
        )?;
        manifest.semantic_observer = Some(ObserverSiteConfig {
            providers: vec![make_provider(
                "prov-preroll",
                SYSTEMONE_LAN_DRIVER_ID,
                &format!("https://{obs_addr}/v1/eval"),
                ObserverExecutionTier::OwnerHostedLanSidecar,
                false,
                2_000,
            )],
            budget: ObserverBudgetConfig::default(),
            watch_contracts: vec![make_watch_contract(
                "wc:preroll",
                sensor.as_str(),
                ObserverOperatingMode::MotionTriggeredBurst,
                vec!["prov-preroll".to_owned()],
                &fw_policy,
                4,
            )],
        });

        let ctrl = SyntheticCameraControl::new(sensor.clone());
        let cam_entry = manifest.cameras[0].clone();
        let pre_rev_digest_1 = source_digest(1, &quiet);
        let pre_rev_digest_2 = source_digest(2, &quiet);

        std::thread::scope(|scope| -> TestResult {
            let srv = scope.spawn(move || -> Result<(), String> {
                let mut call_idx = 0_u8;
                let deadline = Instant::now() + Duration::from_secs(10);
                while !stop_srv.load(Ordering::Acquire) && Instant::now() < deadline {
                    match obs_listener.accept() {
                        Ok((tcp, _)) => {
                            let _ = tcp.set_nonblocking(false);
                            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                            let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                            let mut rng = LabEntropy::from_seed([0x90_u8.wrapping_add(call_idx); 32]);
                            call_idx = call_idx.wrapping_add(1);
                            let sk = Ed25519SigningKey::from_seed(leaf_seed);
                            let Ok(mut tls) =
                                Tls13Stream::accept_server(tcp, &chain, &sk, &mut rng)
                            else {
                                continue;
                            };
                            let Ok(raw) = read_tls_http_request(&mut tls) else {
                                continue;
                            };
                            let parsed = inspect_systemone_request(&raw)?;
                            captured_srv.lock().map_err(|_| "captured poisoned")?.push(parsed);
                            let body = r#"{"model":"vision-lan-2026","answers":{"q_activity":{"type":"noul","yes":0.85,"no":0.15}},"usage":{"input_tokens":100,"output_tokens":10}}"#;
                            let wire = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = tls.write_application_data(wire.as_bytes());
                            let _ = tls.close_notify();
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(e) => return Err(e.to_string()),
                    }
                }
                Ok(())
            });

            let mut cfg = DaemonStartConfig::new(manifest);
            cfg.started_at_ns = BASE_UNIX_NS;
            cfg.enable_ipc = false;
            cfg.observer_backend_config = Some(
                LiveObserverBackendConfig::for_clock(BASE_UNIX_NS)
                    .with_tls_trust("prov-preroll", trust),
            );
            cfg.custom_drivers.insert(
                sensor.clone(),
                Box::new(SyntheticCameraDriver::new(&cam_entry, Arc::clone(&ctrl))),
            );

            let mut supervisor = DaemonSupervisor::start(cfg)?;
            let mask_v1 = PrivacyMaskPolicy::new(sensor.clone(), [32, 32], &[[0, 0, 16, 16]])?;
            let _ = supervisor.declare_privacy_mask(&mask_v1, BASE_UNIX_NS)?;

            // Send 2 identical flat frames -> quiet pre-roll (zero motion wake -> zero egress).
            for idx in 1_i128..=2 {
                ctrl.push_spec(SyntheticFrameSpec::Quiescent { is_keyframe: true });
                let _ = supervisor.step_tick(BASE_UNIX_NS + idx * NS_PER_SEC)?;
            }
            let wait_buffer = Instant::now() + Duration::from_secs(2);
            let before_reset = loop {
                let snap = supervisor.observer_status_snapshot(1, false, None);
                let cam = snap.cameras.first().ok_or("missing pre-roll camera")?;
                if cam.pre_roll_len == 2 {
                    break cam.reset_count;
                }
                assert!(Instant::now() < wait_buffer, "quiet frames never buffered");
                std::thread::sleep(Duration::from_millis(10));
            };
            assert_eq!(
                captured.lock().map(|g| g.len()).unwrap_or(99),
                0,
                "quiet pre-roll frames must not trigger remote egress"
            );

            // Inject revocation while pre-roll frames are buffered!
            let reset_res = supervisor.trigger_observer_reset(
                sensor.as_str(),
                ObserverResetReason::PolicyRevokedOrDeleted,
                BASE_UNIX_NS + 3 * NS_PER_SEC,
            );
            assert!(reset_res.is_some());
            let wait_reset = Instant::now() + Duration::from_secs(2);
            loop {
                let snap = supervisor.observer_status_snapshot(2, false, None);
                let cam = snap.cameras.first().ok_or("missing reset camera")?;
                if cam.reset_count > before_reset {
                    assert_eq!(cam.pre_roll_len, 0);
                    break;
                }
                assert!(Instant::now() < wait_reset, "worker never applied reset");
                std::thread::sleep(Duration::from_millis(10));
            }

            // Now inject a motion-waking frame after revocation — ONLY post-revocation frame
            // may ever reach the sink; pre-revocation pre-roll digests must NEVER appear!
            ctrl.push_spec(SyntheticFrameSpec::MotionBurst {
                motion_rect: ImageRect {
                    x: 18,
                    y: 18,
                    width: 12,
                    height: 12,
                },
                luma_value: 245,
                extra_payload_bytes: 0,
                is_keyframe: true,
                detections: Vec::new(),
            });
            let _ = supervisor.step_tick(BASE_UNIX_NS + 4 * NS_PER_SEC)?;
            let wait_wake = Instant::now() + Duration::from_secs(4);
            while Instant::now() < wait_wake {
                ctrl.push_spec(SyntheticFrameSpec::Stall);
                let _ = supervisor.step_tick(BASE_UNIX_NS + 5 * NS_PER_SEC)?;
                if captured.lock().map(|g| g.len()).unwrap_or(0) >= 1 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(30));
            }

            let metrics = supervisor
                .observer_routing_metrics(&sensor)
                .ok_or("missing preroll metrics")?;
            let snap = supervisor.observer_status_snapshot(2, false, None);
            let report = supervisor.shutdown_graceful()?;
            stop.store(true, Ordering::Release);
            srv.join()
                .map_err(|_| "preroll server panicked")?
                .map_err(|e| format!("preroll server error: {e}"))?;

            let subs = captured.lock().map_err(|_| "captured poisoned")?.clone();
            assert_eq!(subs.len(), 1, "expected one fresh motion frame after reset");
            let mut motion = quiet;
            for row in 18..30 {
                motion[row * 32 + 18..row * 32 + 30].fill(245);
            }
            assert_eq!(
                subs[0].source_frame_digest.as_deref(),
                Some(source_digest(3, &motion).to_text().as_str())
            );
            assert!(subs[0].jpeg_metadata_stripped);
            for sub in &subs {
                assert_ne!(
                    sub.source_frame_digest.as_deref(),
                    Some(pre_rev_digest_1.to_text().as_str()),
                    "revoked pre-roll frame #1 must never reach receiver"
                );
                assert_ne!(
                    sub.source_frame_digest.as_deref(),
                    Some(pre_rev_digest_2.to_text().as_str()),
                    "revoked pre-roll frame #2 must never reach receiver"
                );
            }
            let cam_snap = snap
                .cameras
                .first()
                .ok_or("missing preroll camera snapshot")?;
            assert!(cam_snap.mask_epoch >= 2);
            assert!(cam_snap.memory_epoch >= 2);
            assert_eq!(report.active_tasks, 0);
            assert_eq!(report.leaked_obligations, 0);

            logger.emit(&StageRecord {
                case: "preroll_revocation_sink_fence",
                seed: SEED_BASE + 14,
                source_digest: pre_rev_digest_1,
                fixture_digest: ContentDigest::sha256(b"rc-t18:preroll-revocation:v1"),
                stream_generation: 1,
                mask_epoch: cam_snap.mask_epoch,
                memory_epoch: cam_snap.memory_epoch,
                expected_disposition: "admitted_remote_queue",
                observed_disposition: metrics
                    .last_disposition
                    .map_or("none", ObserverAdmissionDisposition::as_str),
                wall_time_ms: t0.elapsed().as_millis() as u64,
                peak_bytes: metrics.peak_queued_bytes,
                delivery_age_ns: metrics.max_delivery_age_ns,
                frames_dropped_queue: metrics.frames_dropped_queue,
                frames_dropped_stale_mask: metrics.frames_dropped_stale_mask,
                leaked_obligations: report.leaked_obligations as u64,
                exit_identity: "EXIT-OK-000",
            })?;
            Ok(())
        })?;
    }

    // =========================================================================
    // Part C: Mid-in-flight revocation — sink epoch fence + queued epoch fence
    // =========================================================================
    for withhold_reply in [true, false] {
        let t0 = Instant::now();
        let pki = build_loopback_pki(0x91)?;
        let trust = TlsTrustPolicy::from_pinned_leaf_spki(pki.leaf_spki);
        let sensor = SensorId::parse("sensor:cam-inflight")?;
        let obs_listener = TcpListener::bind("127.0.0.1:0")?;
        let obs_addr = obs_listener.local_addr()?;
        obs_listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let captured: Arc<Mutex<Vec<CapturedSubmission>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_srv = Arc::clone(&captured);
        let (inflight_tx, inflight_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let chain = vec![pki.leaf_der.clone(), pki.ca_der.clone()];
        let leaf_seed = pki.leaf_seed;

        let deadline_ms = 2_000;
        let dir = TempDir::new("inflight-revoke")?;
        let mut manifest = base_single_cam_manifest(
            dir.path(),
            "site-rc-t18-inflight",
            sensor.as_str(),
            "synthetic",
            "synthetic://cam-inflight",
        )?;
        manifest.semantic_observer = Some(ObserverSiteConfig {
            providers: vec![make_provider(
                "prov-inflight",
                SYSTEMONE_LAN_DRIVER_ID,
                &format!("https://{obs_addr}/v1/eval"),
                ObserverExecutionTier::OwnerHostedLanSidecar,
                false,
                deadline_ms,
            )],
            budget: ObserverBudgetConfig::default(),
            watch_contracts: vec![make_watch_contract(
                "wc:inflight",
                sensor.as_str(),
                ObserverOperatingMode::ContinuousAlwaysOn,
                vec!["prov-inflight".to_owned()],
                &fw_policy,
                4,
            )],
        });

        let ctrl = SyntheticCameraControl::new(sensor.clone());
        let cam_entry = manifest.cameras[0].clone();
        let stale_frame_2_digest = source_digest(2, &quiet);

        std::thread::scope(|scope| -> TestResult {
            let srv = scope.spawn(move || -> Result<(), String> {
                let mut call_idx = 0_u8;
                let deadline = Instant::now() + Duration::from_secs(10);
                while !stop_srv.load(Ordering::Acquire) && Instant::now() < deadline {
                    match obs_listener.accept() {
                        Ok((tcp, _)) => {
                            let _ = tcp.set_nonblocking(false);
                            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                            let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                            let mut rng = LabEntropy::from_seed([0xA0_u8.wrapping_add(call_idx); 32]);
                            let sk = Ed25519SigningKey::from_seed(leaf_seed);
                            let Ok(mut tls) =
                                Tls13Stream::accept_server(tcp, &chain, &sk, &mut rng)
                            else {
                                continue;
                            };
                            let Ok(raw) = read_tls_http_request(&mut tls) else {
                                continue;
                            };
                            let parsed = inspect_systemone_request(&raw)?;
                            captured_srv.lock().map_err(|_| "captured poisoned")?.push(parsed);
                            if call_idx == 0 {
                                inflight_tx.send(()).map_err(|e| e.to_string())?;
                                release_rx
                                    .recv_timeout(Duration::from_secs(4))
                                    .map_err(|e| e.to_string())?;
                                if withhold_reply {
                                    // Force the cancellation path. A prompt reply could let
                                    // the worker reach the post-evaluation check instead.
                                    match tls.get_ref().peek(&mut [0]) {
                                        Ok(0) => {}
                                        Ok(_) => return Err("unexpected data after reset".into()),
                                        Err(e) => return Err(e.to_string()),
                                    }
                                    call_idx += 1;
                                    continue;
                                }
                            }
                            call_idx = call_idx.wrapping_add(1);
                            let body = r#"{"model":"vision-lan-2026","answers":{"q_activity":{"type":"noul","yes":0.9,"no":0.1}},"usage":{"input_tokens":100,"output_tokens":10}}"#;
                            let wire = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = tls.write_application_data(wire.as_bytes());
                            let _ = tls.close_notify();
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(e) => return Err(e.to_string()),
                    }
                }
                Ok(())
            });

            let mut cfg = DaemonStartConfig::new(manifest);
            cfg.started_at_ns = BASE_UNIX_NS;
            cfg.enable_ipc = false;
            cfg.observer_backend_config = Some(
                LiveObserverBackendConfig::for_clock(BASE_UNIX_NS)
                    .with_tls_trust("prov-inflight", trust),
            );
            cfg.custom_drivers.insert(
                sensor.clone(),
                Box::new(SyntheticCameraDriver::new(&cam_entry, Arc::clone(&ctrl))),
            );

            let mut supervisor = DaemonSupervisor::start(cfg)?;
            let mask_v1 = PrivacyMaskPolicy::new(sensor.clone(), [32, 32], &[[0, 0, 16, 16]])?;
            let _ = supervisor.declare_privacy_mask(&mask_v1, BASE_UNIX_NS)?;

            // Send frame #1 and wait until it is mid-in-flight at the TLS 1.3 receiver!
            let started = Instant::now();
            ctrl.push_spec(SyntheticFrameSpec::Quiescent { is_keyframe: true });
            let _ = supervisor.step_tick(BASE_UNIX_NS + NS_PER_SEC)?;
            inflight_rx
                .recv_timeout(Duration::from_secs(5))
                .map_err(|_| "frame #1 never reached in-flight state at receiver")?;

            // Queue frame #2 at old epoch 1 while frame #1 is mid-in-flight!
            ctrl.push_spec(SyntheticFrameSpec::Quiescent { is_keyframe: true });
            let _ = supervisor.step_tick(BASE_UNIX_NS + 2 * NS_PER_SEC)?;

            let pending = supervisor
                .observer_routing_metrics(&sensor)
                .ok_or("missing pending frame counters")?;
            assert_eq!(pending.frames_submitted_remote, 2);
            assert_eq!(pending.queued_frames, 1);
            assert_eq!(pending.frames_dropped_stale_mask, 0);

            // Inject live mid-in-flight revocation via ObserverResetHandle!
            let reset_handle = supervisor.observer_reset_handle();
            let rotated = reset_handle
                .trigger_camera_reset(sensor.as_str(), ObserverResetReason::PrivacyMaskChanged)
                .ok_or("missing in-flight camera reset")?;
            let elapsed = started.elapsed();
            assert!(
                elapsed < Duration::from_millis(u64::from(deadline_ms)),
                "reset after {elapsed:?} cannot establish cancellation before the provider deadline"
            );

            // A cancelled request and a late response must both retire frame #1.
            // The worker must drop queued frame #2 without transmitting it.
            release_tx.send(())?;
            let wait_fence = Instant::now() + Duration::from_secs(4);
            while Instant::now() < wait_fence {
                let metrics_now = supervisor
                    .observer_routing_metrics(&sensor)
                    .ok_or("missing inflight metrics")?;
                if metrics_now.frames_dropped_stale_mask >= 2 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }

            let metrics = supervisor
                .observer_routing_metrics(&sensor)
                .ok_or("missing inflight metrics")?;
            let snap = supervisor.observer_status_snapshot(3, false, None);
            let report = supervisor.shutdown_graceful()?;
            stop.store(true, Ordering::Release);
            srv.join()
                .map_err(|_| "inflight server panicked")?
                .map_err(|e| format!("inflight server error: {e}"))?;

            let subs = captured.lock().map_err(|_| "captured poisoned")?.clone();
            assert_eq!(
                subs.len(),
                1,
                "stale queued frame #2 must never reach receiver after mid-in-flight revocation, saw {} submissions",
                subs.len()
            );
            assert_eq!(
                subs[0].source_frame_digest.as_deref(),
                Some(source_digest(1, &quiet).to_text().as_str())
            );
            assert!(subs[0].jpeg_metadata_stripped);
            for sub in &subs {
                assert_ne!(
                    sub.source_frame_digest.as_deref(),
                    Some(stale_frame_2_digest.to_text().as_str())
                );
            }
            assert_eq!(metrics.queued_frames, 0);
            assert_eq!(metrics.queued_bytes, 0);
            assert_eq!(metrics.frames_dropped_queue, 0);
            assert_eq!(
                metrics.frames_dropped_stale_mask, 2,
                "expected exactly one in-flight and one queued rejection, withhold_reply={withhold_reply}"
            );
            let cam_snap = snap
                .cameras
                .first()
                .ok_or("missing inflight camera snapshot")?;
            assert_eq!(
                cam_snap.beats_received, 0,
                "revoked in-flight frame #1 beat must be rejected by sink epoch fence"
            );
            assert_eq!((cam_snap.memory_epoch, cam_snap.mask_epoch), rotated);
            assert!(cam_snap.mask_epoch >= 2);
            assert!(cam_snap.memory_epoch >= 2);
            assert_eq!(report.active_tasks, 0);
            assert_eq!(report.leaked_obligations, 0);

            logger.emit(&StageRecord {
                case: if withhold_reply {
                    "inflight_revocation_cancelled"
                } else {
                    "inflight_revocation_sink_fence"
                },
                seed: SEED_BASE + if withhold_reply { 16 } else { 15 },
                source_digest: stale_frame_2_digest,
                fixture_digest: ContentDigest::sha256(if withhold_reply {
                    b"rc-t18:inflight-revocation:cancelled:v1"
                } else {
                    b"rc-t18:inflight-revocation:v1"
                }),
                stream_generation: 1,
                mask_epoch: cam_snap.mask_epoch,
                memory_epoch: cam_snap.memory_epoch,
                expected_disposition: "admitted_remote_queue",
                observed_disposition: metrics
                    .last_disposition
                    .map_or("none", ObserverAdmissionDisposition::as_str),
                wall_time_ms: t0.elapsed().as_millis() as u64,
                peak_bytes: metrics.peak_queued_bytes,
                delivery_age_ns: metrics.max_delivery_age_ns,
                frames_dropped_queue: metrics.frames_dropped_queue,
                frames_dropped_stale_mask: metrics.frames_dropped_stale_mask,
                leaked_obligations: report.leaked_obligations as u64,
                exit_identity: "EXIT-OK-000",
            })?;
            Ok(())
        })?;
    }

    Ok(())
}
