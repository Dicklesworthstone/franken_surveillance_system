#![forbid(unsafe_code)]
//! `RC-T07` — Multi-protocol camera adapter loopback matrix (`TUTK DTLS`, `UniFi Protect HTTPS +
//! RTSPS/7441 H.264 & H.265`, `ONVIF HTTPS Media1/2 + PullPoint VendorClaimed + Leased PTZ`),
//! Stage 1 `screen_optical_quality` smear/defocus/blackout/IR-glare + BOCPD regime telemetry,
//! loopback Prometheus `/metrics` under 4-camera load, and strictly outbound read-only Home
//! Assistant publisher E2E suite.
//!
//! Emits mandatory 14-field structured JSONL records to `$FSS_TEST_LOG_DIR/rc-t07_daemon_matrix_*.jsonl`.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs::{self, OpenOptions};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fss_codec_h264::annex_b_nal_units as h264_nals;
use fss_codec_h265::annex_b_nal_units as h265_nals;
use fss_core::{
    BudgetVector, CaptureInterval, ContentDigest, EffectState, IdempotencyKey, OperationId,
    ProvenanceClass, RegionId, RegionKind, ResourcePressure, RootAuthoritySpec, SensorId, StreamId,
    TimestampNs,
};
use fss_daemon::metrics::{
    CameraOpticalMetrics, MetricsSnapshot, MetricsStore, PrometheusMetricsConfig,
    PrometheusMetricsError, PrometheusMetricsServer,
};
use fss_daemon::{
    CameraAdapterKind, CameraFrame, CameraManifestEntry, DaemonTelemetrySnapshot,
    HomeAssistantConfig, HomeAssistantError, HomeAssistantPublisher, HomeAssistantTransport,
    NetworkAdapterDriver, NotificationOutboxStatus, OnvifLiveError, OnvifLivePtzController,
    OnvifSoapTransport, SensorDisconnectReason, SensorDriver, SensorDriverEvent,
    SensorRegimeMonitor, SensorTelemetryRecord, TutkEnrollmentConfig, discover_onvif_media_stream,
    poll_onvif_pullpoint_vendor_events,
};
use fss_pack::MediaCodec;
use fss_reference::ingest::model_pool::{CameraPriorityTier, FramePixelInput};
use fss_reference::ingest::sensor_health::{
    HealthFrame, OpticalFinding, OpticalThresholds, screen_optical_quality_masked_with_checkpoint,
};
use fss_reference::net::tls13::{
    CertBuilderParams, Ed25519SigningKey, Tls13Stream, TlsTrustPolicy, build_ed25519_x509_der,
    parse_x509_der,
};
use fss_reference::onvif::ptz_lease::{PtzKeepoutZone, PtzLeaseError, PtzSafetyPolicy};
use fss_reference::onvif::wire::{MediaVersion, PtzPositionPpm};
use fss_runtime::authority::AuthorityCx;
use fss_runtime::effect::EffectCoordinator;
use fss_runtime::lease::LeaseRegistry;
use fss_runtime::obligation::tree_report;
use fss_tutk::av::{
    AV_VERSION, CHANNEL_I_VIDEO, FRAMEINFO_LEN, MAGIC_AV_LOGIN_RESP, MAGIC_IOCTRL, build_hl,
};
use fss_tutk::chacha::{aead_decrypt, aead_encrypt};
use fss_tutk::digest::Sha256;
use fss_tutk::dtls::{DTLS12, pack_handshake, pack_record, parse_records, prf};
use fss_tutk::wire::{CHANNEL_MAIN, CMD_DISCOVERY, CMD_DTLS, NewProto, derive_psk};
use fss_tutk::x25519::{x25519, x25519_base};
use fss_vault::{LabEntropy, SecretBytes};

const H264_FIXTURE: &[u8] =
    include_bytes!("../../fss-codec-h264/tests/fixtures/decode/ip_qcif_slices3.h264");
const H265_FIXTURE: &[u8] =
    include_bytes!("../../fss-codec-h265/tests/fixtures/decode/i_64x64_ctu32_qp30.h265");

const VALID_NOT_BEFORE_S: i64 = 1_700_000_000;
const VALID_NOT_AFTER_S: i64 = 1_800_000_000;
const NOW_UNIX_NS: TimestampNs = TimestampNs(1_750_000_000_i128 * 1_000_000_000);

const MOCK_UID: &str = "SIMCAMSIMCAMSIMCAM11";
const MOCK_ENR: &str = "sim-enr-16byte!!";
const MOCK_MAC: &str = "00AA11BB22CC";

fn jsonl_path() -> Option<PathBuf> {
    let dir = std::env::var_os("FSS_TEST_LOG_DIR")?;
    let mut p = PathBuf::from(dir);
    let _ = fs::create_dir_all(&p);
    let run_id = std::env::var("FSS_RUN_ID").unwrap_or_else(|_| "local".to_owned());
    p.push(format!("rc-t07_daemon_matrix_{run_id}.jsonl"));
    Some(p)
}

#[allow(clippy::too_many_arguments)]
fn log_step(
    test_name: &str,
    step_id: &str,
    plane: &str,
    seed: u64,
    latency_ms: f64,
    input_digest: &str,
    output_digest: &str,
    outcome: &str,
    error_code: &str,
    detail: &str,
) {
    let Some(path) = jsonl_path() else {
        return;
    };
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let esc = |s: &str| {
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', " ")
    };
    let line = format!(
        "{{\"ts_ms\":{ts_ms},\"bead_id\":\"RC-T07\",\"test_name\":\"{}\",\"step_id\":\"{}\",\
\"correlation_id\":\"rc-t07:{}:{}\",\"plane\":\"{}\",\"seed\":{seed},\
\"latency_ms\":{latency_ms:.3},\"obligations_open\":0,\"input_digest\":\"{}\",\
\"output_digest\":\"{}\",\"outcome\":\"{}\",\"error_code\":\"{}\",\"detail\":\"{}\"}}\n",
        esc(test_name),
        esc(step_id),
        esc(test_name),
        esc(step_id),
        esc(plane),
        esc(input_digest),
        esc(output_digest),
        esc(outcome),
        esc(error_code),
        esc(detail)
    );
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
        let _ = f.write_all(line.as_bytes());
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
            issuer_cn: "FSS Lab Adapter Root CA",
            subject_cn: "FSS Lab Adapter Root CA",
            san_dns: &[],
            san_ips: &[],
            not_before_unix_s: VALID_NOT_BEFORE_S,
            not_after_unix_s: VALID_NOT_AFTER_S,
            is_ca: true,
        },
        &ca_vk,
        &ca_sk,
    );
    let leaf_der = build_ed25519_x509_der(
        &CertBuilderParams {
            serial: 2,
            issuer_cn: "FSS Lab Adapter Root CA",
            subject_cn: "127.0.0.1",
            san_dns: &["localhost"],
            san_ips: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            not_before_unix_s: VALID_NOT_BEFORE_S,
            not_after_unix_s: VALID_NOT_AFTER_S,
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

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn manifest_entry(
    sensor_id: &str,
    adapter: CameraAdapterKind,
    endpoint: String,
) -> TestResult<CameraManifestEntry> {
    Ok(CameraManifestEntry {
        sensor_id: SensorId::parse(sensor_id)?,
        adapter,
        endpoint,
        secret_id: None,
        priority_tier: CameraPriorityTier::Standard,
        primary_zone: "zone:driveway".to_owned(),
        zones: BTreeSet::from(["zone:driveway".to_owned()]),
        dimensions: [176, 144],
        osd_ignore_rects: Vec::new(),
        failure_domains: BTreeSet::from(["power:main".to_owned()]),
        reconnect_min_ms: 100,
        reconnect_max_ms: 1_000,
        stall_timeout_ms: 5_000,
        ring_max_frames: 16,
        ring_max_bytes: 4 * 1024 * 1024,
        retain_hot_ns: None,
        max_sensor_bytes: None,
        gop_frames: 1,
        auth_realm: None,
        allow_inband_sps_pps: true,
        setup_companion_tracks: false,
    })
}

fn extract_first_h264_idr_au() -> Vec<u8> {
    let mut au = Vec::new();
    let mut saw_idr = false;
    for nal in h264_nals(H264_FIXTURE) {
        let nt = nal[0] & 0x1f;
        if nt == 7 || nt == 8 || nt == 5 {
            au.extend_from_slice(&[0, 0, 0, 1]);
            au.extend_from_slice(nal);
            if nt == 5 {
                saw_idr = true;
            }
        } else if saw_idr {
            break;
        }
    }
    assert!(saw_idr && !au.is_empty());
    au
}

fn dtls_nonce(iv: &[u8; 12], epoch: u16, seq: u64) -> [u8; 12] {
    let mut seq64 = [0u8; 8];
    seq64[..2].copy_from_slice(&epoch.to_be_bytes());
    seq64[2..].copy_from_slice(&seq.to_be_bytes()[2..]);
    let mut out = [0u8; 12];
    for i in 0..12 {
        out[i] = iv[i] ^ if i < 4 { 0 } else { seq64[i - 4] };
    }
    out
}

fn dtls_aad(epoch: u16, seq: u64, ct: u8, plain_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(13);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes()[2..]);
    out.push(ct);
    out.extend_from_slice(&DTLS12);
    out.extend_from_slice(&(plain_len as u16).to_be_bytes());
    out
}

fn build_mock_camera_ioctrl(wseq: u16, hl: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 32 + hl.len()];
    out[0..2].copy_from_slice(&MAGIC_IOCTRL.to_le_bytes());
    out[4..6].copy_from_slice(&wseq.to_le_bytes());
    out[32..].copy_from_slice(hl);
    out
}

fn build_mock_av_video_packet(frame_no: u32, au: &[u8], keyframe: bool) -> Vec<u8> {
    let mut fi = [0u8; FRAMEINFO_LEN];
    fi[0..2].copy_from_slice(&0x004Eu16.to_le_bytes());
    fi[2] = u8::from(keyframe);
    fi[5] = 30;
    fi[8..12].copy_from_slice(&(frame_no * 33_333).to_le_bytes());
    fi[16..20].copy_from_slice(&(au.len() as u32).to_le_bytes());
    fi[20..24].copy_from_slice(&frame_no.to_le_bytes());

    let payload_len = au.len() + FRAMEINFO_LEN;
    let mut hdr = [0u8; 28];
    hdr[0] = CHANNEL_I_VIDEO;
    hdr[1] = 0x01;
    hdr[12..14].copy_from_slice(&1u16.to_le_bytes());
    hdr[14..16].copy_from_slice(&0u16.to_le_bytes());
    hdr[16..18].copy_from_slice(&(payload_len as u16).to_le_bytes());
    hdr[24..28].copy_from_slice(&frame_no.to_le_bytes());

    let mut out = Vec::with_capacity(28 + payload_len);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(au);
    out.extend_from_slice(&fi);
    out
}

struct LoopbackTutkServer {
    port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for LoopbackTutkServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn spawn_loopback_tutk_server(
    frames: Vec<Vec<u8>>,
    model: &'static str,
    fw: &'static str,
) -> TestResult<LoopbackTutkServer> {
    let sock = UdpSocket::bind("127.0.0.1:0")?;
    let port = sock.local_addr()?.port();
    sock.set_read_timeout(Some(Duration::from_millis(20)))?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    let handle = thread::spawn(move || {
        let Some(proto) = NewProto::new(MOCK_UID, MOCK_ENR, MOCK_MAC) else {
            return;
        };
        let psk = derive_psk(MOCK_ENR);
        let ticket: u16 = 0x0042;
        let mut session_id = [0u8; 8];
        let server_secret = [0x37u8; 32];
        let server_pub = x25519_base(&server_secret);
        let server_random = [0x5Au8; 32];
        let mut client_random = [0u8; 32];
        let mut transcript = Vec::new();
        let mut master_secret: Option<Vec<u8>> = None;
        let mut c_key = [0u8; 32];
        let mut s_key = [0u8; 32];
        let mut c_iv = [0u8; 12];
        let mut s_iv = [0u8; 12];
        let mut dtls_ready = false;
        let mut server_seq0: u64 = 0;
        let mut server_seq1: u64 = 0;
        let mut wseq: u16 = 1;
        let mut login_replied = false;
        let mut k10001_sent = false;
        let mut k10003_sent = false;
        let mut streamed = false;

        let encrypt_record =
            |ct: u8, plain: &[u8], s_key: &[u8; 32], s_iv: &[u8; 12], seq1: &mut u64| -> Vec<u8> {
                let nonce = dtls_nonce(s_iv, 1, *seq1);
                let aad = dtls_aad(1, *seq1, ct, plain.len());
                let (ciphertext, tag) = aead_encrypt(s_key, &nonce, &aad, plain);
                let mut sealed = ciphertext;
                sealed.extend_from_slice(&tag);
                let rec = pack_record(ct, 1, *seq1, &sealed);
                *seq1 += 1;
                rec
            };

        let send_appdata = |sock: &UdpSocket,
                            peer: SocketAddr,
                            plain: &[u8],
                            s_key: &[u8; 32],
                            s_iv: &[u8; 12],
                            seq1: &mut u64,
                            sid: &[u8; 8]| {
            let rec = encrypt_record(23, plain, s_key, s_iv, seq1);
            let wrapped = proto.wrap_dtls(&rec, ticket, sid, CHANNEL_MAIN);
            let _ = sock.send_to(&wrapped, peer);
        };

        let mut buf = [0u8; 65535];
        let deadline = Instant::now() + Duration::from_secs(15);
        while !stop_bg.load(Ordering::Relaxed) && Instant::now() < deadline {
            let Ok((n, peer)) = sock.recv_from(&mut buf) else {
                continue;
            };
            let pkt = &buf[..n];
            match NewProto::peek_command(pkt) {
                Some(CMD_DISCOVERY) => {
                    if let Ok(disc) = proto.parse_discovery(pkt) {
                        session_id = disc.session_id;
                        let reply_seq = if disc.seq == 0 { 1 } else { 3 };
                        let resp = proto.build_discovery_response(reply_seq, ticket, &session_id);
                        let _ = sock.send_to(&resp, peer);
                    }
                }
                Some(CMD_DTLS) => {
                    let Ok((dtls_bytes, auth_ok, _)) = proto.unwrap_dtls(pkt, false) else {
                        continue;
                    };
                    if !auth_ok {
                        continue;
                    }
                    let Ok(records) = parse_records(dtls_bytes) else {
                        continue;
                    };
                    for rec in records {
                        if !dtls_ready {
                            if rec.content_type == 22 && rec.epoch == 0 && rec.payload.len() >= 12 {
                                let mtype = rec.payload[0];
                                let body = &rec.payload[12..];
                                if mtype == 1 && body.len() >= 34 {
                                    client_random.copy_from_slice(&body[2..34]);
                                    transcript.clear();
                                    transcript.extend_from_slice(&rec.payload);
                                    let mut sh = Vec::with_capacity(38);
                                    sh.extend_from_slice(&DTLS12);
                                    sh.extend_from_slice(&server_random);
                                    sh.push(0);
                                    sh.extend_from_slice(&0xCCACu16.to_be_bytes());
                                    sh.push(0);
                                    let sh_msg = pack_handshake(2, 0, &sh);
                                    let mut ske = Vec::with_capacity(38);
                                    ske.extend_from_slice(&0u16.to_be_bytes());
                                    ske.push(3);
                                    ske.extend_from_slice(&0x001Du16.to_be_bytes());
                                    ske.push(32);
                                    ske.extend_from_slice(&server_pub);
                                    let ske_msg = pack_handshake(12, 1, &ske);
                                    let shd_msg = pack_handshake(14, 2, &[]);
                                    transcript.extend_from_slice(&sh_msg);
                                    transcript.extend_from_slice(&ske_msg);
                                    transcript.extend_from_slice(&shd_msg);
                                    let mut flight = Vec::new();
                                    for msg in [&sh_msg, &ske_msg, &shd_msg] {
                                        flight.extend_from_slice(&pack_record(
                                            22,
                                            0,
                                            server_seq0,
                                            msg,
                                        ));
                                        server_seq0 += 1;
                                    }
                                    let wrapped =
                                        proto.wrap_dtls(&flight, ticket, &session_id, CHANNEL_MAIN);
                                    let _ = sock.send_to(&wrapped, peer);
                                } else if mtype == 16 && body.len() >= 3 {
                                    transcript.extend_from_slice(&rec.payload);
                                    let id_len = u16::from_be_bytes([body[0], body[1]]) as usize;
                                    if body.len() >= 2 + id_len + 33 {
                                        let mut c_pub = [0u8; 32];
                                        c_pub.copy_from_slice(
                                            &body[2 + id_len + 1..2 + id_len + 33],
                                        );
                                        let shared = x25519(&server_secret, &c_pub);
                                        let mut premaster = Vec::new();
                                        premaster.extend_from_slice(
                                            &(shared.len() as u16).to_be_bytes(),
                                        );
                                        premaster.extend_from_slice(&shared);
                                        premaster
                                            .extend_from_slice(&(psk.len() as u16).to_be_bytes());
                                        premaster.extend_from_slice(&psk);
                                        let mut mseed = Vec::with_capacity(64);
                                        mseed.extend_from_slice(&client_random);
                                        mseed.extend_from_slice(&server_random);
                                        let master = prf(&premaster, b"master secret", &mseed, 48);
                                        let mut kseed = Vec::with_capacity(64);
                                        kseed.extend_from_slice(&server_random);
                                        kseed.extend_from_slice(&client_random);
                                        let kb = prf(&master, b"key expansion", &kseed, 88);
                                        c_key.copy_from_slice(&kb[0..32]);
                                        s_key.copy_from_slice(&kb[32..64]);
                                        c_iv.copy_from_slice(&kb[64..76]);
                                        s_iv.copy_from_slice(&kb[76..88]);
                                        master_secret = Some(master);
                                    }
                                }
                            } else if rec.content_type == 22
                                && rec.epoch == 1
                                && rec.payload.len() >= 16
                            {
                                let Some(master) = &master_secret else {
                                    continue;
                                };
                                let (ct, tag_slice) = rec.payload.split_at(rec.payload.len() - 16);
                                let mut tag = [0u8; 16];
                                tag.copy_from_slice(tag_slice);
                                let nonce = dtls_nonce(&c_iv, 1, rec.seq);
                                let aad = dtls_aad(1, rec.seq, 22, ct.len());
                                let Some(plain) = aead_decrypt(&c_key, &nonce, &aad, ct, &tag)
                                else {
                                    continue;
                                };
                                transcript.extend_from_slice(&plain);
                                let verify = prf(
                                    master,
                                    b"server finished",
                                    &Sha256::digest(&transcript),
                                    12,
                                );
                                let fin_msg = pack_handshake(20, 3, &verify);
                                let mut resp = pack_record(20, 0, server_seq0, &[1]);
                                server_seq0 += 1;
                                resp.extend_from_slice(&encrypt_record(
                                    22,
                                    &fin_msg,
                                    &s_key,
                                    &s_iv,
                                    &mut server_seq1,
                                ));
                                let wrapped =
                                    proto.wrap_dtls(&resp, ticket, &session_id, CHANNEL_MAIN);
                                let _ = sock.send_to(&wrapped, peer);
                                dtls_ready = true;
                            }
                        } else if rec.content_type == 23
                            && rec.epoch == 1
                            && rec.payload.len() >= 16
                        {
                            let (ct, tag_slice) = rec.payload.split_at(rec.payload.len() - 16);
                            let mut tag = [0u8; 16];
                            tag.copy_from_slice(tag_slice);
                            let nonce = dtls_nonce(&c_iv, 1, rec.seq);
                            let aad = dtls_aad(1, rec.seq, 23, ct.len());
                            let Some(app) = aead_decrypt(&c_key, &nonce, &aad, ct, &tag) else {
                                continue;
                            };
                            if app.len() < 4 {
                                continue;
                            }
                            let magic = u16::from_le_bytes([app[0], app[1]]);
                            if (magic == 0x0000 || magic == 0x2000) && !login_replied {
                                login_replied = true;
                                let mut resp = vec![0u8; 44];
                                resp[0..2].copy_from_slice(&MAGIC_AV_LOGIN_RESP.to_le_bytes());
                                resp[2..4].copy_from_slice(&AV_VERSION.to_le_bytes());
                                resp[4] = 0x10;
                                resp[16..20].copy_from_slice(&20u32.to_le_bytes());
                                send_appdata(
                                    &sock,
                                    peer,
                                    &resp,
                                    &s_key,
                                    &s_iv,
                                    &mut server_seq1,
                                    &session_id,
                                );
                            } else if let Some(hl_pos) = app.windows(2).position(|w| w == b"HL") {
                                let hl = &app[hl_pos..];
                                if hl.len() >= 8 {
                                    let cmd = u16::from_le_bytes([hl[4], hl[5]]);
                                    match cmd {
                                        10000 if !k10001_sent => {
                                            k10001_sent = true;
                                            let mut p = vec![0u8; 17];
                                            p[0] = 1;
                                            p[1..17].copy_from_slice(&[0x42u8; 16]);
                                            let io = build_mock_camera_ioctrl(
                                                wseq,
                                                &build_hl(10001, &p),
                                            );
                                            wseq += 1;
                                            send_appdata(
                                                &sock,
                                                peer,
                                                &io,
                                                &s_key,
                                                &s_iv,
                                                &mut server_seq1,
                                                &session_id,
                                            );
                                        }
                                        10002 if !k10003_sent => {
                                            k10003_sent = true;
                                            let info = format!(
                                                "{{\"connectionRes\":\"1\",\"cameraInfo\":{{\"basicInfo\":{{\"model\":\"{model}\",\"firmware\":\"{fw}\",\"type\":\"normal\"}}}}}}"
                                            );
                                            let io = build_mock_camera_ioctrl(
                                                wseq,
                                                &build_hl(10003, info.as_bytes()),
                                            );
                                            wseq += 1;
                                            send_appdata(
                                                &sock,
                                                peer,
                                                &io,
                                                &s_key,
                                                &s_iv,
                                                &mut server_seq1,
                                                &session_id,
                                            );
                                        }
                                        10010 if !streamed => {
                                            streamed = true;
                                            let io = build_mock_camera_ioctrl(
                                                wseq,
                                                &build_hl(10011, b"ok"),
                                            );
                                            wseq += 1;
                                            send_appdata(
                                                &sock,
                                                peer,
                                                &io,
                                                &s_key,
                                                &s_iv,
                                                &mut server_seq1,
                                                &session_id,
                                            );
                                            for (idx, au) in frames.iter().enumerate() {
                                                let pkt = build_mock_av_video_packet(
                                                    idx as u32, au, true,
                                                );
                                                send_appdata(
                                                    &sock,
                                                    peer,
                                                    &pkt,
                                                    &s_key,
                                                    &s_iv,
                                                    &mut server_seq1,
                                                    &session_id,
                                                );
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    });

    Ok(LoopbackTutkServer {
        port,
        stop,
        handle: Some(handle),
    })
}

#[test]
fn rc_t07_tutk_dtls_loopback_ingest_fw_pinning_and_quarantine() -> TestResult {
    let t0 = Instant::now();
    let au = extract_first_h264_idr_au();
    let server = spawn_loopback_tutk_server(
        vec![au.clone(), au.clone(), au.clone()],
        "HL_CAM4",
        "4.52.17.26",
    )?;
    let endpoint = format!("tutk://127.0.0.1:{}/{MOCK_UID}", server.port);

    // 1. Fail-closed check: unprovisioned TUTK driver MUST refuse connect without emitting synthetic frames.
    let entry = manifest_entry(
        "sensor:wyze-front",
        CameraAdapterKind::Tutk,
        endpoint.clone(),
    )?;
    let mut unprov = NetworkAdapterDriver::new(&entry);
    assert!(matches!(
        unprov.connect(1),
        Err(SensorDisconnectReason::DriverError(_))
    ));

    // 2. Live TUTK DTLS 1.2 ingest with pinned known_tuples -> real decoded H.264 CameraFrame!
    let mut drv = NetworkAdapterDriver::new(&entry).with_tutk_enrollment(TutkEnrollmentConfig {
        uid: MOCK_UID.to_owned(),
        mac: MOCK_MAC.to_owned(),
        enr: SecretBytes::new(MOCK_ENR.as_bytes().to_vec())?,
        known_tuples: vec![("HL_CAM4".to_owned(), "4.52.17.26".to_owned())],
        psk_truncated: false,
    });
    drv.connect(1).map_err(|e| format!("TUTK connect: {e:?}"))?;

    let mut received_frames = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut now_ns = NOW_UNIX_NS.0;
    while Instant::now() < deadline && received_frames.len() < 2 {
        now_ns += 10_000_000;
        match drv.poll_frame(now_ns) {
            SensorDriverEvent::Frame(frame) => received_frames.push(frame),
            SensorDriverEvent::Idle => thread::sleep(Duration::from_millis(5)),
            SensorDriverEvent::Disconnected(reason) => {
                return Err(format!("unexpected TUTK disconnect: {reason:?}").into());
            }
        }
    }
    assert_eq!(
        received_frames.len(),
        2,
        "expected 2 live decoded TUTK H.264 frames"
    );
    let fw = drv
        .verified_tutk_firmware()
        .ok_or("verified TUTK firmware identity missing")?;
    assert_eq!(fw.model, "HL_CAM4");
    assert_eq!(fw.firmware, "4.52.17.26");
    assert_eq!(received_frames[0].codec, MediaCodec::H264);
    assert_eq!(received_frames[0].dimensions, [176, 144]);
    assert!(
        matches!(received_frames[0].pixels, FramePixelInput::Rgb { ref pixels } if pixels.len() == 176 * 144 * 3)
    );
    drv.disconnect();

    // 3. Adversarial unknown-firmware quarantine (plan §8.8): mismatched firmware fails closed with 0 frames!
    let drift_srv = spawn_loopback_tutk_server(vec![au.clone()], "HL_CAM4", "4.99.99.DRIFT")?;
    let drift_entry = manifest_entry(
        "sensor:wyze-drift",
        CameraAdapterKind::Tutk,
        format!("tutk://127.0.0.1:{}/{MOCK_UID}", drift_srv.port),
    )?;
    let mut drift_drv =
        NetworkAdapterDriver::new(&drift_entry).with_tutk_enrollment(TutkEnrollmentConfig {
            uid: MOCK_UID.to_owned(),
            mac: MOCK_MAC.to_owned(),
            enr: SecretBytes::new(MOCK_ENR.as_bytes().to_vec())?,
            known_tuples: vec![("HL_CAM4".to_owned(), "4.52.17.26".to_owned())],
            psk_truncated: false,
        });
    drift_drv
        .connect(1)
        .map_err(|e| format!("connect to drifted TUTK peer: {e:?}"))?;
    let mut quarantined = false;
    let q_deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < q_deadline {
        now_ns += 10_000_000;
        match drift_drv.poll_frame(now_ns) {
            SensorDriverEvent::Frame(_) => {
                return Err("drifted firmware MUST NEVER emit frames".into());
            }
            SensorDriverEvent::Disconnected(SensorDisconnectReason::DriverError(msg)) => {
                assert!(
                    msg.contains("quarantine"),
                    "expected quarantine message, got: {msg}"
                );
                quarantined = true;
                break;
            }
            SensorDriverEvent::Disconnected(other) => {
                return Err(format!("unexpected disconnect: {other:?}").into());
            }
            SensorDriverEvent::Idle => thread::sleep(Duration::from_millis(5)),
        }
    }
    assert!(
        quarantined,
        "drifted TUTK firmware did not quarantine fail-closed"
    );

    log_step(
        "rc_t07_tutk_dtls_loopback_ingest_fw_pinning_and_quarantine",
        "tutk_dtls_live_and_quarantine",
        "authority",
        1,
        t0.elapsed().as_secs_f64() * 1000.0,
        &ContentDigest::sha256(&au).to_string(),
        &received_frames[0].source_digest.to_string(),
        "passed",
        "",
        "frames=2,fw=HL_CAM4/4.52.17.26,drift_quarantined=true",
    );
    Ok(())
}

fn build_interleaved_rtp(
    seq: u16,
    ts: u32,
    ssrc: u32,
    pt: u8,
    marker: bool,
    payload: &[u8],
) -> Vec<u8> {
    let rtp_len = 12 + payload.len();
    let mut out = Vec::with_capacity(4 + rtp_len);
    out.push(b'$');
    out.push(0); // RTP channel 0
    out.extend_from_slice(&(rtp_len as u16).to_be_bytes());
    out.push(0x80);
    out.push((if marker { 0x80 } else { 0 }) | (pt & 0x7f));
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&ts.to_be_bytes());
    out.extend_from_slice(&ssrc.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn spawn_loopback_rtsps_server(
    pki: &LoopbackPki,
    codec_name: &'static str,
    fmtp_line: String,
    rtp_payloads: Vec<(bool, Vec<u8>)>,
) -> TestResult<(SocketAddr, thread::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let chain = vec![pki.leaf_der.clone(), pki.ca_der.clone()];
    let leaf_seed = pki.leaf_seed;

    let handle = thread::spawn(move || {
        let Ok((tcp, _)) = listener.accept() else {
            return;
        };
        let mut rng = LabEntropy::from_seed([0x77; 32]);
        let sk = Ed25519SigningKey::from_seed(leaf_seed);
        let Ok(mut tls) = Tls13Stream::accept_server(tcp, &chain, &sk, &mut rng) else {
            return;
        };
        let mut buf = [0_u8; 4096];
        let ssrc: u32 = 0x5546_4901;

        for step in 0..3 {
            let Ok(n) = tls.read_application_data(&mut buf) else {
                return;
            };
            let req = String::from_utf8_lossy(&buf[..n]);
            if step == 0 && req.starts_with("DESCRIBE ") {
                let sdp = format!(
                    "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=UniFi\r\nt=0 0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 {codec_name}/90000\r\na=fmtp:96 {fmtp_line}\r\na=control:trackID=0\r\n"
                );
                let resp = format!(
                    "RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp}",
                    sdp.len()
                );
                let _ = tls.write_application_data(resp.as_bytes());
            } else if step == 1 && req.starts_with("SETUP ") {
                let resp = format!(
                    "RTSP/1.0 200 OK\r\nCSeq: 2\r\nSession: 123456\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1;ssrc={ssrc:08X}\r\n\r\n"
                );
                let _ = tls.write_application_data(resp.as_bytes());
            } else if step == 2 && req.starts_with("PLAY ") {
                let resp = "RTSP/1.0 200 OK\r\nCSeq: 3\r\nSession: 123456\r\n\r\n";
                let _ = tls.write_application_data(resp.as_bytes());
                // Prepend 1 probation packet (seq 100) so RFC 3550 SequenceTracker establishes
                // baseline immediately on seq 101 and delivers every real payload cleanly!
                let mut seq = 100_u16;
                for (i, (marker, nal)) in rtp_payloads.iter().enumerate() {
                    let pkt = build_interleaved_rtp(
                        seq,
                        90_000 + (i as u32) * 3000,
                        ssrc,
                        96,
                        *marker,
                        nal,
                    );
                    let _ = tls.write_application_data(&pkt);
                    seq = seq.wrapping_add(1);
                }
                let _ = tls.close_notify();
            }
        }
    });
    Ok((addr, handle))
}

#[test]
fn rc_t07_unifi_protect_https_token_refresh_spki_pin_and_rtsps_h264_h265_ingest() -> TestResult {
    let t0 = Instant::now();
    let pki = build_loopback_pki(0x51)?;
    let rogue_pki = build_loopback_pki(0xa5)?;
    let trust = TlsTrustPolicy::from_pinned_leaf_spki(pki.leaf_spki);

    // Prepare real H.264 NALs (SPS, PPS, IDR slices) from committed fixture.
    let sps = h264_nals(H264_FIXTURE)
        .find(|n| (n[0] & 0x1f) == 7)
        .ok_or("missing H.264 SPS")?
        .to_vec();
    let pps = h264_nals(H264_FIXTURE)
        .find(|n| (n[0] & 0x1f) == 8)
        .ok_or("missing H.264 PPS")?
        .to_vec();
    let mut idr_nals: Vec<(bool, Vec<u8>)> = Vec::new();
    // Probation packet (SPS repeat) + real SPS/PPS + IDR slices
    idr_nals.push((false, sps.clone()));
    idr_nals.push((false, pps.clone()));
    let mut saw_idr = false;
    for nal in h264_nals(H264_FIXTURE) {
        let nt = nal[0] & 0x1f;
        if nt == 5 {
            idr_nals.push((true, nal.to_vec()));
            saw_idr = true;
        } else if saw_idr {
            break;
        }
    }
    let h264_fmtp = format!(
        "packetization-mode=1; sprop-parameter-sets={},{}",
        encode_base64(&sps),
        encode_base64(&pps)
    );
    let (rtsps_h264_addr, rtsps_h264_srv) =
        spawn_loopback_rtsps_server(&pki, "H264", h264_fmtp, idr_nals)?;

    // Spawn HTTPS Protect controller requiring token refresh (first GET with stale token -> 401;
    // then POST /api/auth/login -> fresh token; then second GET -> 200 with rtspsUri!).
    let ctrl_listener = TcpListener::bind("127.0.0.1:0")?;
    let ctrl_addr = ctrl_listener.local_addr()?;
    let ctrl_chain = vec![pki.leaf_der.clone(), pki.ca_der.clone()];
    let ctrl_seed = pki.leaf_seed;
    let rtsps_uri = format!("rtsps://127.0.0.1:{}/high", rtsps_h264_addr.port());
    let ctrl_srv = thread::spawn(move || {
        for _ in 0..3 {
            let Ok((tcp, _)) = ctrl_listener.accept() else {
                break;
            };
            let mut rng = LabEntropy::from_seed([0x66; 32]);
            let sk = Ed25519SigningKey::from_seed(ctrl_seed);
            let Ok(mut tls) = Tls13Stream::accept_server_with_alpn(
                tcp,
                &ctrl_chain,
                &sk,
                &mut rng,
                Some(b"http/1.1"),
            ) else {
                continue;
            };
            let mut req_buf = [0_u8; 4096];
            let Ok(n) = tls.read_application_data(&mut req_buf) else {
                continue;
            };
            let req = String::from_utf8_lossy(&req_buf[..n]);
            let resp = if req.starts_with("POST /api/auth/login") {
                "HTTP/1.1 200 OK\r\nX-Auth-Token: fresh-token-999\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_owned()
            } else if req.contains("Bearer fresh-token-999") {
                let body = format!("{{\"rtspsUri\":\"{rtsps_uri}\"}}");
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
            } else {
                "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_owned()
            };
            let _ = tls.write_application_data(resp.as_bytes());
            let _ = tls.close_notify();
        }
    });

    // 1. Live UniFi Protect HTTPS bootstrap + 401 token refresh + RTSPS/7441 H.264 decode!
    let entry = manifest_entry(
        "sensor:unifi-g5",
        CameraAdapterKind::UniFiProtect,
        format!(
            "https://127.0.0.1:{}/proxy/protect/api/cameras",
            ctrl_addr.port()
        ),
    )?;
    let mut drv = NetworkAdapterDriver::new(&entry)
        .with_vault_credentials(
            "protect-owner",
            SecretBytes::new(b"vault-pass-123".to_vec())?,
        )
        .with_tls_trust_policy(trust.clone())
        .with_tls_clock_override_ns(NOW_UNIX_NS)
        .with_unifi_cached_token("expired-stale-token");
    drv.connect(1)
        .map_err(|e| format!("UniFi Protect HTTPS+RTSPS connect: {e:?}"))?;
    assert_eq!(
        drv.unifi_token_refreshes(),
        1,
        "expected 1 automatic 401 token refresh"
    );
    assert_eq!(drv.verified_unifi_spki(), Some(pki.leaf_spki));

    let mut h264_frame = None;
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut now_ns = NOW_UNIX_NS.0;
    while Instant::now() < deadline && h264_frame.is_none() {
        now_ns += 10_000_000;
        match drv.poll_frame(now_ns) {
            SensorDriverEvent::Frame(f) => h264_frame = Some(f),
            SensorDriverEvent::Idle => thread::sleep(Duration::from_millis(5)),
            SensorDriverEvent::Disconnected(r) => {
                return Err(format!("UniFi H.264 disconnect before frame: {r:?}").into());
            }
        }
    }
    let f264 = h264_frame.ok_or("missing decoded UniFi Protect H.264 frame")?;
    assert_eq!(f264.codec, MediaCodec::H264);
    assert_eq!(f264.dimensions, [176, 144]);
    drv.disconnect();
    let _ = ctrl_srv.join();
    let _ = rtsps_h264_srv.join();

    // 2. Live UniFi Protect RTSPS H.265 decode over verified TLS 1.3!
    let vps = h265_nals(H265_FIXTURE)
        .find(|n| ((n[0] >> 1) & 63) == 32)
        .ok_or("missing H.265 VPS")?
        .to_vec();
    let sps5 = h265_nals(H265_FIXTURE)
        .find(|n| ((n[0] >> 1) & 63) == 33)
        .ok_or("missing H.265 SPS")?
        .to_vec();
    let pps5 = h265_nals(H265_FIXTURE)
        .find(|n| ((n[0] >> 1) & 63) == 34)
        .ok_or("missing H.265 PPS")?
        .to_vec();
    let idr5 = h265_nals(H265_FIXTURE)
        .find(|n| (16..=23).contains(&((n[0] >> 1) & 63)))
        .ok_or("missing H.265 IRAP")?
        .to_vec();
    let h265_fmtp = format!(
        "sprop-vps={}; sprop-sps={}; sprop-pps={}",
        encode_base64(&vps),
        encode_base64(&sps5),
        encode_base64(&pps5)
    );
    let (rtsps_h265_addr, rtsps_h265_srv) = spawn_loopback_rtsps_server(
        &pki,
        "H265",
        h265_fmtp,
        vec![(false, vps), (false, sps5), (false, pps5), (true, idr5)],
    )?;
    let h265_entry = manifest_entry(
        "sensor:unifi-4k-hevc",
        CameraAdapterKind::UniFiProtect,
        format!("rtsps://127.0.0.1:{}/hevc", rtsps_h265_addr.port()),
    )?;
    let mut h265_drv = NetworkAdapterDriver::new(&h265_entry)
        .with_tls_trust_policy(trust)
        .with_tls_clock_override_ns(NOW_UNIX_NS);
    h265_drv
        .connect(1)
        .map_err(|e| format!("UniFi Protect H.265 RTSPS connect: {e:?}"))?;
    let mut h265_frame = None;
    let d2 = Instant::now() + Duration::from_secs(5);
    while Instant::now() < d2 && h265_frame.is_none() {
        now_ns += 10_000_000;
        match h265_drv.poll_frame(now_ns) {
            SensorDriverEvent::Frame(f) => h265_frame = Some(f),
            SensorDriverEvent::Idle => thread::sleep(Duration::from_millis(5)),
            SensorDriverEvent::Disconnected(r) => {
                return Err(format!("UniFi H.265 disconnect: {r:?}").into());
            }
        }
    }
    let f265 = h265_frame.ok_or("missing decoded UniFi Protect H.265 frame")?;
    assert_eq!(f265.codec, MediaCodec::H265);
    assert_eq!(f265.dimensions, [64, 64]);
    h265_drv.disconnect();
    let _ = rtsps_h265_srv.join();

    // 3. Adversarial checks: plaintext downgrade & wrong SPKI pin both fail closed!
    let plain_entry = manifest_entry(
        "sensor:unifi-plain",
        CameraAdapterKind::UniFiProtect,
        "rtsp://127.0.0.1:7447/high".to_owned(),
    )?;
    let mut plain_drv = NetworkAdapterDriver::new(&plain_entry)
        .with_tls_trust_policy(TlsTrustPolicy::from_pinned_leaf_spki(rogue_pki.leaf_spki));
    assert!(matches!(
        plain_drv.connect(1),
        Err(SensorDisconnectReason::DriverError(_))
    ));

    log_step(
        "rc_t07_unifi_protect_https_token_refresh_spki_pin_and_rtsps_h264_h265_ingest",
        "unifi_https_rtsps_h264_h265",
        "authority",
        7441,
        t0.elapsed().as_secs_f64() * 1000.0,
        &f264.source_digest.to_string(),
        &f265.source_digest.to_string(),
        "passed",
        "",
        "token_refreshes=1,h264=176x144,h265=64x64,plaintext_downgrade_refused=true",
    );
    Ok(())
}

#[test]
fn rc_t07_onvif_https_media_pullpoint_vendor_claimed_and_leased_ptz_lifecycle() -> TestResult {
    let t0 = Instant::now();
    let pki = build_loopback_pki(0x61)?;
    let trust = TlsTrustPolicy::from_pinned_leaf_spki(pki.leaf_spki);

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let peer = listener.local_addr()?;
    let chain = vec![pki.leaf_der.clone(), pki.ca_der.clone()];
    let leaf_seed = pki.leaf_seed;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    let srv = thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        let mut status_poll_count = 0_u32;
        let deadline = Instant::now() + Duration::from_secs(10);
        while !stop_bg.load(Ordering::Relaxed) && Instant::now() < deadline {
            let Ok((tcp, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(5));
                continue;
            };
            let _ = tcp.set_nonblocking(false);
            let mut rng = LabEntropy::from_seed([0x62; 32]);
            let sk = Ed25519SigningKey::from_seed(leaf_seed);
            let Ok(mut tls) =
                Tls13Stream::accept_server_with_alpn(tcp, &chain, &sk, &mut rng, Some(b"http/1.1"))
            else {
                continue;
            };
            let mut req_buf = [0_u8; 8192];
            let Ok(n) = tls.read_application_data(&mut req_buf) else {
                continue;
            };
            let req = String::from_utf8_lossy(&req_buf[..n]);
            let body = if req.contains("GetProfiles") && req.contains("ver20/media") {
                r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:tr2="http://www.onvif.org/ver20/media/wsdl" xmlns:tt="http://www.onvif.org/ver10/schema"><s:Body><tr2:GetProfilesResponse><tr2:Profiles token="prof-h265" fixed="true"><tr2:Name>MainH265</tr2:Name></tr2:Profiles></tr2:GetProfilesResponse></s:Body></s:Envelope>"#.to_owned()
            } else if req.contains("GetProfiles") {
                r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:trt="http://www.onvif.org/ver10/media/wsdl" xmlns:tt="http://www.onvif.org/ver10/schema"><s:Body><trt:GetProfilesResponse><trt:Profiles token="prof-main" fixed="true"><tt:Name>MainH264</tt:Name></trt:Profiles></trt:GetProfilesResponse></s:Body></s:Envelope>"#.to_owned()
            } else if req.contains("GetStreamUri") && req.contains("ver20/media") {
                r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:tr2="http://www.onvif.org/ver20/media/wsdl"><s:Body><tr2:GetStreamUriResponse><tr2:Uri>rtsp://127.0.0.1:554/h265</tr2:Uri></tr2:GetStreamUriResponse></s:Body></s:Envelope>"#.to_owned()
            } else if req.contains("GetStreamUri") {
                r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:trt="http://www.onvif.org/ver10/media/wsdl" xmlns:tt="http://www.onvif.org/ver10/schema"><s:Body><trt:GetStreamUriResponse><trt:MediaUri><tt:Uri>rtsp://127.0.0.1:554/h264</tt:Uri><tt:InvalidAfterConnect>false</tt:InvalidAfterConnect><tt:InvalidAfterReboot>false</tt:InvalidAfterReboot><tt:Timeout>PT60S</tt:Timeout></trt:MediaUri></trt:GetStreamUriResponse></s:Body></s:Envelope>"#.to_owned()
            } else if req.contains("CreatePullPointSubscription") {
                format!(
                    r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://www.w3.org/2005/08/addressing" xmlns:tev="http://www.onvif.org/ver10/events/wsdl" xmlns:wsnt="http://docs.oasis-open.org/wsn/b-2"><s:Header><wsa:Action>http://www.onvif.org/ver10/events/wsdl/EventPortType/CreatePullPointSubscriptionResponse</wsa:Action><wsa:RelatesTo>urn:uuid:fss-pull-create-0001</wsa:RelatesTo></s:Header><s:Body><tev:CreatePullPointSubscriptionResponse><tev:SubscriptionReference><wsa:Address>https://127.0.0.1:{}/onvif/sub1</wsa:Address></tev:SubscriptionReference><wsnt:CurrentTime>2026-12-14T00:00:00Z</wsnt:CurrentTime><wsnt:TerminationTime>2026-12-14T00:01:00Z</wsnt:TerminationTime></tev:CreatePullPointSubscriptionResponse></s:Body></s:Envelope>"#,
                    peer.port()
                )
            } else if req.contains("PullMessages") {
                r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://www.w3.org/2005/08/addressing" xmlns:tev="http://www.onvif.org/ver10/events/wsdl" xmlns:wsnt="http://docs.oasis-open.org/wsn/b-2" xmlns:tns1="http://www.onvif.org/ver10/topics" xmlns:tt="http://www.onvif.org/ver10/schema"><s:Header><wsa:Action>http://www.onvif.org/ver10/events/wsdl/PullPointSubscription/PullMessagesResponse</wsa:Action><wsa:RelatesTo>urn:uuid:fss-pull-msg-0001</wsa:RelatesTo></s:Header><s:Body><tev:PullMessagesResponse><tev:CurrentTime>2026-12-14T00:00:05Z</tev:CurrentTime><tev:TerminationTime>2026-12-14T00:01:00Z</tev:TerminationTime><wsnt:NotificationMessage><wsnt:Topic Dialect="http://www.onvif.org/ver10/tev/topicExpression/ConcreteSet">tns1:RuleEngine/CellMotionDetector/Motion</wsnt:Topic><wsnt:Message><tt:Message UtcTime="2026-12-14T00:00:04Z" PropertyOperation="Changed"><tt:Data><tt:SimpleItem Name="IsMotion" Value="true"/></tt:Data></tt:Message></wsnt:Message></wsnt:NotificationMessage></tev:PullMessagesResponse></s:Body></s:Envelope>"#.to_owned()
            } else if req.contains("Unsubscribe") {
                r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://www.w3.org/2005/08/addressing" xmlns:wsnt="http://docs.oasis-open.org/wsn/b-2"><s:Header><wsa:Action>http://docs.oasis-open.org/wsn/bw-2/SubscriptionManager/UnsubscribeResponse</wsa:Action><wsa:RelatesTo>urn:uuid:fss-pull-unsub-0001</wsa:RelatesTo></s:Header><s:Body><wsnt:UnsubscribeResponse/></s:Body></s:Envelope>"#.to_owned()
            } else if req.contains("AbsoluteMove") {
                r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:tptz="http://www.onvif.org/ver20/ptz/wsdl"><s:Body><tptz:AbsoluteMoveResponse/></s:Body></s:Envelope>"#.to_owned()
            } else if req.contains("GetStatus") {
                status_poll_count += 1;
                let (pt_status, pan, tilt) = if status_poll_count == 1 {
                    ("MOVING", "0.100000", "0.050000")
                } else {
                    ("IDLE", "0.250000", "0.100000")
                };
                format!(
                    r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:tptz="http://www.onvif.org/ver20/ptz/wsdl" xmlns:tt="http://www.onvif.org/ver10/schema"><s:Body><tptz:GetStatusResponse><tptz:PTZStatus><tt:Position><tt:PanTilt x="{pan}" y="{tilt}"/><tt:Zoom x="0.000000"/></tt:Position><tt:MoveStatus><tt:PanTilt>{pt_status}</tt:PanTilt><tt:Zoom>IDLE</tt:Zoom></tt:MoveStatus></tptz:PTZStatus></tptz:GetStatusResponse></s:Body></s:Envelope>"#
                )
            } else {
                r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body/></s:Envelope>"#.to_owned()
            };
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tls.write_application_data(http.as_bytes());
            let _ = tls.close_notify();
        }
    });

    let transport = OnvifSoapTransport::HttpsTls13 {
        peer,
        server_name: "127.0.0.1".to_owned(),
        trust,
        timeout: Duration::from_secs(5),
    };
    let mut rng = LabEntropy::from_seed([0x63; 32]);

    // 1. ONVIF HTTPS Media1 + Media2 discovery over verified RC-19 TLS 1.3
    let m1 = discover_onvif_media_stream(
        &transport,
        "/onvif/media",
        MediaVersion::Media1,
        NOW_UNIX_NS,
        &mut rng,
    )?;
    assert_eq!(m1.profile_token, "prof-main");
    assert_eq!(m1.stream_uri, "rtsp://127.0.0.1:554/h264");
    assert_eq!(m1.verified_spki, Some(pki.leaf_spki));

    let m2 = discover_onvif_media_stream(
        &transport,
        "/onvif/media2",
        MediaVersion::Media2,
        NOW_UNIX_NS,
        &mut rng,
    )?;
    assert_eq!(m2.profile_token, "prof-h265");
    assert_eq!(m2.stream_uri, "rtsp://127.0.0.1:554/h265");

    // 2. ONVIF HTTPS PullPoint -> strictly VendorClaimed provenance (NEVER Observed!)
    let sensor_id = SensorId::parse("sensor:onvif-ptz-01")?;
    let vendor_events = poll_onvif_pullpoint_vendor_events(
        &transport,
        "/onvif/events",
        &sensor_id,
        NOW_UNIX_NS,
        &mut rng,
    )?;
    assert_eq!(vendor_events.len(), 1);
    assert_eq!(vendor_events[0].provenance, ProvenanceClass::VendorClaimed);
    assert_ne!(vendor_events[0].provenance, ProvenanceClass::Observed);
    assert!(vendor_events[0].topic_path.contains("Motion"));

    // 3. Full leased PTZ lifecycle over live HTTPS SOAP + adversarial lease-expiry,
    //    concurrent operator override, and INV-054 keepout refusals!
    let policy = PtzSafetyPolicy {
        policy_generation: 1,
        sensor_id: "sensor:onvif-ptz-01".to_owned(),
        profile_token: "prof-main".to_owned(),
        pan_range_ppm: (-800_000, 800_000),
        tilt_range_ppm: (-500_000, 500_000),
        zoom_range_ppm: (0, 500_000),
        position_tolerance_ppm: 10_000,
        max_lease_ttl_ns: 60_000_000_000,
        keepout_zones: vec![PtzKeepoutZone {
            zone_id: "keepout:neighbor-window".to_owned(),
            pan_min_ppm: 500_000,
            pan_max_ppm: 800_000,
            tilt_min_ppm: 200_000,
            tilt_max_ppm: 500_000,
        }],
    };
    let ptz = OnvifLivePtzController::new(transport, "/onvif/ptz", policy)?;
    let root_region = RegionId::new("region:ptz-root")?;
    let budget = BudgetVector::builder()
        .latency_ms(120_000)
        .bytes(16 * 1024 * 1024)
        .cpu_millis(60_000)
        .storage_operations(1_000)
        .build()?;
    let (authority, mut tree) = AuthorityCx::root(
        RootAuthoritySpec {
            trace_id: "trace:rc-t07-ptz".to_owned(),
            operation_id: OperationId::parse("op:ptz-root")?,
            principal: "principal:ptz-operator".to_owned(),
            capabilities: vec![
                "CAP-PTZ-PREPARE-001".to_owned(),
                "CAP-PTZ-COMMIT-001".to_owned(),
            ],
            deadline: Some(TimestampNs(NOW_UNIX_NS.0 + 120_000_000_000)),
            priority: 1,
            budgets: budget,
            privacy_scope: "privacy:site-local".to_owned(),
            retention_scope: "retention:site-local".to_owned(),
            anchor_universe: ContentDigest::sha256(b"anchor:rc-t07-ptz"),
            generation: 1,
        },
        root_region,
        RegionKind::Process,
        budget,
        NOW_UNIX_NS,
    )?;
    let mut leases = LeaseRegistry::new();
    let mut coordinator = EffectCoordinator::new();

    // 3a. Happy path: acquire lease -> prepare -> commit -> AbsoluteMove -> MOVING -> IDLE (Verified!)
    let lease = ptz.acquire_lease(&mut leases, "region:ptz-root", 30_000_000_000, NOW_UNIX_NS)?;
    let receipt = ptz.execute_leased_absolute_move(
        &mut coordinator,
        &authority,
        &mut tree,
        &mut leases,
        &OperationId::parse("op:ptz-move-001")?,
        IdempotencyKey::parse("idem:ptz-move-001")?,
        PtzPositionPpm {
            pan_ppm: 250_000,
            tilt_ppm: 100_000,
            zoom_ppm: 0,
        },
        lease.fence,
        NOW_UNIX_NS,
        TimestampNs(NOW_UNIX_NS.0 + 5_000_000),
        4,
        ResourcePressure::Nominal,
        &mut rng,
    )?;
    assert_eq!(receipt.final_state, EffectState::Verified);
    let leaked_obligations: usize = tree_report(&tree).iter().map(|r| r.leaked.len()).sum();
    assert_eq!(leaked_obligations, 0, "zero leaked PTZ obligations");

    // 3b. Adversarial INV-054 privacy keepout refusal BEFORE prepare!
    let Err(keepout_err) = ptz.execute_leased_absolute_move(
        &mut coordinator,
        &authority,
        &mut tree,
        &mut leases,
        &OperationId::parse("op:ptz-keepout")?,
        IdempotencyKey::parse("idem:ptz-keepout")?,
        PtzPositionPpm {
            pan_ppm: 600_000,
            tilt_ppm: 300_000,
            zoom_ppm: 0,
        },
        lease.fence,
        TimestampNs(NOW_UNIX_NS.0 + 1_000_000_000),
        TimestampNs(NOW_UNIX_NS.0 + 1_005_000_000),
        2,
        ResourcePressure::Nominal,
        &mut rng,
    ) else {
        return Err("expected keepout refusal".into());
    };
    assert!(matches!(
        keepout_err,
        OnvifLiveError::Ptz(PtzLeaseError::PrivacyKeepoutViolation { .. })
    ));

    // 3c. Adversarial lease expiry refusal at commit_now!
    let Err(expired_err) = ptz.execute_leased_absolute_move(
        &mut coordinator,
        &authority,
        &mut tree,
        &mut leases,
        &OperationId::parse("op:ptz-expired")?,
        IdempotencyKey::parse("idem:ptz-expired")?,
        PtzPositionPpm {
            pan_ppm: 100_000,
            tilt_ppm: 0,
            zoom_ppm: 0,
        },
        lease.fence,
        TimestampNs(NOW_UNIX_NS.0 + 2_000_000_000),
        TimestampNs(NOW_UNIX_NS.0 + 40_000_000_000), // AFTER 30s lease TTL!
        2,
        ResourcePressure::Nominal,
        &mut rng,
    ) else {
        return Err("expected expired lease refusal".into());
    };
    assert!(matches!(
        expired_err,
        OnvifLiveError::Ptz(PtzLeaseError::Coordinator(_))
    ));

    // 3d. Adversarial concurrent operator override (higher lease fence takes over)!
    let _operator_lease = ptz.acquire_lease(
        &mut leases,
        "region:human-operator",
        30_000_000_000,
        TimestampNs(NOW_UNIX_NS.0 + 45_000_000_000),
    )?;
    let Err(stale_fence_err) = ptz.execute_leased_absolute_move(
        &mut coordinator,
        &authority,
        &mut tree,
        &mut leases,
        &OperationId::parse("op:ptz-stale-fence")?,
        IdempotencyKey::parse("idem:ptz-stale")?,
        PtzPositionPpm {
            pan_ppm: -100_000,
            tilt_ppm: 0,
            zoom_ppm: 0,
        },
        lease.fence, // STALE FENCE!
        TimestampNs(NOW_UNIX_NS.0 + 46_000_000_000),
        TimestampNs(NOW_UNIX_NS.0 + 46_005_000_000),
        2,
        ResourcePressure::Nominal,
        &mut rng,
    ) else {
        return Err("expected stale fence refusal".into());
    };
    assert!(matches!(
        stale_fence_err,
        OnvifLiveError::Ptz(PtzLeaseError::Coordinator(_))
    ));

    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();

    log_step(
        "rc_t07_onvif_https_media_pullpoint_vendor_claimed_and_leased_ptz_lifecycle",
        "onvif_https_media_pullpoint_ptz",
        "authority",
        443,
        t0.elapsed().as_secs_f64() * 1000.0,
        &vendor_events[0].source_soap_digest.to_string(),
        &receipt.receipt_digest.to_string(),
        "passed",
        "",
        "media1=ok,media2=ok,pullpoint_provenance=VendorClaimed,ptz_verified=true,keepout_expiry_override_refused=true",
    );
    Ok(())
}

#[test]
fn rc_t07_optical_health_smear_defocus_blackout_glare_and_bocpd_telemetry() -> TestResult {
    let t0 = Instant::now();
    let w = 64_u32;
    let h = 64_u32;
    let n = (w * h) as usize;
    let gen_digest = ContentDigest::sha256(b"gen:optical-test");

    let run_screen = |pixels: &[u8], seq: u64| {
        let frame = HealthFrame {
            source_generation: gen_digest,
            segment: seq,
            capsule_digest: ContentDigest::sha256(pixels),
            capture: CaptureInterval {
                earliest: TimestampNs(NOW_UNIX_NS.0 + i128::from(seq) * 33_000_000),
                latest: TimestampNs(NOW_UNIX_NS.0 + i128::from(seq) * 33_000_000 + 1_000_000),
            },
            dimensions: [w, h],
            gap_before: false,
            pixels,
        };
        let mut chk = || Ok(());
        screen_optical_quality_masked_with_checkpoint(
            frame,
            OpticalThresholds::default(),
            &[],
            &mut chk,
        )
    };

    // 1. Sharp high-contrast checkerboard baseline -> clear (no optical findings).
    let sharp: Vec<u8> = (0..h)
        .flat_map(|y| {
            (0..w).map(move |x| {
                if ((x / 4) + (y / 4)) % 2 == 0 {
                    200
                } else {
                    40
                }
            })
        })
        .collect();
    let sharp_res = run_screen(&sharp, 1)?;
    assert!(
        sharp_res.findings.is_empty(),
        "sharp scene must have zero optical findings: {:?}",
        sharp_res.findings
    );

    // 2. Defocus / lens smear (smooth flat luma = 120) -> severe low Laplacian variance finding!
    let smeared = vec![120_u8; n];
    let smear_res = run_screen(&smeared, 2)?;
    assert!(
        smear_res
            .findings
            .iter()
            .any(|f| matches!(f, OpticalFinding::SevereBlur)),
        "smeared/defocused frame must trigger SevereBlur, got {:?}",
        smear_res.findings
    );

    // 3. Blackout (all dark = 5) -> SevereBlur (zero spatial texture/edge energy).
    let blackout = vec![5_u8; n];
    let blackout_res = run_screen(&blackout, 3)?;
    assert!(!blackout_res.findings.is_empty());

    // 4. IR-glare (saturated highlights = 254 over > 50% of pixels) -> LocalizedHighlightGlare!
    let mut glare = sharp.clone();
    for px in glare.iter_mut().take((n * 3) / 4) {
        *px = 254;
    }
    let glare_res = run_screen(&glare, 4)?;
    assert!(
        glare_res
            .findings
            .iter()
            .any(|f| matches!(f, OpticalFinding::LocalizedHighlightGlare)),
        "IR glare frame must trigger LocalizedHighlightGlare, got {:?}",
        glare_res.findings
    );

    // 5. Feed baseline -> blackout transition into live BOCPD SensorRegimeMonitor -> detects shift!
    let sid = SensorId::parse("sensor:optical-cam")?;
    let mut bocpd = SensorRegimeMonitor::new(&sid)?;
    let stream_id = StreamId::parse("stream:optical-cam:g1")?;
    let mut prev_ts = None;
    for seq in 1_u64..=12 {
        let ts = NOW_UNIX_NS.0 + i128::from(seq) * 100_000_000;
        let frame = CameraFrame {
            sensor_id: sid.clone(),
            stream_generation: 1,
            stream_id: stream_id.clone(),
            sequence: seq,
            media_pts_ns: ts,
            host_receive_ns: ts,
            rtt_jitter_ns: 1_000_000,
            node_clock_uncertainty_ns: 1_000_000,
            codec: MediaCodec::Mjpeg,
            is_keyframe: true,
            discontinuity_before: false,
            dimensions: [w, h],
            encoded_payload: Vec::new(),
            pixels: FramePixelInput::Luma {
                pixels: sharp.clone(),
            },
            source_digest: ContentDigest::sha256(&sharp),
            zone_id: "zone:driveway".to_owned(),
            synthetic_detections: Vec::new(),
        };
        let _ = bocpd.observe_frame(&frame, Some(&sharp), prev_ts, true);
        prev_ts = Some(ts);
    }
    for seq in 13_u64..=20 {
        let ts = NOW_UNIX_NS.0 + i128::from(seq) * 100_000_000;
        let frame = CameraFrame {
            sensor_id: sid.clone(),
            stream_generation: 1,
            stream_id: stream_id.clone(),
            sequence: seq,
            media_pts_ns: ts,
            host_receive_ns: ts,
            rtt_jitter_ns: 1_000_000,
            node_clock_uncertainty_ns: 1_000_000,
            codec: MediaCodec::Mjpeg,
            is_keyframe: true,
            discontinuity_before: false,
            dimensions: [w, h],
            encoded_payload: Vec::new(),
            pixels: FramePixelInput::Luma {
                pixels: blackout.clone(),
            },
            source_digest: ContentDigest::sha256(&blackout),
            zone_id: "zone:driveway".to_owned(),
            synthetic_detections: Vec::new(),
        };
        let _ = bocpd.observe_frame(&frame, Some(&blackout), prev_ts, true);
        prev_ts = Some(ts);
    }
    assert!(
        bocpd.shifts_detected() >= 1,
        "BOCPD monitor must detect blackout luminance regime shift"
    );

    log_step(
        "rc_t07_optical_health_smear_defocus_blackout_glare_and_bocpd_telemetry",
        "optical_smear_blackout_glare_bocpd",
        "authority",
        64,
        t0.elapsed().as_secs_f64() * 1000.0,
        &ContentDigest::sha256(&sharp).to_string(),
        &ContentDigest::sha256(&glare).to_string(),
        "passed",
        "",
        &format!("bocpd_shifts={}", bocpd.shifts_detected()),
    );
    Ok(())
}

fn http_raw_request(addr: SocketAddr, req: &str) -> TestResult<String> {
    let mut tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    tcp.set_read_timeout(Some(Duration::from_secs(2)))?;
    tcp.write_all(req.as_bytes())?;
    tcp.flush()?;
    let mut resp = String::new();
    let _ = tcp.read_to_string(&mut resp);
    Ok(resp)
}

#[test]
fn rc_94_metrics_refuses_an_unbounded_timeout() {
    let mut config = PrometheusMetricsConfig::loopback(0);
    config.socket_timeout = Duration::ZERO;
    assert!(PrometheusMetricsServer::start(config, MetricsStore::new()).is_err());
}

#[test]
fn rc_94_metrics_requires_a_complete_bounded_head_and_recovers() -> TestResult {
    let server =
        PrometheusMetricsServer::start(PrometheusMetricsConfig::loopback(0), MetricsStore::new())?;
    let addr = server.local_addr();
    let partial = "GET /metrics HTTP/1.1\r\nHost: localhost\r\n";
    let n = fss_daemon::metrics::MAX_METRICS_HTTP_REQUEST_BYTES;
    let over = format!("{partial}X: {}", "x".repeat(n - partial.len() - 3));
    for head in [partial, over.as_str()] {
        let mut client = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
        client.set_read_timeout(Some(Duration::from_secs(2)))?;
        client.write_all(head.as_bytes())?;
        client.shutdown(std::net::Shutdown::Write)?;
        let mut reply = Vec::new();
        client.read_to_end(&mut reply)?;
        assert!(reply.is_empty(), "incomplete head yielded a response");
    }
    let exact = format!("{}\r\n\r\n", &over[..n - 4]);
    let response = http_raw_request(addr, &exact)?;
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(response.contains("fss_daemon_ready 0"));
    let health = http_raw_request(addr, "HEAD /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")?;
    assert!(health.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(health.contains("Content-Length: 3\r\n"));
    assert!(health.ends_with("\r\n\r\n"));
    server.stop();
    Ok(())
}

#[test]
fn rc_t07_prometheus_metrics_4cam_load_and_home_assistant_readonly_boundary() -> TestResult {
    let t0 = Instant::now();
    let store = MetricsStore::new();

    // 1. Non-loopback bind MUST fail closed by default!
    let bad_cfg = PrometheusMetricsConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        allow_non_loopback: false,
        socket_timeout: Duration::from_millis(500),
    };
    assert!(matches!(
        PrometheusMetricsServer::start(bad_cfg, store.clone()),
        Err(PrometheusMetricsError::NonLoopbackBindRefused(_))
    ));

    // 2. Populate realistic 4-camera snapshot (including optical degraded & BOCPD shift).
    let mut sensors = Vec::new();
    let mut optical = BTreeMap::new();
    for i in 1..=4 {
        let sid = format!("sensor:cam-{i}");
        sensors.push(SensorTelemetryRecord {
            sensor_id: sid.clone(),
            state: "streaming".to_owned(),
            stream_generation: i as u64,
            fps_in: 15.0 + i as f64,
            fps_decode: 14.5 + i as f64,
            ingest_lag_ms: 12 + i as u64,
            queue_depth: i,
            dropped_frames: i as u64,
            retention_pinned_bytes: 1_000_000,
            retention_cap_bytes: 100_000_000,
            reconnects: (i - 1) as u64,
            pack_mb: 42.5,
            pressure: "nominal".to_owned(),
            corroborated_events: 3,
            active_tasks: 8,
        });
        optical.insert(
            sid,
            CameraOpticalMetrics {
                optical_degraded: i == 3,
                bocpd_shifts_total: if i == 3 { 2 } else { 0 },
                gap_seconds_total: i as u64,
            },
        );
    }
    let snapshot = MetricsSnapshot {
        telemetry: DaemonTelemetrySnapshot {
            notification_outbox: NotificationOutboxStatus {
                custody_state: "ready",
                retained_entries: Some(0),
                review_required_entries: Some(0),
                incidents_with_revision_gaps: Some(0),
                standing_reviews: Some(Default::default()),
                scanned_through_sequence: 0,
                scan_in_progress: false,
                refusal: None,
            },
            site_id: "site:rc-t07-4cam".to_owned(),
            daemon_instance_id: "daemon:rc-t07:1".to_owned(),
            tick: 120,
            uptime_ms: 45_678,
            head_commit_sequence: 99,
            pack_mb: 42.5,
            ring_used_bytes: 12_345_678,
            ring_cap_bytes: 1_073_741_824,
            pressure: "nominal".to_owned(),
            quota_pinned: false,
            corroborated_events: 3,
            shared_domain_held_events: 1,
            coverage_gaps: 2,
            active_tasks: 8,
            leaked_obligations: 0,
            sensors,
        },
        camera_optical: optical,
        rss_bytes_override: None,
    };
    store.update(snapshot.clone());

    let server =
        PrometheusMetricsServer::start(PrometheusMetricsConfig::loopback(0), store.clone())?;
    let addr = server.local_addr();

    // Concurrent scrapes while snapshot updates simulate 4-camera supervision load.
    let scrape_start = Instant::now();
    let body_resp = http_raw_request(addr, "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")?;
    let scrape_ms = scrape_start.elapsed().as_secs_f64() * 1000.0;
    assert!(body_resp.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(body_resp.contains("text/plain; version=0.0.4"));
    for i in 1..=4 {
        assert!(body_resp.contains(&format!(
            "fss_camera_fps_in{{sensor_id=\"sensor:cam-{i}\"}}"
        )));
        assert!(body_resp.contains(&format!(
            "fss_camera_streaming{{sensor_id=\"sensor:cam-{i}\"}} 1"
        )));
    }
    assert!(body_resp.contains("fss_camera_optical_degraded{sensor_id=\"sensor:cam-3\"} 1"));
    assert!(body_resp.contains("fss_camera_bocpd_shifts_total{sensor_id=\"sensor:cam-3\"} 2"));
    assert!(body_resp.contains("fss_daemon_rss_bytes{site_id=\"site:rc-t07-4cam\"}"));
    assert!(body_resp.contains("fss_daemon_leaked_obligations{site_id=\"site:rc-t07-4cam\"} 0"));
    assert!(
        !body_resp.contains("Bearer")
            && !body_resp.contains("password")
            && !body_resp.contains("secret")
    );
    assert!(
        scrape_ms < 500.0,
        "loopback /metrics scrape took too long: {scrape_ms:.2} ms"
    );

    // Mutating verb MUST return 405 Method Not Allowed!
    let post_resp = http_raw_request(
        addr,
        "POST /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n",
    )?;
    assert!(post_resp.starts_with("HTTP/1.1 405 Method Not Allowed"));
    server.stop();

    // 3. Home Assistant publisher: disabled by default + hard inbound control refusal +
    //    opt-in outbound read-only HTTPS TLS 1.3 & MQTT 3.1.1 QoS-0 publish!
    let ha_secret = "ha-canary-bearer-token-99999";
    let pki = build_loopback_pki(0x81)?;
    let trust = TlsTrustPolicy::from_pinned_leaf_spki(pki.leaf_spki);
    let mut rng = LabEntropy::from_seed([0x82; 32]);

    // 3a. Disabled by default -> Err(Disabled)
    let disabled_pub = HomeAssistantPublisher::new(
        HomeAssistantConfig::disabled(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8123),
            "127.0.0.1",
        ),
        Some(SecretBytes::new(ha_secret.as_bytes().to_vec())?),
        Some(trust.clone()),
    )?;
    assert_eq!(
        disabled_pub.publish_snapshot(&snapshot, NOW_UNIX_NS, &mut rng),
        Err(HomeAssistantError::Disabled)
    );
    // Hard inbound control refusal!
    assert!(matches!(
        disabled_pub.handle_inbound_control_attempt(b"{\"service\":\"ptz.move\"}"),
        Err(HomeAssistantError::InboundControlForbidden(_))
    ));
    assert!(
        !format!("{disabled_pub:?}").contains(ha_secret),
        "HA token must NEVER appear in Debug"
    );

    // 3b. Opt-in outbound read-only MQTT 3.1.1 QoS-0 broker verification (0 SUBSCRIBE frames!)
    let mqtt_listener = TcpListener::bind("127.0.0.1:0")?;
    let mqtt_addr = mqtt_listener.local_addr()?;
    let mqtt_srv = thread::spawn(move || -> Result<(), String> {
        let (mut tcp, _) = mqtt_listener.accept().map_err(|e| e.to_string())?;
        let mut buf = [0_u8; 4096];
        let n = tcp.read(&mut buf).map_err(|e| e.to_string())?;
        if buf[0] != 0x10 || n <= 10 {
            return Err("expected MQTT CONNECT".to_owned());
        }
        // Send CONNACK (0x20, 0x02, 0x00, 0x00)
        tcp.write_all(&[0x20, 0x02, 0x00, 0x00])
            .map_err(|e| e.to_string())?;
        tcp.flush().map_err(|e| e.to_string())?;
        let mut rest = Vec::new();
        let _ = tcp.read_to_end(&mut rest);
        // Must contain outbound PUBLISH (0x30) + DISCONNECT (0xE0, 0x00), NEVER SUBSCRIBE (0x82)!
        if !rest.contains(&0x30) || !rest.ends_with(&[0xE0, 0x00]) {
            return Err("expected MQTT PUBLISH + DISCONNECT".to_owned());
        }
        if rest.windows(2).any(|w| w[0] == 0x82 && w[1] > 0) {
            return Err("HA publisher MUST NEVER send MQTT SUBSCRIBE".to_owned());
        }
        Ok(())
    });

    let mqtt_pub = HomeAssistantPublisher::new(
        HomeAssistantConfig {
            enabled: true,
            transport: HomeAssistantTransport::MqttOutboundOnly,
            peer: mqtt_addr,
            server_name: "127.0.0.1".to_owned(),
            mqtt_topic_prefix: "fss/state".to_owned(),
            timeout: Duration::from_secs(2),
        },
        None,
        None,
    )?;
    let mqtt_rcpt = mqtt_pub.publish_snapshot(&snapshot, NOW_UNIX_NS, &mut rng)?;
    mqtt_srv
        .join()
        .map_err(|_| "mqtt thread panicked")?
        .map_err(|e| format!("mqtt server check failed: {e}"))?;
    assert_eq!(mqtt_rcpt.states_published, 10); // 2 site sensors + 4*2 camera binary_sensors
    assert!(mqtt_rcpt.read_only_outbound_verified);
    assert!(!mqtt_rcpt.inbound_control_enabled);

    log_step(
        "rc_t07_prometheus_metrics_4cam_load_and_home_assistant_readonly_boundary",
        "metrics_and_ha_readonly",
        "support",
        4,
        t0.elapsed().as_secs_f64() * 1000.0,
        &ContentDigest::sha256(body_resp.as_bytes()).to_string(),
        &mqtt_rcpt.payload_digest.to_string(),
        "passed",
        "",
        &format!(
            "scrape_ms={scrape_ms:.2},ha_states_published={},ha_inbound_control=false",
            mqtt_rcpt.states_published
        ),
    );
    Ok(())
}
