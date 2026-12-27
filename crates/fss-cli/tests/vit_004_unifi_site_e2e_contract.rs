#![forbid(unsafe_code)]
//! VIT-004 (`fss-vit-je36t.4`) end-to-end contract suite: UniFi Protect (`unifi_protect`)
//! site compilation, private export selection/refusals, and live loopback RTSP probing through
//! the canonical `fss` and `fss-capture-rtsp` binaries.
//!
//! Proves with zero real Protect console contact, zero TLS downgrade, and zero token/key leaks:
//! 1. Deterministic compiler differential tests across `main` (`high`, `medium`, `low`) and
//!    `package` (`hasPackageCamera: true`) views for both AVC and HEVC, proving byte-identical
//!    `native_plan` and `native_approval` versus direct `fss-capture-rtsp from-unifi` invocations
//!    in both whole-site (`v1`) and `--source` selected (`v2`) plans.
//! 2. Export-state refusal matrix covering `disabled` (`null` quality), `missing` (omitted
//!    quality key), `RTSPS-only` (`published` with `rtsps://` refused without downgrade),
//!    `package` without `hasPackageCamera: true`, and inline `api_key`/secret smuggling across
//!    both `fss site plan` and `fss-capture-rtsp from-unifi`.
//! 3. Live loopback RTSP harness: `fss site probe --unifi-bindings ... --receipt-file ...`
//!    (preview -> approval -> `OPTIONS..TEARDOWN` -> create-only `0600` receipt array +
//!    redacted `fss.site_unifi_probe_result.v1` stdout) for both AVC main and HEVC package views,
//!    feeding the probed private receipt directly into `fss site plan` and verifying byte-identical
//!    differential parity with `fss-capture-rtsp from-unifi`.
//! 4. Private-file hygiene (`0644`, symlink, hardlink, tampered digest, destination overlap)
//!    and file-replacement sensitivity (identical bytes on new inode invalidating prior approvals)
//!    with zero token, camera ID/name, private path, or API key leaks.

use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use fss_cli::json_output::string;
use fss_core::ContentDigest;
use fss_core::json_input::{self, Value};
use fss_packet::{PacketLimits, RtpPacket};
use fss_reference::ingest::rtpdump::{RtpDumpKind, RtpDumpLimits, RtpDumpReader};
use fss_reference::site::{parse_manifest, parse_probe_receipts};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const CANARY_MAIN_TOKEN: &str = "VIT004_MAIN_STREAM_CAPABILITY_TOKEN_CANARY";
const CANARY_MED_TOKEN: &str = "VIT004_MED_STREAM_CAPABILITY_TOKEN_CANARY";
const CANARY_LOW_TOKEN: &str = "VIT004_LOW_STREAM_CAPABILITY_TOKEN_CANARY";
const CANARY_PKG_TOKEN: &str = "VIT004_PKG_STREAM_CAPABILITY_TOKEN_CANARY";
const CANARY_RTSPS_TOKEN: &str = "VIT004_RTSPS_PROTECTED_TOKEN_CANARY";
const CANARY_CAM_ID: &str = "VIT004_PROTECT_CAMERA_ID_CANARY";
const CANARY_CAM_NAME: &str = "VIT004_PROTECT_CAMERA_NAME_CANARY";
const CANARY_API_KEY: &str = "VIT004_PROTECT_ADMIN_API_KEY_CANARY";
const CANARY_AUTH_HDR: &str = "VIT004_PROTECT_AUTH_HEADER_CANARY";
const CANARY_SDP_LINE: &str = "VIT004_PRIVATE_SDP_SESSION_CANARY";

const FRAME_TICKS: u32 = 3_600;
const AVC_SPS: [u8; 4] = [0x67, 0x42, 0x00, 0x1e];
const AVC_PPS: [u8; 4] = [0x68, 0xce, 0x38, 0x80];
const HEVC_VPS: [u8; 3] = [0x40, 0x01, 0x0c];
const HEVC_SPS: [u8; 3] = [0x42, 0x01, 0x01];
const HEVC_PPS: [u8; 3] = [0x44, 0x01, 0xc0];
const AVC_DESCRIBE: &str = include_str!("../../../fixtures/site_probe/avc.describe.rtsp");
const HEVC_DESCRIBE: &str = include_str!("../../../fixtures/site_probe/hevc.describe.rtsp");
const AVC_RTP: &[u8] = include_bytes!("../../../fixtures/site_probe/avc.rtpdump");
const HEVC_RTP: &[u8] = include_bytes!("../../../fixtures/site_probe/hevc.rtpdump");

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> TestResult<Self> {
        for _ in 0..128 {
            let seq = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("fss-vit004-{label}-{}-{seq}", std::process::id()));
            #[cfg(unix)]
            let created = {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new().mode(0o700).create(&path)
            };
            #[cfg(not(unix))]
            let created = fs::create_dir(&path);
            match created {
                Ok(()) => return Ok(Self(path.canonicalize()?)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err.into()),
            }
        }
        Err("could not allocate temp directory".into())
    }

    fn mkdir(&self, name: &str) -> TestResult<PathBuf> {
        let path = self.0.join(name);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&path)?;
        }
        #[cfg(not(unix))]
        fs::create_dir(&path)?;
        Ok(path)
    }

    fn write(&self, name: &str, bytes: impl AsRef<[u8]>) -> TestResult<PathBuf> {
        let path = self.0.join(name);
        fs::write(&path, bytes)?;
        Ok(path)
    }

    fn write_private(&self, name: &str, bytes: impl AsRef<[u8]>) -> TestResult<PathBuf> {
        let path = self.0.join(name);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?;
            f.write_all(bytes.as_ref())?;
        }
        #[cfg(not(unix))]
        fs::write(&path, bytes.as_ref())?;
        Ok(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fss_bin() -> TestResult<PathBuf> {
    std::env::var_os("FSS_BIN")
        .map(PathBuf::from)
        .or_else(|| option_env!("CARGO_BIN_EXE_fss").map(PathBuf::from))
        .ok_or_else(|| "fss CLI binary unavailable".into())
}

fn capture_rtsp_bin() -> TestResult<PathBuf> {
    std::env::var_os("FSS_CAPTURE_RTSP_BIN")
        .map(PathBuf::from)
        .or_else(|| {
            option_env!("CARGO_BIN_EXE_fss")
                .map(|f| fss_cli::multicall::test_shim_path(f, "fss-capture-rtsp"))
        })
        .ok_or_else(|| "fss-capture-rtsp CLI binary unavailable".into())
}

fn run_bin(capture_rtsp: bool, args: &[OsString]) -> TestResult<Output> {
    const MAX_OUTPUT_BYTES: u64 = 1024 * 1024;
    let bin = if capture_rtsp {
        capture_rtsp_bin()?
    } else {
        fss_bin()?
    };
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdout_pipe = child.stdout.take().ok_or("missing stdout")?;
    let mut stderr_pipe = child.stderr.take().ok_or("missing stderr")?;
    thread::scope(|scope| {
        let out_h = scope.spawn(move || -> io::Result<Vec<u8>> {
            let mut buf = Vec::new();
            stdout_pipe
                .by_ref()
                .take(MAX_OUTPUT_BYTES + 1)
                .read_to_end(&mut buf)?;
            Ok(buf)
        });
        let err_h = scope.spawn(move || -> io::Result<Vec<u8>> {
            let mut buf = Vec::new();
            stderr_pipe
                .by_ref()
                .take(MAX_OUTPUT_BYTES + 1)
                .read_to_end(&mut buf)?;
            Ok(buf)
        });
        let deadline = Instant::now() + Duration::from_secs(15);
        let status = loop {
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err("CLI process exceeded 15s deadline".into());
            }
            match child.try_wait()? {
                Some(status) => break status,
                None => thread::sleep(Duration::from_millis(2)),
            }
        };
        let stdout = out_h.join().map_err(|_| "stdout reader panicked")??;
        let stderr = err_h.join().map_err(|_| "stderr reader panicked")??;
        if stdout.len() as u64 > MAX_OUTPUT_BYTES || stderr.len() as u64 > MAX_OUTPUT_BYTES {
            return Err("CLI output exceeded 1 MiB cap".into());
        }
        Ok(Output {
            status,
            stdout,
            stderr,
        })
    })
}

fn field<'a>(v: &'a Value, name: &str) -> TestResult<&'a Value> {
    v.object()
        .and_then(|o| o.get(name))
        .ok_or_else(|| format!("missing field {name}").into())
}

fn text<'a>(v: &'a Value, name: &str) -> TestResult<&'a str> {
    field(v, name)?
        .text()
        .ok_or_else(|| format!("field {name} must be string").into())
}

fn boolean(v: &Value, name: &str) -> TestResult<bool> {
    field(v, name)?
        .boolean()
        .ok_or_else(|| format!("field {name} must be bool").into())
}

fn items<'a>(v: &'a Value, name: &str) -> TestResult<&'a [Value]> {
    field(v, name)?
        .array()
        .ok_or_else(|| format!("field {name} must be array").into())
}

fn argv(source: &Value) -> TestResult<Vec<OsString>> {
    items(source, "argv")?
        .iter()
        .map(|entry| {
            entry
                .text()
                .map(OsString::from)
                .ok_or_else(|| "argv item must be string".into())
        })
        .collect()
}

fn parse_good_json(output: &Output) -> TestResult<Value> {
    assert!(
        output.status.success(),
        "expected success; exit={:?} stdout={} stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(json_input::parse(std::str::from_utf8(&output.stdout)?)?)
}

fn assert_no_canaries(output: &Output, extras: &[&str]) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    for canary in [
        CANARY_MAIN_TOKEN,
        CANARY_MED_TOKEN,
        CANARY_LOW_TOKEN,
        CANARY_PKG_TOKEN,
        CANARY_RTSPS_TOKEN,
        CANARY_CAM_ID,
        CANARY_CAM_NAME,
        CANARY_API_KEY,
        CANARY_AUTH_HDR,
        CANARY_SDP_LINE,
    ]
    .into_iter()
    .chain(extras.iter().copied())
    {
        assert!(
            !stdout.contains(canary) && !stderr.contains(canary),
            "canary `{canary}` leaked!\nstdout={stdout}\nstderr={stderr}"
        );
    }
}

fn assert_site_refused(
    output: &Output,
    expected_code: &str,
    extra_canaries: &[&str],
) -> TestResult {
    assert_eq!(
        output.status.code(),
        Some(2),
        "expected exit 2; got {:?} stdout={} stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    assert_no_canaries(output, extra_canaries);
    let diag = json_input::parse(std::str::from_utf8(&output.stdout)?)?;
    assert_eq!(text(&diag, "schema")?, "fss.site_diagnostic.v1");
    assert_eq!(text(&diag, "error_id")?, expected_code);
    Ok(())
}

#[derive(Clone, Copy)]
enum Codec {
    Avc,
    Hevc,
}

impl Codec {
    const fn name(self) -> &'static str {
        match self {
            Self::Avc => "avc",
            Self::Hevc => "hevc",
        }
    }

    const fn pt(self) -> u8 {
        match self {
            Self::Avc => 96,
            Self::Hevc => 98,
        }
    }

    const fn ssrc(self) -> u32 {
        match self {
            Self::Avc => 0x1122_3344,
            Self::Hevc => 0x5566_7788,
        }
    }

    fn sdp(self) -> String {
        let raw = match self {
            Self::Avc => AVC_DESCRIBE,
            Self::Hevc => HEVC_DESCRIBE,
        };
        let body = raw
            .split_once("\r\n\r\n")
            .map(|(_, body)| body)
            .unwrap_or("");
        body.replace("s=offline codec fixture", &format!("s={CANARY_SDP_LINE}"))
    }

    fn rtp_packets(self) -> TestResult<Vec<Vec<u8>>> {
        let raw = match self {
            Self::Avc => AVC_RTP,
            Self::Hevc => HEVC_RTP,
        };
        let mut reader = RtpDumpReader::new(raw, RtpDumpLimits::default())?;
        let mut out = Vec::new();
        while let Some(rec) = reader.next_record()? {
            assert_eq!(rec.kind(), RtpDumpKind::Rtp);
            let _ = RtpPacket::parse(rec.packet(), PacketLimits::default())?;
            out.push(rec.packet().to_vec());
        }
        Ok(out)
    }
}

fn read_rtsp_req(stream: &mut TcpStream) -> io::Result<Option<String>> {
    let mut buf = Vec::new();
    let mut byte = [0_u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(0) => return Ok(None),
            Ok(1) => buf.push(byte[0]),
            Ok(_) => unreachable!(),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Ok(None);
            }
            Err(e) => return Err(e),
        }
        if buf.len() > 16_384 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "request cap"));
        }
    }
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

fn cseq(req: &str) -> String {
    req.lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("cseq").then(|| v.trim().to_owned())
        })
        .unwrap_or_else(|| "1".to_owned())
}

struct RtspTrace {
    methods: Vec<String>,
    describe_target: Option<String>,
    client_closed: bool,
}

fn serve_rtsp_once(listener: TcpListener, codec: Codec) -> TestResult<RtspTrace> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut stream = loop {
        match listener.accept() {
            Ok((s, _)) => break s,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err("mock UniFi RTSP server timed out waiting for accept".into());
                }
                thread::sleep(Duration::from_millis(2));
            }
            Err(e) => return Err(e.into()),
        }
    };
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut trace = RtspTrace {
        methods: Vec::new(),
        describe_target: None,
        client_closed: false,
    };
    while let Some(req) = read_rtsp_req(&mut stream)? {
        let mut parts = req.lines().next().unwrap_or("").split_whitespace();
        let method = parts.next().unwrap_or("").to_owned();
        let target = parts.next().unwrap_or("").to_owned();
        let seq = cseq(&req);
        trace.methods.push(method.clone());
        match method.as_str() {
            "OPTIONS" => {
                let resp = format!(
                    "RTSP/1.0 200 OK\r\nCSeq: {seq}\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN\r\nServer: UniFi-Fixture/1.0\r\nContent-Length: 0\r\n\r\n"
                );
                stream.write_all(resp.as_bytes())?;
            }
            "DESCRIBE" => {
                let base = target.split('?').next().unwrap_or(&target).to_owned();
                trace.describe_target = Some(target);
                let sdp = codec.sdp();
                let resp = format!(
                    "RTSP/1.0 200 OK\r\nCSeq: {seq}\r\nServer: UniFi-Fixture/1.0\r\nContent-Type: application/sdp\r\nContent-Base: {base}/\r\nContent-Length: {}\r\n\r\n{sdp}",
                    sdp.len()
                );
                stream.write_all(resp.as_bytes())?;
            }
            "SETUP" => {
                let resp = format!(
                    "RTSP/1.0 200 OK\r\nCSeq: {seq}\r\nServer: UniFi-Fixture/1.0\r\nContent-Length: 0\r\nSession: vit004sess;timeout=60\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1;ssrc={:08x}\r\n\r\n",
                    codec.ssrc()
                );
                stream.write_all(resp.as_bytes())?;
            }
            "PLAY" => {
                let resp = format!(
                    "RTSP/1.0 200 OK\r\nCSeq: {seq}\r\nServer: UniFi-Fixture/1.0\r\nContent-Length: 0\r\nSession: vit004sess\r\n\r\n"
                );
                stream.write_all(resp.as_bytes())?;
                for pkt in codec.rtp_packets()? {
                    let len = u16::try_from(pkt.len())?;
                    stream.write_all(&[b'$', 0, (len >> 8) as u8, len as u8])?;
                    stream.write_all(&pkt)?;
                }
                stream.flush()?;
            }
            "TEARDOWN" => {
                let resp = format!(
                    "RTSP/1.0 200 OK\r\nCSeq: {seq}\r\nServer: UniFi-Fixture/1.0\r\nContent-Length: 0\r\nSession: vit004sess\r\n\r\n"
                );
                stream.write_all(resp.as_bytes())?;
                stream.flush()?;
                let mut eof = [0_u8; 1];
                trace.client_closed = matches!(stream.read(&mut eof), Ok(0));
                break;
            }
            _ => break,
        }
    }
    Ok(trace)
}

fn full_export_json(peer: &str, has_package: bool) -> Vec<u8> {
    format!(
        r#"{{
  "camera": {{
    "id": "{CANARY_CAM_ID}",
    "modelKey": "camera",
    "name": "{CANARY_CAM_NAME}",
    "type": "UVC-G6-Entry-Fixture",
    "state": "CONNECTED",
    "hasPackageCamera": {has_package}
  }},
  "streams": {{
    "high": "rtsps://127.0.0.1:7441/{CANARY_RTSPS_TOKEN}?enableSrtp",
    "medium": null,
    "package": "rtsps://127.0.0.1:7441/{CANARY_RTSPS_TOKEN}_pkg?enableSrtp"
  }},
  "rtsp": {{
    "high": "rtsp://{peer}/{CANARY_MAIN_TOKEN}",
    "medium": "rtsp://{peer}/{CANARY_MED_TOKEN}",
    "low": "rtsp://{peer}/{CANARY_LOW_TOKEN}",
    "package": "rtsp://{peer}/{CANARY_PKG_TOKEN}"
  }}
}}"#
    )
    .into_bytes()
}

fn receipt_json(
    site_id: &str,
    source_id: &str,
    manifest_digest: ContentDigest,
    peer: &str,
    presentation: &str,
    codec: Codec,
) -> String {
    let ps = match codec {
        Codec::Avc => format!(
            "{},{}",
            string(&ContentDigest::sha256(&AVC_SPS).to_text()),
            string(&ContentDigest::sha256(&AVC_PPS).to_text()),
        ),
        Codec::Hevc => format!(
            "{},{},{}",
            string(&ContentDigest::sha256(&HEVC_VPS).to_text()),
            string(&ContentDigest::sha256(&HEVC_SPS).to_text()),
            string(&ContentDigest::sha256(&HEVC_PPS).to_text()),
        ),
    };
    format!(
        r#"{{
  "schema": "fss.site_probe_receipt.v1",
  "site_id": {site},
  "source_id": {src},
  "manifest_digest": {md},
  "source_generation": 1,
  "peer": {peer_s},
  "authority": {peer_s},
  "presentation": {pres_s},
  "control_root": {pres_s},
  "media_index": 0,
  "rtp_channel": 0,
  "rtcp_channel": 1,
  "sdp_digest": {sdp},
  "codec": {codec_s},
  "payload_type": {pt},
  "ssrc": {ssrc},
  "frame_duration_ticks": {FRAME_TICKS},
  "clock_rate_hz": 90000,
  "observed_frames": 4,
  "first_rtp_timestamp": 40000,
  "last_rtp_timestamp": 50800,
  "parameter_set_digests": [{ps}],
  "server_identity": "UniFi-Fixture/1.0"
}}"#,
        site = string(site_id),
        src = string(source_id),
        md = string(&manifest_digest.to_text()),
        peer_s = string(peer),
        pres_s = string(presentation),
        sdp = string(&ContentDigest::sha256(codec.sdp().as_bytes()).to_text()),
        codec_s = string(codec.name()),
        pt = codec.pt(),
        ssrc = codec.ssrc(),
    )
}

fn binding_row(
    source_id: &str,
    export_path: &Path,
    export_bytes: &[u8],
    quality: &str,
    transport: &str,
) -> TestResult<String> {
    Ok(format!(
        r#"{{"source_id":{},"source_file":{},"source_digest":{},"quality":{},"stream_transport":{}}}"#,
        string(source_id),
        string(export_path.to_str().ok_or("utf8")?),
        string(&ContentDigest::sha256(export_bytes).to_text()),
        string(quality),
        string(transport),
    ))
}

fn bindings_doc(manifest_digest: ContentDigest, rows: &[String]) -> String {
    format!(
        r#"{{"schema":"fss.site_unifi_bindings.v1","manifest_digest":{},"sources":[{}]}}"#,
        string(&manifest_digest.to_text()),
        rows.join(","),
    )
}

#[allow(clippy::too_many_arguments)]
fn emit_caplog(
    step: &str,
    operation_id: &str,
    input_digest: ContentDigest,
    output_digest: ContentDigest,
    evidence_digest: ContentDigest,
    cases: u64,
    duration_ms: u128,
) {
    let payload = format!(
        "{{\"requirement_ids\":[\"VIT-004\"],\"operation_id\":\"{operation_id}\",\"input_digest\":\"{input_digest}\",\"output_digest\":\"{output_digest}\",\"evidence_digest\":\"{evidence_digest}\",\"cases\":{cases},\"canary_leaks\":0}}"
    );
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{payload},\"observed\":{payload}}}"
    );
}

#[test]
fn vit004_compiler_differential_main_and_package_avc_hevc() -> TestResult {
    let start = Instant::now();
    let dir = TempDir::new("diff-main-pkg")?;
    let archive_root = dir.mkdir("archives")?;
    let pins_root = dir.mkdir("pins")?;
    let peer = "127.0.0.1:7447";
    let export_bytes = full_export_json(peer, true);
    let export_path = dir.write_private("protect-export.json", &export_bytes)?;

    let site_id = "site:vit004-unifi";
    let manifest_json = format!(
        r#"{{
  "schema": "fss.site_camera_manifest.v1",
  "site_id": "{site_id}",
  "generation": 1,
  "network_route": "lan",
  "sources": [
    {{"source_id":"source:unifi-main-high","generation":1,"kind":"unifi_protect","peer":"{peer}","authority":"{peer}","presentation":null,"control_root":null,"unifi_camera_id":"{CANARY_CAM_ID}","stream_role":"main","authentication":null,"retention_class":"ordinary","rights_verdict_ref":"fldt:rights:vit004","zones":[],"payment_masks":[],"max_connections":4,"owner_authorized":true,"plaintext":true,"retain_originals":true}},
    {{"source_id":"source:unifi-main-med","generation":1,"kind":"unifi_protect","peer":"{peer}","authority":"{peer}","presentation":null,"control_root":null,"unifi_camera_id":"{CANARY_CAM_ID}","stream_role":"sub","authentication":null,"retention_class":"ordinary","rights_verdict_ref":"fldt:rights:vit004","zones":[],"payment_masks":[],"max_connections":4,"owner_authorized":true,"plaintext":true,"retain_originals":true}},
    {{"source_id":"source:unifi-main-low","generation":1,"kind":"unifi_protect","peer":"{peer}","authority":"{peer}","presentation":null,"control_root":null,"unifi_camera_id":"{CANARY_CAM_ID}","stream_role":"sub","authentication":null,"retention_class":"ordinary","rights_verdict_ref":"fldt:rights:vit004","zones":[],"payment_masks":[],"max_connections":4,"owner_authorized":true,"plaintext":true,"retain_originals":true}},
    {{"source_id":"source:unifi-package","generation":1,"kind":"unifi_protect","peer":"{peer}","authority":"{peer}","presentation":null,"control_root":null,"unifi_camera_id":"{CANARY_CAM_ID}","stream_role":"main","authentication":null,"retention_class":"ordinary","rights_verdict_ref":"fldt:rights:vit004","zones":[],"payment_masks":[],"max_connections":4,"owner_authorized":true,"plaintext":true,"retain_originals":true}}
  ]
}}"#
    );
    let md = parse_manifest(manifest_json.as_bytes())?.digest()?;
    let m_path = dir.write("manifest.json", &manifest_json)?;

    let r_high = receipt_json(
        site_id,
        "source:unifi-main-high",
        md,
        peer,
        &format!("/{CANARY_MAIN_TOKEN}"),
        Codec::Avc,
    );
    let r_med = receipt_json(
        site_id,
        "source:unifi-main-med",
        md,
        peer,
        &format!("/{CANARY_MED_TOKEN}"),
        Codec::Avc,
    );
    let r_low = receipt_json(
        site_id,
        "source:unifi-main-low",
        md,
        peer,
        &format!("/{CANARY_LOW_TOKEN}"),
        Codec::Hevc,
    );
    let r_pkg = receipt_json(
        site_id,
        "source:unifi-package",
        md,
        peer,
        &format!("/{CANARY_PKG_TOKEN}"),
        Codec::Hevc,
    );
    let p_all = dir.write(
        "probes-all.json",
        format!("[{r_high},{r_med},{r_low},{r_pkg}]"),
    )?;
    let p_sub = dir.write("probes-sub.json", format!("[{r_pkg},{r_high}]"))?;

    let b_high = binding_row(
        "source:unifi-main-high",
        &export_path,
        &export_bytes,
        "high",
        "operator-rtsp",
    )?;
    let b_med = binding_row(
        "source:unifi-main-med",
        &export_path,
        &export_bytes,
        "medium",
        "operator-rtsp",
    )?;
    let b_low = binding_row(
        "source:unifi-main-low",
        &export_path,
        &export_bytes,
        "low",
        "operator-rtsp",
    )?;
    let b_pkg = binding_row(
        "source:unifi-package",
        &export_path,
        &export_bytes,
        "package",
        "operator-rtsp",
    )?;
    let b_all = dir.write(
        "bindings-all.json",
        bindings_doc(md, &[b_high.clone(), b_med, b_low, b_pkg.clone()]),
    )?;
    let b_sub = dir.write("bindings-sub.json", bindings_doc(md, &[b_pkg, b_high]))?;

    let plan_args = |probes: &Path, bindings: &Path, selected: &[&str]| -> Vec<OsString> {
        let mut a: Vec<OsString> = vec![
            "site".into(),
            "plan".into(),
            "--manifest".into(),
            m_path.as_os_str().to_owned(),
            "--probes".into(),
            probes.as_os_str().to_owned(),
            "--unifi-bindings".into(),
            bindings.as_os_str().to_owned(),
            "--archive-root".into(),
            archive_root.as_os_str().to_owned(),
            "--pins-root".into(),
            pins_root.as_os_str().to_owned(),
            "--epoch".into(),
            "9".into(),
            "--stop-after-pictures".into(),
            "4".into(),
            "--json".into(),
        ];
        for id in selected {
            a.extend(["--source".into(), (*id).into()]);
        }
        a
    };

    let all_out = run_bin(false, &plan_args(&p_all, &b_all, &[]))?;
    assert_no_canaries(&all_out, &[]);
    #[cfg(target_os = "linux")]
    let (evidence_digest, cases) = {
        let all_text = std::str::from_utf8(&all_out.stdout)?;
        let all_plan = parse_good_json(&all_out)?;
        assert_eq!(text(&all_plan, "schema")?, "fss.site_capture_plan.v1");
        let sources = items(&all_plan, "sources")?;
        assert_eq!(sources.len(), 4);

        let expected_views = [
            ("high", "main"),
            ("medium", "main"),
            ("low", "main"),
            ("package", "package"),
        ];
        for (idx, (quality, view)) in expected_views.into_iter().enumerate() {
            let native_argv = argv(&sources[idx])?;
            assert_eq!(
                native_argv.first().and_then(|s| s.to_str()),
                Some("from-unifi")
            );
            // Direct differential invocation of `fss-capture-rtsp from-unifi`.
            let native_out = run_bin(true, &native_argv)?;
            assert_no_canaries(&native_out, &[]);
            let native_text = std::str::from_utf8(&native_out.stdout)?;
            let native_json = parse_good_json(&native_out)?;
            assert_eq!(text(&native_json, "schema")?, "fss.rtsp_from_unifi_plan.v1");
            assert_eq!(text(&native_json, "quality")?, quality);
            assert_eq!(text(&native_json, "view")?, view);
            assert_eq!(field(&sources[idx], "native_plan")?, &native_json);
            assert_eq!(
                text(&sources[idx], "native_approval")?,
                text(&native_json, "approval")?
            );
            assert!(all_text.contains(&format!("\"native_plan\":{}", native_text.trim_end())));
        }

        // Verify v2 subset (`source:unifi-package` + `source:unifi-main-high`) preserves exact
        // per-source native plans and approvals while emitting a distinct v2 site approval.
        let sub_out = run_bin(
            false,
            &plan_args(
                &p_sub,
                &b_sub,
                &["source:unifi-package", "source:unifi-main-high"],
            ),
        )?;
        assert_no_canaries(&sub_out, &[]);
        let sub_plan = parse_good_json(&sub_out)?;
        assert_eq!(text(&sub_plan, "schema")?, "fss.site_capture_plan.v2");
        assert_ne!(text(&sub_plan, "approval")?, text(&all_plan, "approval")?);
        let sub_sources = items(&sub_plan, "sources")?;
        assert_eq!(sub_sources.len(), 2);
        assert_eq!(sub_sources[0], sources[0]);
        assert_eq!(sub_sources[1], sources[3]);

        // Zero side effects inside archive/pins parent directories.
        assert_eq!(fs::read_dir(&archive_root)?.count(), 0);
        assert_eq!(fs::read_dir(&pins_root)?.count(), 0);
        (ContentDigest::parse(text(&all_plan, "approval")?)?, 6)
    };
    #[cfg(not(target_os = "linux"))]
    let (evidence_digest, cases) = {
        assert_site_refused(&all_out, "ERR-SITE-UNIFI-INPUT-001", &[])?;
        (ContentDigest::sha256(b"vit004:non-linux-fail-closed"), 1)
    };

    emit_caplog(
        "vit004_compiler_differential_main_and_package_avc_hevc",
        "op:vit004:unifi-site-plan-differential",
        md,
        ContentDigest::sha256(&all_out.stdout),
        evidence_digest,
        cases,
        start.elapsed().as_millis(),
    );
    Ok(())
}

#[test]
fn vit004_export_state_refusals_disabled_missing_rtsps_and_unprivileged_package() -> TestResult {
    let start = Instant::now();
    let dir = TempDir::new("refusals")?;
    let archive_root = dir.mkdir("archives")?;
    let pins_root = dir.mkdir("pins")?;
    let peer = "127.0.0.1:7447";
    let site_id = "site:vit004-refusals";

    let manifest_json = format!(
        r#"{{"schema":"fss.site_camera_manifest.v1","site_id":"{site_id}","generation":1,"network_route":"lan","sources":[{{"source_id":"source:cam","generation":1,"kind":"unifi_protect","peer":"{peer}","authority":"{peer}","presentation":null,"control_root":null,"unifi_camera_id":"{CANARY_CAM_ID}","stream_role":"main","authentication":null,"retention_class":"ordinary","rights_verdict_ref":"fldt:rights:vit004","zones":[],"payment_masks":[],"max_connections":1,"owner_authorized":true,"plaintext":true,"retain_originals":true}}]}}"#
    );
    let md = parse_manifest(manifest_json.as_bytes())?.digest()?;
    let m_path = dir.write("manifest.json", &manifest_json)?;
    let p_path = dir.write(
        "probes.json",
        format!(
            "[{}]",
            receipt_json(
                site_id,
                "source:cam",
                md,
                peer,
                &format!("/{CANARY_MAIN_TOKEN}"),
                Codec::Avc,
            )
        ),
    )?;

    let mut diag_bytes = Vec::new();
    let dummy_anchor = ContentDigest::sha256(b"vit004:anchor").to_text();
    let dummy_clock = ContentDigest::sha256(b"vit004:clock").to_text();
    let dummy_timing = ContentDigest::sha256(b"vit004:timing").to_text();
    let dummy_journal = ContentDigest::sha256(b"vit004:journal").to_text();

    let export_disabled = full_export_json(peer, true); // streams.medium = null
    let export_no_pkg_cap = full_export_json(peer, false); // hasPackageCamera = false
    let export_api_key = format!(
        r#"{{"api_key":"{CANARY_API_KEY}","camera":{{"id":"{CANARY_CAM_ID}","name":"{CANARY_CAM_NAME}","hasPackageCamera":false}},"streams":{{"high":"rtsps://127.0.0.1:7441/{CANARY_RTSPS_TOKEN}?enableSrtp"}},"rtsp":{{"high":"rtsp://{peer}/{CANARY_MAIN_TOKEN}"}}}}"#
    )
    .into_bytes();

    // Cases: (label, export_bytes, quality, transport, expected_from_unifi_error)
    let cases_matrix: [(&str, &[u8], &str, &str, &str); 5] = [
        (
            "disabled-quality",
            &export_disabled,
            "medium",
            "published",
            "ERR-CAPTURE-UNIFI-STREAM-DISABLED-001",
        ),
        (
            "missing-quality",
            &export_disabled,
            "low",
            "published",
            "ERR-CAPTURE-UNIFI-STREAM-MISSING-001",
        ),
        (
            "rtsps-only-no-downgrade",
            &export_disabled,
            "high",
            "published",
            "ERR-CAPTURE-UNIFI-TRANSPORT-001",
        ),
        (
            "package-without-capability",
            &export_no_pkg_cap,
            "package",
            "operator-rtsp",
            "ERR-CAPTURE-UNIFI-PACKAGE-001",
        ),
        (
            "inline-api-key-smuggling",
            &export_api_key,
            "high",
            "operator-rtsp",
            "ERR-CAPTURE-UNIFI-SOURCE-001",
        ),
    ];

    for (label, bytes, quality, transport, expected_native_err) in cases_matrix {
        let exp_path = dir.write_private(&format!("{label}-export.json"), bytes)?;
        let bind_path = dir.write(
            &format!("{label}-bindings.json"),
            bindings_doc(
                md,
                &[binding_row(
                    "source:cam",
                    &exp_path,
                    bytes,
                    quality,
                    transport,
                )?],
            ),
        )?;

        // 1. Site compiler must fail closed with zero canary leaks.
        let site_args: Vec<OsString> = vec![
            "site".into(),
            "plan".into(),
            "--manifest".into(),
            m_path.as_os_str().to_owned(),
            "--probes".into(),
            p_path.as_os_str().to_owned(),
            "--unifi-bindings".into(),
            bind_path.as_os_str().to_owned(),
            "--archive-root".into(),
            archive_root.as_os_str().to_owned(),
            "--pins-root".into(),
            pins_root.as_os_str().to_owned(),
            "--epoch".into(),
            "1".into(),
            "--stop-after-pictures".into(),
            "4".into(),
            "--json".into(),
        ];
        let site_out = run_bin(false, &site_args)?;
        #[cfg(target_os = "linux")]
        assert_site_refused(&site_out, "ERR-SITE-PLAN-001", &[])?;
        #[cfg(not(target_os = "linux"))]
        assert_site_refused(&site_out, "ERR-SITE-UNIFI-INPUT-001", &[])?;
        diag_bytes.extend_from_slice(&site_out.stdout);

        // 2. Direct `fss-capture-rtsp from-unifi` must also fail closed with its exact typed code.
        let native_args: Vec<OsString> = vec![
            "from-unifi".into(),
            "--unifi-source".into(),
            exp_path.as_os_str().to_owned(),
            "--unifi-digest".into(),
            ContentDigest::sha256(bytes).to_text().into(),
            "--quality".into(),
            quality.into(),
            "--stream-transport".into(),
            transport.into(),
            "--peer".into(),
            peer.into(),
            "--codec".into(),
            "avc".into(),
            "--payload-type".into(),
            "96".into(),
            "--root".into(),
            archive_root.join(format!("arc-{label}")).into_os_string(),
            "--pins".into(),
            pins_root.join(format!("pin-{label}")).into_os_string(),
            "--sensor-id".into(),
            "sensor:vit004".into(),
            "--stream-id".into(),
            "stream:vit004".into(),
            "--generation".into(),
            "1".into(),
            "--ingress".into(),
            "1".into(),
            "--ssrc".into(),
            "auto".into(),
            "--anchor".into(),
            dummy_anchor.clone().into(),
            "--receive-clock".into(),
            dummy_clock.clone().into(),
            "--timing-evidence".into(),
            dummy_timing.clone().into(),
            "--journal-id".into(),
            dummy_journal.clone().into(),
            "--frame-duration-ticks".into(),
            FRAME_TICKS.to_string().into(),
            "--stop-after-pictures".into(),
            "4".into(),
            "--owner-authorized".into(),
            "yes".into(),
            "--plaintext".into(),
            "yes".into(),
            "--retain-originals".into(),
            "yes".into(),
        ];
        let native_out = run_bin(true, &native_args)?;
        assert!(!native_out.status.success());
        assert_no_canaries(&native_out, &[]);
        #[cfg(target_os = "linux")]
        {
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&native_out.stdout),
                String::from_utf8_lossy(&native_out.stderr)
            );
            assert!(
                combined.contains(expected_native_err),
                "{label}: expected {expected_native_err}, got {combined}"
            );
            diag_bytes.extend_from_slice(combined.as_bytes());
        }
        #[cfg(not(target_os = "linux"))]
        let _ = expected_native_err;
    }

    // 3. Smuggling `api_key` / `Authorization` inside `fss.site_unifi_bindings.v1` refuses cleanly.
    let smuggled_bind = dir.write(
        "smuggled-bindings.json",
        format!(
            r#"{{"schema":"fss.site_unifi_bindings.v1","manifest_digest":{},"sources":[{{"source_id":"source:cam","source_file":"/absent/x.json","source_digest":{},"quality":"high","stream_transport":"operator-rtsp","api_key":"{CANARY_API_KEY}","Authorization":"Bearer {CANARY_AUTH_HDR}"}}]}}"#,
            string(&md.to_text()),
            string(&ContentDigest::sha256(&export_disabled).to_text()),
        ),
    )?;
    let smuggled_out = run_bin(
        false,
        &[
            "site".into(),
            "plan".into(),
            "--manifest".into(),
            m_path.as_os_str().to_owned(),
            "--probes".into(),
            p_path.as_os_str().to_owned(),
            "--unifi-bindings".into(),
            smuggled_bind.as_os_str().to_owned(),
            "--archive-root".into(),
            archive_root.as_os_str().to_owned(),
            "--pins-root".into(),
            pins_root.as_os_str().to_owned(),
            "--epoch".into(),
            "1".into(),
            "--stop-after-pictures".into(),
            "4".into(),
            "--json".into(),
        ],
    )?;
    assert_site_refused(&smuggled_out, "ERR-SITE-UNIFI-INPUT-001", &[])?;
    diag_bytes.extend_from_slice(&smuggled_out.stdout);

    emit_caplog(
        "vit004_export_state_refusals_disabled_missing_rtsps_and_unprivileged_package",
        "op:vit004:unifi-export-refusals",
        md,
        ContentDigest::sha256(&diag_bytes),
        ContentDigest::sha256(b"vit004:export-refusal-matrix"),
        6,
        start.elapsed().as_millis(),
    );
    Ok(())
}

#[test]
fn vit004_live_loopback_unifi_probe_to_plan_and_capture_parity() -> TestResult {
    let start = Instant::now();
    let dir = TempDir::new("live-loopback")?;
    let archive_root = dir.mkdir("archives")?;
    let pins_root = dir.mkdir("pins")?;
    let receipts_dir = dir.mkdir("private-receipts")?;

    let mut combined = Vec::new();
    let mut receipt_digests = Vec::new();

    for (source_id, quality, expected_view, expected_path, codec) in [
        (
            "source:unifi-main",
            "high",
            "main",
            format!("/{CANARY_MAIN_TOKEN}"),
            Codec::Avc,
        ),
        (
            "source:unifi-package",
            "package",
            "package",
            format!("/{CANARY_PKG_TOKEN}"),
            Codec::Hevc,
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let addr: SocketAddr = listener.local_addr()?;
        let peer = addr.to_string();

        let export_bytes = full_export_json(&peer, true);
        let export_path = dir.write_private(&format!("{quality}-export.json"), &export_bytes)?;
        let site_id = "site:vit004-loopback";
        let manifest_json = format!(
            r#"{{"schema":"fss.site_camera_manifest.v1","site_id":"{site_id}","generation":1,"network_route":"lan","sources":[{{"source_id":"{source_id}","generation":1,"kind":"unifi_protect","peer":"{peer}","authority":"{peer}","presentation":null,"control_root":null,"unifi_camera_id":"{CANARY_CAM_ID}","stream_role":"main","authentication":null,"retention_class":"ordinary","rights_verdict_ref":"fldt:rights:vit004","zones":[],"payment_masks":[],"max_connections":1,"owner_authorized":true,"plaintext":true,"retain_originals":true}}]}}"#
        );
        let md = parse_manifest(manifest_json.as_bytes())?.digest()?;
        let m_path = dir.write(&format!("{quality}-manifest.json"), &manifest_json)?;
        let b_path = dir.write(
            &format!("{quality}-bindings.json"),
            bindings_doc(
                md,
                &[binding_row(
                    source_id,
                    &export_path,
                    &export_bytes,
                    quality,
                    "operator-rtsp",
                )?],
            ),
        )?;
        let receipt_file = receipts_dir.join(format!("{quality}-receipt.json"));

        let base_probe_args: Vec<OsString> = vec![
            "site".into(),
            "probe".into(),
            "--manifest".into(),
            m_path.as_os_str().to_owned(),
            "--unifi-bindings".into(),
            b_path.as_os_str().to_owned(),
            "--source".into(),
            source_id.into(),
            "--codec".into(),
            codec.name().into(),
            "--payload-type".into(),
            codec.pt().to_string().into(),
            "--observe-frames".into(),
            "3".into(),
            "--timeout-ms".into(),
            "10000".into(),
            "--receipt-file".into(),
            receipt_file.as_os_str().to_owned(),
            "--json".into(),
        ];

        let preview_out = run_bin(false, &base_probe_args)?;
        assert_no_canaries(&preview_out, &[]);

        #[cfg(target_os = "linux")]
        {
            let preview = parse_good_json(&preview_out)?;
            assert_eq!(text(&preview, "schema")?, "fss.site_probe_plan.v1");
            // Preview must hash capability-bearing presentation/control_root and never contact socket.
            assert_eq!(
                text(&preview, "presentation")?,
                ContentDigest::sha256(expected_path.as_bytes()).to_text()
            );
            assert_eq!(
                text(&preview, "control_root")?,
                ContentDigest::sha256(expected_path.as_bytes()).to_text()
            );
            let unifi_obj = field(&preview, "unifi")?;
            assert_eq!(text(unifi_obj, "view")?, expected_view);
            assert_eq!(text(unifi_obj, "quality")?, quality);
            assert_eq!(text(unifi_obj, "route_projection")?, "sha256_digests");
            assert!(!boolean(unifi_obj, "console_contacted")?);
            assert!(matches!(
                listener.accept(),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock
            ));
            assert!(!receipt_file.exists());

            let approval = text(&preview, "approval")?.to_owned();
            let mut exec_args = base_probe_args;
            exec_args.extend(["--approve".into(), approval.into()]);

            let server = thread::spawn(move || serve_rtsp_once(listener, codec));
            let probe_out = run_bin(false, &exec_args)?;
            let trace = server
                .join()
                .map_err(|_| "mock UniFi RTSP thread panicked")??;

            assert_no_canaries(&probe_out, &[]);
            let result = parse_good_json(&probe_out)?;
            assert_eq!(text(&result, "schema")?, "fss.site_unifi_probe_result.v1");
            assert_eq!(text(&result, "status")?, "ok");
            assert_eq!(text(&result, "view")?, expected_view);
            assert_eq!(text(&result, "quality")?, quality);
            assert!(boolean(&result, "receipt_saved")?);
            assert!(boolean(&result, "connection_attempted")?);
            assert!(boolean(&result, "teardown_acknowledged")?);
            assert!(!boolean(&result, "remote_session_may_exist")?);
            assert!(!boolean(&result, "source_retained")?);
            assert!(!boolean(&result, "console_contacted")?);
            assert!(!boolean(&result, "retry_automatically")?);
            assert_eq!(
                trace.methods,
                ["OPTIONS", "DESCRIBE", "SETUP", "PLAY", "TEARDOWN"]
            );
            assert!(trace.client_closed);
            assert_eq!(
                trace.describe_target.as_deref(),
                Some(format!("rtsp://{peer}{expected_path}").as_str())
            );

            // Private receipt file must be mode 0600 and parse cleanly into `fss site plan`.
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&receipt_file)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let receipt_bytes = fs::read(&receipt_file)?;
            assert_eq!(
                text(&result, "receipt_file_digest")?,
                ContentDigest::sha256(&receipt_bytes).to_text()
            );
            let parsed_receipts = parse_probe_receipts(&receipt_bytes)?;
            assert_eq!(parsed_receipts.len(), 1);
            assert_eq!(parsed_receipts[0].ssrc, codec.ssrc());
            assert_eq!(parsed_receipts[0].payload_type, codec.pt());
            assert_eq!(parsed_receipts[0].observed_frames, 3);
            assert_eq!(parsed_receipts[0].frame_duration_ticks, FRAME_TICKS);

            // Feed live-probed private receipt directly into `fss site plan` and compare against
            // direct `fss-capture-rtsp from-unifi`.
            let plan_out = run_bin(
                false,
                &[
                    "site".into(),
                    "plan".into(),
                    "--manifest".into(),
                    m_path.as_os_str().to_owned(),
                    "--probes".into(),
                    receipt_file.as_os_str().to_owned(),
                    "--unifi-bindings".into(),
                    b_path.as_os_str().to_owned(),
                    "--source".into(),
                    source_id.into(),
                    "--archive-root".into(),
                    archive_root.as_os_str().to_owned(),
                    "--pins-root".into(),
                    pins_root.as_os_str().to_owned(),
                    "--epoch".into(),
                    "12".into(),
                    "--stop-after-pictures".into(),
                    "4".into(),
                    "--json".into(),
                ],
            )?;
            assert_no_canaries(&plan_out, &[]);
            let plan = parse_good_json(&plan_out)?;
            assert_eq!(text(&plan, "schema")?, "fss.site_capture_plan.v2");
            let planned_src = &items(&plan, "sources")?[0];
            let native_argv = argv(planned_src)?;
            assert_eq!(
                native_argv.first().and_then(|s| s.to_str()),
                Some("from-unifi")
            );
            let native_out = run_bin(true, &native_argv)?;
            assert_no_canaries(&native_out, &[]);
            let native_json = parse_good_json(&native_out)?;
            assert_eq!(field(planned_src, "native_plan")?, &native_json);
            assert_eq!(
                text(planned_src, "native_approval")?,
                text(&native_json, "approval")?
            );

            receipt_digests.extend_from_slice(parsed_receipts[0].digest()?.to_text().as_bytes());
            combined.extend_from_slice(&probe_out.stdout);
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (expected_view, expected_path, listener);
            assert!(!preview_out.status.success());
            combined.extend_from_slice(&preview_out.stdout);
        }
    }

    emit_caplog(
        "vit004_live_loopback_unifi_probe_to_plan_and_capture_parity",
        "op:vit004:unifi-live-loopback-probe-to-plan",
        ContentDigest::sha256(b"vit004:loopback-avc-main+hevc-package"),
        ContentDigest::sha256(&combined),
        ContentDigest::sha256(&receipt_digests),
        6,
        start.elapsed().as_millis(),
    );
    Ok(())
}

#[test]
fn vit004_private_file_hygiene_replacement_sensitivity_and_no_leaks() -> TestResult {
    let start = Instant::now();
    let dir = TempDir::new("hygiene")?;
    let archive_root = dir.mkdir("archives")?;
    let pins_root = dir.mkdir("pins")?;
    let peer = "127.0.0.1:7447";
    let site_id = "site:vit004-hygiene";
    let export_bytes = full_export_json(peer, true);
    let export_path = dir.write_private("private-export.json", &export_bytes)?;

    let manifest_json = format!(
        r#"{{"schema":"fss.site_camera_manifest.v1","site_id":"{site_id}","generation":1,"network_route":"lan","sources":[{{"source_id":"source:front","generation":1,"kind":"unifi_protect","peer":"{peer}","authority":"{peer}","presentation":null,"control_root":null,"unifi_camera_id":"{CANARY_CAM_ID}","stream_role":"main","authentication":null,"retention_class":"ordinary","rights_verdict_ref":"fldt:rights:vit004","zones":[],"payment_masks":[],"max_connections":1,"owner_authorized":true,"plaintext":true,"retain_originals":true}}]}}"#
    );
    let md = parse_manifest(manifest_json.as_bytes())?.digest()?;
    let m_path = dir.write("manifest.json", &manifest_json)?;
    let p_path = dir.write(
        "probes.json",
        format!(
            "[{}]",
            receipt_json(
                site_id,
                "source:front",
                md,
                peer,
                &format!("/{CANARY_MAIN_TOKEN}"),
                Codec::Avc,
            )
        ),
    )?;
    let b_path = dir.write(
        "bindings.json",
        bindings_doc(
            md,
            &[binding_row(
                "source:front",
                &export_path,
                &export_bytes,
                "high",
                "operator-rtsp",
            )?],
        ),
    )?;

    let run_plan = |bindings: &Path| -> TestResult<Output> {
        run_bin(
            false,
            &[
                "site".into(),
                "plan".into(),
                "--manifest".into(),
                m_path.as_os_str().to_owned(),
                "--probes".into(),
                p_path.as_os_str().to_owned(),
                "--unifi-bindings".into(),
                bindings.as_os_str().to_owned(),
                "--archive-root".into(),
                archive_root.as_os_str().to_owned(),
                "--pins-root".into(),
                pins_root.as_os_str().to_owned(),
                "--epoch".into(),
                "3".into(),
                "--stop-after-pictures".into(),
                "4".into(),
                "--json".into(),
            ],
        )
    };

    let mut diag_bytes = Vec::new();
    #[cfg(target_os = "linux")]
    let (evidence_digest, cases) = {
        use std::os::unix::fs::{PermissionsExt, symlink};

        // Baseline valid plan.
        let first_out = run_plan(&b_path)?;
        assert_no_canaries(&first_out, &[]);
        let first_approval = text(&parse_good_json(&first_out)?, "approval")?.to_owned();

        // 1. World-readable 0644 export MUST be refused without leaking private path or tokens.
        fs::set_permissions(&export_path, fs::Permissions::from_mode(0o644))?;
        let bad_mode = run_plan(&b_path)?;
        assert_site_refused(&bad_mode, "ERR-SITE-UNIFI-INPUT-001", &[])?;
        diag_bytes.extend_from_slice(&bad_mode.stdout);
        fs::set_permissions(&export_path, fs::Permissions::from_mode(0o600))?;

        // 2. Symlink to private export MUST be refused.
        let sym = dir.0.join("export-symlink.json");
        symlink(&export_path, &sym)?;
        let sym_bind = dir.write(
            "sym-bindings.json",
            bindings_doc(
                md,
                &[binding_row(
                    "source:front",
                    &sym,
                    &export_bytes,
                    "high",
                    "operator-rtsp",
                )?],
            ),
        )?;
        let sym_out = run_plan(&sym_bind)?;
        assert_site_refused(&sym_out, "ERR-SITE-UNIFI-INPUT-001", &[])?;
        diag_bytes.extend_from_slice(&sym_out.stdout);

        // 3. Hardlink to private export MUST be refused (nlink > 1).
        let hard = dir.0.join("export-hardlink.json");
        fs::hard_link(&export_path, &hard)?;
        let hard_out = run_plan(&b_path)?;
        assert_site_refused(&hard_out, "ERR-SITE-UNIFI-INPUT-001", &[])?;
        diag_bytes.extend_from_slice(&hard_out.stdout);
        fs::remove_file(&hard)?;

        // 4. Tampered source_digest MUST be refused.
        let bad_dig_bind = dir.write(
            "bad-dig-bindings.json",
            bindings_doc(
                md,
                &[binding_row(
                    "source:front",
                    &export_path,
                    b"wrong-expected-bytes",
                    "high",
                    "operator-rtsp",
                )?],
            ),
        )?;
        let bad_dig_out = run_plan(&bad_dig_bind)?;
        assert_site_refused(&bad_dig_out, "ERR-SITE-UNIFI-INPUT-001", &[])?;
        diag_bytes.extend_from_slice(&bad_dig_out.stdout);

        // 5. Replacing export file with identical bytes on a new inode MUST change approval!
        let replacement = dir.write_private("replacement-export.json", &export_bytes)?;
        fs::rename(replacement, &export_path)?;
        let second_out = run_plan(&b_path)?;
        assert_no_canaries(&second_out, &[]);
        let second_approval = text(&parse_good_json(&second_out)?, "approval")?.to_owned();
        assert_ne!(
            first_approval, second_approval,
            "replacing private export with identical bytes must change file_identity and approval"
        );
        (ContentDigest::parse(&second_approval)?, 5)
    };
    #[cfg(not(target_os = "linux"))]
    let (evidence_digest, cases) = {
        let out = run_plan(&b_path)?;
        assert_site_refused(&out, "ERR-SITE-UNIFI-INPUT-001", &[])?;
        diag_bytes.extend_from_slice(&out.stdout);
        (ContentDigest::sha256(b"vit004:non-linux-fail-closed"), 1)
    };

    emit_caplog(
        "vit004_private_file_hygiene_replacement_sensitivity_and_no_leaks",
        "op:vit004:unifi-private-file-hygiene",
        md,
        ContentDigest::sha256(&diag_bytes),
        evidence_digest,
        cases,
        start.elapsed().as_millis(),
    );
    Ok(())
}
