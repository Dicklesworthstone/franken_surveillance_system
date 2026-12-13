#![forbid(unsafe_code)]
//! VIT-003 (`fss-vit-je36t.3`) end-to-end contract suite through the canonical `fss` CLI binary
//! against owned loopback RTSP cameras.
//!
//! Proves with zero external network access, zero production credentials, and zero media retention:
//! 1. Preview and mismatched `--approve` never contact the camera or read credential files.
//! 2. Approved `fss site probe` executes bounded `OPTIONS -> DESCRIBE -> SETUP -> PLAY -> TEARDOWN`
//!    across AVC (with SHA-256 Digest auth on Linux), HEVC, and JPEG, emits valid
//!    `fss.site_probe_receipt.v1` receipts that feed directly into `fss site plan`, leaves zero
//!    media files on disk, closes cleanly, and leaks zero credential/SDP/server canaries.
//! 3. Fault matrix (lost TEARDOWN ACK, mid-stream SSRC switch, cadence drift, malformed SDP,
//!    unsolicited Digest challenge) fails closed with `fss.site_probe_diagnostic.v1`, accurate
//!    `remote_session_may_exist`, clean TCP close, and zero receipt or canary leak.
//! 4. `--output session` preserves `pixels_decoded: false` and `native_rfc2435_whole_frame_reconstruction`,
//!    and missing credential files fail before connect with `ERR-SITE-PROBE-CREDENTIAL-001`.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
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

const CANARY_USER: &str = "VIT003_CANARY_USER_77";
const CANARY_PASS: &str = "VIT003_CANARY_PASS_77";
const CANARY_REALM: &str = "VIT003_CANARY_REALM_77";
const CANARY_NONCE: &str = "VIT003_CANARY_NONCE_77";
const CANARY_SDP: &str = "VIT003_CANARY_PRIVATE_SDP_77";
const CANARY_SERVER: &str = "VIT003_CANARY_SERVER_77";
const CANARY_CRED_PATH: &str = "VIT003_CANARY_CRED_PATH_77";
const FIRST_TS: u32 = 0xffff_f000;
const FRAME_TICKS: u32 = 3600;

const AVC_DESCRIBE: &str = include_str!("../../../fixtures/site_probe/avc.describe.rtsp");
const HEVC_DESCRIBE: &str = include_str!("../../../fixtures/site_probe/hevc.describe.rtsp");
const JPEG_DESCRIBE: &str = include_str!("../../../fixtures/site_probe/jpeg.describe.rtsp");
const AVC_RTP: &[u8] = include_bytes!("../../../fixtures/site_probe/avc.rtpdump");
const HEVC_RTP: &[u8] = include_bytes!("../../../fixtures/site_probe/hevc.rtpdump");
const JPEG_RTP: &[u8] = include_bytes!("../../../fixtures/site_probe/jpeg.rtpdump");

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> TestResult<Self> {
        for _ in 0..128 {
            let seq = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("fss-vit003-{label}-{}-{seq}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err.into()),
            }
        }
        Err("could not allocate temp directory".into())
    }

    fn write(&self, name: &str, bytes: impl AsRef<[u8]>) -> TestResult<PathBuf> {
        let path = self.0.join(name);
        fs::write(&path, bytes)?;
        Ok(path)
    }

    fn entries(&self) -> TestResult<Vec<OsString>> {
        let mut names = fs::read_dir(&self.0)?
            .map(|e| e.map(|e| e.file_name()))
            .collect::<Result<Vec<_>, _>>()?;
        names.sort();
        Ok(names)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Copy)]
enum Codec {
    Avc,
    Hevc,
    Jpeg,
}

impl Codec {
    fn name(self) -> &'static str {
        match self {
            Self::Avc => "avc",
            Self::Hevc => "hevc",
            Self::Jpeg => "jpeg",
        }
    }

    fn pt(self) -> u8 {
        match self {
            Self::Avc => 96,
            Self::Hevc => 98,
            Self::Jpeg => 26,
        }
    }

    fn channel(self) -> u8 {
        match self {
            Self::Avc => 0,
            Self::Hevc => 2,
            Self::Jpeg => 4,
        }
    }

    fn ssrc(self) -> u32 {
        match self {
            Self::Avc => 0x1122_3344,
            Self::Hevc => 0x5566_7788,
            Self::Jpeg => 0x99aa_bbcc,
        }
    }

    fn sdp(self) -> &'static str {
        let raw = match self {
            Self::Avc => AVC_DESCRIBE,
            Self::Hevc => HEVC_DESCRIBE,
            Self::Jpeg => JPEG_DESCRIBE,
        };
        raw.split_once("\r\n\r\n")
            .map(|(_, body)| body)
            .unwrap_or("")
    }

    fn packets(self) -> TestResult<Vec<Vec<u8>>> {
        let raw = match self {
            Self::Avc => AVC_RTP,
            Self::Hevc => HEVC_RTP,
            Self::Jpeg => JPEG_RTP,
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

#[derive(Clone, Copy)]
enum FaultMode {
    Clean,
    DigestAuth,
    LostTeardownAck,
    SenderSwitch,
    CadenceDrift,
    MalformedSdp,
    UnsolicitedChallenge,
}

fn fss_bin() -> TestResult<PathBuf> {
    std::env::var_os("FSS_BIN")
        .map(PathBuf::from)
        .or_else(|| option_env!("CARGO_BIN_EXE_fss").map(PathBuf::from))
        .ok_or_else(|| "fss CLI binary unavailable".into())
}

fn run_fss(args: &[OsString]) -> TestResult<Output> {
    let mut child = Command::new(fss_bin()?)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    const MAX_OUTPUT_BYTES: u64 = 1024 * 1024;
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
                return Err("fss probe exceeded 15s deadline".into());
            }
            match child.try_wait()? {
                Some(status) => break status,
                None => thread::sleep(Duration::from_millis(2)),
            }
        };
        let stdout = out_h.join().map_err(|_| "stdout reader panicked")??;
        let stderr = err_h.join().map_err(|_| "stderr reader panicked")??;
        if stdout.len() as u64 > MAX_OUTPUT_BYTES || stderr.len() as u64 > MAX_OUTPUT_BYTES {
            return Err("fss probe output exceeded 1 MiB cap".into());
        }
        Ok(Output {
            status,
            stdout,
            stderr,
        })
    })
}

fn parse_good_json(output: &Output) -> TestResult<Value> {
    assert!(
        output.status.success(),
        "expected success; exit={:?} stdout={} stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    Ok(json_input::parse(std::str::from_utf8(&output.stdout)?)?)
}

fn field<'a>(value: &'a Value, key: &str) -> TestResult<&'a Value> {
    value
        .object()
        .and_then(|obj| obj.get(key))
        .ok_or_else(|| format!("missing field: {key}").into())
}

fn text<'a>(value: &'a Value, key: &str) -> TestResult<&'a str> {
    field(value, key)?
        .text()
        .ok_or_else(|| format!("field {key} is not string").into())
}

fn boolean(value: &Value, key: &str) -> TestResult<bool> {
    field(value, key)?
        .boolean()
        .ok_or_else(|| format!("field {key} is not boolean").into())
}

fn assert_no_canaries(output: &Output, extra: &[&str]) {
    let base = [
        CANARY_USER,
        CANARY_PASS,
        CANARY_REALM,
        CANARY_NONCE,
        CANARY_SDP,
        CANARY_CRED_PATH,
    ];
    for stream in [&output.stdout, &output.stderr] {
        let s = String::from_utf8_lossy(stream);
        for c in base.iter().chain(extra.iter()) {
            assert!(!s.contains(c), "probe output disclosed private data");
        }
    }
}

fn write_manifest(dir: &TempDir, peer: SocketAddr, cred: Option<&Path>) -> TestResult<PathBuf> {
    let auth = match cred {
        Some(path) => format!(
            r#"{{"credential_file":{},"realm":{},"legacy_md5":false,"legacy_no_qop":false}}"#,
            string(path.to_str().ok_or("utf8")?),
            string(CANARY_REALM),
        ),
        None => "null".to_owned(),
    };
    let manifest = format!(
        r#"{{"schema":"fss.site_camera_manifest.v1","site_id":"site:vit003","generation":1,"network_route":"lan","sources":[{{"source_id":"source:front","generation":1,"kind":"rtsp","peer":{},"authority":{},"presentation":"/camera/front/main","control_root":"/camera/front","stream_role":"main","authentication":{auth},"retention_class":"ordinary","rights_verdict_ref":"fldt:rights:vit003","zones":[],"payment_masks":[],"max_connections":1,"owner_authorized":true,"plaintext":true,"retain_originals":true}}]}}"#,
        string(&peer.to_string()),
        string(&format!("cam.vit003:{}", peer.port())),
    );
    dir.write("manifest.json", manifest)
}

fn probe_args(manifest: &Path, codec: Codec, session_mode: bool) -> Vec<OsString> {
    let mut args = vec![
        "site".into(),
        "probe".into(),
        "--manifest".into(),
        manifest.as_os_str().to_owned(),
        "--source".into(),
        "source:front".into(),
        "--codec".into(),
        codec.name().into(),
        "--media-index".into(),
        "0".into(),
        "--payload-type".into(),
        codec.pt().to_string().into(),
        "--rtp-channel".into(),
        codec.channel().to_string().into(),
        "--observe-frames".into(),
        "3".into(),
        "--timeout-ms".into(),
        "3000".into(),
        "--principal".into(),
        "principal:vit003".into(),
        "--json".into(),
    ];
    if session_mode {
        args.extend(["--output".into(), "session".into()]);
    }
    args
}

fn preview_and_approve(
    manifest: &Path,
    codec: Codec,
    session_mode: bool,
) -> TestResult<(Vec<OsString>, String)> {
    let mut args = probe_args(manifest, codec, session_mode);
    let preview_out = run_fss(&args)?;
    assert_no_canaries(&preview_out, &[]);
    let preview = parse_good_json(&preview_out)?;
    let source = parse_manifest(&fs::read(manifest)?)?;
    let expected = if source.sources[0].authentication.is_some() {
        assert!(boolean(
            field(&preview, "authentication")?,
            "credential_reference_redacted"
        )?);
        "fss.site_probe_preview.v1"
    } else {
        "fss.site_probe_plan.v1"
    };
    assert_eq!(text(&preview, "schema")?, expected);
    let approval = text(&preview, "approval")?.to_owned();
    args.extend(["--approve".into(), approval.clone().into()]);
    Ok((args, approval))
}

#[derive(Default)]
struct Transcript {
    methods: Vec<String>,
    signed: u32,
    client_closed: bool,
}

struct RtspReq {
    method: String,
    target: String,
    cseq: u32,
    auth: Option<String>,
}

fn read_rtsp_req(peer: &mut TcpStream, deadline: Instant) -> TestResult<Option<RtspReq>> {
    let mut bytes = Vec::new();
    while bytes.len() < 16 * 1024 {
        if Instant::now() >= deadline {
            return Err("loopback camera deadline exceeded".into());
        }
        let mut b = [0u8; 1];
        match peer.read(&mut b) {
            Ok(0) if bytes.is_empty() => return Ok(None),
            Ok(0) => return Err("truncated RTSP request".into()),
            Ok(_) => bytes.push(b[0]),
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset && bytes.is_empty() => {
                return Ok(None);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e.into()),
        }
        if !bytes.ends_with(b"\r\n\r\n") {
            continue;
        }
        let wire = String::from_utf8(bytes)?;
        assert!(
            !wire.contains(CANARY_PASS),
            "plaintext password crossed wire"
        );
        let mut lines = wire.split("\r\n");
        let mut start = lines.next().ok_or("start")?.split_ascii_whitespace();
        let method = start.next().ok_or("method")?.to_owned();
        let target = start.next().ok_or("target")?.to_owned();
        let mut cseq = None;
        let mut auth = None;
        for line in lines.filter(|l| !l.is_empty()) {
            let (k, v) = line.split_once(':').ok_or("header")?;
            if k.eq_ignore_ascii_case("cseq") {
                cseq = Some(v.trim().parse::<u32>()?);
            } else if k.eq_ignore_ascii_case("authorization") {
                auth = Some(v.trim().to_owned());
            }
        }
        return Ok(Some(RtspReq {
            method,
            target,
            cseq: cseq.ok_or("missing CSeq")?,
            auth,
        }));
    }
    Err("RTSP request bound exceeded".into())
}

fn verify_digest_auth(req: &RtspReq, nc: u32) -> TestResult {
    let body = req
        .auth
        .as_deref()
        .ok_or("missing Authorization")?
        .strip_prefix("Digest ")
        .ok_or("not Digest")?;
    let mut kv = BTreeMap::new();
    for part in body.split(',') {
        let (k, v) = part.trim().split_once('=').ok_or("digest part")?;
        kv.insert(k, v.trim_matches('"'));
    }
    let get = |k| kv.get(k).copied().ok_or("missing digest field");
    assert_eq!(get("username")?, CANARY_USER);
    assert_eq!(get("realm")?, CANARY_REALM);
    assert_eq!(get("nonce")?, CANARY_NONCE);
    assert_eq!(get("algorithm")?, "SHA-256");
    assert_eq!(get("qop")?, "auth");
    assert_eq!(get("uri")?, req.target);
    assert_eq!(get("nc")?, format!("{nc:08x}"));
    let cnonce = get("cnonce")?;
    let hash = |s: &str| ContentDigest::sha256(s.as_bytes()).to_text()[7..].to_owned();
    let a1 = hash(&format!("{CANARY_USER}:{CANARY_REALM}:{CANARY_PASS}"));
    let a2 = hash(&format!("{}:{}", req.method, req.target));
    assert_eq!(
        get("response")?,
        hash(&format!("{a1}:{CANARY_NONCE}:{nc:08x}:{cnonce}:auth:{a2}"))
    );
    Ok(())
}

fn serve_camera(listener: TcpListener, codec: Codec, mode: FaultMode) -> TestResult<Transcript> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut peer = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(2));
            }
            Err(e) => return Err(e.into()),
        }
    };
    peer.set_read_timeout(Some(Duration::from_millis(100)))?;
    peer.set_write_timeout(Some(Duration::from_secs(1)))?;
    peer.set_nodelay(true)?;
    let mut tr = Transcript::default();
    let mut challenged = false;
    for _ in 0..16 {
        let Some(req) = read_rtsp_req(&mut peer, deadline)? else {
            tr.client_closed = true;
            return Ok(tr);
        };
        tr.methods.push(req.method.clone());
        if !challenged
            && matches!(
                mode,
                FaultMode::DigestAuth | FaultMode::UnsolicitedChallenge
            )
        {
            peer.write_all(
                format!(
                    "RTSP/1.0 401 Unauthorized\r\nCSeq: {}\r\nWWW-Authenticate: Digest realm=\"{CANARY_REALM}\", nonce=\"{CANARY_NONCE}\", algorithm=SHA-256, qop=\"auth\"\r\nContent-Length: 0\r\n\r\n",
                    req.cseq
                )
                .as_bytes(),
            )?;
            challenged = true;
            continue;
        }
        if matches!(mode, FaultMode::DigestAuth) {
            tr.signed += 1;
            verify_digest_auth(&req, tr.signed)?;
        }
        let send_ok = |p: &mut TcpStream, headers: &str, body: &str| -> TestResult {
            p.write_all(
                format!(
                    "RTSP/1.0 200 OK\r\nCSeq: {}\r\nServer: {CANARY_SERVER}\r\nContent-Length: {}\r\n{headers}\r\n{body}",
                    req.cseq,
                    body.len()
                )
                .as_bytes(),
            )?;
            Ok(())
        };
        match req.method.as_str() {
            "OPTIONS" => send_ok(
                &mut peer,
                "Public: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN\r\n",
                "",
            )?,
            "DESCRIBE" => {
                let sdp = if matches!(mode, FaultMode::MalformedSdp) {
                    format!(
                        "v=0\r\n{CANARY_SDP}\r\na=control:rtsp://{CANARY_USER}:{CANARY_PASS}@bad.invalid/x\r\n"
                    )
                } else {
                    codec.sdp().to_owned()
                };
                send_ok(&mut peer, "Content-Type: application/sdp\r\n", &sdp)?;
            }
            "SETUP" => send_ok(
                &mut peer,
                &format!(
                    "Session: vit003;timeout=60\r\nTransport: RTP/AVP/TCP;unicast;interleaved={}-{};ssrc={:08x}\r\n",
                    codec.channel(),
                    codec.channel() + 1,
                    codec.ssrc()
                ),
                "",
            )?,
            "PLAY" => {
                send_ok(&mut peer, "Session: vit003\r\n", "")?;
                let mut packets = codec.packets()?;
                for (idx, pkt) in packets.iter_mut().enumerate() {
                    let ts = RtpPacket::parse(pkt, PacketLimits::default())?.timestamp();
                    match mode {
                        FaultMode::CadenceDrift if ts == FIRST_TS.wrapping_add(2 * FRAME_TICKS) => {
                            pkt[4..8].copy_from_slice(&ts.wrapping_add(120).to_be_bytes());
                        }
                        FaultMode::SenderSwitch if idx == 1 => {
                            pkt[8..12].copy_from_slice(&codec.ssrc().wrapping_add(1).to_be_bytes());
                        }
                        _ => {}
                    }
                }
                let mut wire = Vec::new();
                for pkt in packets {
                    wire.extend_from_slice(&[b'$', codec.channel()]);
                    wire.extend_from_slice(&u16::try_from(pkt.len())?.to_be_bytes());
                    wire.extend_from_slice(&pkt);
                }
                peer.write_all(&wire)?;
            }
            "TEARDOWN" => {
                if matches!(mode, FaultMode::LostTeardownAck) {
                    peer.shutdown(Shutdown::Write)?;
                } else {
                    send_ok(&mut peer, "Session: vit003\r\n", "")?;
                }
            }
            _ => return Err("unexpected RTSP method".into()),
        }
    }
    Err("probe exceeded RTSP turn bound".into())
}

fn run_probed(
    listener: TcpListener,
    args: &[OsString],
    codec: Codec,
    mode: FaultMode,
) -> TestResult<(Output, Transcript)> {
    thread::scope(|scope| {
        let srv = scope.spawn(move || serve_camera(listener, codec, mode));
        let out = run_fss(args);
        let tr = srv.join().map_err(|_| "loopback server panicked")?;
        Ok((out?, tr?))
    })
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
        "{{\"requirement_ids\":[\"VIT-003\"],\"operation_id\":\"{operation_id}\",\"input_digest\":\"{input_digest}\",\"output_digest\":\"{output_digest}\",\"evidence_digest\":\"{evidence_digest}\",\"cases\":{cases},\"canary_leaks\":0}}"
    );
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{payload},\"observed\":{payload}}}"
    );
}

#[test]
fn vit003_preview_and_mismatched_approval_never_contact_camera_or_read_credentials() -> TestResult {
    let start = Instant::now();
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let dir = TempDir::new("preview-gate")?;
    let fake_cred = dir.0.join(CANARY_CRED_PATH);
    let m_path = write_manifest(&dir, listener.local_addr()?, Some(&fake_cred))?;

    let args = probe_args(&m_path, Codec::Avc, false);
    let preview_out = run_fss(&args)?;
    assert_no_canaries(&preview_out, &[CANARY_CRED_PATH, CANARY_REALM]);
    let preview = parse_good_json(&preview_out)?;
    assert_eq!(text(&preview, "schema")?, "fss.site_probe_preview.v1");
    let auth = field(&preview, "authentication")?;
    assert!(boolean(auth, "credential_reference_redacted")?);
    assert!(field(auth, "credential_file").is_err());
    let approval = ContentDigest::parse(text(&preview, "approval")?)?;

    // Wrong approval digest fails closed without opening network or credential file or leaking path.
    let mut wrong_args = args;
    wrong_args.extend([
        "--approve".into(),
        ContentDigest::sha256(b"wrong-approval").to_text().into(),
    ]);
    let wrong_out = run_fss(&wrong_args)?;
    assert_eq!(wrong_out.status.code(), Some(2));
    assert!(wrong_out.stderr.is_empty());
    assert_no_canaries(&wrong_out, &[]);
    let diag = json_input::parse(std::str::from_utf8(&wrong_out.stdout)?)?;
    assert_eq!(text(&diag, "schema")?, "fss.site_probe_diagnostic.v1");
    assert!(text(&diag, "error_id")?.starts_with("ERR-SITE-PROBE-"));
    assert_eq!(
        field(&diag, "exit_code")?.integer(),
        Some(2),
        "diagnostic exit_code must match process exit 2"
    );
    assert!(!boolean(&diag, "connection_attempted")?);
    assert!(!boolean(&diag, "credential_access_attempted")?);
    assert!(!boolean(&diag, "source_retained")?);
    assert!(!boolean(&diag, "receipt_issued")?);
    assert!(!boolean(&diag, "remote_session_may_exist")?);
    assert!(matches!(
        listener.accept(),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock
    ));
    assert!(!fake_cred.exists());

    emit_caplog(
        "vit003_preview_and_mismatched_approval_never_contact_camera_or_read_credentials",
        "op:vit003:probe-approval-gate",
        parse_manifest(&fs::read(&m_path)?)?.digest()?,
        ContentDigest::sha256(&preview_out.stdout),
        approval,
        2,
        start.elapsed().as_millis(),
    );
    Ok(())
}

#[test]
fn vit003_approved_rtsp_probe_avc_hevc_jpeg_and_digest_auth_to_plan() -> TestResult {
    let start = Instant::now();
    let mut receipts_digests = Vec::new();
    let mut combined_out = Vec::new();

    for (codec, use_digest) in [
        (
            Codec::Avc,
            cfg!(any(target_os = "linux", target_os = "macos")),
        ),
        (Codec::Hevc, false),
        (Codec::Jpeg, false),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let dir = TempDir::new(codec.name())?;
        let cred_path = if use_digest {
            let p = dir.write("cred", format!("{CANARY_USER}\n{CANARY_PASS}\n"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&p, fs::Permissions::from_mode(0o600))?;
            }
            Some(p)
        } else {
            None
        };
        let m_path = write_manifest(&dir, listener.local_addr()?, cred_path.as_deref())?;
        let before = dir.entries()?;
        let (args, _) = preview_and_approve(&m_path, codec, false)?;
        let mode = if use_digest {
            FaultMode::DigestAuth
        } else {
            FaultMode::Clean
        };
        let (out, tr) = run_probed(listener, &args, codec, mode)?;
        assert_no_canaries(&out, &[]);
        let _ = parse_good_json(&out)?;
        assert!(tr.client_closed, "client did not close TCP after TEARDOWN");
        if use_digest {
            assert_eq!(tr.signed, 5);
            assert_eq!(
                tr.methods,
                [
                    "OPTIONS", "OPTIONS", "DESCRIBE", "SETUP", "PLAY", "TEARDOWN"
                ]
            );
        } else {
            assert_eq!(
                tr.methods,
                ["OPTIONS", "DESCRIBE", "SETUP", "PLAY", "TEARDOWN"]
            );
        }
        // Probe must write zero local artifacts.
        assert_eq!(dir.entries()?, before);

        let manifest = parse_manifest(&fs::read(&m_path)?)?;
        let parsed = parse_probe_receipts(&out.stdout)?;
        assert_eq!(parsed.len(), 1);
        parsed[0].validate_for(&manifest)?;
        assert_eq!(parsed[0].ssrc, codec.ssrc());
        assert_eq!(parsed[0].payload_type, codec.pt());
        assert_eq!(parsed[0].frame_duration_ticks, FRAME_TICKS);
        assert!(parsed[0].observed_frames >= 3);
        assert_eq!(
            parsed[0].sdp_digest,
            ContentDigest::sha256(codec.sdp().as_bytes())
        );
        let expected_ps_count = match codec {
            Codec::Avc => 2,
            Codec::Hevc => 3,
            Codec::Jpeg => 0,
        };
        assert_eq!(parsed[0].parameter_set_digests.len(), expected_ps_count);

        // Feed live-probed receipt directly into `fss site plan --json`.
        let probes_path = dir.write("probed.json", &out.stdout)?;
        let plan_args: Vec<OsString> = vec![
            "site".into(),
            "plan".into(),
            "--manifest".into(),
            m_path.as_os_str().to_owned(),
            "--probes".into(),
            probes_path.as_os_str().to_owned(),
            "--archive-root".into(),
            dir.0.join("archive-not-created").into_os_string(),
            "--pins-root".into(),
            dir.0.join("pins-not-created").into_os_string(),
            "--epoch".into(),
            "5".into(),
            "--stop-after-pictures".into(),
            "2".into(),
            "--json".into(),
        ];
        let plan_out = run_fss(&plan_args)?;
        let plan = parse_good_json(&plan_out)?;
        assert_eq!(text(&plan, "schema")?, "fss.site_capture_plan.v1");

        receipts_digests.extend_from_slice(parsed[0].digest()?.to_text().as_bytes());
        combined_out.extend_from_slice(&out.stdout);
    }

    emit_caplog(
        "vit003_approved_rtsp_probe_avc_hevc_jpeg_and_digest_auth_to_plan",
        "op:vit003:live-probe-to-plan",
        ContentDigest::sha256(b"vit003:avc-digest+hevc+jpeg"),
        ContentDigest::sha256(&combined_out),
        ContentDigest::sha256(&receipts_digests),
        6,
        start.elapsed().as_millis(),
    );
    Ok(())
}

#[test]
fn vit003_fault_matrix_teardown_loss_sender_switch_cadence_and_bad_sdp() -> TestResult {
    let start = Instant::now();
    let mut diag_bytes = Vec::new();

    for (label, mode, expect_remote_may_exist, expect_setup) in [
        ("lost-teardown", FaultMode::LostTeardownAck, true, true),
        ("sender-switch", FaultMode::SenderSwitch, true, true),
        ("cadence-drift", FaultMode::CadenceDrift, true, true),
        ("malformed-sdp", FaultMode::MalformedSdp, false, false),
        (
            "unsolicited-401",
            FaultMode::UnsolicitedChallenge,
            false,
            false,
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let dir = TempDir::new(label)?;
        let m_path = write_manifest(&dir, listener.local_addr()?, None)?;
        let (args, _) = preview_and_approve(&m_path, Codec::Avc, false)?;
        let (out, tr) = run_probed(listener, &args, Codec::Avc, mode)?;
        assert_eq!(
            out.status.code(),
            Some(1),
            "{label} must refuse with exit 1"
        );
        assert!(out.stderr.is_empty());
        assert_no_canaries(&out, &[CANARY_SERVER]);
        let diag = json_input::parse(std::str::from_utf8(&out.stdout)?)?;
        assert_eq!(text(&diag, "schema")?, "fss.site_probe_diagnostic.v1");
        assert!(text(&diag, "error_id")?.starts_with("ERR-SITE-PROBE-"));
        assert!(boolean(&diag, "connection_attempted")?);
        assert!(!boolean(&diag, "source_retained")?);
        assert!(!boolean(&diag, "receipt_issued")?);
        assert!(!boolean(&diag, "retry_automatically")?);
        assert!(!boolean(&diag, "teardown_acknowledged")?);
        assert_eq!(
            boolean(&diag, "remote_session_may_exist")?,
            expect_remote_may_exist,
            "{label} remote_session_may_exist mismatch"
        );
        assert_eq!(
            tr.methods.iter().any(|m| m == "SETUP"),
            expect_setup,
            "{label} SETUP presence mismatch"
        );
        assert!(tr.client_closed);
        diag_bytes.extend_from_slice(&out.stdout);
    }

    emit_caplog(
        "vit003_fault_matrix_teardown_loss_sender_switch_cadence_and_bad_sdp",
        "op:vit003:probe-fault-matrix",
        ContentDigest::sha256(b"vit003:5-fault-modes"),
        ContentDigest::sha256(&diag_bytes),
        ContentDigest::sha256(b"vit003:fail-closed-faults"),
        5,
        start.elapsed().as_millis(),
    );
    Ok(())
}

#[test]
fn vit003_session_output_and_missing_credential_refusal() -> TestResult {
    let start = Instant::now();
    // 1. Session output on JPEG preserves `pixels_decoded: false` & RFC 2435 basis.
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let dir = TempDir::new("session-jpeg")?;
    let m_path = write_manifest(&dir, listener.local_addr()?, None)?;
    let (args, _) = preview_and_approve(&m_path, Codec::Jpeg, true)?;
    let (out, tr) = run_probed(listener, &args, Codec::Jpeg, FaultMode::Clean)?;
    assert_no_canaries(&out, &[]);
    let report = parse_good_json(&out)?;
    assert_eq!(text(&report, "schema")?, "fss.site_probe_session.v1");
    assert_eq!(
        text(&report, "measurement_basis")?,
        "native_rfc2435_whole_frame_reconstruction"
    );
    assert!(!boolean(&report, "pixels_decoded")?);
    assert!(tr.client_closed);

    // 2. Approved probe with missing credential file refuses BEFORE connect without path leak.
    let listener2 = TcpListener::bind("127.0.0.1:0")?;
    listener2.set_nonblocking(true)?;
    let dir2 = TempDir::new("missing-cred")?;
    let missing_cred = dir2.0.join(CANARY_CRED_PATH);
    let m2_path = write_manifest(&dir2, listener2.local_addr()?, Some(&missing_cred))?;
    let (args2, _) = preview_and_approve(&m2_path, Codec::Avc, false)?;
    let out2 = run_fss(&args2)?;
    assert_eq!(out2.status.code(), Some(1));
    assert_no_canaries(&out2, &[]);
    let diag2 = json_input::parse(std::str::from_utf8(&out2.stdout)?)?;
    assert_eq!(text(&diag2, "error_id")?, "ERR-SITE-PROBE-CREDENTIAL-001");
    assert!(!boolean(&diag2, "connection_attempted")?);
    assert!(boolean(&diag2, "credential_access_attempted")?);
    assert!(!boolean(&diag2, "remote_session_may_exist")?);
    assert!(matches!(
        listener2.accept(),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock
    ));

    emit_caplog(
        "vit003_session_output_and_missing_credential_refusal",
        "op:vit003:probe-session-and-cred-gate",
        parse_manifest(&fs::read(&m_path)?)?.digest()?,
        ContentDigest::sha256(&out.stdout),
        ContentDigest::sha256(&out2.stdout),
        2,
        start.elapsed().as_millis(),
    );
    Ok(())
}
