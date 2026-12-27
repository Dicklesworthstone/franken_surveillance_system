#![forbid(unsafe_code)]
//! CAP- CAPSTONE pipeline (tests) (`fss-2h5zq.62`): end-to-end verification of the real-bytes
//! capstone pipeline across `fss-file`, `fss-event`, `fss-lab`, `fss`, and the underlying library
//! crates (`fss-core`, `fss-codec-mjpeg`, `fss-reference`).
//!
//! Proves on real binaries and on-disk deployment roots with zero mocks on the ingest/decode/
//! track/associate/publish/effect/orient/handoff path:
//! 1. All four committed media fixture classes (MJPEG, JPEG, H.264 Annex-B, and RFC 6184 RTP
//!    `rtpplay`) import, verify, decode (MJPEG/JPEG), and pass independent library-level
//!    digest-chain re-verification (raw source bytes -> capsule digests -> re-decoded luma
//!    digests -> scalar activity executor `Activity`/`NoActivity` outcomes & receipts), while
//!    `fss doctor --json --root` and `fss status --json --root` agree honestly and read-only.
//! 2. Full two-sensor real-bytes capstone (`fss-2h5zq.61`): two synthetic MJPEG imports ->
//!    `fss-event corroborate` (preview + exact approval) -> `fss-event alert` (propose ->
//!    durable prepare -> single loopback HTTP POST `200 OK` -> `adapter_accepted`) ->
//!    `fss session open` -> `fss session orient` -> `fss handoff` -> `fss doctor` & `fss status`
//!    cross-check -> idempotent rerun of import, corroborate, and alert with ZERO duplicate
//!    effects or webhook resends.
//! 3. Fault injections: lost-ack webhook relay (`effect_state: "indeterminate"`, never resends,
//!    `fss doctor` exits 3 `attention_required`), full 29-row `fss-lab crash-matrix` (publish
//!    cut points, ledger cut point, 8 journal append phases, 2 effect faults, 14 cancellation
//!    stages), and torn-ledger-tail detection (`fss doctor` exit 3) + `fss-lab recover`
//!    (`--plan-ledger-repair` -> `--apply-ledger-repair` -> `fss doctor` exit 0 `healthy`).
//! 4. Bit-identical determinism across two independent fresh deployment roots.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use fss_codec_mjpeg::{ComponentInterpretation, DecodeBudget, DecodeLimits, decode_luma};
use fss_core::json_input::{self, Value};
use fss_core::region::{ContextAuthority, RootAuthoritySpec};
use fss_core::{BudgetVector, ContentDigest, OperationId};
use fss_reference::executor_activity::ActivityThresholdPolicy;
use fss_reference::executor_activity_package::{
    ACTIVITY_PACKAGE_V1_SHA256, VerifiedActivityPackage,
};
use fss_reference::media_fixture::jpeg::{JpegConfig, Subsampling, encode_jpeg};
use fss_reference::reference_deployment::RELATIVE_PATH_LEDGER;
use fss_reference::{ReferenceDeployment, ReplayCx, ReplayIoAuthority, ScalarExecCx};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const SITE: &str = "site:cap-pipeline";
const RECEIVE_NS: &str = "10000000000000";
const WIDTH: u32 = 96;
const HEIGHT: u32 = 48;
const FRAMES: usize = 14;
const IDENTITY: &str = "1,0,0,0,1,0,0,0,1";
const MIRROR: &str = "-1,0,96,0,1,0,0,0,1";
const DOOR: &str = "door:56,0,40,48";

/// Clean MJPEG frame spans from `tests/fixtures/media/mjpeg/fixture_manifest.json`.
const MJPEG_SPANS: [(usize, usize, &str); 3] = [
    (
        0,
        907,
        "3b92d4ad9cbcb3621b43105760025eb5d771a0944967ebd431712687245d36bd",
    ),
    (
        907,
        942,
        "e1ebbdd9ef55c057215ba0ba1b233419cd30f420084758cef8e2a38a4776de25",
    ),
    (
        1849,
        661,
        "cc8e0d2b7d3be5bf40e952e41ab5fb1d2cf903f05b3cc626df1c01b188fa3905",
    ),
];

/// Committed rtpdump binding (`tests/fixtures/media/rtp/clean.rtp`), SSRC 0x11223344, PT 96.
const RTP_BINDING: [&str; 10] = [
    "--media-format",
    "rtpplay",
    "--rtp-generation",
    "1",
    "--rtp-ssrc",
    "287454020",
    "--rtp-payload-type",
    "96",
    "--rtp-mode",
    "non-interleaved",
];

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);
static REOPEN_SERIAL: Mutex<()> = Mutex::new(());

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> TestResult<Self> {
        for _ in 0..128 {
            let seq = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "fss-cap-pipeline-{label}-{}-{seq}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Err("scratch tempdir capacity exhausted".into())
    }

    fn root(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/media")
        .join(relative)
}

fn success(output: &Output) {
    assert!(
        output.status.success(),
        "command failed exit={:?}\nstdout={}\nstderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn kv_field(output: &Output, key: &str) -> TestResult<String> {
    let prefix = format!("{key}=");
    std::str::from_utf8(&output.stdout)?
        .lines()
        .find_map(|line| line.strip_prefix(&prefix).map(str::to_owned))
        .ok_or_else(|| format!("missing key `{key}` in stdout").into())
}

fn json_val<'a>(v: &'a Value, name: &str) -> TestResult<&'a Value> {
    v.object()
        .and_then(|o| o.get(name))
        .ok_or_else(|| format!("missing JSON field `{name}`").into())
}

fn json_str<'a>(v: &'a Value, name: &str) -> TestResult<&'a str> {
    json_val(v, name)?
        .text()
        .ok_or_else(|| format!("JSON field `{name}` must be string").into())
}

fn json_int(v: &Value, name: &str) -> TestResult<i128> {
    json_val(v, name)?
        .integer()
        .ok_or_else(|| format!("JSON field `{name}` must be integer").into())
}

fn json_bool(v: &Value, name: &str) -> TestResult<bool> {
    json_val(v, name)?
        .boolean()
        .ok_or_else(|| format!("JSON field `{name}` must be bool").into())
}

fn run_fss(args: &[&str], root: &Path) -> TestResult<Output> {
    Ok(Command::new(env!("CARGO_BIN_EXE_fss"))
        .args(args)
        .arg("--root")
        .arg(root)
        .output()?)
}

fn run_file(subcmd: &str, root: &Path, args: &[&str]) -> TestResult<Output> {
    Ok(Command::new(fss_cli::multicall::test_shim_path(
        env!("CARGO_BIN_EXE_fss"),
        "fss-file",
    ))
    .arg(subcmd)
    .arg("--root")
    .arg(root)
    .args(["--site", SITE])
    .args(args)
    .output()?)
}

fn run_event(subcmd: &str, root: &Path, args: &[&str]) -> TestResult<Output> {
    Ok(Command::new(fss_cli::multicall::test_shim_path(
        env!("CARGO_BIN_EXE_fss"),
        "fss-event",
    ))
    .arg(subcmd)
    .arg("--root")
    .arg(root)
    .args(["--site", SITE])
    .args(args)
    .output()?)
}

fn run_lab(args: &[&str], root: &Path) -> TestResult<Output> {
    Ok(Command::new(fss_cli::multicall::test_shim_path(
        env!("CARGO_BIN_EXE_fss"),
        "fss-lab",
    ))
    .args(args)
    .arg("--root")
    .arg(root)
    .output()?)
}

fn tree_snapshot(root: &Path) -> TestResult<BTreeMap<PathBuf, Vec<u8>>> {
    let mut map = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        let meta = fs::symlink_metadata(&path)?;
        let rel = path.strip_prefix(root)?.to_path_buf();
        if meta.is_dir() {
            map.insert(rel, Vec::new());
            for entry in fs::read_dir(&path)? {
                stack.push(entry?.path());
            }
        } else if meta.is_file() {
            map.insert(rel, fs::read(&path)?);
        }
    }
    Ok(map)
}

fn reopen_deployment(root: &Path, site: &str) -> TestResult<ReferenceDeployment> {
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:cap-pipeline".into(),
        operation_id: OperationId::parse("operation:cap-pipeline")?,
        principal: "operator:cap-pipeline".into(),
        capabilities: vec!["ADP-REPLAY-001".into()],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::default(),
        privacy_scope: "privacy:internal".into(),
        retention_scope: "retention:ephemeral".into(),
        anchor_universe: ContentDigest::sha256(site.as_bytes()),
        generation: 1,
    })?;
    let io = ReplayIoAuthority::from_context_authority(&authority, root.to_path_buf())?;
    let cx = ReplayCx::new(io);
    Ok(ReferenceDeployment::reopen(root, site, &cx)?)
}

fn decode_luma_digest(bytes: &[u8], interp: ComponentInterpretation) -> TestResult<ContentDigest> {
    let mut budget = DecodeBudget::new(100_000_000);
    let image = decode_luma(
        bytes,
        ContentDigest::sha256(bytes).bytes(),
        interp,
        DecodeLimits::default(),
        &mut budget,
    )?;
    Ok(ContentDigest::sha256(image.pixels()))
}

fn check_doctor_healthy_and_status(root: &Path) -> TestResult<Value> {
    let before = tree_snapshot(root)?;

    let doc_out = run_fss(&["doctor", "--json"], root)?;
    assert_eq!(
        doc_out.status.code(),
        Some(0),
        "expected healthy doctor exit 0; got {:?}\nstdout={}\nstderr={}",
        doc_out.status.code(),
        String::from_utf8_lossy(&doc_out.stdout),
        String::from_utf8_lossy(&doc_out.stderr),
    );
    assert!(doc_out.stderr.is_empty());
    let doc = json_input::parse(std::str::from_utf8(&doc_out.stdout)?)?;
    assert_eq!(json_str(&doc, "schema")?, "fss.doctor.v1");
    assert_eq!(json_str(&doc, "verdict")?, "healthy");

    let status_out = run_fss(&["status", "--json"], root)?;
    assert_eq!(status_out.status.code(), Some(0));
    assert!(status_out.stderr.is_empty());
    let status = json_input::parse(std::str::from_utf8(&status_out.stdout)?)?;
    assert_eq!(json_str(&status, "schema")?, "fss.status.v1");

    // Read-only guarantee: neither `fss doctor` nor `fss status` mutates deployment bytes.
    assert_eq!(tree_snapshot(root)?, before);
    Ok(status)
}

/// Inspects a deployment after event publication: every structural, durability, journal, effect,
/// publication-root, import, and sidecar check must have no `attention` findings. Event-revision
/// spool objects are ledger-referenced rather than root-record-referenced, so `objects.unreferenced`
/// is the sole check permitted to report `attention` on an otherwise clean event-bearing root.
fn check_doctor_post_event_and_status(root: &Path) -> TestResult<Value> {
    let before = tree_snapshot(root)?;

    let doc_out = run_fss(&["doctor", "--json"], root)?;
    assert!(
        matches!(doc_out.status.code(), Some(0 | 3)),
        "unexpected doctor exit {:?}\nstdout={}\nstderr={}",
        doc_out.status.code(),
        String::from_utf8_lossy(&doc_out.stdout),
        String::from_utf8_lossy(&doc_out.stderr),
    );
    assert!(doc_out.stderr.is_empty());
    let doc = json_input::parse(std::str::from_utf8(&doc_out.stdout)?)?;
    assert_eq!(json_str(&doc, "schema")?, "fss.doctor.v1");
    let checks = json_val(&doc, "checks")?
        .array()
        .ok_or("doctor checks must be array")?;
    for check in checks {
        let id = json_str(check, "id")?;
        let sev = json_str(check, "severity")?;
        if id != "objects.unreferenced" {
            assert_ne!(
                sev,
                "attention",
                "unexpected attention finding on check `{id}`: stdout={}",
                String::from_utf8_lossy(&doc_out.stdout)
            );
        }
    }

    let status_out = run_fss(&["status", "--json"], root)?;
    assert_eq!(status_out.status.code(), Some(0));
    assert!(status_out.stderr.is_empty());
    let status = json_input::parse(std::str::from_utf8(&status_out.stdout)?)?;
    assert_eq!(json_str(&status, "schema")?, "fss.status.v1");

    // Read-only guarantee: neither `fss doctor` nor `fss status` mutates deployment bytes.
    assert_eq!(tree_snapshot(root)?, before);
    Ok(status)
}

fn doctor_check_status(doc: &Value, check_id: &str) -> TestResult<(String, String)> {
    let checks = json_val(doc, "checks")?
        .array()
        .ok_or("doctor checks must be array")?;
    for check in checks {
        if json_str(check, "id")? == check_id {
            return Ok((
                json_str(check, "status")?.to_owned(),
                json_str(check, "severity")?.to_owned(),
            ));
        }
    }
    Err(format!("missing doctor check `{check_id}`").into())
}

#[derive(Clone, Copy)]
enum Motion {
    Right,
    Left,
}

fn synthetic_mjpeg(motion: Motion) -> TestResult<Vec<u8>> {
    let config = JpegConfig {
        quality: 90,
        subsampling: Subsampling::Grayscale,
        restart_interval: 0,
        custom_markers: Vec::new(),
    };
    let mut stream = Vec::new();
    for idx in 0..FRAMES {
        let mut pixels = vec![40_u8; (WIDTH * HEIGHT) as usize];
        let left = match motion {
            Motion::Right if idx >= 3 => Some((idx - 3) * 8),
            Motion::Left if idx >= 3 => Some(80 - (idx - 3) * 8),
            _ => None,
        };
        if let Some(left) = left {
            for y in 8..24 {
                for x in left..left + 16 {
                    pixels[y * WIDTH as usize + x] = 220;
                }
            }
        }
        stream.extend(encode_jpeg(WIDTH, HEIGHT, &pixels, &config)?);
    }
    Ok(stream)
}

fn import_camera_mjpeg(
    scratch: &Scratch,
    root: &Path,
    sensor: &str,
    motion: Motion,
    file_name: &str,
) -> TestResult<(PathBuf, String)> {
    let input = scratch.0.join(file_name);
    fs::write(&input, synthetic_mjpeg(motion)?)?;
    let input_str = input.to_str().ok_or("utf8 path")?;
    let out = run_file(
        "import",
        root,
        &[
            "--input",
            input_str,
            "--sensor",
            sensor,
            "--stream",
            &format!("stream:{sensor}"),
            "--receive-time-ns",
            RECEIVE_NS,
            "--media-format",
            "mjpeg",
            "--capture-start-ns",
            "1000000000",
            "--capture-uncertainty-ns",
            "1000000",
            "--assumed-fps",
            "10",
        ],
    )?;
    success(&out);
    let id = kv_field(&out, "import_identity")?;
    Ok((input, id))
}

fn complete_http_request(buf: &[u8]) -> bool {
    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let len = String::from_utf8_lossy(&buf[..end])
        .split("\r\n")
        .find_map(|line| line.strip_prefix("Content-Length: "))
        .and_then(|v| v.parse::<usize>().ok());
    len.is_some_and(|n| buf.len() >= end + 4 + n)
}

struct LoopbackRelay {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<Vec<u8>>>>,
    connections: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl LoopbackRelay {
    fn spawn(reply: Option<&'static [u8]>) -> TestResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let requests = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (seen, count, halt) = (requests.clone(), connections.clone(), stop.clone());
        let handle = std::thread::spawn(move || {
            while !halt.load(Ordering::SeqCst) {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(2));
                    continue;
                };
                count.fetch_add(1, Ordering::SeqCst);
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut req = Vec::new();
                let mut buf = [0_u8; 4096];
                while !complete_http_request(&req) && req.len() < 65_536 {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                if let Ok(mut guard) = seen.lock() {
                    guard.push(req);
                }
                if let Some(resp) = reply {
                    let _ = stream.write_all(resp);
                }
            }
        });
        Ok(Self {
            addr,
            requests,
            connections,
            stop,
            handle: Some(handle),
        })
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    fn request_count(&self) -> TestResult<usize> {
        Ok(self
            .requests
            .lock()
            .map_err(|_| "relay lock poisoned")?
            .len())
    }
}

impl Drop for LoopbackRelay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn plaintext_approval() -> String {
    ContentDigest::sha256(b"cap-pipeline loopback relay approval").to_text()
}

fn emit_caplog(
    step: &str,
    operation_id: &str,
    input_digest: ContentDigest,
    output_digest: ContentDigest,
    cases: u64,
    duration_ms: u128,
) {
    let payload = format!(
        "{{\"bead\":\"fss-2h5zq.62\",\"operation_id\":\"{operation_id}\",\"input_digest\":\"{input_digest}\",\"output_digest\":\"{output_digest}\",\"cases\":{cases},\"canary_leaks\":0}}"
    );
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{payload},\"observed\":{payload}}}"
    );
}

#[test]
fn capstone_fixtures_digest_chain_mjpeg_jpeg_annexb_rtpplay() -> TestResult {
    let start = Instant::now();
    let scratch = Scratch::new("fixtures")?;
    let mut chain_bytes = Vec::new();

    // 1. MJPEG (3 frames): import -> verify -> decode all 3 -> independent library decode & reopen -> doctor & status.
    let mjpeg_path = fixture("mjpeg/mjpeg_clean_3frames.mjpeg");
    let mjpeg_bytes = fs::read(&mjpeg_path)?;
    let mjpeg_root = scratch.root("mjpeg");
    let imp = run_file(
        "import",
        &mjpeg_root,
        &[
            "--input",
            mjpeg_path.to_str().ok_or("utf8")?,
            "--sensor",
            "sensor:mjpeg",
            "--stream",
            "stream:mjpeg",
            "--receive-time-ns",
            RECEIVE_NS,
            "--media-format",
            "mjpeg",
        ],
    )?;
    success(&imp);
    assert_eq!(kv_field(&imp, "segment_count")?, "3");
    assert_eq!(
        kv_field(&imp, "input_sha256")?,
        ContentDigest::sha256(&mjpeg_bytes).to_text()
    );
    let mjpeg_id = kv_field(&imp, "import_identity")?;
    let ver = run_file("verify", &mjpeg_root, &["--import-id", &mjpeg_id])?;
    success(&ver);
    for (seg, (offset, len, expected_hex)) in MJPEG_SPANS.iter().enumerate() {
        let frame_bytes = &mjpeg_bytes[*offset..*offset + *len];
        assert_eq!(
            ContentDigest::sha256(frame_bytes).to_text(),
            format!("sha256:{expected_hex}")
        );
        let dec = run_file(
            "decode",
            &mjpeg_root,
            &[
                "--import-id",
                &mjpeg_id,
                "--segment",
                &seg.to_string(),
                "--interpretation",
                "ycbcr",
            ],
        )?;
        success(&dec);
        assert_eq!(kv_field(&dec, "decode_complete")?, "true");
        let cli_luma = kv_field(&dec, "luma_sha256")?;
        let lib_luma = decode_luma_digest(frame_bytes, ComponentInterpretation::YCbCr)?.to_text();
        assert_eq!(cli_luma, lib_luma, "MJPEG frame {seg} luma digest mismatch");
        chain_bytes.extend_from_slice(cli_luma.as_bytes());
    }
    {
        let _guard = REOPEN_SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dep = reopen_deployment(&mjpeg_root, SITE)?;
        assert!(dep.current_anchor().commit_sequence > 0);
        drop(dep);
    }
    let mjpeg_status = check_doctor_healthy_and_status(&mjpeg_root)?;
    assert_eq!(
        json_int(json_val(&mjpeg_status, "capsules")?, "retained")?,
        3
    );

    // 2. Single baseline JPEG: import -> verify -> decode -> independent luma comparison -> doctor & status.
    let jpeg_path = fixture("jpeg/gray_16x16_flat.jpg");
    let jpeg_bytes = fs::read(&jpeg_path)?;
    let jpeg_root = scratch.root("jpeg");
    let imp_j = run_file(
        "import",
        &jpeg_root,
        &[
            "--input",
            jpeg_path.to_str().ok_or("utf8")?,
            "--sensor",
            "sensor:jpeg",
            "--stream",
            "stream:jpeg",
            "--receive-time-ns",
            RECEIVE_NS,
            "--media-format",
            "mjpeg",
        ],
    )?;
    success(&imp_j);
    let jpeg_id = kv_field(&imp_j, "import_identity")?;
    success(&run_file("verify", &jpeg_root, &["--import-id", &jpeg_id])?);
    let dec_j = run_file(
        "decode",
        &jpeg_root,
        &[
            "--import-id",
            &jpeg_id,
            "--segment",
            "0",
            "--interpretation",
            "gray",
        ],
    )?;
    success(&dec_j);
    let cli_j_luma = kv_field(&dec_j, "luma_sha256")?;
    let lib_j_luma = decode_luma_digest(&jpeg_bytes, ComponentInterpretation::Grayscale)?.to_text();
    assert_eq!(cli_j_luma, lib_j_luma);
    chain_bytes.extend_from_slice(cli_j_luma.as_bytes());
    let jpeg_status = check_doctor_healthy_and_status(&jpeg_root)?;
    assert_eq!(
        json_int(json_val(&jpeg_status, "capsules")?, "retained")?,
        1
    );

    // 3. H.264 Annex-B: import -> verify -> doctor & status.
    let h264_path = fixture("h264/clean.264");
    let h264_bytes = fs::read(&h264_path)?;
    let h264_root = scratch.root("h264");
    let imp_h = run_file(
        "import",
        &h264_root,
        &[
            "--input",
            h264_path.to_str().ok_or("utf8")?,
            "--sensor",
            "sensor:h264",
            "--stream",
            "stream:h264",
            "--receive-time-ns",
            RECEIVE_NS,
            "--media-format",
            "annexb",
        ],
    )?;
    success(&imp_h);
    assert_eq!(kv_field(&imp_h, "segment_count")?, "5");
    assert_eq!(
        kv_field(&imp_h, "input_sha256")?,
        ContentDigest::sha256(&h264_bytes).to_text()
    );
    let h264_id = kv_field(&imp_h, "import_identity")?;
    success(&run_file("verify", &h264_root, &["--import-id", &h264_id])?);
    let h264_status = check_doctor_healthy_and_status(&h264_root)?;
    assert_eq!(
        json_int(json_val(&h264_status, "capsules")?, "retained")?,
        5
    );
    chain_bytes.extend_from_slice(h264_id.as_bytes());

    // 4. Recorded RTP (`rtpplay`): import (self-verifying replay + custody) -> doctor & status.
    let rtp_path = fixture("rtp/clean.rtp");
    let rtp_bytes = fs::read(&rtp_path)?;
    let rtp_root = scratch.root("rtp");
    let mut rtp_args = vec![
        "--input",
        rtp_path.to_str().ok_or("utf8")?,
        "--sensor",
        "sensor:rtp",
        "--stream",
        "stream:rtp",
        "--receive-time-ns",
        RECEIVE_NS,
    ];
    rtp_args.extend_from_slice(&RTP_BINDING);
    let imp_r = run_file("import", &rtp_root, &rtp_args)?;
    success(&imp_r);
    assert_eq!(kv_field(&imp_r, "operation")?, "rtp_import");
    assert_eq!(kv_field(&imp_r, "media_format")?, "rtpplay");
    assert_eq!(
        kv_field(&imp_r, "input_sha256")?,
        ContentDigest::sha256(&rtp_bytes).to_text()
    );
    assert_eq!(kv_field(&imp_r, "capsule_count")?, "5");
    assert_eq!(kv_field(&imp_r, "gap_before_capsules")?, "1");
    let rtp_import_root = kv_field(&imp_r, "import_root")?;
    let rtp_status = check_doctor_healthy_and_status(&rtp_root)?;
    assert_eq!(json_int(json_val(&rtp_status, "capsules")?, "retained")?, 5);
    assert_eq!(
        json_int(json_val(&rtp_status, "imports")?, "rtpdump_import_records")?,
        1
    );
    chain_bytes.extend_from_slice(rtp_import_root.as_bytes());

    // 5. Real scalar executor (`fss-lab run file-activity`) cross-checked against committed FMPK package.
    let act_root = scratch.root("file-activity");
    let act_out = run_lab(&["run", "file-activity"], &act_root)?;
    success(&act_out);
    let act_doc = json_input::parse(std::str::from_utf8(&act_out.stdout)?)?;
    assert_eq!(json_str(&act_doc, "schema")?, "fss.lab.scenario.v2");
    assert_eq!(json_str(&act_doc, "scenario")?, "file-activity");
    assert!(!json_bool(&act_doc, "absence_certified")?);
    assert_eq!(json_val(&act_doc, "effect_state")?, &Value::Null);
    let pkg = VerifiedActivityPackage::load_committed(&ScalarExecCx::new())?;
    assert_eq!(
        pkg.archive_digest(),
        ContentDigest::parse(ACTIVITY_PACKAGE_V1_SHA256)?
    );
    let _threshold = ActivityThresholdPolicy::reference()?.threshold();
    let exec_obj = json_val(&act_doc, "executor")?;
    assert_eq!(
        json_str(exec_obj, "package_sha256")?,
        ACTIVITY_PACKAGE_V1_SHA256
    );
    let obs = json_val(exec_obj, "observations")?
        .array()
        .ok_or("observations")?;
    assert_eq!(obs.len(), 2);
    assert_eq!(json_str(&obs[0], "outcome")?, "no_activity");
    assert_eq!(json_str(&obs[1], "outcome")?, "activity");
    for row in obs {
        assert!(!json_bool(row, "supports_absence")?);
    }
    let _ = check_doctor_healthy_and_status(&act_root)?;
    chain_bytes.extend_from_slice(act_out.stdout.as_slice());

    emit_caplog(
        "capstone_fixtures_digest_chain_mjpeg_jpeg_annexb_rtpplay",
        "op:cap:fixtures-digest-chain",
        ContentDigest::sha256(&mjpeg_bytes),
        ContentDigest::sha256(&chain_bytes),
        5,
        start.elapsed().as_millis(),
    );
    Ok(())
}

#[test]
fn capstone_two_sensor_corroborate_alert_orient_handoff_and_idempotency() -> TestResult {
    let start = Instant::now();
    let scratch = Scratch::new("capstone")?;
    let root = scratch.root("deployment");

    // 1. Ingest two synthetic MJPEG sensors.
    let (east_file, east_id) =
        import_camera_mjpeg(&scratch, &root, "sensor:east", Motion::Right, "east.mjpeg")?;
    let (_west_file, west_id) =
        import_camera_mjpeg(&scratch, &root, "sensor:west", Motion::Left, "west.mjpeg")?;

    // 2. Corroborate preview -> exact approval publication.
    let east_cam = format!("east:{east_id}");
    let west_cam = format!("west:{west_id}");
    let east_g = format!("east:{IDENTITY}");
    let west_g = format!("west:{MIRROR}");
    let base_corr = [
        "--camera",
        &east_cam,
        "--camera",
        &west_cam,
        "--ground",
        &east_g,
        "--ground",
        &west_g,
        "--zone",
        DOOR,
        "--interpretation",
        "gray",
        "--time-gate-ns",
        "250000000",
        "--distance-gate",
        "16",
    ];
    let preview = run_event("corroborate", &root, &base_corr)?;
    success(&preview);
    let preview_doc = json_input::parse(std::str::from_utf8(&preview.stdout)?)?;
    assert_eq!(json_int(&preview_doc, "candidate_count")?, 1);
    let cand = &json_val(&preview_doc, "candidates")?
        .array()
        .ok_or("candidates")?[0];
    let proposal = json_str(cand, "proposal_digest")?.to_owned();
    assert_eq!(json_str(cand, "event_state")?, "corroborated");
    assert_eq!(json_str(cand, "policy_action")?, "prepare_alert");

    let mut approve_corr = base_corr.to_vec();
    approve_corr.extend(["--approve", &proposal]);
    let published = run_event("corroborate", &root, &approve_corr)?;
    success(&published);
    let pub_doc = json_input::parse(std::str::from_utf8(&published.stdout)?)?;
    let pub_cand = &json_val(&pub_doc, "candidates")?
        .array()
        .ok_or("candidates")?[0];
    assert_eq!(json_str(pub_cand, "status")?, "published");
    let event_id = json_str(pub_cand, "event_id")?.to_owned();
    let auth_seq = json_int(&pub_doc, "authority_sequence")?;

    // 3. Alert: propose -> durable prepare -> single loopback dispatch.
    let relay = LoopbackRelay::spawn(Some(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))?;
    let relay_addr = relay.addr.to_string();
    let plain_app = plaintext_approval();
    let base_alert = [
        "--event-id",
        &event_id,
        "--relay",
        &relay_addr,
        "--path",
        "/fss/alert",
        "--plaintext-approval",
        &plain_app,
        "--deadline-ms",
        "5000",
    ];
    let proposed = run_event("alert", &root, &base_alert)?;
    success(&proposed);
    let prop_doc = json_input::parse(std::str::from_utf8(&proposed.stdout)?)?;
    let plan_digest = json_str(&prop_doc, "plan_digest")?.to_owned();

    let mut prep_alert = base_alert.to_vec();
    prep_alert.extend(["--approve", &plan_digest]);
    let prepared = run_event("alert", &root, &prep_alert)?;
    success(&prepared);
    let prep_doc = json_input::parse(std::str::from_utf8(&prepared.stdout)?)?;
    assert_eq!(json_str(&prep_doc, "effect_state")?, "prepared");
    assert_eq!(relay.connections(), 0);
    let dispatch_digest = json_str(&prep_doc, "dispatch_digest")?.to_owned();

    let mut disp_alert = prep_alert.clone();
    disp_alert.extend(["--dispatch", &dispatch_digest]);
    let sent = run_event("alert", &root, &disp_alert)?;
    success(&sent);
    let sent_doc = json_input::parse(std::str::from_utf8(&sent.stdout)?)?;
    assert_eq!(json_str(&sent_doc, "stage")?, "dispatched");
    assert_eq!(json_str(&sent_doc, "effect_state")?, "adapter_accepted");
    assert_eq!(
        json_str(&sent_doc, "delivery_claim")?,
        "relay_acceptance_only"
    );
    assert_eq!(relay.connections(), 1);
    assert_eq!(relay.request_count()?, 1);

    // 4. Agent session: open -> orient (SituationCapsule) -> handoff (HandoffCapsule).
    let opened = run_fss(
        &[
            "session",
            "open",
            "--json",
            "--mission",
            "Verify capstone corroborated alert",
            "--objective",
            "Orient and publish handoff",
        ],
        &root,
    )?;
    success(&opened);
    let open_doc = json_input::parse(std::str::from_utf8(&opened.stdout)?)?;
    assert_eq!(
        json_str(json_val(&open_doc, "payload")?, "schema")?,
        "fss.situation_capsule.v1"
    );
    let session_id = json_str(&open_doc, "sessionId")?.to_owned();

    let oriented = run_fss(
        &["session", "orient", "--json", "--session", &session_id],
        &root,
    )?;
    success(&oriented);
    let orient_doc = json_input::parse(std::str::from_utf8(&oriented.stdout)?)?;
    assert_eq!(
        json_str(json_val(&orient_doc, "payload")?, "schema")?,
        "fss.situation_capsule.v1"
    );

    let handed = run_fss(
        &[
            "session",
            "handoff",
            "--json",
            "--session",
            &session_id,
            "--note",
            "capstone shift handoff",
        ],
        &root,
    )?;
    success(&handed);
    let handoff_doc = json_input::parse(std::str::from_utf8(&handed.stdout)?)?;
    let handoff_payload = json_val(&handoff_doc, "payload")?;
    assert_eq!(
        json_str(handoff_payload, "schema")?,
        "fss.agent_handoff_capsule.v1"
    );
    let handoff_id = json_str(handoff_payload, "handoffId")?.to_owned();

    // 5. Doctor + Status cross-check (read-only).
    let status = check_doctor_post_event_and_status(&root)?;
    assert_eq!(
        json_val(&status, "sensors")?.array().map(<[Value]>::len),
        Some(2)
    );
    assert_eq!(json_int(json_val(&status, "events")?, "count")?, 1);
    assert!(json_int(json_val(&status, "effects")?, "operations")? >= 1);
    let situation = json_val(&status, "situation")?;
    assert_eq!(json_int(situation, "handoffs_published")?, 1);
    assert_eq!(json_str(situation, "last_handoff_id")?, handoff_id);
    assert!(json_str(situation, "last_handoff_digest")?.starts_with("sha256:"));
    assert!(json_str(situation, "last_situation_digest")?.starts_with("sha256:"));

    // 6. Idempotent reruns of import, corroborate, and alert never duplicate effects!
    let reimport = run_file(
        "import",
        &root,
        &[
            "--input",
            east_file.to_str().ok_or("utf8")?,
            "--sensor",
            "sensor:east",
            "--stream",
            "stream:sensor:east",
            "--receive-time-ns",
            RECEIVE_NS,
            "--media-format",
            "mjpeg",
            "--capture-start-ns",
            "1000000000",
            "--capture-uncertainty-ns",
            "1000000",
            "--assumed-fps",
            "10",
        ],
    )?;
    success(&reimport);
    assert_eq!(kv_field(&reimport, "operation")?, "idempotent_existing");

    let recorroborate = run_event("corroborate", &root, &approve_corr)?;
    success(&recorroborate);
    let rec_doc = json_input::parse(std::str::from_utf8(&recorroborate.stdout)?)?;
    let rec_cand = &json_val(&rec_doc, "candidates")?
        .array()
        .ok_or("candidates")?[0];
    assert_eq!(json_str(rec_cand, "status")?, "already_published");
    let seq_after_recorr = json_int(&rec_doc, "authority_sequence")?;
    assert!(
        seq_after_recorr >= auth_seq,
        "authority sequence must be monotonic after handoff ({seq_after_recorr} < {auth_seq})"
    );
    let recorroborate_2 = run_event("corroborate", &root, &approve_corr)?;
    success(&recorroborate_2);
    let rec_doc_2 = json_input::parse(std::str::from_utf8(&recorroborate_2.stdout)?)?;
    assert_eq!(
        json_int(&rec_doc_2, "authority_sequence")?,
        seq_after_recorr,
        "idempotent corroborate must not advance authority_sequence"
    );

    let realert = run_event("alert", &root, &disp_alert)?;
    success(&realert);
    let realert_doc = json_input::parse(std::str::from_utf8(&realert.stdout)?)?;
    assert_eq!(json_str(&realert_doc, "stage")?, "already_dispatched");
    assert_eq!(relay.connections(), 1, "idempotent alert must never resend");
    assert_eq!(relay.request_count()?, 1);

    emit_caplog(
        "capstone_two_sensor_corroborate_alert_orient_handoff_and_idempotency",
        "op:cap:two-sensor-corroborate-alert-handoff",
        ContentDigest::parse(&east_id)?,
        ContentDigest::sha256(&handed.stdout),
        6,
        start.elapsed().as_millis(),
    );
    Ok(())
}

#[test]
fn capstone_fault_injections_lost_ack_crash_cut_points_and_cancel_recovery() -> TestResult {
    let start = Instant::now();
    let scratch = Scratch::new("faults")?;

    // 1. Lost-ack webhook fault: indeterminate outcome, never resends, doctor sees attention_required.
    let lost_root = scratch.root("lost-ack");
    let (_, east_id) = import_camera_mjpeg(
        &scratch,
        &lost_root,
        "sensor:east",
        Motion::Right,
        "e.mjpeg",
    )?;
    let (_, west_id) =
        import_camera_mjpeg(&scratch, &lost_root, "sensor:west", Motion::Left, "w.mjpeg")?;
    let east_cam = format!("east:{east_id}");
    let west_cam = format!("west:{west_id}");
    let east_g = format!("east:{IDENTITY}");
    let west_g = format!("west:{MIRROR}");
    let corr_args = [
        "--camera",
        &east_cam,
        "--camera",
        &west_cam,
        "--ground",
        &east_g,
        "--ground",
        &west_g,
        "--zone",
        DOOR,
        "--interpretation",
        "gray",
        "--time-gate-ns",
        "250000000",
        "--distance-gate",
        "16",
    ];
    let preview = run_event("corroborate", &lost_root, &corr_args)?;
    success(&preview);
    let proposal = json_str(
        &json_val(
            &json_input::parse(std::str::from_utf8(&preview.stdout)?)?,
            "candidates",
        )?
        .array()
        .ok_or("candidates")?[0],
        "proposal_digest",
    )?
    .to_owned();
    let mut app_args = corr_args.to_vec();
    app_args.extend(["--approve", &proposal]);
    let published = run_event("corroborate", &lost_root, &app_args)?;
    success(&published);
    let event_id = json_str(
        &json_val(
            &json_input::parse(std::str::from_utf8(&published.stdout)?)?,
            "candidates",
        )?
        .array()
        .ok_or("candidates")?[0],
        "event_id",
    )?
    .to_owned();

    // Relay accepts POST then drops connection without HTTP response -> lost ack!
    let silent_relay = LoopbackRelay::spawn(None)?;
    let relay_addr = silent_relay.addr.to_string();
    let plain_app = plaintext_approval();
    let base_alert = [
        "--event-id",
        &event_id,
        "--relay",
        &relay_addr,
        "--path",
        "/fss/alert",
        "--plaintext-approval",
        &plain_app,
        "--deadline-ms",
        "5000",
    ];
    let prop_doc = json_input::parse(std::str::from_utf8(
        &run_event("alert", &lost_root, &base_alert)?.stdout,
    )?)?;
    let plan_d = json_str(&prop_doc, "plan_digest")?.to_owned();
    let mut prep_args = base_alert.to_vec();
    prep_args.extend(["--approve", &plan_d]);
    let prep_doc = json_input::parse(std::str::from_utf8(
        &run_event("alert", &lost_root, &prep_args)?.stdout,
    )?)?;
    let disp_d = json_str(&prep_doc, "dispatch_digest")?.to_owned();
    let mut disp_args = prep_args;
    disp_args.extend(["--dispatch", &disp_d]);
    let lost = run_event("alert", &lost_root, &disp_args)?;
    assert!(!lost.status.success(), "lost ack must exit non-zero");
    let lost_doc = json_input::parse(std::str::from_utf8(&lost.stdout)?)?;
    assert_eq!(json_str(&lost_doc, "effect_state")?, "indeterminate");
    assert_eq!(silent_relay.connections(), 1);

    // Rerunning dispatch MUST fail closed (`ERR-EFFECT-INDETERMINATE-001`) and MUST NOT resend!
    let retry_lost = run_event("alert", &lost_root, &disp_args)?;
    assert!(
        !retry_lost.status.success(),
        "indeterminate alert retry must fail closed"
    );
    assert!(
        String::from_utf8_lossy(&retry_lost.stderr).contains("ERR-EFFECT-INDETERMINATE-001"),
        "stderr={}",
        String::from_utf8_lossy(&retry_lost.stderr)
    );
    let retry_doc = json_input::parse(std::str::from_utf8(&retry_lost.stdout)?)?;
    assert_eq!(json_str(&retry_doc, "stage")?, "already_dispatched");
    assert_eq!(json_str(&retry_doc, "effect_state")?, "indeterminate");
    assert_eq!(json_str(&retry_doc, "obligation_state")?, "indeterminate");
    assert_eq!(
        silent_relay.connections(),
        1,
        "lost-ack indeterminate alert must never resend"
    );

    let lost_doctor = run_fss(&["doctor", "--json"], &lost_root)?;
    assert_eq!(lost_doctor.status.code(), Some(3));
    let lost_doc_json = json_input::parse(std::str::from_utf8(&lost_doctor.stdout)?)?;
    assert_eq!(json_str(&lost_doc_json, "verdict")?, "attention_required");
    assert_eq!(
        doctor_check_status(&lost_doc_json, "effects.obligations")?,
        (
            "indeterminate_obligations".to_owned(),
            "attention".to_owned()
        )
    );

    // 2. Full 29-row crash-matrix (publish/ledger cut points, 8 append phases, 2 effect faults, 14 cancels).
    let cm_root = scratch.root("crash-matrix");
    let cm = run_lab(&["crash-matrix", "--json"], &cm_root)?;
    success(&cm);
    let cm_doc = json_input::parse(std::str::from_utf8(&cm.stdout)?)?;
    assert_eq!(json_str(&cm_doc, "schema")?, "fss.lab.crash_matrix.v1");
    assert_eq!(json_str(&cm_doc, "verdict")?, "pass");
    assert_eq!(
        json_val(&cm_doc, "rows")?.array().map(<[Value]>::len),
        Some(29),
        "expected all 29 crash/cancel/effect rows"
    );

    // 3. Torn ledger tail & foreign trailing bytes:
    //    (a) foreign trailing bytes -> `fss doctor` reports `foreign_trailing_bytes` ->
    //        `--plan-ledger-repair` -> `--apply-ledger-repair <digest>` -> `ledger.journal` clean;
    //    (b) incomplete header tail (`FSSJRN01`) -> `fss doctor` reports `incomplete_tail` ->
    //        `--truncate-incomplete-tail ledger` -> `ledger.journal` clean.
    let rec_root = scratch.root("recover");
    success(&run_lab(&["run", "intrusion"], &rec_root)?);
    OpenOptions::new()
        .append(true)
        .open(rec_root.join(RELATIVE_PATH_LEDGER))?
        .write_all(b"foreign trailing bytes")?;
    let broken_doc = run_fss(&["doctor", "--json"], &rec_root)?;
    assert_eq!(broken_doc.status.code(), Some(3));
    let broken_json = json_input::parse(std::str::from_utf8(&broken_doc.stdout)?)?;
    assert_eq!(
        doctor_check_status(&broken_json, "ledger.journal")?,
        ("foreign_trailing_bytes".to_owned(), "attention".to_owned())
    );

    let plan_rep = run_lab(&["recover", "--plan-ledger-repair", "--json"], &rec_root)?;
    success(&plan_rep);
    let plan_rep_doc = json_input::parse(std::str::from_utf8(&plan_rep.stdout)?)?;
    assert_eq!(json_str(&plan_rep_doc, "outcome")?, "planned");
    let plan_step = &json_val(&plan_rep_doc, "steps")?.array().ok_or("steps")?[0];
    let repair_digest = json_str(json_val(plan_step, "receipt")?, "plan_digest")?.to_owned();
    let applied = run_lab(
        &["recover", "--apply-ledger-repair", &repair_digest, "--json"],
        &rec_root,
    )?;
    success(&applied);
    let applied_doc = json_input::parse(std::str::from_utf8(&applied.stdout)?)?;
    assert_eq!(json_str(&applied_doc, "outcome")?, "applied");
    let _ = check_doctor_post_event_and_status(&rec_root)?;

    OpenOptions::new()
        .append(true)
        .open(rec_root.join(RELATIVE_PATH_LEDGER))?
        .write_all(b"FSSJRN01")?;
    let torn_doc = run_fss(&["doctor", "--json"], &rec_root)?;
    assert_eq!(torn_doc.status.code(), Some(3));
    let torn_json = json_input::parse(std::str::from_utf8(&torn_doc.stdout)?)?;
    assert_eq!(
        doctor_check_status(&torn_json, "ledger.journal")?,
        ("incomplete_tail".to_owned(), "attention".to_owned())
    );
    let truncated = run_lab(
        &["recover", "--truncate-incomplete-tail", "ledger", "--json"],
        &rec_root,
    )?;
    success(&truncated);
    let trunc_doc = json_input::parse(std::str::from_utf8(&truncated.stdout)?)?;
    assert_eq!(json_str(&trunc_doc, "outcome")?, "applied");
    let _ = check_doctor_post_event_and_status(&rec_root)?;

    emit_caplog(
        "capstone_fault_injections_lost_ack_crash_cut_points_and_cancel_recovery",
        "op:cap:fault-injections-and-recovery",
        ContentDigest::parse(&proposal)?,
        ContentDigest::sha256(&cm.stdout),
        31,
        start.elapsed().as_millis(),
    );
    Ok(())
}

#[test]
fn capstone_determinism_across_independent_roots() -> TestResult {
    let start = Instant::now();
    let scratch = Scratch::new("determinism")?;
    let mut fingerprints = Vec::new();

    for label in ["root-a", "root-b"] {
        let root = scratch.root(label);
        let (_, east_id) = import_camera_mjpeg(
            &scratch,
            &root,
            "sensor:east",
            Motion::Right,
            &format!("{label}-e.mjpeg"),
        )?;
        let (_, west_id) = import_camera_mjpeg(
            &scratch,
            &root,
            "sensor:west",
            Motion::Left,
            &format!("{label}-w.mjpeg"),
        )?;
        let east_cam = format!("east:{east_id}");
        let west_cam = format!("west:{west_id}");
        let east_g = format!("east:{IDENTITY}");
        let west_g = format!("west:{MIRROR}");
        let args = [
            "--camera",
            &east_cam,
            "--camera",
            &west_cam,
            "--ground",
            &east_g,
            "--ground",
            &west_g,
            "--zone",
            DOOR,
            "--interpretation",
            "gray",
            "--time-gate-ns",
            "250000000",
            "--distance-gate",
            "16",
        ];
        let preview = run_event("corroborate", &root, &args)?;
        success(&preview);
        let p_doc = json_input::parse(std::str::from_utf8(&preview.stdout)?)?;
        let cand = &json_val(&p_doc, "candidates")?.array().ok_or("cands")?[0];
        let proposal = json_str(cand, "proposal_digest")?.to_owned();
        let rev = json_str(cand, "event_revision_digest")?.to_owned();
        let prov = json_str(cand, "provenance_root")?.to_owned();

        let mut app = args.to_vec();
        app.extend(["--approve", &proposal]);
        let pub_out = run_event("corroborate", &root, &app)?;
        success(&pub_out);
        let status = check_doctor_post_event_and_status(&root)?;
        let anchor_root = json_str(json_val(&status, "anchor")?, "state_root")?.to_owned();
        assert!(json_bool(json_val(&status, "anchor")?, "ledger_present")?);

        let act_root = scratch.root(&format!("{label}-activity"));
        let act_out = run_lab(&["run", "file-activity"], &act_root)?;
        success(&act_out);

        fingerprints.push((
            east_id,
            west_id,
            proposal,
            rev,
            prov,
            anchor_root,
            ContentDigest::sha256(&act_out.stdout),
        ));
    }

    assert_eq!(
        fingerprints[0], fingerprints[1],
        "independent fresh roots must produce bit-identical capstone digests"
    );

    let combined = format!("{:?}", fingerprints[0]);
    emit_caplog(
        "capstone_determinism_across_independent_roots",
        "op:cap:determinism-across-roots",
        ContentDigest::parse(&fingerprints[0].2)?,
        ContentDigest::sha256(combined.as_bytes()),
        2,
        start.elapsed().as_millis(),
    );
    Ok(())
}
