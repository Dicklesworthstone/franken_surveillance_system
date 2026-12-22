#![forbid(unsafe_code)]
//! FSS-235 (`fss-x4a.24.35`): Direct Rust API, CLI binary (`fss`), and MCP stdio server (`fss-mcp`)
//! cross-surface transcript-equivalence harness over real binaries and real loopback relays.
//!
//! Covers:
//! 1. MCP `tools/list` crosswalk parity + 7-step read-only **bit-exact** parity on a shared root.
//! 2. 6-step adversarial fault/refusal **bit-exact** parity on a shared root.
//! 3. 11-step stateful cognitive mission lifecycle (session open, orient, investigate open/activate/
//!    cite/assess, alert plan preview, handoff, cold resume, advisory feedback, final orient) on
//!    3 isolated cloned roots.
//! 4. 12-step NS-9 lost-acknowledgement indeterminate-effect & owner-reconciliation rehearsal on
//!    3 isolated cloned roots with 3 independent real loopback TCP relays, proving zero resend
//!    and identical state/obligation/affordance/episode transitions across all 3 surfaces.

use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use fss_cli::diagnostic::escape_json_str;
use fss_cli::json_input::Value;
use fss_qual_sim::transcript_equivalence::{
    EquivalenceMode, McpStdioDriver, TRANSCRIPT_EQUIVALENCE_RECEIPT_DOMAIN,
    TranscriptEquivalenceError, run_cli_binary_surface, run_rust_api_surface,
    seal_equivalence_receipt, verify_three_surface_step,
};
use fss_core::{ContentDigest, TimestampNs};
use fss_reference::media_fixture::jpeg::{JpegConfig, Subsampling, encode_jpeg};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const SITE: &str = "site:fss235-equiv";
const PRINCIPAL: &str = "principal:local-operator";
const MIRROR: &str = "-1,0,96,0,1,0,0,0,1";
const CASE_ID: &str = "case:east-door-equiv";
const STOP_RULE: &str = "conclude once two independent cameras corroborate or refute entry";
const BOGUS_ANCHOR: &str = "anchor:0123456789abcdef:999:e2:abababababababababababababababababababababababababababababababab";

static SERIAL: Mutex<()> = Mutex::new(());

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

struct OwnedDir(PathBuf);
impl OwnedDir {
    fn new(name: &str) -> TestResult<Self> {
        for attempt in 0..100_u32 {
            let path = std::env::temp_dir().join(format!(
                "fss-235-equiv-{name}-{}-{attempt}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err("test temp dir exhausted".into())
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for OwnedDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> TestResult {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let target = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

fn now_ns() -> TestResult<u128> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos())
}

fn synthetic_mjpeg(rightward: bool) -> TestResult<Vec<u8>> {
    let (width, height) = (96_u32, 48_u32);
    let config = JpegConfig {
        quality: 90,
        subsampling: Subsampling::Grayscale,
        restart_interval: 0,
        custom_markers: Vec::new(),
    };
    let mut stream = Vec::new();
    for index in 0..14_usize {
        let mut pixels = vec![40_u8; (width * height) as usize];
        if index >= 3 {
            let left = if rightward {
                (index - 3) * 8
            } else {
                80 - (index - 3) * 8
            };
            for y in 8..24 {
                for x in left..left + 16 {
                    pixels[y * width as usize + x] = 220;
                }
            }
        }
        stream.extend(encode_jpeg(width, height, &pixels, &config)?);
    }
    Ok(stream)
}

fn assert_ok(output: &Output) {
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn extract_json_field(output: &Output, key: &str) -> TestResult<String> {
    let text = String::from_utf8(output.stdout.clone())?;
    let pattern = format!("\"{key}\":");
    let start = text
        .find(&pattern)
        .ok_or_else(|| format!("missing {key} in {text}"))?
        + pattern.len();
    let rest = &text[start..];
    Ok(match rest.strip_prefix('"') {
        Some(quoted) => quoted.split('"').next().unwrap_or_default().to_owned(),
        None => rest
            .split([',', '}', ']'])
            .next()
            .unwrap_or_default()
            .to_owned(),
    })
}

/// Builds one real deployment root with a corroborated published event via `fss-file` + `fss-event`.
fn build_corroborated_deployment(name: &str) -> TestResult<(OwnedDir, PathBuf, String)> {
    let dir = OwnedDir::new(name)?;
    let root = dir.path().join("deployment");
    let capture_start = now_ns()? - 10_000_000_000;

    let import_cam = |rightward: bool, sensor: &str| -> TestResult<String> {
        let input = dir.path().join(format!("{sensor}.mjpeg").replace(':', "-"));
        fs::write(&input, synthetic_mjpeg(rightward)?)?;
        let out = Command::new(fss_qual_sim::resolve_workspace_bin("fss-file"))
            .arg("import")
            .arg("--root")
            .arg(&root)
            .args(["--site", SITE, "--input"])
            .arg(&input)
            .args(["--sensor", sensor, "--stream", &format!("stream:{sensor}")])
            .args([
                "--receive-time-ns",
                &now_ns()?.to_string(),
                "--media-format",
                "mjpeg",
                "--capture-start-ns",
                &capture_start.to_string(),
                "--capture-uncertainty-ns",
                "1000000",
                "--assumed-fps",
                "10",
            ])
            .output()?;
        assert_ok(&out);
        Ok(String::from_utf8(out.stdout)?
            .lines()
            .find_map(|l| l.strip_prefix("import_identity=").map(str::to_owned))
            .ok_or("missing import_identity")?)
    };

    let east = format!("east:{}", import_cam(true, "sensor:east")?);
    let west = format!("west:{}", import_cam(false, "sensor:west")?);
    let west_ground = format!("west:{MIRROR}");
    let run_corroborate = |extra: &[&str]| -> TestResult<Output> {
        let mut cmd = Command::new(fss_qual_sim::resolve_workspace_bin("fss-event"));
        cmd.arg("corroborate")
            .arg("--root")
            .arg(&root)
            .args([
                "--site",
                SITE,
                "--camera",
                &east,
                "--camera",
                &west,
                "--ground",
                "east:1,0,0,0,1,0,0,0,1",
                "--ground",
                &west_ground,
                "--zone",
                "door:56,0,40,48",
                "--interpretation",
                "gray",
                "--time-gate-ns",
                "250000000",
                "--distance-gate",
                "16",
            ])
            .args(extra);
        Ok(cmd.output()?)
    };

    let prepared = run_corroborate(&[])?;
    assert_ok(&prepared);
    let proposal = extract_json_field(&prepared, "proposal_digest")?;
    let published = run_corroborate(&["--approve", &proposal])?;
    assert_ok(&published);
    let event_id = extract_json_field(&published, "event_id")?;
    Ok((dir, root, event_id))
}

struct LoopbackRelay {
    address: SocketAddr,
    connections: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl LoopbackRelay {
    fn spawn(reply: Option<&'static [u8]>) -> TestResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let connections = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (count, halt) = (connections.clone(), stop.clone());
        let handle = std::thread::spawn(move || {
            let received = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
            while !halt.load(Ordering::SeqCst) {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(2));
                    continue;
                };
                count.fetch_add(1, Ordering::SeqCst);
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                let mut req = Vec::new();
                let mut buf = [0_u8; 4096];
                while req.len() < 65_536 {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            req.extend_from_slice(&buf[..n]);
                            if let Some(end) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                                let cl = String::from_utf8_lossy(&req[..end])
                                    .split("\r\n")
                                    .find_map(|l| {
                                        l.strip_prefix("Content-Length: ").map(str::to_owned)
                                    })
                                    .and_then(|v| v.parse::<usize>().ok());
                                if cl.is_some_and(|n| req.len() >= end + 4 + n) {
                                    break;
                                }
                            }
                        }
                    }
                }
                if let Ok(mut guard) = received.lock() {
                    guard.push(req);
                }
                if let Some(bytes) = reply {
                    let _ = stream.write_all(bytes);
                }
            }
        });
        Ok(Self {
            address,
            connections,
            stop,
            handle: Some(handle),
        })
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

impl Drop for LoopbackRelay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn cli_argv(root: &Path, subcmd: &[&str], with_principal: bool) -> Vec<OsString> {
    let mut argv: Vec<OsString> = Vec::new();
    argv.push(OsString::from(subcmd[0]));
    if subcmd.len() > 1 && matches!(subcmd[0], "session") {
        argv.push(OsString::from(subcmd[1]));
        argv.push("--json".into());
        argv.push("--root".into());
        argv.push(root.as_os_str().to_owned());
        if with_principal {
            argv.push(format!("--principal={PRINCIPAL}").into());
        }
        for arg in &subcmd[2..] {
            argv.push(OsString::from(*arg));
        }
    } else {
        argv.push("--json".into());
        argv.push("--root".into());
        argv.push(root.as_os_str().to_owned());
        if with_principal {
            argv.push(format!("--principal={PRINCIPAL}").into());
        }
        for arg in &subcmd[1..] {
            argv.push(OsString::from(*arg));
        }
    }
    argv
}

fn field<'a>(v: &'a Value, path: &[&str]) -> TestResult<&'a Value> {
    let mut cur = v;
    for k in path {
        cur = cur
            .object()
            .and_then(|o| o.get(*k))
            .ok_or_else(|| format!("missing field {k}"))?;
    }
    Ok(cur)
}

fn text<'a>(v: &'a Value, path: &[&str]) -> TestResult<&'a str> {
    field(v, path)?
        .text()
        .ok_or_else(|| format!("non-string field {path:?}").into())
}

fn texts(v: &Value, path: &[&str]) -> TestResult<Vec<String>> {
    field(v, path)?
        .array()
        .ok_or("not array")?
        .iter()
        .map(|i| {
            i.text()
                .map(ToOwned::to_owned)
                .ok_or_else(|| "non-str".into())
        })
        .collect()
}

fn case_draft_json() -> String {
    format!(
        r#"{{"caseId":"{CASE_ID}","question":"Did a person enter through the door?","decisionInformed":"Whether to alert the owner","hypotheses":[{{"hypothesisId":"h:intruder","description":"A person entered through the door","predictions":["both cameras see the same ground track"]}},{{"hypothesisId":"h:artifact","description":"A lighting or compression artifact on one camera","predictions":["only one camera sees motion"]}}],"knowns":[],"unknowns":[{{"statementId":"u:identity","text":"Who the person is"}}],"discriminators":[{{"discriminatorId":"d:second-camera","description":"The west camera ground track at the same time","separates":["h:intruder","h:artifact"],"expectedOutcomes":["a matching ground track","no motion"]}}],"probes":["probe:west-camera"],"stopRules":["{STOP_RULE}"],"decisionWindowNs":3600000000000}}"#
    )
}

fn plaintext_approval() -> String {
    ContentDigest::sha256(b"owner approves plaintext loopback relay for fss-235").to_text()
}

#[test]
fn fss_235_crosswalk_discovery_and_shared_root_bit_exact_parity() -> TestResult {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let start = Instant::now();
    let (_dir, root, event_id) = build_corroborated_deployment("shared-readonly")?;
    let fss_bin = &fss_qual_sim::resolve_workspace_bin("fss");
    let mcp_bin = &fss_qual_sim::resolve_workspace_bin("fss-mcp");

    let mut mcp = McpStdioDriver::spawn_and_initialize(mcp_bin, &root, PRINCIPAL)?;
    let crosswalk = mcp.audit_tools_list_crosswalk_parity()?;
    assert!(crosswalk.zero_unregistered_verbs);
    assert!(crosswalk.scope_override_hardened);
    assert!(crosswalk.advertised_mcp_tools >= 14);

    let mut verified_steps = Vec::new();

    // 1. session_orient (brief)
    let argv = cli_argv(&root, &["session", "orient", "--view", "brief"], true);
    let r = run_rust_api_surface("orient-brief", &argv)?;
    let c = run_cli_binary_surface(fss_bin, "orient-brief", &argv)?;
    let m = mcp.call_tool("orient-brief", "session_orient", r#"{"view":"brief"}"#)?;
    let (orient_val, _, _, s1) = verify_three_surface_step(
        "orient-brief",
        EquivalenceMode::BitExactSharedRoot,
        &r,
        &c,
        &m,
    )?;
    assert!(r.succeeded);
    let head_anchor = texts(&orient_val, &["proofPointers"])?
        .into_iter()
        .find(|p| p.starts_with("anchor:"))
        .ok_or("missing anchor: proofPointer in orient response")?;
    verified_steps.push(s1);

    // 2. session_orient (pulse)
    let argv = cli_argv(&root, &["session", "orient", "--view", "pulse"], true);
    let r = run_rust_api_surface("orient-pulse", &argv)?;
    let c = run_cli_binary_surface(fss_bin, "orient-pulse", &argv)?;
    let m = mcp.call_tool("orient-pulse", "session_orient", r#"{"view":"pulse"}"#)?;
    let (_, _, _, s2) = verify_three_surface_step(
        "orient-pulse",
        EquivalenceMode::BitExactSharedRoot,
        &r,
        &c,
        &m,
    )?;
    verified_steps.push(s2);

    // 3. query (events)
    let argv = cli_argv(
        &root,
        &["query", "--target", "events", "--max-entries", "5"],
        true,
    );
    let r = run_rust_api_surface("query-events", &argv)?;
    let c = run_cli_binary_surface(fss_bin, "query-events", &argv)?;
    let m = mcp.call_tool(
        "query-events",
        "query",
        r#"{"target":"events","max_entries":5}"#,
    )?;
    let (_, _, _, s3) = verify_three_surface_step(
        "query-events",
        EquivalenceMode::BitExactSharedRoot,
        &r,
        &c,
        &m,
    )?;
    verified_steps.push(s3);

    // 4. explain (why)
    let argv = cli_argv(
        &root,
        &[
            "explain",
            "--event-id",
            &event_id,
            "--view",
            "decision_diff",
        ],
        true,
    );
    let r = run_rust_api_surface("explain-why", &argv)?;
    let c = run_cli_binary_surface(fss_bin, "explain-why", &argv)?;
    let m = mcp.call_tool(
        "explain-why",
        "explain",
        &format!(
            r#"{{"event_id":"{}","view":"decision_diff"}}"#,
            escape_json_str(&event_id)
        ),
    )?;
    let (_, _, _, s4) = verify_three_surface_step(
        "explain-why",
        EquivalenceMode::BitExactSharedRoot,
        &r,
        &c,
        &m,
    )?;
    verified_steps.push(s4);

    // 5. explain (why_not)
    let argv = cli_argv(
        &root,
        &[
            "explain",
            "--event-id",
            &event_id,
            "--question",
            "why_not",
            "--view",
            "decision_diff",
        ],
        true,
    );
    let r = run_rust_api_surface("explain-why-not", &argv)?;
    let c = run_cli_binary_surface(fss_bin, "explain-why-not", &argv)?;
    let m = mcp.call_tool(
        "explain-why-not",
        "explain",
        &format!(
            r#"{{"event_id":"{}","question":"why_not","view":"decision_diff"}}"#,
            escape_json_str(&event_id)
        ),
    )?;
    let (_, _, _, s5) = verify_three_surface_step(
        "explain-why-not",
        EquivalenceMode::BitExactSharedRoot,
        &r,
        &c,
        &m,
    )?;
    verified_steps.push(s5);

    // 6. session_follow (since current head anchor)
    let argv = cli_argv(
        &root,
        &[
            "session",
            "follow",
            "--since",
            &head_anchor,
            "--view",
            "pulse",
        ],
        true,
    );
    let r = run_rust_api_surface("follow-head", &argv)?;
    let c = run_cli_binary_surface(fss_bin, "follow-head", &argv)?;
    let m = mcp.call_tool(
        "follow-head",
        "session_follow",
        &format!(
            r#"{{"since":"{}","view":"pulse"}}"#,
            escape_json_str(&head_anchor)
        ),
    )?;
    let (_, _, _, s6) = verify_three_surface_step(
        "follow-head",
        EquivalenceMode::BitExactSharedRoot,
        &r,
        &c,
        &m,
    )?;
    verified_steps.push(s6);

    // 7. doctor
    let argv = cli_argv(&root, &["doctor"], false);
    let r = run_rust_api_surface("doctor", &argv)?;
    let c = run_cli_binary_surface(fss_bin, "doctor", &argv)?;
    let m = mcp.call_tool("doctor", "doctor", "{}")?;
    let (_, _, _, s7) =
        verify_three_surface_step("doctor", EquivalenceMode::BitExactSharedRoot, &r, &c, &m)?;
    verified_steps.push(s7);

    assert_eq!(mcp.close_cleanly()?, 0);

    let receipt = seal_equivalence_receipt(
        "fss_235_shared_root_bit_exact",
        23501,
        TimestampNs(100),
        Some(crosswalk.clone()),
        verified_steps,
    );
    assert!(receipt.verify().is_ok());
    assert_eq!(
        receipt.rust_api_transcript_digest,
        receipt.cli_binary_transcript_digest
    );
    assert_eq!(
        receipt.rust_api_transcript_digest,
        receipt.mcp_stdio_transcript_digest
    );

    // Tamper checks fail closed!
    let mut tampered = receipt.clone();
    tampered.seed = 99999;
    assert_eq!(
        tampered.verify(),
        Err(TranscriptEquivalenceError::ReceiptTampered)
    );

    emit_caplog(
        "fss_235_crosswalk_discovery_and_shared_root_bit_exact_parity",
        start.elapsed().as_millis(),
        &format!(
            "{{\"domain\":\"{}\",\"advertised_mcp_tools\":{},\"bit_exact_steps\":{},\"transcript_digest\":\"{}\",\"receipt_digest\":\"{}\"}}",
            TRANSCRIPT_EQUIVALENCE_RECEIPT_DOMAIN,
            crosswalk.advertised_mcp_tools,
            receipt.steps.len(),
            receipt.rust_api_transcript_digest,
            receipt.receipt_digest
        ),
    );
    Ok(())
}

#[test]
fn fss_235_fault_and_refusal_three_surface_bit_exact_parity() -> TestResult {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let start = Instant::now();
    let (_dir, root, _event_id) = build_corroborated_deployment("fault-parity")?;
    let fss_bin = &fss_qual_sim::resolve_workspace_bin("fss");
    let mcp_bin = &fss_qual_sim::resolve_workspace_bin("fss-mcp");
    let mut mcp = McpStdioDriver::spawn_and_initialize(mcp_bin, &root, PRINCIPAL)?;

    let cases: [(&str, Vec<OsString>, &str, String); 6] = [
        (
            "fault-explain-missing-event",
            cli_argv(&root, &["explain", "--event-id", "event:missing-999"], true),
            "explain",
            r#"{"event_id":"event:missing-999"}"#.to_owned(),
        ),
        (
            "fault-resume-missing-handoff",
            cli_argv(
                &root,
                &["session", "resume", "--handoff", "handoff:missing-999"],
                true,
            ),
            "session_resume",
            r#"{"handoff":"handoff:missing-999"}"#.to_owned(),
        ),
        (
            "fault-handoff-missing-session",
            cli_argv(
                &root,
                &["handoff", "--session", "session:missing-999"],
                true,
            ),
            "handoff",
            r#"{"session":"session:missing-999"}"#.to_owned(),
        ),
        (
            "fault-follow-unknown-anchor",
            cli_argv(&root, &["session", "follow", "--since", BOGUS_ANCHOR], true),
            "session_follow",
            format!(r#"{{"since":"{BOGUS_ANCHOR}"}}"#),
        ),
        (
            "fault-query-stale-anchor",
            cli_argv(&root, &["query", "--anchor", BOGUS_ANCHOR], true),
            "query",
            format!(r#"{{"anchor":"{BOGUS_ANCHOR}"}}"#),
        ),
        (
            "fault-wait-missing-operation",
            cli_argv(
                &root,
                &[
                    "wait",
                    "--operation",
                    "op:missing-999",
                    "--deadline-ms",
                    "50",
                ],
                true,
            ),
            "wait",
            r#"{"operation_id":"op:missing-999","deadline_ms":50}"#.to_owned(),
        ),
    ];

    let mut steps = Vec::new();
    for (label, argv, tool, args_json) in &cases {
        let r = run_rust_api_surface(label, argv)?;
        let c = run_cli_binary_surface(fss_bin, label, argv)?;
        let m = mcp.call_tool(label, tool, args_json)?;
        assert!(!r.succeeded, "{label}: expected refusal on Rust API");
        assert!(!c.succeeded, "{label}: expected refusal on CLI binary");
        assert!(!m.succeeded, "{label}: expected refusal/isError on MCP");
        let (_, _, _, verified) =
            verify_three_surface_step(label, EquivalenceMode::BitExactSharedRoot, &r, &c, &m)?;
        assert!(
            verified.error_id.is_some(),
            "{label}: must expose registered errorId"
        );
        steps.push(verified);
    }

    assert_eq!(mcp.close_cleanly()?, 0);
    let receipt = seal_equivalence_receipt(
        "fss_235_fault_refusal_parity",
        23502,
        TimestampNs(200),
        None,
        steps,
    );
    assert!(receipt.verify().is_ok());

    emit_caplog(
        "fss_235_fault_and_refusal_three_surface_bit_exact_parity",
        start.elapsed().as_millis(),
        &format!(
            "{{\"fault_steps_verified\":{},\"all_surfaces_refused_identically\":true,\"transcript_digest\":\"{}\"}}",
            receipt.steps.len(),
            receipt.rust_api_transcript_digest
        ),
    );
    Ok(())
}

#[test]
fn fss_235_stateful_mission_lifecycle_three_surface_equivalence() -> TestResult {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let start = Instant::now();
    let (base_dir, base_root, event_id) = build_corroborated_deployment("stateful-mission")?;
    let root_rust = base_dir.path().join("clone_rust");
    let root_cli = base_dir.path().join("clone_cli");
    let root_mcp = base_dir.path().join("clone_mcp");
    copy_dir_recursive(&base_root, &root_rust)?;
    copy_dir_recursive(&base_root, &root_cli)?;
    copy_dir_recursive(&base_root, &root_mcp)?;

    let fss_bin = &fss_qual_sim::resolve_workspace_bin("fss");
    let mcp_bin = &fss_qual_sim::resolve_workspace_bin("fss-mcp");
    let mut mcp = McpStdioDriver::spawn_and_initialize(mcp_bin, &root_mcp, PRINCIPAL)?;

    let relay_rust =
        LoopbackRelay::spawn(Some(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n"))?;
    let relay_cli =
        LoopbackRelay::spawn(Some(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n"))?;
    let relay_mcp =
        LoopbackRelay::spawn(Some(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n"))?;
    let approval = plaintext_approval();

    let case_json = case_draft_json();
    let case_file = base_dir.path().join("case_draft.json");
    fs::write(&case_file, &case_json)?;
    let case_path = case_file.to_string_lossy().into_owned();

    let mut steps = Vec::new();

    // 1. explain -> grab event revision digest (identical across all 3 clones)
    let r = run_rust_api_surface(
        "explain-init",
        &cli_argv(&root_rust, &["explain", "--event-id", &event_id], true),
    )?;
    let c = run_cli_binary_surface(
        fss_bin,
        "explain-init",
        &cli_argv(&root_cli, &["explain", "--event-id", &event_id], true),
    )?;
    let m = mcp.call_tool(
        "explain-init",
        "explain",
        &format!(r#"{{"event_id":"{}"}}"#, escape_json_str(&event_id)),
    )?;
    let (ev_val, _, _, s) = verify_three_surface_step(
        "explain-init",
        EquivalenceMode::CanonicalSemanticClonedRoots,
        &r,
        &c,
        &m,
    )?;
    steps.push(s);
    let rev_digest = text(
        &field(&ev_val, &["payload", "evidenceHandles"])?
            .array()
            .ok_or("handles")?[0],
        &["objectDigest"],
    )?
    .to_owned();

    // 2. session open
    let open_args = |root: &Path| {
        cli_argv(
            root,
            &[
                "session",
                "open",
                "--mission-text",
                "Protect the door.",
                "--objective",
                "Corroborate and assess entry.",
                "--view",
                "epistemic_map",
                "--budget-tokens",
                "64000",
            ],
            true,
        )
    };
    let r = run_rust_api_surface("session-open", &open_args(&root_rust))?;
    let c = run_cli_binary_surface(fss_bin, "session-open", &open_args(&root_cli))?;
    let m = mcp.call_tool(
        "session-open",
        "session_open",
        r#"{"mission":"Protect the door.","objective":"Corroborate and assess entry.","view":"epistemic_map","budget_tokens":64000}"#,
    )?;
    let (vr, vc, vm, s) = verify_three_surface_step(
        "session-open",
        EquivalenceMode::CanonicalSemanticClonedRoots,
        &r,
        &c,
        &m,
    )?;
    steps.push(s);
    let sess_r = text(&vr, &["sessionId"])?.to_owned();
    let sess_c = text(&vc, &["sessionId"])?.to_owned();
    let sess_m = text(&vm, &["sessionId"])?.to_owned();

    // 3. session orient bound to session
    let r = run_rust_api_surface(
        "orient-session",
        &cli_argv(
            &root_rust,
            &["session", "orient", "--session", &sess_r],
            true,
        ),
    )?;
    let c = run_cli_binary_surface(
        fss_bin,
        "orient-session",
        &cli_argv(
            &root_cli,
            &["session", "orient", "--session", &sess_c],
            true,
        ),
    )?;
    let m = mcp.call_tool(
        "orient-session",
        "session_orient",
        &format!(r#"{{"session":"{}"}}"#, escape_json_str(&sess_m)),
    )?;
    let (_, _, _, s) = verify_three_surface_step(
        "orient-session",
        EquivalenceMode::CanonicalSemanticClonedRoots,
        &r,
        &c,
        &m,
    )?;
    steps.push(s);

    // 4. investigate open
    let r = run_rust_api_surface(
        "investigate-open",
        &cli_argv(
            &root_rust,
            &[
                "investigate",
                "--session",
                &sess_r,
                "--transition",
                "open",
                "--case-file",
                &case_path,
            ],
            true,
        ),
    )?;
    let c = run_cli_binary_surface(
        fss_bin,
        "investigate-open",
        &cli_argv(
            &root_cli,
            &[
                "investigate",
                "--session",
                &sess_c,
                "--transition",
                "open",
                "--case-file",
                &case_path,
            ],
            true,
        ),
    )?;
    let m = mcp.call_tool(
        "investigate-open",
        "investigate",
        &format!(
            r#"{{"session":"{}","transition":"open","draft":{case_json}}}"#,
            escape_json_str(&sess_m)
        ),
    )?;
    let (vr, vc, vm, s) = verify_three_surface_step(
        "investigate-open",
        EquivalenceMode::CanonicalSemanticClonedRoots,
        &r,
        &c,
        &m,
    )?;
    steps.push(s);
    let head_r = text(&vr, &["decisionFingerprint"])?.to_owned();
    let head_c = text(&vc, &["decisionFingerprint"])?.to_owned();
    let head_m = text(&vm, &["decisionFingerprint"])?.to_owned();

    // 5. investigate activate
    let r = run_rust_api_surface(
        "investigate-activate",
        &cli_argv(
            &root_rust,
            &[
                "investigate",
                "--session",
                &sess_r,
                "--transition",
                "activate",
                "--case",
                CASE_ID,
                "--expected",
                &head_r,
            ],
            true,
        ),
    )?;
    let c = run_cli_binary_surface(
        fss_bin,
        "investigate-activate",
        &cli_argv(
            &root_cli,
            &[
                "investigate",
                "--session",
                &sess_c,
                "--transition",
                "activate",
                "--case",
                CASE_ID,
                "--expected",
                &head_c,
            ],
            true,
        ),
    )?;
    let m = mcp.call_tool(
        "investigate-activate",
        "investigate",
        &format!(
            r#"{{"session":"{}","transition":"activate","case":"{CASE_ID}","expected":"{}"}}"#,
            escape_json_str(&sess_m),
            escape_json_str(&head_m)
        ),
    )?;
    let (vr, vc, vm, s) = verify_three_surface_step(
        "investigate-activate",
        EquivalenceMode::CanonicalSemanticClonedRoots,
        &r,
        &c,
        &m,
    )?;
    steps.push(s);
    let head_r = text(&vr, &["decisionFingerprint"])?.to_owned();
    let head_c = text(&vc, &["decisionFingerprint"])?.to_owned();
    let head_m = text(&vm, &["decisionFingerprint"])?.to_owned();

    // 6. investigate cite support
    let r = run_rust_api_surface(
        "investigate-cite",
        &cli_argv(
            &root_rust,
            &[
                "investigate",
                "--session",
                &sess_r,
                "--transition",
                "cite",
                "--case",
                CASE_ID,
                "--expected",
                &head_r,
                "--hypothesis",
                "h:intruder",
                "--evidence",
                &rev_digest,
                "--side",
                "support",
            ],
            true,
        ),
    )?;
    let c = run_cli_binary_surface(
        fss_bin,
        "investigate-cite",
        &cli_argv(
            &root_cli,
            &[
                "investigate",
                "--session",
                &sess_c,
                "--transition",
                "cite",
                "--case",
                CASE_ID,
                "--expected",
                &head_c,
                "--hypothesis",
                "h:intruder",
                "--evidence",
                &rev_digest,
                "--side",
                "support",
            ],
            true,
        ),
    )?;
    let m = mcp.call_tool(
        "investigate-cite",
        "investigate",
        &format!(
            r#"{{"session":"{}","transition":"cite","case":"{CASE_ID}","expected":"{}","hypothesis":"h:intruder","evidence":"{}","side":"support"}}"#,
            escape_json_str(&sess_m),
            escape_json_str(&head_m),
            escape_json_str(&rev_digest)
        ),
    )?;
    let (vr, vc, vm, s) = verify_three_surface_step(
        "investigate-cite",
        EquivalenceMode::CanonicalSemanticClonedRoots,
        &r,
        &c,
        &m,
    )?;
    steps.push(s);
    let head_r = text(&vr, &["decisionFingerprint"])?.to_owned();
    let head_c = text(&vc, &["decisionFingerprint"])?.to_owned();
    let head_m = text(&vm, &["decisionFingerprint"])?.to_owned();

    // 7. investigate assess supported
    let r = run_rust_api_surface(
        "investigate-assess",
        &cli_argv(
            &root_rust,
            &[
                "investigate",
                "--session",
                &sess_r,
                "--transition",
                "assess",
                "--case",
                CASE_ID,
                "--expected",
                &head_r,
                "--hypothesis",
                "h:intruder",
                "--disposition",
                "supported",
                "--evidence",
                &rev_digest,
            ],
            true,
        ),
    )?;
    let c = run_cli_binary_surface(
        fss_bin,
        "investigate-assess",
        &cli_argv(
            &root_cli,
            &[
                "investigate",
                "--session",
                &sess_c,
                "--transition",
                "assess",
                "--case",
                CASE_ID,
                "--expected",
                &head_c,
                "--hypothesis",
                "h:intruder",
                "--disposition",
                "supported",
                "--evidence",
                &rev_digest,
            ],
            true,
        ),
    )?;
    let m = mcp.call_tool(
        "investigate-assess",
        "investigate",
        &format!(
            r#"{{"session":"{}","transition":"assess","case":"{CASE_ID}","expected":"{}","hypothesis":"h:intruder","disposition":"supported","evidence":"{}"}}"#,
            escape_json_str(&sess_m),
            escape_json_str(&head_m),
            escape_json_str(&rev_digest)
        ),
    )?;
    let (_, _, _, s) = verify_three_surface_step(
        "investigate-assess",
        EquivalenceMode::CanonicalSemanticClonedRoots,
        &r,
        &c,
        &m,
    )?;
    steps.push(s);

    // 8. plan alert preview (cognition only, zero network sends!)
    let rr_addr = relay_rust.address.to_string();
    let rc_addr = relay_cli.address.to_string();
    let rm_addr = relay_mcp.address.to_string();
    let r = run_rust_api_surface(
        "plan-preview",
        &cli_argv(
            &root_rust,
            &[
                "plan",
                "--session",
                &sess_r,
                "--intent",
                "alert",
                "--event-id",
                &event_id,
                "--relay",
                &rr_addr,
                "--path",
                "/fss/alert",
                "--plaintext-approval",
                &approval,
                "--deadline-ms",
                "5000",
                "--case",
                CASE_ID,
            ],
            true,
        ),
    )?;
    let c = run_cli_binary_surface(
        fss_bin,
        "plan-preview",
        &cli_argv(
            &root_cli,
            &[
                "plan",
                "--session",
                &sess_c,
                "--intent",
                "alert",
                "--event-id",
                &event_id,
                "--relay",
                &rc_addr,
                "--path",
                "/fss/alert",
                "--plaintext-approval",
                &approval,
                "--deadline-ms",
                "5000",
                "--case",
                CASE_ID,
            ],
            true,
        ),
    )?;
    let m = mcp.call_tool(
        "plan-preview",
        "plan",
        &format!(
            r#"{{"intent":"alert","session":"{}","event_id":"{}","relay":"{}","path":"/fss/alert","plaintext_approval":"{}","deadline_ms":5000,"case":"{CASE_ID}"}}"#,
            escape_json_str(&sess_m),
            escape_json_str(&event_id),
            escape_json_str(&rm_addr),
            escape_json_str(&approval)
        ),
    )?;
    let (_, _, _, s) = verify_three_surface_step(
        "plan-preview",
        EquivalenceMode::CanonicalSemanticClonedRoots,
        &r,
        &c,
        &m,
    )?;
    assert_eq!(relay_rust.connections(), 0);
    assert_eq!(relay_cli.connections(), 0);
    assert_eq!(relay_mcp.connections(), 0);
    steps.push(s);

    // 9. handoff
    let r = run_rust_api_surface(
        "handoff",
        &cli_argv(
            &root_rust,
            &["handoff", "--session", &sess_r, "--note", "shift-change"],
            true,
        ),
    )?;
    let c = run_cli_binary_surface(
        fss_bin,
        "handoff",
        &cli_argv(
            &root_cli,
            &["handoff", "--session", &sess_c, "--note", "shift-change"],
            true,
        ),
    )?;
    let m = mcp.call_tool(
        "handoff",
        "handoff",
        &format!(
            r#"{{"session":"{}","note":"shift-change"}}"#,
            escape_json_str(&sess_m)
        ),
    )?;
    let (vr, vc, vm, s) = verify_three_surface_step(
        "handoff",
        EquivalenceMode::CanonicalSemanticClonedRoots,
        &r,
        &c,
        &m,
    )?;
    steps.push(s);
    let h_r = text(&vr, &["payload", "handoffId"])?.to_owned();
    let h_c = text(&vc, &["payload", "handoffId"])?.to_owned();
    let h_m = text(&vm, &["payload", "handoffId"])?.to_owned();

    // 10. session resume
    let r = run_rust_api_surface(
        "session-resume",
        &cli_argv(&root_rust, &["session", "resume", "--handoff", &h_r], true),
    )?;
    let c = run_cli_binary_surface(
        fss_bin,
        "session-resume",
        &cli_argv(&root_cli, &["session", "resume", "--handoff", &h_c], true),
    )?;
    let m = mcp.call_tool(
        "session-resume",
        "session_resume",
        &format!(r#"{{"handoff":"{}"}}"#, escape_json_str(&h_m)),
    )?;
    let (_, _, _, s) = verify_three_surface_step(
        "session-resume",
        EquivalenceMode::CanonicalSemanticClonedRoots,
        &r,
        &c,
        &m,
    )?;
    steps.push(s);

    // 11. feedback (advisory only, never mutates policy!)
    let target = format!("event:{event_id}");
    let r = run_rust_api_surface(
        "feedback",
        &cli_argv(
            &root_rust,
            &[
                "feedback",
                "--session",
                &sess_r,
                "--target",
                &target,
                "--kind",
                "helpful",
                "--statement",
                "Corroboration matched ground geometry.",
                "--supporting",
                &rev_digest,
                "--disposition",
                "record_only",
            ],
            true,
        ),
    )?;
    let c = run_cli_binary_surface(
        fss_bin,
        "feedback",
        &cli_argv(
            &root_cli,
            &[
                "feedback",
                "--session",
                &sess_c,
                "--target",
                &target,
                "--kind",
                "helpful",
                "--statement",
                "Corroboration matched ground geometry.",
                "--supporting",
                &rev_digest,
                "--disposition",
                "record_only",
            ],
            true,
        ),
    )?;
    let m = mcp.call_tool(
        "feedback",
        "feedback",
        &format!(
            r#"{{"session":"{}","target":"{}","kind":"helpful","statement":"Corroboration matched ground geometry.","supporting":["{}"],"disposition":"record_only"}}"#,
            escape_json_str(&sess_m),
            escape_json_str(&target),
            escape_json_str(&rev_digest)
        ),
    )?;
    let (_, _, _, s) = verify_three_surface_step(
        "feedback",
        EquivalenceMode::CanonicalSemanticClonedRoots,
        &r,
        &c,
        &m,
    )?;
    steps.push(s);

    assert_eq!(mcp.close_cleanly()?, 0);
    let receipt = seal_equivalence_receipt(
        "fss_235_stateful_mission_lifecycle",
        23503,
        TimestampNs(300),
        None,
        steps,
    );
    assert!(receipt.verify().is_ok());

    emit_caplog(
        "fss_235_stateful_mission_lifecycle_three_surface_equivalence",
        start.elapsed().as_millis(),
        &format!(
            "{{\"lifecycle_steps_verified\":{},\"plan_preview_zero_network_sends\":true,\"transcript_digest\":\"{}\"}}",
            receipt.steps.len(),
            receipt.rust_api_transcript_digest
        ),
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn fss_235_ns9_lost_ack_indeterminate_reconcile_three_surface_equivalence() -> TestResult {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let start = Instant::now();
    let (base_dir, base_root, event_id) = build_corroborated_deployment("ns9-lost-ack")?;
    let root_rust = base_dir.path().join("clone_rust");
    let root_cli = base_dir.path().join("clone_cli");
    let root_mcp = base_dir.path().join("clone_mcp");
    copy_dir_recursive(&base_root, &root_rust)?;
    copy_dir_recursive(&base_root, &root_cli)?;
    copy_dir_recursive(&base_root, &root_mcp)?;

    let fss_bin = &fss_qual_sim::resolve_workspace_bin("fss");
    let mcp_bin = &fss_qual_sim::resolve_workspace_bin("fss-mcp");
    let mut mcp = McpStdioDriver::spawn_and_initialize(mcp_bin, &root_mcp, PRINCIPAL)?;

    // Three independent relays that drop connection WITHOUT returning HTTP ACK (NS-9!).
    let relay_rust = LoopbackRelay::spawn(None)?;
    let relay_cli = LoopbackRelay::spawn(None)?;
    let relay_mcp = LoopbackRelay::spawn(None)?;
    let rr_addr = relay_rust.address.to_string();
    let rc_addr = relay_cli.address.to_string();
    let rm_addr = relay_mcp.address.to_string();
    let approval = plaintext_approval();

    let mut steps = Vec::new();

    // 1. session open
    let open_args = |root: &Path| {
        cli_argv(
            root,
            &[
                "session",
                "open",
                "--mission-text",
                "Protect the door.",
                "--objective",
                "Alert the owner on corroborated entry.",
            ],
            true,
        )
    };
    let r = run_rust_api_surface("ns9-open", &open_args(&root_rust))?;
    let c = run_cli_binary_surface(fss_bin, "ns9-open", &open_args(&root_cli))?;
    let m = mcp.call_tool(
        "ns9-open",
        "session_open",
        r#"{"mission":"Protect the door.","objective":"Alert the owner on corroborated entry."}"#,
    )?;
    let (vr, vc, vm, s) = verify_three_surface_step(
        "ns9-open",
        EquivalenceMode::CanonicalSemanticClonedRoots,
        &r,
        &c,
        &m,
    )?;
    steps.push(s);
    let sess_r = text(&vr, &["sessionId"])?.to_owned();
    let sess_c = text(&vc, &["sessionId"])?.to_owned();
    let sess_m = text(&vm, &["sessionId"])?.to_owned();

    // 2. plan preview
    let plan_cli = |root: &Path, sess: &str, addr: &str, approve: Option<&str>| {
        let mut args = vec![
            "plan",
            "--session",
            sess,
            "--intent",
            "alert",
            "--event-id",
            event_id.as_str(),
            "--relay",
            addr,
            "--path",
            "/fss/alert",
            "--plaintext-approval",
            approval.as_str(),
            "--deadline-ms",
            "5000",
        ];
        if let Some(a) = approve {
            args.push("--approve");
            args.push(a);
        }
        cli_argv(root, &args, true)
    };
    let r = run_rust_api_surface(
        "ns9-plan-preview",
        &plan_cli(&root_rust, &sess_r, &rr_addr, None),
    )?;
    let c = run_cli_binary_surface(
        fss_bin,
        "ns9-plan-preview",
        &plan_cli(&root_cli, &sess_c, &rc_addr, None),
    )?;
    let m = mcp.call_tool(
        "ns9-plan-preview",
        "plan",
        &format!(
            r#"{{"intent":"alert","session":"{}","event_id":"{}","relay":"{}","path":"/fss/alert","plaintext_approval":"{}","deadline_ms":5000}}"#,
            escape_json_str(&sess_m),
            escape_json_str(&event_id),
            escape_json_str(&rm_addr),
            escape_json_str(&approval)
        ),
    )?;
    let (vr, vc, vm, s) = verify_three_surface_step(
        "ns9-plan-preview",
        EquivalenceMode::CanonicalSemanticClonedRoots,
        &r,
        &c,
        &m,
    )?;
    steps.push(s);
    let plan_r = text(&vr, &["payload", "planId"])?.to_owned();
    let plan_c = text(&vc, &["payload", "planId"])?.to_owned();
    let plan_m = text(&vm, &["payload", "planId"])?.to_owned();
    let p_app_r = texts(&vr, &["proofPointers"])?[2].clone();
    let p_app_c = texts(&vc, &["proofPointers"])?[2].clone();
    let p_app_m = texts(&vm, &["proofPointers"])?[2].clone();

    // 3. plan approve (prepare)
    let r = run_rust_api_surface(
        "ns9-plan-approve",
        &plan_cli(&root_rust, &sess_r, &rr_addr, Some(&p_app_r)),
    )?;
    let c = run_cli_binary_surface(
        fss_bin,
        "ns9-plan-approve",
        &plan_cli(&root_cli, &sess_c, &rc_addr, Some(&p_app_c)),
    )?;
    let m = mcp.call_tool(
        "ns9-plan-approve",
        "plan",
        &format!(
            r#"{{"intent":"alert","session":"{}","event_id":"{}","relay":"{}","path":"/fss/alert","plaintext_approval":"{}","deadline_ms":5000,"approve":"{}"}}"#,
            escape_json_str(&sess_m),
            escape_json_str(&event_id),
            escape_json_str(&rm_addr),
            escape_json_str(&approval),
            escape_json_str(&p_app_m)
        ),
    )?;
    let (vr, vc, vm, s) = verify_three_surface_step(
        "ns9-plan-approve",
        EquivalenceMode::CanonicalSemanticClonedRoots,
        &r,
        &c,
        &m,
    )?;
    steps.push(s);
    let disp_r = texts(&vr, &["proofPointers"])?
        .last()
        .cloned()
        .ok_or("disp r")?;
    let disp_c = texts(&vc, &["proofPointers"])?
        .last()
        .cloned()
        .ok_or("disp c")?;
    let disp_m = texts(&vm, &["proofPointers"])?
        .last()
        .cloned()
        .ok_or("disp m")?;

    // 4. commit -> lost ACK -> ERR-EFFECT-INDETERMINATE-001 across ALL 3 surfaces!
    let r = run_rust_api_surface(
        "ns9-commit-lost-ack",
        &cli_argv(
            &root_rust,
            &["commit", "--plan", &plan_r, "--approve", &disp_r],
            true,
        ),
    )?;
    let c = run_cli_binary_surface(
        fss_bin,
        "ns9-commit-lost-ack",
        &cli_argv(
            &root_cli,
            &["commit", "--plan", &plan_c, "--approve", &disp_c],
            true,
        ),
    )?;
    let m = mcp.call_tool(
        "ns9-commit-lost-ack",
        "commit",
        &format!(
            r#"{{"intent":"dispatch","plan":"{}","approve":"{}"}}"#,
            escape_json_str(&plan_m),
            escape_json_str(&disp_m)
        ),
    )?;
    let (_, _, _, s) = verify_three_surface_step(
        "ns9-commit-lost-ack",
        EquivalenceMode::CanonicalSemanticClonedRoots,
        &r,
        &c,
        &m,
    )?;
    assert_eq!(s.error_id.as_deref(), Some("ERR-EFFECT-INDETERMINATE-001"));
    assert_eq!(relay_rust.connections(), 1);
    assert_eq!(relay_cli.connections(), 1);
    assert_eq!(relay_mcp.connections(), 1);
    steps.push(s);

    // 5. handoff carries indeterminate effect + open obligation
    let r = run_rust_api_surface(
        "ns9-handoff",
        &cli_argv(&root_rust, &["handoff", "--session", &sess_r], true),
    )?;
    let c = run_cli_binary_surface(
        fss_bin,
        "ns9-handoff",
        &cli_argv(&root_cli, &["handoff", "--session", &sess_c], true),
    )?;
    let m = mcp.call_tool(
        "ns9-handoff",
        "handoff",
        &format!(r#"{{"session":"{}"}}"#, escape_json_str(&sess_m)),
    )?;
    let (vr, vc, vm, s) = verify_three_surface_step(
        "ns9-handoff",
        EquivalenceMode::CanonicalSemanticClonedRoots,
        &r,
        &c,
        &m,
    )?;
    steps.push(s);
    let op_r = texts(&vr, &["payload", "indeterminateEffects"])?[0].clone();
    let op_c = texts(&vc, &["payload", "indeterminateEffects"])?[0].clone();
    let op_m = texts(&vm, &["payload", "indeterminateEffects"])?[0].clone();
    let h_r = text(&vr, &["payload", "handoffId"])?.to_owned();
    let h_c = text(&vc, &["payload", "handoffId"])?.to_owned();
    let h_m = text(&vm, &["payload", "handoffId"])?.to_owned();

    // 6. cold resume preserves indeterminate effect + reconcile affordance
    let r = run_rust_api_surface(
        "ns9-resume",
        &cli_argv(&root_rust, &["session", "resume", "--handoff", &h_r], true),
    )?;
    let c = run_cli_binary_surface(
        fss_bin,
        "ns9-resume",
        &cli_argv(&root_cli, &["session", "resume", "--handoff", &h_c], true),
    )?;
    let m = mcp.call_tool(
        "ns9-resume",
        "session_resume",
        &format!(r#"{{"handoff":"{}"}}"#, escape_json_str(&h_m)),
    )?;
    let (_, _, _, s) = verify_three_surface_step(
        "ns9-resume",
        EquivalenceMode::CanonicalSemanticClonedRoots,
        &r,
        &c,
        &m,
    )?;
    steps.push(s);

    // 7. retried commit NEVER resends to any relay!
    let r = run_rust_api_surface(
        "ns9-commit-retry",
        &cli_argv(
            &root_rust,
            &["commit", "--plan", &plan_r, "--approve", &disp_r],
            true,
        ),
    )?;
    let c = run_cli_binary_surface(
        fss_bin,
        "ns9-commit-retry",
        &cli_argv(
            &root_cli,
            &["commit", "--plan", &plan_c, "--approve", &disp_c],
            true,
        ),
    )?;
    let m = mcp.call_tool(
        "ns9-commit-retry",
        "commit",
        &format!(
            r#"{{"intent":"dispatch","plan":"{}","approve":"{}"}}"#,
            escape_json_str(&plan_m),
            escape_json_str(&disp_m)
        ),
    )?;
    let (_, _, _, s) = verify_three_surface_step(
        "ns9-commit-retry",
        EquivalenceMode::CanonicalSemanticClonedRoots,
        &r,
        &c,
        &m,
    )?;
    assert_eq!(
        relay_rust.connections(),
        1,
        "Rust API resent lost-ACK alert!"
    );
    assert_eq!(
        relay_cli.connections(),
        1,
        "CLI binary resent lost-ACK alert!"
    );
    assert_eq!(
        relay_mcp.connections(),
        1,
        "MCP stdio resent lost-ACK alert!"
    );
    steps.push(s);

    // 8. premature plan close refused identically with reconciliation_required
    let r = run_rust_api_surface(
        "ns9-close-early",
        &cli_argv(
            &root_rust,
            &["plan", "--session", &sess_r, "--close", &plan_r],
            true,
        ),
    )?;
    let c = run_cli_binary_surface(
        fss_bin,
        "ns9-close-early",
        &cli_argv(
            &root_cli,
            &["plan", "--session", &sess_c, "--close", &plan_c],
            true,
        ),
    )?;
    let m = mcp.call_tool(
        "ns9-close-early",
        "plan",
        &format!(
            r#"{{"intent":"close","session":"{}","plan":"{}"}}"#,
            escape_json_str(&sess_m),
            escape_json_str(&plan_m)
        ),
    )?;
    let (_, _, _, s) = verify_three_surface_step(
        "ns9-close-early",
        EquivalenceMode::CanonicalSemanticClonedRoots,
        &r,
        &c,
        &m,
    )?;
    assert!(!r.succeeded && !c.succeeded && !m.succeeded);
    steps.push(s);

    // 9. owner reconciliation preview
    let attested = ContentDigest::sha256(b"owner: no alert received on phone").to_text();
    let rec_cli = |root: &Path, op: &str, approve: Option<&str>| {
        let mut args = vec![
            "commit",
            "--reconcile",
            "not_delivered",
            "--operation",
            op,
            "--evidence",
            attested.as_str(),
            "--statement",
            "Nothing arrived on owner devices.",
        ];
        if let Some(a) = approve {
            args.push("--approve");
            args.push(a);
        }
        cli_argv(root, &args, true)
    };
    let r = run_rust_api_surface("ns9-reconcile-preview", &rec_cli(&root_rust, &op_r, None))?;
    let c = run_cli_binary_surface(
        fss_bin,
        "ns9-reconcile-preview",
        &rec_cli(&root_cli, &op_c, None),
    )?;
    let m = mcp.call_tool(
        "ns9-reconcile-preview",
        "commit",
        &format!(
            r#"{{"intent":"reconcile","operation_id":"{}","outcome":"not_delivered","evidence":"{}","statement":"Nothing arrived on owner devices."}}"#,
            escape_json_str(&op_m),
            escape_json_str(&attested)
        ),
    )?;
    let (vr, vc, vm, s) = verify_three_surface_step(
        "ns9-reconcile-preview",
        EquivalenceMode::CanonicalSemanticClonedRoots,
        &r,
        &c,
        &m,
    )?;
    steps.push(s);
    let rec_app_r = texts(&vr, &["proofPointers"])?[0].clone();
    let rec_app_c = texts(&vc, &["proofPointers"])?[0].clone();
    let rec_app_m = texts(&vm, &["proofPointers"])?[0].clone();

    // 10. owner reconciliation approve -> terminal failed, still zero resend!
    let r = run_rust_api_surface(
        "ns9-reconcile-approve",
        &rec_cli(&root_rust, &op_r, Some(&rec_app_r)),
    )?;
    let c = run_cli_binary_surface(
        fss_bin,
        "ns9-reconcile-approve",
        &rec_cli(&root_cli, &op_c, Some(&rec_app_c)),
    )?;
    let m = mcp.call_tool(
        "ns9-reconcile-approve",
        "commit",
        &format!(
            r#"{{"intent":"reconcile","operation_id":"{}","outcome":"not_delivered","evidence":"{}","statement":"Nothing arrived on owner devices.","approve":"{}"}}"#,
            escape_json_str(&op_m),
            escape_json_str(&attested),
            escape_json_str(&rec_app_m)
        ),
    )?;
    let (_, _, _, s) = verify_three_surface_step(
        "ns9-reconcile-approve",
        EquivalenceMode::CanonicalSemanticClonedRoots,
        &r,
        &c,
        &m,
    )?;
    assert_eq!(relay_rust.connections(), 1);
    assert_eq!(relay_cli.connections(), 1);
    assert_eq!(relay_mcp.connections(), 1);
    steps.push(s);

    // 11. plan close -> immutable execution episode
    let r = run_rust_api_surface(
        "ns9-plan-close",
        &cli_argv(
            &root_rust,
            &["plan", "--session", &sess_r, "--close", &plan_r],
            true,
        ),
    )?;
    let c = run_cli_binary_surface(
        fss_bin,
        "ns9-plan-close",
        &cli_argv(
            &root_cli,
            &["plan", "--session", &sess_c, "--close", &plan_c],
            true,
        ),
    )?;
    let m = mcp.call_tool(
        "ns9-plan-close",
        "plan",
        &format!(
            r#"{{"intent":"close","session":"{}","plan":"{}"}}"#,
            escape_json_str(&sess_m),
            escape_json_str(&plan_m)
        ),
    )?;
    let (_, _, _, s) = verify_three_surface_step(
        "ns9-plan-close",
        EquivalenceMode::CanonicalSemanticClonedRoots,
        &r,
        &c,
        &m,
    )?;
    steps.push(s);

    // 12. final handoff -> zero open obligations / zero indeterminate effects!
    let r = run_rust_api_surface(
        "ns9-handoff-final",
        &cli_argv(&root_rust, &["handoff", "--session", &sess_r], true),
    )?;
    let c = run_cli_binary_surface(
        fss_bin,
        "ns9-handoff-final",
        &cli_argv(&root_cli, &["handoff", "--session", &sess_c], true),
    )?;
    let m = mcp.call_tool(
        "ns9-handoff-final",
        "handoff",
        &format!(r#"{{"session":"{}"}}"#, escape_json_str(&sess_m)),
    )?;
    let (vr, _, _, s) = verify_three_surface_step(
        "ns9-handoff-final",
        EquivalenceMode::CanonicalSemanticClonedRoots,
        &r,
        &c,
        &m,
    )?;
    assert!(texts(&vr, &["payload", "obligations"])?.is_empty());
    assert!(texts(&vr, &["payload", "indeterminateEffects"])?.is_empty());
    steps.push(s);

    assert_eq!(mcp.close_cleanly()?, 0);
    let receipt = seal_equivalence_receipt(
        "fss_235_ns9_lost_ack_reconcile",
        23504,
        TimestampNs(400),
        None,
        steps,
    );
    assert!(receipt.verify().is_ok());

    emit_caplog(
        "fss_235_ns9_lost_ack_indeterminate_reconcile_three_surface_equivalence",
        start.elapsed().as_millis(),
        &format!(
            "{{\"ns9_steps_verified\":{},\"zero_resend_all_three_surfaces\":true,\"transcript_digest\":\"{}\"}}",
            receipt.steps.len(),
            receipt.rust_api_transcript_digest
        ),
    );
    Ok(())
}
