#![forbid(unsafe_code)]
//! Manual structured JSON report and sanitized JSONL transcript writer for
//! `target/test-logs/mcp-14-ops/run-*/step-*/`. Each invocation owns its
//! directory. Only a complete run can issue a passing report.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use fss_cli::agent_json::{array, object, string};
use fss_core::ContentDigest;
use fss_vault::CanaryLeakScanner;

use super::TestResult;
use super::fixtures::{CANARY_CAM_RTSP_PASS, CANARY_UNIFI_API_KEY, CANARY_WEBHOOK_HMAC};
use super::harness::{LatencyStats, TranscriptEntry};

#[derive(Clone, Debug)]
pub struct Scenario1Report {
    pub tools_verified: Vec<String>,
    pub per_tool_latency: BTreeMap<String, LatencyStats>,
    pub per_tool_tokens: BTreeMap<String, u64>,
    pub warm_orient_latency: LatencyStats,
    pub tls13_signature_verified: bool,
    pub tls13_idempotency_key: String,
    pub indeterminate_reconciled: bool,
    pub live_daemon_active_tasks: usize,
    pub live_daemon_leaked_obligations: usize,
    pub canary_surfaces_scanned: usize,
    pub canary_bytes_scanned: usize,
    pub canary_leaks: usize,
    pub transcript: Vec<TranscriptEntry>,
}

#[derive(Clone, Debug)]
pub struct RedactedPixelProof {
    pub dimensions: [u32; 2],
    pub mask_rect: [u32; 4],
    pub masked_pixels_checked: usize,
    pub masked_max_r: u8,
    pub masked_max_g: u8,
    pub masked_max_b: u8,
    pub masked_max_luma: u8,
    pub masked_sentinel_leaks: usize,
    pub unmasked_pixels_checked: usize,
    pub unmasked_mean_green: u32,
    pub crop_masked_pixels_checked: usize,
    pub crop_max_luma: u8,
}

#[derive(Clone, Debug)]
pub struct Scenario2Report {
    pub checks: BTreeMap<String, bool>,
    pub pixel_proof: RedactedPixelProof,
    pub canary_surfaces_scanned: usize,
    pub canary_bytes_scanned: usize,
    pub canary_leaks: usize,
    pub transcript: Vec<TranscriptEntry>,
}

#[derive(Clone, Debug)]
pub struct Scenario3Report {
    pub camera_count: usize,
    pub agent_count: usize,
    pub total_rpcs: usize,
    pub orient_query_latency: LatencyStats,
    pub h3_hydration_latency: LatencyStats,
    pub deployment_locked_errors: usize,
    pub corrupt_or_protocol_errors: usize,
    pub daemon_active_tasks_after_stop: usize,
    pub daemon_leaked_obligations_after_stop: usize,
    pub daemon_verified_batches: u64,
    pub canary_leaks: usize,
    pub transcript: Vec<TranscriptEntry>,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum Case {
    Lifecycle,
    Privacy,
    Concurrency,
    DeniedReader,
    HeldCapacity,
}

const CASES: [(Case, &str); 5] = [
    (Case::Lifecycle, "scenario1Lifecycle"),
    (Case::Privacy, "scenario2Adversarial"),
    (Case::Concurrency, "scenario3Concurrency"),
    (Case::DeniedReader, "deniedReader"),
    (Case::HeldCapacity, "heldCapacity"),
];

fn verdict(results: &BTreeMap<Case, bool>, complete: bool, leaks: usize) -> &'static str {
    if leaks != 0 || results.values().any(|passed| !passed) {
        "FAIL"
    } else if complete && CASES.iter().all(|(case, _)| results.contains_key(case)) {
        "PASS"
    } else {
        "INCOMPLETE"
    }
}

#[derive(Default)]
struct CombinedState {
    directory: Option<PathBuf>,
    results: BTreeMap<Case, bool>,
    s1: Option<Scenario1Report>,
    s2: Option<Scenario2Report>,
    s3: Option<Scenario3Report>,
}

static STATE: Mutex<CombinedState> = Mutex::new(CombinedState {
    directory: None,
    results: BTreeMap::new(),
    s1: None,
    s2: None,
    s3: None,
});

fn create_run_directory() -> TestResult<PathBuf> {
    let root = if let Some(path) = std::env::var_os("FSS_MCP_READ_REPORTS") {
        let path = PathBuf::from(path);
        if !path.is_absolute() || !path.symlink_metadata()?.is_dir() {
            return Err("expected an absolute report directory".into());
        }
        eprintln!(
            "MCP_READ_BUILD {}",
            fss_core::build_provenance::BuildProvenance::current().to_json()
        );
        path
    } else {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target")
    };
    let base = root.join("test-logs/mcp-14-ops");
    fs::create_dir_all(&base)?;
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = base.join(format!("run-{}-{stamp}", std::process::id()));
    fs::create_dir(&dir)?;
    eprintln!("MCP scenario evidence: {}", dir.display());
    Ok(dir)
}

fn format_f64(val: f64) -> String {
    format!("{val:.3}")
}

fn latency_json(stats: &LatencyStats) -> String {
    object(&[
        ("count", stats.count.to_string()),
        ("p50Ms", format_f64(stats.p50_ms)),
        ("p95Ms", format_f64(stats.p95_ms)),
        ("p99Ms", format_f64(stats.p99_ms)),
        ("maxMs", format_f64(stats.max_ms)),
    ])
}

fn transcript_line(entry: &TranscriptEntry, study: bool) -> TestResult<String> {
    let mut fields = vec![
        ("scenario", string(&entry.scenario)),
        ("client", string(&entry.client)),
        (
            "rpcId",
            entry
                .rpc_id
                .map_or_else(|| "null".to_owned(), |id| id.to_string()),
        ),
        ("method", string(&entry.method)),
        (
            "tool",
            entry
                .tool
                .as_deref()
                .map_or_else(|| "null".to_owned(), string),
        ),
        ("latencyUs", entry.latency_us.to_string()),
        ("isError", entry.is_error.to_string()),
        ("requestBytes", entry.request_json.len().to_string()),
        ("responseBytes", entry.response_json.len().to_string()),
    ];
    if study {
        // No private request or reply previews in the study, including
        // denials, short bodies and the earlier partial reports. Only the
        // typed cursor varies across trials of the timed arguments.
        let since =
            if entry.scenario == "scenario_3" && entry.tool.as_deref() == Some("session_follow") {
                let input = fss_core::json_input::parse_mcp_reply(&entry.request_json)?;
                let value = super::harness::text(&input, &["params", "arguments", "since"])?;
                let token = fss_reference::agent_follow::AnchorToken::parse(value)
                    .ok_or("invalid timing cursor")?;
                string(token.as_str())
            } else {
                "null".to_owned()
            };
        let digest = |wire: &str| string(&ContentDigest::sha256(wire.as_bytes()).to_text());
        fields.extend([
            ("requestDigest", digest(&entry.request_json)),
            ("responseDigest", digest(&entry.response_json)),
            ("since", since),
        ]);
        return Ok(object(&fields));
    }
    // Keep transcript compact and secret-free (truncate huge base64 JPEG echoes only in JSONL preview).
    let resp_preview = if entry.response_json.len() > 2048 {
        format!(
            "{}...[redacted_large_payload_len={}]",
            &entry.response_json[..entry.response_json.floor_char_boundary(512)],
            entry.response_json.len()
        )
    } else {
        entry.response_json.clone()
    };
    fields.extend([
        ("requestPreview", string(&entry.request_json)),
        ("responsePreview", string(&resp_preview)),
    ]);
    Ok(object(&fields))
}

fn require_transcript(rows: &[TranscriptEntry], scenario: &str) -> TestResult {
    if rows.is_empty() || rows.iter().any(|row| row.scenario != scenario) {
        return Err("empty or mixed MCP scenario transcript".into());
    }
    Ok(())
}

fn flush_artifacts(state: &mut CombinedState) -> TestResult {
    let mut all_transcript = Vec::new();
    let mut total_canary_leaks = 0_usize;

    let passed = |case| state.results.get(&case) == Some(&true);
    // Distinguish a complete workload outside its timing budget from
    // an interrupted one. The former retains all measured calls as FAIL.
    let observed = |case, ready: bool| passed(case) || ready && state.results.contains_key(&case);
    let status = |case| string(if passed(case) { "PASS" } else { "FAIL" });
    let s1_json = if observed(Case::Lifecycle, state.s1.is_some()) {
        let s1 = state.s1.as_ref().ok_or("missing lifecycle report")?;
        require_transcript(&s1.transcript, "scenario_1")?;
        total_canary_leaks += s1.canary_leaks;
        all_transcript.extend(s1.transcript.iter().cloned());
        let lat_entries: Vec<(String, String)> = s1
            .per_tool_latency
            .iter()
            .map(|(k, v)| (k.clone(), latency_json(v)))
            .collect();
        let lat_refs: Vec<(&str, String)> = lat_entries
            .iter()
            .map(|(k, v)| (k.as_str(), v.clone()))
            .collect();
        let tok_entries: Vec<(String, String)> = s1
            .per_tool_tokens
            .iter()
            .map(|(k, v)| (k.clone(), v.to_string()))
            .collect();
        let tok_refs: Vec<(&str, String)> = tok_entries
            .iter()
            .map(|(k, v)| (k.as_str(), v.clone()))
            .collect();
        let tools_arr: Vec<String> = s1.tools_verified.iter().map(|t| string(t)).collect();
        object(&[
            ("status", status(Case::Lifecycle)),
            ("toolsVerifiedCount", s1.tools_verified.len().to_string()),
            ("toolsVerified", array(&tools_arr)),
            ("warmOrientLatency", latency_json(&s1.warm_orient_latency)),
            ("perToolLatency", object(&lat_refs)),
            ("perToolTokenEstimates", object(&tok_refs)),
            (
                "tls13WebhookSignatureVerified",
                s1.tls13_signature_verified.to_string(),
            ),
            ("tls13IdempotencyKey", string(&s1.tls13_idempotency_key)),
            (
                "indeterminateEffectReconciled",
                s1.indeterminate_reconciled.to_string(),
            ),
            (
                "daemonActiveTasksAfterStop",
                s1.live_daemon_active_tasks.to_string(),
            ),
            (
                "daemonLeakedObligationsAfterStop",
                s1.live_daemon_leaked_obligations.to_string(),
            ),
            (
                "canarySurfacesScanned",
                s1.canary_surfaces_scanned.to_string(),
            ),
            ("canaryBytesScanned", s1.canary_bytes_scanned.to_string()),
            ("canaryLeaks", s1.canary_leaks.to_string()),
        ])
    } else {
        "null".to_owned()
    };

    let s2_json = if passed(Case::Privacy) {
        let s2 = state.s2.as_ref().ok_or("missing privacy report")?;
        require_transcript(&s2.transcript, "scenario_2")?;
        total_canary_leaks += s2.canary_leaks;
        all_transcript.extend(s2.transcript.iter().cloned());
        let check_entries: Vec<(String, String)> = s2
            .checks
            .iter()
            .map(|(k, v)| (k.clone(), v.to_string()))
            .collect();
        let check_refs: Vec<(&str, String)> = check_entries
            .iter()
            .map(|(k, v)| (k.as_str(), v.clone()))
            .collect();
        let p = &s2.pixel_proof;
        let pixel_json = object(&[
            (
                "dimensions",
                format!("[{},{}]", p.dimensions[0], p.dimensions[1]),
            ),
            (
                "maskRect",
                format!(
                    "[{},{},{},{}]",
                    p.mask_rect[0], p.mask_rect[1], p.mask_rect[2], p.mask_rect[3]
                ),
            ),
            ("maskedPixelsChecked", p.masked_pixels_checked.to_string()),
            (
                "maskedMaxRgb",
                format!("[{},{},{}]", p.masked_max_r, p.masked_max_g, p.masked_max_b),
            ),
            ("maskedMaxLuma", p.masked_max_luma.to_string()),
            ("maskedSentinelLeaks", p.masked_sentinel_leaks.to_string()),
            (
                "unmaskedPixelsChecked",
                p.unmasked_pixels_checked.to_string(),
            ),
            ("unmaskedMeanGreen", p.unmasked_mean_green.to_string()),
            (
                "cropMaskedPixelsChecked",
                p.crop_masked_pixels_checked.to_string(),
            ),
            ("cropMaxLuma", p.crop_max_luma.to_string()),
        ]);
        object(&[
            ("status", string("PASS")),
            ("adversarialChecksMatrix", object(&check_refs)),
            ("redactedPixelProof", pixel_json),
            (
                "canarySurfacesScanned",
                s2.canary_surfaces_scanned.to_string(),
            ),
            ("canaryBytesScanned", s2.canary_bytes_scanned.to_string()),
            ("canaryLeaks", s2.canary_leaks.to_string()),
        ])
    } else {
        "null".to_owned()
    };

    let s3_json = if observed(Case::Concurrency, state.s3.is_some()) {
        let s3 = state.s3.as_ref().ok_or("missing concurrency report")?;
        require_transcript(&s3.transcript, "scenario_3")?;
        total_canary_leaks += s3.canary_leaks;
        all_transcript.extend(s3.transcript.iter().cloned());
        object(&[
            ("status", status(Case::Concurrency)),
            ("cameraCount", s3.camera_count.to_string()),
            ("concurrentAgents", s3.agent_count.to_string()),
            ("totalRpcs", s3.total_rpcs.to_string()),
            ("orientQueryLatency", latency_json(&s3.orient_query_latency)),
            ("h3HydrationLatency", latency_json(&s3.h3_hydration_latency)),
            (
                "deploymentLockedErrors",
                s3.deployment_locked_errors.to_string(),
            ),
            (
                "corruptOrProtocolErrors",
                s3.corrupt_or_protocol_errors.to_string(),
            ),
            (
                "daemonActiveTasksAfterStop",
                s3.daemon_active_tasks_after_stop.to_string(),
            ),
            (
                "daemonLeakedObligationsAfterStop",
                s3.daemon_leaked_obligations_after_stop.to_string(),
            ),
            (
                "daemonVerifiedBatches",
                s3.daemon_verified_batches.to_string(),
            ),
            ("canaryLeaks", s3.canary_leaks.to_string()),
        ])
    } else {
        "null".to_owned()
    };

    let mut transcript_body = String::new();
    let study = std::env::var_os("FSS_MCP_READ_REPORTS").is_some();
    for entry in &all_transcript {
        transcript_body.push_str(&transcript_line(entry, study)?);
        transcript_body.push('\n');
    }
    let digest = ContentDigest::sha256(transcript_body.as_bytes());
    let cases = CASES.map(|(case, name)| {
        let status = match state.results.get(&case) {
            Some(true) => "PASS",
            Some(false) => "FAIL",
            None => "MISSING",
        };
        (name, string(status))
    });
    let complete = state.s1.as_ref().is_some_and(|r| !r.transcript.is_empty())
        && state.s2.as_ref().is_some_and(|r| !r.transcript.is_empty())
        && state.s3.as_ref().is_some_and(|r| !r.transcript.is_empty());
    let overall = verdict(&state.results, complete, total_canary_leaks);
    if state.directory.is_none() {
        state.directory = Some(create_run_directory()?);
    }
    let dir = state
        .directory
        .as_deref()
        .ok_or("missing MCP run directory")?;
    let run_id = dir
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("invalid MCP run directory")?;
    let n = state.results.len();
    let report_json = object(&[
        ("schema", string("fss.mcp_14_ops_e2e_report.v2")),
        ("bead", string("fss-x4a.31.4.5")),
        ("runId", string(run_id)),
        ("step", n.to_string()),
        ("caseOutcomes", object(&cases)),
        ("canaryLeaks", total_canary_leaks.to_string()),
        ("transcriptDigest", string(&digest.to_string())),
        ("transcriptBytes", transcript_body.len().to_string()),
        ("transcriptEntries", all_transcript.len().to_string()),
        ("scenario1Lifecycle", s1_json),
        ("scenario2Adversarial", s2_json),
        ("scenario3Concurrency", s3_json),
        ("verdict", string(overall)),
    ]);

    // Final canary sweep on the serialized proof artifacts themselves!
    let mut scanner = CanaryLeakScanner::new();
    scanner.register_bytes("webhook-hmac-canary", CANARY_WEBHOOK_HMAC)?;
    scanner.register_bytes("camera-rtsp-canary", CANARY_CAM_RTSP_PASS)?;
    scanner.register_bytes("unifi-api-canary", CANARY_UNIFI_API_KEY)?;
    scanner.assert_clean("mcp_14_ops_e2e_report.json", report_json.as_bytes())?;
    scanner.assert_clean("mcp_14_ops_transcript.jsonl", transcript_body.as_bytes())?;

    // Only a fully written pair is visible as step-N. Never append another
    // invocation's results or replace an earlier step.
    let stage = dir.join(format!(".pending-{n}"));
    fs::create_dir(&stage)?;
    fs::write(stage.join("mcp_14_ops_transcript.jsonl"), transcript_body)?;
    fs::write(
        stage.join("mcp_14_ops_e2e_report.json"),
        format!("{report_json}\n"),
    )?;
    fs::rename(&stage, dir.join(format!("step-{n}")))?;
    Ok(())
}

fn finish_case(state: &mut CombinedState, case: Case, passed: bool) -> TestResult {
    if state.results.insert(case, passed).is_some() {
        state.results.insert(case, false);
        return Err("repeated MCP scenario".into());
    }
    let result = flush_artifacts(state);
    if result.is_err() {
        state.results.insert(case, false);
    }
    result
}

pub(super) fn finish(case: Case, passed: bool) -> TestResult {
    let mut guard = STATE.lock().map_err(|_| "MCP report state poisoned")?;
    finish_case(&mut guard, case, passed)
}

pub fn record_scenario_1(report: Scenario1Report) -> TestResult {
    let mut guard = STATE.lock().map_err(|_| "MCP report state poisoned")?;
    guard.s1 = Some(report);
    Ok(())
}

pub fn record_scenario_2(report: Scenario2Report) -> TestResult {
    let mut guard = STATE.lock().map_err(|_| "MCP report state poisoned")?;
    guard.s2 = Some(report);
    Ok(())
}

pub fn record_scenario_3(report: Scenario3Report) -> TestResult {
    let mut guard = STATE.lock().map_err(|_| "MCP report state poisoned")?;
    guard.s3 = Some(report);
    Ok(())
}

#[test]
fn missing_evidence_and_failed_publication_remain_failures() -> TestResult {
    // A regular file cannot be a run directory, even for a privileged user.
    let mut state = CombinedState {
        directory: Some(std::env::current_exe()?),
        ..CombinedState::default()
    };
    for (case, _) in CASES {
        let error = finish_case(&mut state, case, true).expect_err("missing report or bad path");
        if matches!(case, Case::DeniedReader | Case::HeldCapacity) {
            assert!(error.is::<std::io::Error>());
        } else {
            assert!(error.to_string().starts_with("missing "));
        }
        assert_eq!(state.results.get(&case), Some(&false));
        assert_eq!(verdict(&state.results, true, 0), "FAIL");
    }
    assert!(finish_case(&mut state, Case::HeldCapacity, true).is_err());
    assert_eq!(state.results.get(&Case::HeldCapacity), Some(&false));
    Ok(())
}

#[test]
fn validate_transcript_before_publication() -> TestResult {
    let entry = TranscriptEntry {
        scenario: "scenario_1".into(),
        client: "control".into(),
        rpc_id: None,
        method: "query".into(),
        tool: None,
        latency_us: 1,
        is_error: false,
        request_json: "{}".into(),
        response_json: format!("{}🎥{}", "a".repeat(511), "b".repeat(2048)),
    };
    assert!(require_transcript(&[], "scenario_1").is_err());
    let rows = std::slice::from_ref(&entry);
    assert!(require_transcript(rows, "scenario_2").is_err());
    require_transcript(rows, "scenario_1")?;
    assert!(transcript_line(&entry, false)?.contains("...[redacted_large_payload_len=2563]"));
    let mut private = entry;
    private.request_json = "private-request".into();
    private.response_json = "private-short-answer".into();
    let record = transcript_line(&private, true)?;
    assert!(!record.contains("private-") && !record.contains("Preview"));
    assert!(record.contains(&ContentDigest::sha256(private.response_json.as_bytes()).to_text()));
    private.scenario = "scenario_3".into();
    private.tool = Some("session_follow".into());
    private.request_json = r#"{"params":{"arguments":{"since":"not-an-anchor"}}}"#.into();
    assert!(transcript_line(&private, true).is_err());
    Ok(())
}

#[test]
fn only_complete_clean_runs_can_pass() {
    // Exercise all five independent case outcomes, including every filter
    // and every failure position. A missing report also vetoes a pass.
    for mut dispositions in 0..3_u32.pow(5) {
        let mut results = BTreeMap::new();
        let mut failed = false;
        let mut missing = false;
        for (case, _) in CASES {
            match dispositions % 3 {
                0 => missing = true,
                1 => {
                    results.insert(case, true);
                }
                _ => {
                    results.insert(case, false);
                    failed = true;
                }
            }
            dispositions /= 3;
        }
        let expected = if failed {
            "FAIL"
        } else if missing {
            "INCOMPLETE"
        } else {
            "PASS"
        };
        assert_eq!(verdict(&results, true, 0), expected);
        assert_ne!(verdict(&results, false, 0), "PASS");
        assert_eq!(verdict(&results, true, 1), "FAIL");
    }
}
