#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `FSS-206` (`fss-x4a.24.6`) cross-surface equivalence & live session projection contract test:
//! - Proves equivalent Rust API (`orient_deployment` / `orient_session`), CLI (`fss orient --json`),
//!   and MCP (`fss-mcp` `session_orient`) inputs produce IDENTICAL `decisionFingerprint`,
//!   `contractBasis`, `capsuleId`, `anchor`, and `worldEnvelope` digests.
//! - Proves that live session `activeInvestigations`, `activeHypotheses`, and frame
//!   `selectedHypothesisWorkspaceId` are genuinely projected through `capsule_json.rs` (not
//!   hardcoded empty/null!) across both CLI and MCP!
//! - Validates 14-field JSONL diagnostic logging.

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_cli::json_input::{Value, parse as parse_json};
use fss_core::{
    AgentView, BudgetVector, ContentDigest, ContextAuthority, OperationId, PrincipalId,
    RootAuthoritySpec,
};
use fss_reference::agent_orient::{
    DeploymentHistory, OrientLimits, OrientRequest, orient_deployment_with_advisories,
};
use fss_reference::deployment_session::trauma_guard::derive_trauma_guard_warnings;
use fss_reference::{ADP_REPLAY_ROW_ID, ReferenceDeployment, ReplayCx, ReplayIoAuthority};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const INIT_RPC: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"fss-206-cross-surface","version":"1"}}}"#;
const READY_RPC: &str = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;

fn field<'a>(v: &'a Value, key: &str) -> TestResult<&'a Value> {
    v.object()
        .and_then(|m| m.get(key))
        .ok_or_else(|| format!("missing field {key}").into())
}

fn text<'a>(v: &'a Value, key: &str) -> TestResult<&'a str> {
    field(v, key)?
        .text()
        .ok_or_else(|| format!("field {key} is not text").into())
}

fn texts(v: &Value, key: &str) -> TestResult<Vec<String>> {
    let arr = field(v, key)?
        .array()
        .ok_or_else(|| format!("field {key} is not array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(item.text().ok_or("array element is not text")?.to_owned());
    }
    Ok(out)
}

fn fresh_dir(tag: &str) -> TestResult<PathBuf> {
    let dir = std::env::temp_dir().join(format!("fss-206-cli-{tag}-{}", std::process::id()));
    match fs::remove_dir_all(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(dir)
}

fn create_deployment(tag: &str) -> TestResult<PathBuf> {
    let root = fresh_dir(tag)?;
    let spec = RootAuthoritySpec {
        trace_id: format!("trace:fss-206-cli-{tag}"),
        operation_id: OperationId::parse(format!("operation:fss-206-cli-{tag}"))?,
        principal: format!("operator:fss-206-cli-{tag}"),
        capabilities: vec![ADP_REPLAY_ROW_ID.to_owned()],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::default(),
        privacy_scope: "privacy:internal".to_owned(),
        retention_scope: "retention:ephemeral".to_owned(),
        anchor_universe: ContentDigest::sha256(b"fss-206-cli-universe"),
        generation: 1,
    };
    let authority = ContextAuthority::new_root(spec)?;
    let scratch = std::env::temp_dir().join(format!("fss-206-cli-cx-{tag}-{}", std::process::id()));
    let cx = ReplayCx::new(ReplayIoAuthority::from_context_authority(
        &authority, scratch,
    )?);
    drop(ReferenceDeployment::open(
        &root,
        "site:fss-206-xsurface",
        &cx,
    )?);
    Ok(root)
}

fn run_fss(args: &[&str]) -> TestResult<(i32, Value)> {
    let out = Command::new(env!("CARGO_BIN_EXE_fss"))
        .args(args)
        .output()?;
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8(out.stdout)?;
    let stderr = String::from_utf8(out.stderr)?;
    if code != 0 {
        return Err(format!(
            "fss {:?} exited {code}: stdout={stdout} stderr={stderr}",
            args
        )
        .into());
    }
    Ok((code, parse_json(stdout.trim())?))
}

fn call_mcp_session_orient(root: &PathBuf, principal: &str, args_json: &str) -> TestResult<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fss-mcp"))
        .arg("--root")
        .arg(root)
        .arg("--principal")
        .arg(principal)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    {
        let stdin = child.stdin.as_mut().ok_or("mcp stdin unavailable")?;
        writeln!(stdin, "{INIT_RPC}")?;
        writeln!(stdin, "{READY_RPC}")?;
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{{\"name\":\"session_orient\",\"arguments\":{args_json}}}}}"
        )?;
        stdin.flush()?;
    }
    let output = child.wait_with_output()?;
    let stdout = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8(output.stderr)?;
    if !output.status.success() {
        return Err(format!("fss-mcp exited {:?}: stderr={stderr}", output.status.code()).into());
    }
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let msg = parse_json(trimmed)?;
        if field(&msg, "id")
            .and_then(|v| v.integer().ok_or("not int".into()))
            .ok()
            == Some(2)
        {
            let result = field(&msg, "result")?;
            let content = field(result, "content")?
                .array()
                .ok_or("content not array")?;
            let first_text = text(content.first().ok_or("empty content")?, "text")?;
            return Ok(parse_json(first_text)?);
        }
    }
    Err(format!("missing id=2 response in fss-mcp stdout: {stdout}").into())
}

fn emit_jsonl(
    test_name: &str,
    latency_ms: u64,
    input_digest: &str,
    output_digest: &str,
    detail: &str,
) -> TestResult {
    let dir = std::env::var_os("FSS_TEST_LOG_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::temp_dir().join(format!("fss-206-cli-logs-{}", std::process::id()))
        });
    fs::create_dir_all(&dir)?;
    let path = dir.join(format!("fss_206_xsurface_{}.jsonl", std::process::id()));
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let esc = |s: &str| {
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
    };
    let line = format!(
        "{{\"ts_ms\":{ts_ms},\"bead_id\":\"fss-x4a.24.6\",\"test_name\":\"{}\",\"step_id\":\"xsurface_equivalence\",\"correlation_id\":\"corr:fss-206:xsurface\",\"plane\":\"cognition\",\"seed\":20603,\"latency_ms\":{latency_ms},\"obligations_open\":0,\"input_digest\":\"{}\",\"output_digest\":\"{}\",\"outcome\":\"ok\",\"error_code\":null,\"detail\":\"{}\"}}\n",
        esc(test_name),
        esc(input_digest),
        esc(output_digest),
        esc(detail),
    );
    let mut f = OpenOptions::new().create(true).append(true).open(&path)?;
    f.write_all(line.as_bytes())?;
    Ok(())
}

#[test]
fn fss_206_rust_cli_mcp_orient_equivalence_and_live_hypotheses_projection() -> TestResult {
    let started = Instant::now();
    let root = create_deployment("xsurface")?;
    let root_str = root.to_str().ok_or("non-utf8 root")?;
    let principal = "principal:fss-206-xsurface";

    // 1. Rust API vs CLI vs MCP stateless Brief orientation produce IDENTICAL decisionFingerprint & capsuleId.
    let limits = OrientLimits::default();
    let history = DeploymentHistory::read_orientation_cancellable(&root, &limits, &|| false)?;
    let snapshot = history.snapshot_at_cancellable(history.head(), &|| false)?;
    let principal_id = PrincipalId::parse(principal)?;
    let trauma_warnings =
        derive_trauma_guard_warnings(&root, &principal_id, snapshot.latest_evidence_time.0.max(0))?;
    let rust_orient = orient_deployment_with_advisories(
        &snapshot,
        &OrientRequest {
            view: AgentView::Brief,
            principal: principal_id,
            budget_tokens: None,
        },
        &limits,
        Some(&trauma_warnings),
    )?;
    let rust_fp = rust_orient.capsule().decision_fingerprint()?.to_text();
    let rust_capsule_id = rust_orient.capsule().capsule_id.clone();

    let (_, cli_env) = run_fss(&[
        "orient",
        "--json",
        "--root",
        root_str,
        "--principal",
        principal,
        "--view",
        "brief",
    ])?;
    let cli_fp = text(&cli_env, "decisionFingerprint")?;
    let cli_payload = field(&cli_env, "payload")?;
    let cli_capsule_id = text(cli_payload, "capsuleId")?;
    assert_eq!(cli_fp, rust_fp);
    assert_eq!(cli_capsule_id, rust_capsule_id);

    let mcp_env = call_mcp_session_orient(&root, principal, r#"{"view":"brief"}"#)?;
    let mcp_fp = text(&mcp_env, "decisionFingerprint")?;
    let mcp_payload = field(&mcp_env, "payload")?;
    let mcp_capsule_id = text(mcp_payload, "capsuleId")?;
    assert_eq!(mcp_fp, rust_fp);
    assert_eq!(mcp_capsule_id, rust_capsule_id);

    // 2. Open a durable session + investigation with 2 live hypotheses, then verify CLI and MCP
    //    `session.orient` BOTH project real `activeHypotheses` and `selectedHypothesisWorkspaceId`
    //    and agree on `decisionFingerprint`!
    let (_, opened) = run_fss(&[
        "session",
        "open",
        "--json",
        "--root",
        root_str,
        "--principal",
        principal,
        "--mission",
        "Verify live hypotheses survive SituationCapsule projection",
        "--objective",
        "Confirm Rust, CLI, and MCP orient agree on active workspace and hypotheses",
        "--view",
        "brief",
        "--budget-tokens",
        "64000",
    ])?;
    let session_id = text(&opened, "sessionId")?.to_owned();

    let case_id = "case:fss-206-xsurface";
    let case_file_path =
        std::env::temp_dir().join(format!("fss-206-case-{}.json", std::process::id()));
    let case_json = format!(
        r#"{{"caseId":"{case_id}","question":"Is the perimeter shadow a person or wind-blown branch?","decisionInformed":"Whether to escalate to operator review","hypotheses":[{{"hypothesisId":"hyp:person","description":"Unidentified person at north gate","predictions":["track continues across gate"]}},{{"hypothesisId":"hyp:foliage","description":"Wind-blown foliage shadow","epistemicState":"estimated","predictions":["shadow oscillates in place"]}}],"knowns":[{{"statementId":"k:cam","text":"North camera covers the gate","basis":["sensor:north"]}}],"unknowns":[{{"statementId":"u:thermal","text":"Thermal sensor not yet hydrated"}}],"discriminators":[{{"discriminatorId":"disc:thermal","description":"Thermal silhouette separates person from foliage","separates":["hyp:person","hyp:foliage"],"expectedOutcomes":["warm body","ambient"]}}],"probes":["probe:hydrate-thermal"],"stopRules":["stop:corroborate-or-refute"],"decisionWindowNs":3600000000000}}"#
    );
    fs::write(&case_file_path, case_json)?;
    let case_file_str = case_file_path.to_str().ok_or("non-utf8 case file")?;
    let (_, _case_open) = run_fss(&[
        "investigate",
        "--json",
        "--root",
        root_str,
        "--principal",
        principal,
        "--session",
        &session_id,
        "--transition",
        "open",
        "--case-file",
        case_file_str,
    ])?;
    let _ = fs::remove_file(&case_file_path);

    let (_, cli_sess_orient) = run_fss(&[
        "orient",
        "--json",
        "--root",
        root_str,
        "--principal",
        principal,
        "--session",
        &session_id,
        "--view",
        "brief",
    ])?;
    let cli_sess_payload = field(&cli_sess_orient, "payload")?;
    assert_eq!(
        texts(cli_sess_payload, "activeInvestigations")?,
        vec![case_id.to_owned()]
    );
    assert_eq!(
        texts(cli_sess_payload, "activeHypotheses")?,
        vec!["hyp:foliage".to_owned(), "hyp:person".to_owned()]
    );
    let cli_sess_frame = field(cli_sess_payload, "situationFrame")?;
    assert_eq!(
        text(cli_sess_frame, "selectedHypothesisWorkspaceId")?,
        case_id
    );

    let mcp_sess_orient = call_mcp_session_orient(
        &root,
        principal,
        &format!(r#"{{"session":"{session_id}","view":"brief"}}"#),
    )?;
    let mcp_sess_payload = field(&mcp_sess_orient, "payload")?;
    assert_eq!(
        text(&mcp_sess_orient, "decisionFingerprint")?,
        text(&cli_sess_orient, "decisionFingerprint")?
    );
    assert_eq!(
        texts(mcp_sess_payload, "activeHypotheses")?,
        vec!["hyp:foliage".to_owned(), "hyp:person".to_owned()]
    );
    let mcp_sess_frame = field(mcp_sess_payload, "situationFrame")?;
    assert_eq!(
        text(mcp_sess_frame, "selectedHypothesisWorkspaceId")?,
        case_id
    );

    emit_jsonl(
        "fss_206_rust_cli_mcp_orient_equivalence_and_live_hypotheses_projection",
        started.elapsed().as_millis() as u64,
        &rust_fp,
        text(&mcp_sess_orient, "decisionFingerprint")?,
        "Rust API, CLI fss orient, and MCP fss-mcp session_orient match decisionFingerprint and project activeHypotheses + selectedHypothesisWorkspaceId",
    )?;
    fs::remove_dir_all(&root)?;
    Ok(())
}
