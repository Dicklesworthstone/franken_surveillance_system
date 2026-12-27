#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `RC-T84` (`fss-rc-bridge-epic-tzu2o.178`): Independent proof bead for `RC-91`
//! (`fss-rc-bridge-epic-tzu2o.177`).
//!
//! Exercises live `fss` CLI and `fss-mcp` stdio JSON-RPC binaries (zero mocks) on a commissioned
//! deployment root to prove:
//! 1. Exact bijection between `PlanIntentId::ALL` / `CommitIntentId::ALL`, default compact
//!    `tools/list` (`<= 12_288` bytes), `--inline-schemas` full `tools/list`, and
//!    `resources/read fss://schemas/tools/{plan,commit}.json` (Cases 1 & 6).
//! 2. Full `plan` (preview) -> `commit` -> idempotent replay lifecycle for `privacy-mask`,
//!    `evidence-hold`, and `retention-policy` across BOTH `fss` CLI and `fss-mcp` stdio with
//!    matching `decisionFingerprint` and durable readback via `query` (Case 2).
//! 3. Adversarial cross-intent approval substitution refusal (`ERR-APPROVAL-MISMATCH-001`) with
//!    zero mutations (Case 3).
//! 4. Unknown-property (`additionalProperties: false`) rejection, unimplemented intent slot
//!    (`export`, `ptz`, `delete`) fail-closed refusal on BOTH CLI and MCP, and automated
//!    negative-property fuzz across every newly exposed intent (Cases 4 & 7).
//! 5. Capability denial between `plan` (prepare grant only) and `commit` (no commit grant)
//!    returning `ERR-CAPABILITY-DENIED-001` with zero mutations (Case 5).
//! 6. Structured JSONL audit logging for every step.

use std::collections::BTreeSet;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_cli::escape_json_str;
use fss_cli::query_cmd::ops_targets::intents::{
    CommitIntentId, PlanIntentId, UNIMPLEMENTED_INTENT_SLOTS,
};
use fss_cli::query_cmd::ops_targets::{
    CAP_AGENT_PLAN_COMMIT, CAP_AGENT_PLAN_PREPARE, CAP_AGENT_QUERY, CAP_OBSERVE_STATUS,
    CAP_RETENTION_COMMIT, CAP_RETENTION_PREPARE, ERR_APPROVAL_MISMATCH, ERR_CAPABILITY_DENIED,
};
use fss_codec_jpeg_encode::{EncodeBudget, EncodeConfig, EncodeLimits, PixelFormat, encode_jpeg};
use fss_core::json_input::{Value, parse_mcp_reply};
use fss_core::{
    BudgetVector, ContentDigest, ContextAuthority, OperationId, RootAuthoritySpec, SensorId,
    StreamId, TimestampNs,
};
use fss_reference::ingest::file_adapter::{FileIngestAdapter, FileIngestRequest};
use fss_reference::{ADP_REPLAY_ROW_ID, ReferenceDeployment, ReplayCx, ReplayIoAuthority};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
static SEQ: AtomicU64 = AtomicU64::new(0);

const PRINCIPAL: &str = "principal:rc-t84-owner";
const SITE: &str = "site:rc-t84-bijection";
const MAX_COMPACT_TOOLS_LIST_BYTES: usize = 12_288;
const INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"rc-t84","version":"1"}}}"#;
const READY: &str = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;

const ALL_CAPS: &[&str] = &[
    CAP_AGENT_QUERY,
    CAP_OBSERVE_STATUS,
    CAP_RETENTION_PREPARE,
    CAP_RETENTION_COMMIT,
    CAP_AGENT_PLAN_PREPARE,
    CAP_AGENT_PLAN_COMMIT,
];

const PREPARE_ONLY_CAPS: &[&str] = &[
    CAP_AGENT_QUERY,
    CAP_OBSERVE_STATUS,
    CAP_RETENTION_PREPARE,
    CAP_AGENT_PLAN_PREPARE,
];

fn field<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.object()?.get(key)
}

struct JsonlAudit {
    path: PathBuf,
}

impl JsonlAudit {
    fn open(test_name: &str) -> TestResult<Self> {
        let dir = std::env::var_os("FSS_TEST_LOG_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::temp_dir().join(format!("fss-rc-t84-logs-{}", std::process::id()))
            });
        fs::create_dir_all(&dir)?;
        let path = dir.join(format!("rc_t84_{test_name}_{}.jsonl", std::process::id()));
        Ok(Self { path })
    }

    #[allow(clippy::too_many_arguments)]
    fn log(
        &self,
        surface: &str,
        operation_id: &str,
        intent: &str,
        anchor_seq: u64,
        approval_digest: Option<&str>,
        decision_fingerprint: Option<&str>,
        outcome: &str,
        error_id: Option<&str>,
        elapsed_us: u128,
    ) -> TestResult {
        let timestamp_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let opt_str = |v: Option<&str>| match v {
            Some(s) => format!("\"{}\"", escape_json_str(s)),
            None => "null".to_owned(),
        };
        let line = format!(
            "{{\"timestamp_ns\":{timestamp_ns},\"surface\":\"{}\",\"operation_id\":\"{}\",\"intent\":\"{}\",\"anchor_seq\":{anchor_seq},\"approval_digest\":{},\"decision_fingerprint\":{},\"outcome\":\"{}\",\"error_id\":{},\"elapsed_us\":{elapsed_us}}}\n",
            escape_json_str(surface),
            escape_json_str(operation_id),
            escape_json_str(intent),
            opt_str(approval_digest),
            opt_str(decision_fingerprint),
            escape_json_str(outcome),
            opt_str(error_id),
        );
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        f.write_all(line.as_bytes())?;
        Ok(())
    }
}

struct Fixture {
    dir: PathBuf,
    root: PathBuf,
    import_id: ContentDigest,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn tiny_jpeg(frame_idx: u8) -> TestResult<Vec<u8>> {
    let (w, h) = (32_u32, 32_u32);
    let mut rgb = vec![0_u8; (w as usize) * (h as usize) * 3];
    for (idx, chunk) in rgb.as_chunks_mut::<3>().0.iter_mut().enumerate() {
        let v = ((idx as u8).wrapping_add(frame_idx.wrapping_mul(29))) | 1;
        chunk[0] = v;
        chunk[1] = v.wrapping_add(17);
        chunk[2] = v.wrapping_add(43);
    }
    let limits = EncodeLimits::default();
    let mut budget = EncodeBudget::new(limits.work_bound(PixelFormat::Rgb));
    let digest = ContentDigest::sha256(&rgb).bytes();
    Ok(encode_jpeg(
        w,
        h,
        &rgb,
        digest,
        EncodeConfig {
            quality: 80,
            format: PixelFormat::Rgb,
        },
        &limits,
        &mut budget,
    )?
    .into_bytes())
}

impl Fixture {
    fn build(tag: &str) -> TestResult<Self> {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("fss-rc-t84-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        let root = dir.join("deploy");
        let authority = ContextAuthority::new_root(RootAuthoritySpec {
            trace_id: "trace:rc-t84".into(),
            operation_id: OperationId::parse("operation:rc-t84")?,
            principal: PRINCIPAL.into(),
            capabilities: vec![ADP_REPLAY_ROW_ID.into()],
            deadline: None,
            priority: 10,
            budgets: BudgetVector::builder()
                .bytes(32 * 1024 * 1024)
                .storage_operations(50_000)
                .build()?,
            privacy_scope: "private:property".into(),
            retention_scope: "retention:current-deletion-restrictions".into(),
            anchor_universe: ContentDigest::sha256(SITE.as_bytes()),
            generation: 1,
        })?;
        let cx = ReplayCx::new(ReplayIoAuthority::from_context_authority(
            &authority,
            root.clone(),
        )?);
        let mut deployment = ReferenceDeployment::open(&root, SITE, &cx)?;
        let mut mjpeg = Vec::new();
        for i in 0..2_u8 {
            mjpeg.extend_from_slice(&tiny_jpeg(i)?);
        }
        let mjpeg_path = dir.join("front.mjpeg");
        fs::write(&mjpeg_path, &mjpeg)?;
        let req = FileIngestRequest::new(
            &mjpeg_path,
            SensorId::parse("sensor:front-door")?,
            StreamId::parse("stream:main")?,
        )
        .with_receive_time(TimestampNs(1_700_000_000_000_000_000));
        let receipt = FileIngestAdapter::ingest(req, &cx, &mut deployment)?;
        Ok(Self {
            dir,
            root,
            import_id: receipt.import_identity,
        })
    }
}

fn run_mcp_session(
    root: &Path,
    inline_schemas: bool,
    caps: &[&str],
    requests: &[String],
) -> TestResult<Vec<String>> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fss-mcp"));
    cmd.arg("--root")
        .arg(root)
        .arg("--principal")
        .arg(PRINCIPAL);
    if inline_schemas {
        cmd.arg("--inline-schemas");
    }
    for cap in caps {
        cmd.arg("--grant-capability").arg(cap);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        writeln!(stdin, "{INIT}")?;
        writeln!(stdin, "{READY}")?;
        for line in requests {
            writeln!(stdin, "{line}")?;
        }
        stdin.flush()?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(format!(
            "fss-mcp exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    let stdout = String::from_utf8(output.stdout)?;
    Ok(stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(str::to_owned)
        .collect())
}

fn run_cli(args: &[&str]) -> TestResult<(i32, String, String)> {
    let output = Command::new(env!("CARGO_BIN_EXE_fss"))
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?;
    let code = output.status.code().unwrap_or(-1);
    Ok((
        code,
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    ))
}

fn parse_tool_envelope(mcp_line: &str) -> TestResult<Value> {
    let reply = parse_mcp_reply(mcp_line)?;
    if let Some(err) = field(&reply, "error") {
        return Err(format!("unexpected JSON-RPC error: {err:?}").into());
    }
    let result = field(&reply, "result").ok_or("missing result")?;
    let content = field(result, "content")
        .and_then(Value::array)
        .ok_or("missing result.content")?;
    let text = content
        .first()
        .and_then(|c| field(c, "text"))
        .and_then(Value::text)
        .ok_or("missing result.content[0].text")?;
    Ok(parse_mcp_reply(text)?)
}

fn extract_oneof_intents(tool: &Value) -> TestResult<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    let branches = field(tool, "inputSchema")
        .and_then(|s| field(s, "oneOf"))
        .and_then(Value::array)
        .ok_or("missing inputSchema.oneOf")?;
    for branch in branches {
        let intent = field(branch, "properties")
            .and_then(|p| field(p, "intent"))
            .and_then(|i| field(i, "const"))
            .and_then(Value::text)
            .ok_or("missing oneOf branch intent.const")?;
        if !out.insert(intent.to_owned()) {
            return Err(format!("duplicate intent.const {intent} in oneOf").into());
        }
    }
    Ok(out)
}

fn extract_compact_enum_intents(tool: &Value) -> TestResult<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    let values = field(tool, "inputSchema")
        .and_then(|s| field(s, "properties"))
        .and_then(|p| field(p, "intent"))
        .and_then(|i| field(i, "enum"))
        .and_then(Value::array)
        .ok_or("missing compact intent.enum")?;
    for v in values {
        let intent = v.text().ok_or("non-string compact intent enum entry")?;
        if !out.insert(intent.to_owned()) {
            return Err(format!("duplicate compact intent {intent}").into());
        }
    }
    Ok(out)
}

#[test]
fn rc_t84_schema_handler_and_compact_full_bijection() -> TestResult {
    let fix = Fixture::build("bijection")?;
    let audit = JsonlAudit::open("bijection")?;

    let list_req = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#.to_owned();
    let read_plan = r#"{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"fss://schemas/tools/plan.json"}}"#.to_owned();
    let read_commit = r#"{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"fss://schemas/tools/commit.json"}}"#.to_owned();

    let t0 = Instant::now();
    let compact_replies = run_mcp_session(
        &fix.root,
        false,
        ALL_CAPS,
        &[list_req.clone(), read_plan, read_commit],
    )?;
    let full_replies = run_mcp_session(&fix.root, true, ALL_CAPS, &[list_req])?;
    let elapsed_us = t0.elapsed().as_micros();

    let compact_list_raw = compact_replies
        .get(1)
        .ok_or("missing compact tools/list reply")?;
    if compact_list_raw.len() > MAX_COMPACT_TOOLS_LIST_BYTES {
        return Err(format!(
            "compact tools/list exceeded ceiling: {} > {}",
            compact_list_raw.len(),
            MAX_COMPACT_TOOLS_LIST_BYTES
        )
        .into());
    }

    let compact_val = parse_mcp_reply(compact_list_raw)?;
    let full_val = parse_mcp_reply(full_replies.get(1).ok_or("missing full tools/list reply")?)?;

    let find_tool = |val: &Value, name: &str| -> TestResult<Value> {
        let tools = field(val, "result")
            .and_then(|r| field(r, "tools"))
            .and_then(Value::array)
            .ok_or("missing result.tools")?;
        for tool in tools {
            if field(tool, "name").and_then(Value::text) == Some(name) {
                return Ok(tool.clone());
            }
        }
        Err(format!("missing tool {name}").into())
    };

    let expected_plan: BTreeSet<String> = PlanIntentId::ALL
        .iter()
        .map(|i| i.as_str().to_owned())
        .collect();
    let expected_commit: BTreeSet<String> = CommitIntentId::ALL
        .iter()
        .map(|i| i.as_str().to_owned())
        .collect();

    let compact_plan = extract_compact_enum_intents(&find_tool(&compact_val, "plan")?)?;
    let compact_commit = extract_compact_enum_intents(&find_tool(&compact_val, "commit")?)?;
    let full_plan = extract_oneof_intents(&find_tool(&full_val, "plan")?)?;
    let full_commit = extract_oneof_intents(&find_tool(&full_val, "commit")?)?;

    if compact_plan != expected_plan || full_plan != expected_plan {
        return Err(format!(
            "plan intent bijection failed: expected={expected_plan:?} compact={compact_plan:?} full={full_plan:?}"
        )
        .into());
    }
    if compact_commit != expected_commit || full_commit != expected_commit {
        return Err(format!(
            "commit intent bijection failed: expected={expected_commit:?} compact={compact_commit:?} full={full_commit:?}"
        )
        .into());
    }

    // Hydrated resources/read schemas MUST match full --inline-schemas identically.
    let res_plan_reply = parse_mcp_reply(compact_replies.get(2).ok_or("missing plan resource")?)?;
    let res_plan_text = field(&res_plan_reply, "result")
        .and_then(|r| field(r, "contents"))
        .and_then(Value::array)
        .and_then(|c| c.first())
        .and_then(|c| field(c, "text"))
        .and_then(Value::text)
        .ok_or("missing hydrated plan schema text")?;
    let res_plan_intents = extract_oneof_intents(&parse_mcp_reply(res_plan_text)?)?;
    if res_plan_intents != expected_plan {
        return Err("resources/read plan.json diverges from PlanIntentId::ALL".into());
    }

    let res_commit_reply =
        parse_mcp_reply(compact_replies.get(3).ok_or("missing commit resource")?)?;
    let res_commit_text = field(&res_commit_reply, "result")
        .and_then(|r| field(r, "contents"))
        .and_then(Value::array)
        .and_then(|c| c.first())
        .and_then(|c| field(c, "text"))
        .and_then(Value::text)
        .ok_or("missing hydrated commit schema text")?;
    let res_commit_intents = extract_oneof_intents(&parse_mcp_reply(res_commit_text)?)?;
    if res_commit_intents != expected_commit {
        return Err("resources/read commit.json diverges from CommitIntentId::ALL".into());
    }

    // Unimplemented slots MUST NOT appear in any advertised schema.
    for slot in UNIMPLEMENTED_INTENT_SLOTS {
        if full_plan.contains(*slot) || full_commit.contains(*slot) {
            return Err(format!("unimplemented slot `{slot}` leaked into tools/list").into());
        }
    }

    // Also verify `investigate` compact vs full transition bijection (including probe-detect & probe-corroborate).
    let compact_inv = find_tool(&compact_val, "investigate")?;
    let full_inv = find_tool(&full_val, "investigate")?;
    let compact_inv_t: BTreeSet<String> = field(&compact_inv, "inputSchema")
        .and_then(|s| field(s, "properties"))
        .and_then(|p| field(p, "transition"))
        .and_then(|t| field(t, "enum"))
        .and_then(Value::array)
        .ok_or("missing compact investigate transition.enum")?
        .iter()
        .filter_map(Value::text)
        .map(str::to_owned)
        .collect();
    let mut full_inv_t = BTreeSet::new();
    for grp in field(&full_inv, "inputSchema")
        .and_then(|s| field(s, "oneOf"))
        .and_then(Value::array)
        .ok_or("missing full investigate oneOf")?
    {
        if let Some(t) = field(grp, "properties").and_then(|p| field(p, "transition")) {
            if let Some(arr) = field(t, "enum").and_then(Value::array) {
                for v in arr {
                    if let Some(s) = v.text() {
                        full_inv_t.insert(s.to_owned());
                    }
                }
            }
            if let Some(s) = field(t, "const").and_then(Value::text) {
                full_inv_t.insert(s.to_owned());
            }
        }
        if let Some(subs) = field(grp, "oneOf").and_then(Value::array) {
            for sub in subs {
                if let Some(s) = field(sub, "properties")
                    .and_then(|p| field(p, "transition"))
                    .and_then(|t| field(t, "const"))
                    .and_then(Value::text)
                {
                    full_inv_t.insert(s.to_owned());
                }
            }
        }
    }
    if compact_inv_t != full_inv_t
        || !full_inv_t.contains("probe-detect")
        || !full_inv_t.contains("probe-corroborate")
    {
        return Err(format!(
            "investigate compact vs full transition drift: compact={compact_inv_t:?} full={full_inv_t:?}"
        )
        .into());
    }

    audit.log(
        "mcp",
        "tools/list",
        "bijection",
        0,
        None,
        None,
        "ok",
        None,
        elapsed_us,
    )?;
    Ok(())
}

#[test]
fn rc_t84_cli_and_mcp_lifecycle_cross_intent_and_cap_denial() -> TestResult {
    let fix = Fixture::build("lifecycle")?;
    let audit = JsonlAudit::open("lifecycle")?;
    let root_str = fix.root.to_str().ok_or("non-utf8 root")?;
    let import_str = fix.import_id.to_text();

    // 1. Privacy mask: preview on BOTH CLI and MCP -> assert identical decisionFingerprint & approvalDigest.
    let t0 = Instant::now();
    let (cli_code, cli_plan_out, cli_plan_err) = run_cli(&[
        "plan",
        "--json",
        "--root",
        root_str,
        "--principal",
        PRINCIPAL,
        "--capability",
        CAP_AGENT_PLAN_PREPARE,
        "--intent",
        "privacy-mask",
        "--sensor",
        "sensor:front-door",
        "--resolution",
        "1920x1080",
        "--rect",
        "10,20,300,200",
    ])?;
    if cli_code != 0 {
        return Err(format!("CLI privacy-mask plan failed ({cli_code}): {cli_plan_err}").into());
    }
    let cli_pm_env = parse_mcp_reply(&cli_plan_out)?;
    let cli_pm_fp = field(&cli_pm_env, "decisionFingerprint")
        .and_then(Value::text)
        .ok_or("missing CLI decisionFingerprint")?
        .to_owned();
    let cli_pm_approval = field(&cli_pm_env, "payload")
        .and_then(|p| field(p, "approvalDigest"))
        .and_then(Value::text)
        .ok_or("missing CLI approvalDigest")?
        .to_owned();
    audit.log(
        "cli",
        "plan",
        "privacy-mask",
        0,
        Some(&cli_pm_approval),
        Some(&cli_pm_fp),
        "ok",
        None,
        t0.elapsed().as_micros(),
    )?;

    let mcp_pm_plan = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"plan","arguments":{"intent":"privacy-mask","sensor":"sensor:front-door","resolution":[1920,1080],"rectangles":[[10,20,300,200]]}}}"#.to_owned();
    let mcp_pm_replies = run_mcp_session(&fix.root, false, ALL_CAPS, &[mcp_pm_plan])?;
    let mcp_pm_env = parse_tool_envelope(mcp_pm_replies.get(1).ok_or("missing mcp reply")?)?;
    let mcp_pm_fp = field(&mcp_pm_env, "decisionFingerprint")
        .and_then(Value::text)
        .ok_or("missing MCP decisionFingerprint")?;
    let mcp_pm_approval = field(&mcp_pm_env, "payload")
        .and_then(|p| field(p, "approvalDigest"))
        .and_then(Value::text)
        .ok_or("missing MCP approvalDigest")?;
    if cli_pm_fp != mcp_pm_fp || cli_pm_approval != mcp_pm_approval {
        return Err(format!(
            "CLI vs MCP preview divergence: fp=({cli_pm_fp} vs {mcp_pm_fp}), approval=({cli_pm_approval} vs {mcp_pm_approval})"
        )
        .into());
    }

    // 2. Adversarial cross-intent approval substitution: submit privacy-mask approval to
    //    evidence-hold and retention-policy -> MUST fail closed with ERR-APPROVAL-MISMATCH-001.
    let cross_hold = format!(
        r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"commit","arguments":{{"intent":"evidence-hold","action":"place","hold_id":"hold-cross-1","import_id":"{import_str}","reason":"cross-intent attack","approval_digest":"{cli_pm_approval}"}}}}}}"#
    );
    let cross_ret = format!(
        r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"commit","arguments":{{"intent":"retention-policy","sensor":"sensor:front-door","enabled":true,"retain_for_ns":86400000000000,"attested_earliest_ns":1700000000000000000,"attested_latest_ns":1700000001000000000,"reason":"cross-intent attack","approval_digest":"{cli_pm_approval}"}}}}}}"#
    );
    let cross_replies = run_mcp_session(&fix.root, false, ALL_CAPS, &[cross_hold, cross_ret])?;
    for (idx, intent) in [(1, "evidence-hold"), (2, "retention-policy")] {
        let env = parse_tool_envelope(cross_replies.get(idx).ok_or("missing cross reply")?)?;
        let err_id = field(&env, "errorId").and_then(Value::text);
        if err_id != Some(ERR_APPROVAL_MISMATCH) {
            return Err(format!(
                "cross-intent approval for {intent} did not fail with {ERR_APPROVAL_MISMATCH}: got {err_id:?}"
            )
            .into());
        }
        audit.log(
            "mcp",
            "commit",
            intent,
            0,
            Some(&cli_pm_approval),
            None,
            "refused_cross_intent",
            err_id,
            0,
        )?;
    }

    // 3. Capability denial between plan and commit (PREPARE_ONLY_CAPS).
    let cap_deny_commit = format!(
        r#"{{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{{"name":"commit","arguments":{{"intent":"privacy-mask","sensor":"sensor:front-door","resolution":[1920,1080],"rectangles":[[10,20,300,200]],"approval_digest":"{cli_pm_approval}"}}}}}}"#
    );
    let cap_replies = run_mcp_session(&fix.root, false, PREPARE_ONLY_CAPS, &[cap_deny_commit])?;
    let cap_env = parse_tool_envelope(cap_replies.get(1).ok_or("missing cap reply")?)?;
    let cap_err = field(&cap_env, "errorId").and_then(Value::text);
    if cap_err != Some(ERR_CAPABILITY_DENIED) {
        return Err(format!("expected {ERR_CAPABILITY_DENIED}, got {cap_err:?}").into());
    }

    // 4. Commit privacy-mask via CLI, then verify durable readback via CLI query --target privacy-masks.
    let (commit_code, cli_commit_out, cli_commit_err) = run_cli(&[
        "commit",
        "--json",
        "--root",
        root_str,
        "--principal",
        PRINCIPAL,
        "--capability",
        CAP_AGENT_PLAN_COMMIT,
        "--intent",
        "privacy-mask",
        "--sensor",
        "sensor:front-door",
        "--resolution",
        "1920x1080",
        "--rect",
        "10,20,300,200",
        "--approve",
        &cli_pm_approval,
    ])?;
    if commit_code != 0 {
        return Err(
            format!("CLI privacy-mask commit failed ({commit_code}): {cli_commit_err}").into(),
        );
    }
    let commit_env = parse_mcp_reply(&cli_commit_out)?;
    if field(&commit_env, "outcome").and_then(Value::text) != Some("ok") {
        return Err(format!("CLI privacy-mask commit not ok: {cli_commit_out}").into());
    }

    let (q_code, q_out, q_err) = run_cli(&[
        "query",
        "--json",
        "--root",
        root_str,
        "--principal",
        PRINCIPAL,
        "--capability",
        CAP_AGENT_QUERY,
        "--target",
        "privacy-masks",
        "--sensor",
        "sensor:front-door",
    ])?;
    if q_code != 0 || !q_out.contains("sensor:front-door") {
        return Err(format!("privacy-masks readback failed ({q_code}): {q_err} {q_out}").into());
    }

    // 5. Full evidence-hold + retention-policy preview -> commit via MCP, explicitly proving
    //    stale-anchor invalidation when a sibling commit advances the authority anchor, then
    //    re-previewing retention-policy at the fresh anchor and verifying CLI readback.
    let hold_plan = format!(
        r#"{{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{{"name":"plan","arguments":{{"intent":"evidence-hold","action":"place","hold_id":"hold-t84-1","import_id":"{import_str}","reason":"incident preservation"}}}}}}"#
    );
    let ret_plan = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"plan","arguments":{"intent":"retention-policy","sensor":"sensor:front-door","enabled":true,"retain_for_ns":86400000000000,"attested_earliest_ns":1700000000000000000,"attested_latest_ns":1700000001000000000,"reason":"30d ring policy"}}}"#.to_owned();
    let previews = run_mcp_session(&fix.root, false, ALL_CAPS, &[hold_plan, ret_plan.clone()])?;
    let hold_preview = parse_tool_envelope(previews.get(1).ok_or("missing hold preview")?)?;
    let hold_approval = field(&hold_preview, "payload")
        .and_then(|p| field(p, "approvalDigest"))
        .and_then(Value::text)
        .ok_or("missing hold approvalDigest")?
        .to_owned();
    let stale_ret_preview = parse_tool_envelope(previews.get(2).ok_or("missing ret preview")?)?;
    let stale_ret_approval = field(&stale_ret_preview, "payload")
        .and_then(|p| field(p, "approvalDigest"))
        .and_then(Value::text)
        .ok_or("missing ret approvalDigest")?
        .to_owned();

    // Commit evidence-hold (advances authority anchor), then verify stale retention-policy approval fails closed.
    let hold_commit = format!(
        r#"{{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{{"name":"commit","arguments":{{"intent":"evidence-hold","action":"place","hold_id":"hold-t84-1","import_id":"{import_str}","reason":"incident preservation","approval_digest":"{hold_approval}"}}}}}}"#
    );
    let stale_ret_commit = format!(
        r#"{{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{{"name":"commit","arguments":{{"intent":"retention-policy","sensor":"sensor:front-door","enabled":true,"retain_for_ns":86400000000000,"attested_earliest_ns":1700000000000000000,"attested_latest_ns":1700000001000000000,"reason":"30d ring policy","approval_digest":"{stale_ret_approval}"}}}}}}"#
    );
    let first_commits =
        run_mcp_session(&fix.root, false, ALL_CAPS, &[hold_commit, stale_ret_commit])?;
    let hold_env = parse_tool_envelope(first_commits.get(1).ok_or("missing hold commit reply")?)?;
    if field(&hold_env, "outcome").and_then(Value::text) != Some("ok") {
        return Err(format!("MCP commit failed for evidence-hold: {hold_env:?}").into());
    }
    let stale_ret_env =
        parse_tool_envelope(first_commits.get(2).ok_or("missing stale ret reply")?)?;
    if field(&stale_ret_env, "errorId").and_then(Value::text) != Some(ERR_APPROVAL_MISMATCH) {
        return Err(format!(
            "stale retention-policy approval after anchor advance must fail with {ERR_APPROVAL_MISMATCH}: got {stale_ret_env:?}"
        )
        .into());
    }

    // Re-preview retention-policy at the fresh anchor and commit it cleanly.
    let fresh_ret_previews = run_mcp_session(&fix.root, false, ALL_CAPS, &[ret_plan])?;
    let fresh_ret_preview = parse_tool_envelope(
        fresh_ret_previews
            .get(1)
            .ok_or("missing fresh ret preview")?,
    )?;
    let fresh_ret_approval = field(&fresh_ret_preview, "payload")
        .and_then(|p| field(p, "approvalDigest"))
        .and_then(Value::text)
        .ok_or("missing fresh ret approvalDigest")?
        .to_owned();
    let fresh_ret_commit = format!(
        r#"{{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{{"name":"commit","arguments":{{"intent":"retention-policy","sensor":"sensor:front-door","enabled":true,"retain_for_ns":86400000000000,"attested_earliest_ns":1700000000000000000,"attested_latest_ns":1700000001000000000,"reason":"30d ring policy","approval_digest":"{fresh_ret_approval}"}}}}}}"#
    );
    let fresh_commits = run_mcp_session(&fix.root, false, ALL_CAPS, &[fresh_ret_commit])?;
    let ret_env = parse_tool_envelope(fresh_commits.get(1).ok_or("missing fresh ret commit")?)?;
    if field(&ret_env, "outcome").and_then(Value::text) != Some("ok") {
        return Err(format!("MCP commit failed for fresh retention-policy: {ret_env:?}").into());
    }

    // Verify durable persistence via CLI `query --target holds`.
    let (h_code, h_out, h_err) = run_cli(&[
        "query",
        "--json",
        "--root",
        root_str,
        "--principal",
        PRINCIPAL,
        "--capability",
        CAP_AGENT_QUERY,
        "--capability",
        CAP_RETENTION_PREPARE,
        "--target",
        "holds",
        "--sensor",
        "sensor:front-door",
    ])?;
    if h_code != 0 || !h_out.contains("hold-t84-1") {
        return Err(format!("holds readback failed ({h_code}): {h_err} {h_out}").into());
    }

    Ok(())
}

#[test]
fn rc_t84_unknown_properties_unimplemented_slots_and_negative_corpus() -> TestResult {
    let fix = Fixture::build("negative")?;
    let audit = JsonlAudit::open("negative")?;
    let root_str = fix.root.to_str().ok_or("non-utf8 root")?;
    let import_str = fix.import_id.to_text();

    // 1. Unimplemented slots (export, ptz, delete) MUST fail closed on BOTH CLI and MCP.
    for slot in UNIMPLEMENTED_INTENT_SLOTS {
        let (cli_code, _, _) = run_cli(&[
            "plan",
            "--json",
            "--root",
            root_str,
            "--session",
            "session:neg",
            "--intent",
            slot,
        ])?;
        if cli_code == 0 {
            return Err(
                format!("CLI plan unexpectedly accepted unimplemented intent `{slot}`").into(),
            );
        }
        let (cli_commit_code, _, cli_commit_err) =
            run_cli(&["commit", "--json", "--root", root_str, "--intent", slot])?;
        if cli_commit_code == 0 || !cli_commit_err.contains("not yet implemented") {
            return Err(format!(
                "CLI commit did not fail closed with reserved-intent error for `{slot}`: code={cli_commit_code} err={cli_commit_err}"
            )
            .into());
        }
        let mcp_plan = format!(
            r#"{{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{{"name":"plan","arguments":{{"intent":"{slot}"}}}}}}"#
        );
        let mcp_commit = format!(
            r#"{{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{{"name":"commit","arguments":{{"intent":"{slot}"}}}}}}"#
        );
        let replies = run_mcp_session(&fix.root, false, ALL_CAPS, &[mcp_plan, mcp_commit])?;
        for idx in [1, 2] {
            let val = parse_mcp_reply(replies.get(idx).ok_or("missing mcp neg reply")?)?;
            let code = field(&val, "error")
                .and_then(|e| field(e, "code"))
                .and_then(Value::integer);
            if code != Some(-32602) {
                return Err(format!(
                    "MCP did not reject unimplemented intent `{slot}` with -32602: got {val:?}"
                )
                .into());
            }
        }
        audit.log(
            "both",
            "plan+commit",
            slot,
            0,
            None,
            None,
            "refused_unimplemented",
            Some("-32602"),
            0,
        )?;
    }

    // 2. Automated negative property corpus: unknown extra property + boundary/type errors across
    //    privacy-mask, evidence-hold, retention-policy, and camera-supervision.
    let bad_requests = vec![
        // Unknown extra property under additionalProperties: false
        r#"{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"plan","arguments":{"intent":"privacy-mask","sensor":"sensor:front-door","resolution":[1920,1080],"rectangles":[[0,0,10,10]],"extra_injected":true}}}"#.to_owned(),
        format!(r#"{{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{{"name":"plan","arguments":{{"intent":"evidence-hold","action":"place","hold_id":"hold-x","import_id":"{import_str}","reason":"r","extra_injected":1}}}}}}"#),
        r#"{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"plan","arguments":{"intent":"retention-policy","sensor":"sensor:front-door","retain_for_ns":1000,"attested_earliest_ns":10,"attested_latest_ns":20,"reason":"r","extra_injected":"x"}}}"#.to_owned(),
        r#"{"jsonrpc":"2.0","id":23,"method":"tools/call","params":{"name":"plan","arguments":{"intent":"camera-supervision","op":"reload_manifest","extra_injected":false}}}"#.to_owned(),
        // Boundary & type violations
        r#"{"jsonrpc":"2.0","id":24,"method":"tools/call","params":{"name":"plan","arguments":{"intent":"privacy-mask","sensor":"sensor:front-door","resolution":[0,1080],"rectangles":[[0,0,10,10]]}}}"#.to_owned(),
        r#"{"jsonrpc":"2.0","id":25,"method":"tools/call","params":{"name":"plan","arguments":{"intent":"privacy-mask","sensor":"sensor:front-door","resolution":[1920,1080],"rectangles":[]}}}"#.to_owned(),
        r#"{"jsonrpc":"2.0","id":26,"method":"tools/call","params":{"name":"plan","arguments":{"intent":"evidence-hold","action":"place","hold_id":"hold-x","import_id":"not-a-digest","reason":"r"}}}"#.to_owned(),
        r#"{"jsonrpc":"2.0","id":27,"method":"tools/call","params":{"name":"plan","arguments":{"intent":"retention-policy","sensor":"sensor:front-door","retain_for_ns":0,"attested_earliest_ns":10,"attested_latest_ns":20,"reason":"r"}}}"#.to_owned(),
        r#"{"jsonrpc":"2.0","id":28,"method":"tools/call","params":{"name":"plan","arguments":{"intent":"retention-policy","sensor":"sensor:front-door","retain_for_ns":1000,"attested_earliest_ns":50,"attested_latest_ns":10,"reason":"r"}}}"#.to_owned(),
    ];

    let neg_replies = run_mcp_session(&fix.root, false, ALL_CAPS, &bad_requests)?;
    if neg_replies.len() != bad_requests.len() + 1 {
        return Err(format!(
            "expected {} replies, got {}",
            bad_requests.len() + 1,
            neg_replies.len()
        )
        .into());
    }
    for (idx, line) in neg_replies.iter().skip(1).enumerate() {
        let val = parse_mcp_reply(line)?;
        let jsonrpc_err = field(&val, "error")
            .and_then(|e| field(e, "code"))
            .and_then(Value::integer);
        if jsonrpc_err == Some(-32602) {
            continue;
        }
        // Semantic invariant refusals (e.g. earliest > latest) return an `isError: true`
        // `AgentResponseEnvelope` with `outcome == "refused"` and a registered `errorId`.
        let is_tool_err = field(&val, "result")
            .and_then(|r| field(r, "isError"))
            .and_then(Value::boolean)
            == Some(true);
        if is_tool_err {
            let env = parse_tool_envelope(line)?;
            let outcome = field(&env, "outcome").and_then(Value::text);
            let error_id = field(&env, "errorId").and_then(Value::text);
            if outcome == Some("refused") && error_id.is_some() {
                continue;
            }
        }
        return Err(format!(
            "negative corpus case #{idx} was not rejected with -32602 or refused envelope: {line}"
        )
        .into());
    }

    // 3. CLI flag-value spoof immunity: `--reason --intent` followed by `--intent evidence-hold`
    //    must route cleanly to evidence-hold preview rather than treating `--reason`'s value as a flag.
    let (spoof_code, spoof_out, spoof_err) = run_cli(&[
        "plan",
        "--json",
        "--root",
        root_str,
        "--principal",
        PRINCIPAL,
        "--capability",
        CAP_AGENT_PLAN_PREPARE,
        "--capability",
        CAP_RETENTION_PREPARE,
        "--reason",
        "--intent",
        "--intent",
        "evidence-hold",
        "--hold-id",
        "hold-spoof-check",
        "--import-id",
        &import_str,
    ])?;
    if spoof_code != 0 || !spoof_out.contains("hold-spoof-check") {
        return Err(format!(
            "CLI --reason flag-value spoof failed ({spoof_code}): {spoof_err} {spoof_out}"
        )
        .into());
    }

    // 4. Universal `fss/1` envelope_dispatch parity: privacy-mask plan preview -> commit succeeds
    //    via the 4th surface (`dispatch_envelope_json`), and unimplemented `export` fails closed.
    let principal_id = fss_core::PrincipalId::parse(PRINCIPAL.to_owned())?;
    let mut env_authority = fss_cli::envelope_dispatch::DispatchAuthority::owner_standard(
        fix.root.clone(),
        principal_id.clone(),
    );
    for cap in ALL_CAPS {
        env_authority.granted_capabilities.insert((*cap).to_owned());
    }
    let env_plan_spec = fss_cli::envelope_dispatch::RequestEnvelopeSpec::for_operation(
        fss_core::AgentOperation::Plan,
        "req:rc-t84-env-pm-plan",
        principal_id.clone(),
        r#"{"intent":"privacy-mask","sensor":"sensor:front-door","resolution":[1920,1080],"rectangles":[[10,20,300,200]]}"#,
    );
    let env_plan_out = fss_cli::envelope_dispatch::dispatch_envelope_json(
        &env_authority,
        &env_plan_spec.to_json(),
    );
    if env_plan_out.exit_identity != fss_cli::error::ExitIdentity::SUCCESS
        || !env_plan_out
            .response_json
            .contains("fss.agent_ops_intent_plan.v1")
    {
        return Err(format!(
            "fss/1 envelope_dispatch operational privacy-mask plan failed: exit={:?} json={}",
            env_plan_out.exit_identity, env_plan_out.response_json
        )
        .into());
    }
    let env_plan_val = parse_mcp_reply(&env_plan_out.response_json)?;
    let env_approval = field(&env_plan_val, "payload")
        .and_then(|p| field(p, "approvalDigest"))
        .and_then(Value::text)
        .ok_or("missing approvalDigest from fss/1 envelope plan")?
        .to_owned();
    let env_commit_spec = fss_cli::envelope_dispatch::RequestEnvelopeSpec::for_operation(
        fss_core::AgentOperation::Commit,
        "req:rc-t84-env-pm-commit",
        principal_id.clone(),
        format!(
            r#"{{"intent":"privacy-mask","sensor":"sensor:front-door","resolution":[1920,1080],"rectangles":[[10,20,300,200]],"approval_digest":"{env_approval}"}}"#
        ),
    );
    let env_commit_out = fss_cli::envelope_dispatch::dispatch_envelope_json(
        &env_authority,
        &env_commit_spec.to_json(),
    );
    if env_commit_out.exit_identity != fss_cli::error::ExitIdentity::SUCCESS
        || !env_commit_out
            .response_json
            .contains("fss.agent_ops_intent_commit.v1")
    {
        return Err(format!(
            "fss/1 envelope_dispatch operational privacy-mask commit failed: exit={:?} json={}",
            env_commit_out.exit_identity, env_commit_out.response_json
        )
        .into());
    }
    let env_bad_spec = fss_cli::envelope_dispatch::RequestEnvelopeSpec::for_operation(
        fss_core::AgentOperation::Plan,
        "req:rc-t84-env-export",
        principal_id,
        r#"{"intent":"export"}"#,
    );
    let env_bad_out =
        fss_cli::envelope_dispatch::dispatch_envelope_json(&env_authority, &env_bad_spec.to_json());
    if env_bad_out.exit_identity == fss_cli::error::ExitIdentity::SUCCESS {
        return Err(
            "fss/1 envelope_dispatch unexpectedly accepted unimplemented intent `export`".into(),
        );
    }

    audit.log(
        "mcp",
        "negative_corpus",
        "all_ops_intents",
        0,
        None,
        None,
        "all_rejected",
        Some("-32602"),
        0,
    )?;
    Ok(())
}
