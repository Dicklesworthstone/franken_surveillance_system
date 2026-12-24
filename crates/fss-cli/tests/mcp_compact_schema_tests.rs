#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `RC-T10a` (`fss-rc-bridge-epic-tzu2o.20`): Live-binary `fss-mcp` `<= 12 KiB` `tools/list`
//! regression guard, `resources/list` & `resources/read` byte-exact schema hydration verification,
//! `ERR-MCP-RESOURCE-NOT-FOUND` checks, and full 14-tool differential validation parity between
//! default compact `fss-mcp` and `fss-mcp --inline-schemas`.

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_cli::escape_json_str;
use fss_cli::query_cmd::ops_targets::intents::{CommitIntentId, PlanIntentId};
use fss_core::ContentDigest;
use fss_core::json_input::{Value, parse_mcp_reply};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

const PROTOCOL_VERSION: &str = "2025-06-18";
const MAX_COMPACT_TOOLS_LIST_BYTES: usize = 12_288;

const ALL_14_TOOLS: &[&str] = &[
    "doctor",
    "session_open",
    "session_orient",
    "session_follow",
    "query",
    "investigate",
    "wait",
    "explain",
    "handoff",
    "session_resume",
    "plan",
    "commit",
    "cancel",
    "feedback",
];

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> TestResult<Self> {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("fss-rc-t10a-{tag}-{}-{seq}", std::process::id()));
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

struct JsonlLogger {
    path: PathBuf,
}

impl JsonlLogger {
    fn open(test_name: &str) -> TestResult<Self> {
        let dir = std::env::var_os("FSS_TEST_LOG_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::temp_dir().join(format!("fss-rc-t10a-logs-{}", std::process::id()))
            });
        fs::create_dir_all(&dir)?;
        let path = dir.join(format!("rc_t10a_{test_name}_{}.jsonl", std::process::id()));
        Ok(Self { path })
    }

    #[allow(clippy::too_many_arguments)]
    fn emit(
        &self,
        test_name: &str,
        step_id: &str,
        correlation_id: &str,
        plane: &str,
        seed: u64,
        latency_ms: u64,
        obligations_open: u64,
        input_bytes: &[u8],
        output_bytes: &[u8],
        outcome: &str,
        error_code: Option<&str>,
        detail: &str,
    ) -> TestResult {
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let input_digest = ContentDigest::sha256(input_bytes).to_string();
        let output_digest = ContentDigest::sha256(output_bytes).to_string();
        let err_json = match error_code {
            Some(code) => format!("\"{}\"", escape_json_str(code)),
            None => "null".to_owned(),
        };
        let line = format!(
            "{{\"ts_ms\":{ts_ms},\"bead_id\":\"fss-rc-bridge-epic-tzu2o.20\",\"test_name\":\"{}\",\"step_id\":\"{}\",\"correlation_id\":\"{}\",\"plane\":\"{}\",\"seed\":{seed},\"latency_ms\":{latency_ms},\"obligations_open\":{obligations_open},\"input_digest\":\"{}\",\"output_digest\":\"{}\",\"outcome\":\"{}\",\"error_code\":{err_json},\"detail\":\"{}\"}}\n",
            escape_json_str(test_name),
            escape_json_str(step_id),
            escape_json_str(correlation_id),
            escape_json_str(plane),
            escape_json_str(&input_digest),
            escape_json_str(&output_digest),
            escape_json_str(outcome),
            escape_json_str(detail),
        );
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        f.write_all(line.as_bytes())?;
        Ok(())
    }
}

struct McpProcess {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl McpProcess {
    fn spawn(root: &Path, inline_schemas: bool) -> TestResult<Self> {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fss-mcp"));
        cmd.arg("--root")
            .arg(root)
            .arg("--principal")
            .arg("principal:t10a-owner");
        if inline_schemas {
            cmd.arg("--inline-schemas");
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let stdin = child.stdin.take().ok_or("missing fss-mcp stdin")?;
        let stdout = BufReader::new(child.stdout.take().ok_or("missing fss-mcp stdout")?);
        let mut proc = Self {
            child,
            stdin: Some(stdin),
            stdout,
        };
        let init_req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"{PROTOCOL_VERSION}","capabilities":{{}},"clientInfo":{{"name":"rc-t10a","version":"1"}}}}}}"#
        );
        let init_resp = proc.call(&init_req)?;
        if !init_resp.contains("\"serverInfo\"") {
            return Err(format!("unexpected initialize response: {init_resp}").into());
        }
        proc.notify(r#"{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}"#)?;
        Ok(proc)
    }

    fn notify(&mut self, line: &str) -> TestResult {
        let stdin = self.stdin.as_mut().ok_or("stdin already closed")?;
        stdin.write_all(line.as_bytes())?;
        stdin.write_all(b"\n")?;
        stdin.flush()?;
        Ok(())
    }

    fn call(&mut self, line: &str) -> TestResult<String> {
        let out = self.read_reply(line)?;
        Ok(out.trim_end_matches(['\r', '\n']).to_owned())
    }

    fn read_reply(&mut self, line: &str) -> TestResult<String> {
        self.notify(line)?;
        let mut out = String::new();
        let n = self.stdout.read_line(&mut out)?;
        if n == 0 || !out.ends_with('\n') {
            return Err("fss-mcp EOF before complete response line".into());
        }
        Ok(out)
    }
}

impl Drop for McpProcess {
    fn drop(&mut self) {
        self.stdin.take();
        let _ = self.child.wait();
    }
}

fn init_quickstart_root(root: &Path) -> TestResult {
    let root_s = root.to_str().ok_or("non-UTF-8 root path")?;
    let out = Command::new(env!("CARGO_BIN_EXE_fss"))
        .args([
            "quickstart",
            "rtsp://127.0.0.1:8554/live",
            "--root",
            root_s,
            "--site",
            "site:t10a-mcp",
            "--no-model",
            "--json",
        ])
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "quickstart failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(())
}

fn listed_tools(reply: &Value) -> TestResult<&[Value]> {
    reply
        .object()
        .and_then(|o| o.get("result"))
        .and_then(Value::object)
        .and_then(|o| o.get("tools"))
        .and_then(Value::array)
        .ok_or_else(|| "missing discovery result".into())
}

fn check_catalog_ids(server: &mut McpProcess, expected: &[Value]) -> TestResult<usize> {
    // Every byte of an accepted text ID can require six bytes after JSON escaping.
    // Keep the actual ID and the complete result, even at that upper bound.
    let mut largest = 0;
    for id in [
        String::new(),
        "a".repeat(86),
        "b".repeat(87),
        "c".repeat(128),
        "é".repeat(64),
        "\"\\".repeat(64),
        "\u{1}".repeat(128),
    ] {
        let request = format!(
            r#"{{"jsonrpc":"2.0","id":"{}","method":"tools/list","params":{{}}}}"#,
            escape_json_str(&id)
        );
        let wire = server.read_reply(&request)?;
        let body = parse_mcp_reply(&wire)?;
        let echoed = body
            .object()
            .and_then(|o| o.get("id"))
            .and_then(Value::text);
        assert_eq!(echoed, Some(id.as_str()));
        assert_eq!(listed_tools(&body)?, expected);
        largest = largest.max(wire.len());
    }
    assert!(
        largest <= MAX_COMPACT_TOOLS_LIST_BYTES,
        "complete discovery reply reached {largest} bytes"
    );
    let oversized = "x".repeat(129);
    let invalid = server.call(&format!(
        r#"{{"jsonrpc":"2.0","id":"{oversized}","method":"tools/list"}}"#
    ))?;
    let parsed = parse_mcp_reply(&invalid)?;
    let reply = parsed.object().ok_or("missing invalid ID reply")?;
    assert_eq!(reply.get("id"), Some(&Value::Null));
    assert!(!reply.contains_key("result"));
    let error = reply
        .get("error")
        .and_then(Value::object)
        .ok_or("missing error")?;
    assert_eq!(error.get("code"), Some(&Value::Number("-32600".to_owned())));
    Ok(largest)
}

fn follow_wait(schema: &Value) -> Option<&Value> {
    schema.object()?.get("properties")?.object()?.get("wait_ms")
}

fn check_catalog_hints(compact: &[Value], full: &[Value]) -> TestResult {
    assert_eq!(compact.len(), ALL_14_TOOLS.len());
    assert_eq!(full.len(), compact.len());
    for (short, long) in compact.iter().zip(full) {
        let short = short.object().ok_or("missing compact tool")?;
        let long = long.object().ok_or("missing full tool")?;
        let name = long
            .get("name")
            .and_then(Value::text)
            .ok_or("missing tool name")?;
        assert_eq!(short.get("name"), long.get("name"));
        let uri = format!("fss://schemas/tools/{name}.json");
        assert!(
            short
                .get("description")
                .and_then(Value::text)
                .is_some_and(|s| s.contains(&uri))
        );
        let args = short
            .get("inputSchema")
            .and_then(Value::object)
            .ok_or("missing input schema")?;
        assert_eq!(args.get("additionalProperties"), Some(&Value::Bool(false)));
        let hints = short
            .get("annotations")
            .and_then(Value::object)
            .ok_or("missing hints")?;
        let original = long
            .get("annotations")
            .and_then(Value::object)
            .ok_or("missing full hints")?;
        for key in [
            "readOnlyHint",
            "destructiveHint",
            "idempotentHint",
            "openWorldHint",
        ] {
            // Only the two conservative false defaults in MCP 2025-06-18 may be elided.
            let actual = match hints.get(key) {
                None if matches!(key, "readOnlyHint" | "idempotentHint") => false,
                value => value
                    .and_then(Value::boolean)
                    .ok_or("missing or invalid safety hint")?,
            };
            assert_eq!(
                Some(actual),
                original.get(key).and_then(Value::boolean),
                "{name} {key}"
            );
        }
        if name == "session_follow" {
            let native = long
                .get("inputSchema")
                .and_then(follow_wait)
                .ok_or("missing follow wait")?;
            assert_eq!(short.get("inputSchema").and_then(follow_wait), Some(native));
        }
    }
    Ok(())
}

#[test]
fn rc_t10a_compact_tools_list_under_12kb_and_static_schema_resources_match_inline() -> TestResult {
    let test_name = "rc_t10a_compact_tools_and_resources";
    let logger = JsonlLogger::open(test_name)?;
    let tmp = TempDir::new("compact")?;
    let root = tmp.path().join("dep");
    init_quickstart_root(&root)?;

    let started = Instant::now();
    let mut compact = McpProcess::spawn(&root, false)?;
    let mut inline = McpProcess::spawn(&root, true)?;

    // 1. Hard <= 12,288 byte regression guard on default compact `tools/list`.
    let compact_list_raw =
        compact.call(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#)?;
    let inline_list_raw =
        inline.call(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#)?;
    if compact_list_raw.len() > MAX_COMPACT_TOOLS_LIST_BYTES {
        return Err(format!(
            "compact tools/list exceeded 12 KiB budget: {} > {MAX_COMPACT_TOOLS_LIST_BYTES}",
            compact_list_raw.len()
        )
        .into());
    }
    let compact_body = parse_mcp_reply(&compact_list_raw)?;
    let tools = listed_tools(&compact_body)?;
    let largest = check_catalog_ids(&mut compact, tools)?;
    let full_body = parse_mcp_reply(&inline_list_raw)?;
    let full_tools = listed_tools(&full_body)?;
    check_catalog_hints(tools, full_tools)?;
    if inline_list_raw.len() <= compact_list_raw.len() * 8 {
        return Err(format!(
            "expected >= 8x schema compression: compact={} inline={}",
            compact_list_raw.len(),
            inline_list_raw.len()
        )
        .into());
    }
    logger.emit(
        test_name,
        "tools_list_budget_guard",
        "corr:t10a:budget:1",
        "agent",
        1301,
        started.elapsed().as_millis() as u64,
        0,
        b"tools/list",
        compact_list_raw.as_bytes(),
        "pass",
        None,
        &format!(
            "compact_bytes={} inline_bytes={} ratio={:.1}x max_id_reply_bytes={largest}",
            compact_list_raw.len(),
            inline_list_raw.len(),
            inline_list_raw.len() as f64 / compact_list_raw.len().max(1) as f64
        ),
    )?;

    // 2. `resources/list` advertises all 14 `fss://schemas/tools/<tool>.json` URIs.
    let res_list_raw =
        compact.call(r#"{"jsonrpc":"2.0","id":3,"method":"resources/list","params":{}}"#)?;
    let res_list = parse_mcp_reply(&res_list_raw)?;
    let resources = res_list
        .object()
        .and_then(|o| o.get("result"))
        .and_then(Value::object)
        .and_then(|r| r.get("resources"))
        .and_then(Value::array)
        .ok_or("missing result.resources")?;
    if resources.len() != ALL_14_TOOLS.len() {
        return Err(format!(
            "expected {} schema resources, got {}",
            ALL_14_TOOLS.len(),
            resources.len()
        )
        .into());
    }

    // 3. `resources/read` returns exact full tool schema matching `--inline-schemas` for EVERY tool!
    let t_read = Instant::now();
    for (idx, tool_name) in ALL_14_TOOLS.iter().enumerate() {
        let uri = format!("fss://schemas/tools/{tool_name}.json");
        let matching = resources
            .iter()
            .filter_map(Value::object)
            .filter(|r| r.get("uri").and_then(Value::text) == Some(uri.as_str()))
            .count();
        assert_eq!(matching, 1, "missing or duplicated {uri}");
        let req = format!(
            r#"{{"jsonrpc":"2.0","id":{},"method":"resources/read","params":{{"uri":"{uri}"}}}}"#,
            10 + idx
        );
        let resp_raw = compact.call(&req)?;
        let parsed = parse_mcp_reply(&resp_raw)?;
        let contents = parsed
            .object()
            .and_then(|o| o.get("result"))
            .and_then(Value::object)
            .and_then(|r| r.get("contents"))
            .and_then(Value::array)
            .ok_or_else(|| format!("missing contents for {uri}: {resp_raw}"))?;
        let [content] = contents else {
            return Err(format!("expected one schema for {uri}").into());
        };
        let entry = content.object().ok_or("missing schema resource")?;
        assert_eq!(entry.get("uri").and_then(Value::text), Some(uri.as_str()));
        assert_eq!(
            entry.get("mimeType").and_then(Value::text),
            Some("application/schema+json")
        );
        let text = entry
            .get("text")
            .and_then(Value::text)
            .ok_or_else(|| format!("missing text for {uri}"))?;
        let resource = parse_mcp_reply(text)?;
        let name = resource
            .object()
            .and_then(|o| o.get("name"))
            .and_then(Value::text);
        assert_eq!(name, Some(*tool_name), "wrong tool schema at {uri}");
        assert!(full_tools.contains(&resource), "unlisted schema at {uri}");
        if !inline_list_raw.contains(text) {
            return Err(format!(
                "hydrated schema for {tool_name} is not byte-exact subset of --inline-schemas catalog"
            )
            .into());
        }
    }
    logger.emit(
        test_name,
        "resources_read_all_14_byte_exact",
        "corr:t10a:hydrate:2",
        "agent",
        1302,
        t_read.elapsed().as_millis() as u64,
        0,
        b"all-14-schema-uris",
        b"byte-exact-match",
        "pass",
        None,
        "all 14 fss://schemas/tools/<tool>.json resources matched --inline-schemas byte-for-byte",
    )?;

    // 4. Unknown / path-traversal URIs MUST fail closed with -32602 + ERR-MCP-RESOURCE-NOT-FOUND.
    for (idx, bad_uri) in [
        "fss://schemas/tools/does_not_exist.json",
        "fss://schemas/ops/query/does_not_exist.json",
        "fss://schemas/tools/../../etc/passwd.json",
    ]
    .iter()
    .enumerate()
    {
        let req = format!(
            r#"{{"jsonrpc":"2.0","id":{},"method":"resources/read","params":{{"uri":"{bad_uri}"}}}}"#,
            100 + idx
        );
        let resp = compact.call(&req)?;
        if !resp.contains("-32602") || !resp.contains("ERR-MCP-RESOURCE-NOT-FOUND") {
            return Err(format!(
                "expected -32602 + ERR-MCP-RESOURCE-NOT-FOUND for {bad_uri}, got: {resp}"
            )
            .into());
        }
    }
    logger.emit(
        test_name,
        "unknown_uri_refused",
        "corr:t10a:hydrate:3",
        "agent",
        1303,
        0,
        0,
        b"unknown-uris",
        b"ERR-MCP-RESOURCE-NOT-FOUND",
        "pass",
        Some("ERR-MCP-RESOURCE-NOT-FOUND"),
        "unknown and traversal resource URIs returned typed -32602 ERR-MCP-RESOURCE-NOT-FOUND",
    )?;
    Ok(())
}

#[test]
fn rc_t10a_differential_validation_parity_compact_vs_inline_all_14_tools() -> TestResult {
    let test_name = "rc_t10a_differential_parity";
    let logger = JsonlLogger::open(test_name)?;
    let tmp_c = TempDir::new("diff-compact")?;
    let tmp_i = TempDir::new("diff-inline")?;
    let root_c = tmp_c.path().join("dep");
    let root_i = tmp_i.path().join("dep");
    init_quickstart_root(&root_c)?;
    init_quickstart_root(&root_i)?;

    let mut compact = McpProcess::spawn(&root_c, false)?;
    let mut inline = McpProcess::spawn(&root_i, true)?;

    // Compare actual dispatch in both discovery modes. A matching rejection is
    // useful evidence of parity, but cannot establish a successful operation.
    let cases: &[(&str, &str)] = &[
        // Valid read-only calls
        ("doctor_valid", r#"{"name":"doctor","arguments":{}}"#),
        (
            "session_orient_valid",
            r#"{"name":"session_orient","arguments":{}}"#,
        ),
        // Malformed calls across all 14 AOP tools (missing required args / unknown properties / invalid target)
        (
            "doctor_unknown_arg",
            r#"{"name":"doctor","arguments":{"bogus":true}}"#,
        ),
        (
            "session_open_missing_req",
            r#"{"name":"session_open","arguments":{"mission":"only-mission"}}"#,
        ),
        (
            "session_orient_unknown_arg",
            r#"{"name":"session_orient","arguments":{"root":"/etc"}}"#,
        ),
        (
            "session_follow_unknown_arg",
            r#"{"name":"session_follow","arguments":{"bogus":1}}"#,
        ),
        (
            "query_invalid_target",
            r#"{"name":"query","arguments":{"target":"does_not_exist"}}"#,
        ),
        ("query_missing_target", r#"{"name":"query","arguments":{}}"#),
        (
            "investigate_missing_intent",
            r#"{"name":"investigate","arguments":{}}"#,
        ),
        (
            "wait_missing_req",
            r#"{"name":"wait","arguments":{"bogus":1}}"#,
        ),
        (
            "explain_missing_req",
            r#"{"name":"explain","arguments":{}}"#,
        ),
        (
            "handoff_unknown_arg",
            r#"{"name":"handoff","arguments":{"bogus":1}}"#,
        ),
        (
            "session_resume_unknown_arg",
            r#"{"name":"session_resume","arguments":{"bogus":1}}"#,
        ),
        ("plan_missing_intent", r#"{"name":"plan","arguments":{}}"#),
        (
            "commit_missing_intent",
            r#"{"name":"commit","arguments":{}}"#,
        ),
        (
            "cancel_missing_intent",
            r#"{"name":"cancel","arguments":{}}"#,
        ),
        (
            "feedback_missing_intent",
            r#"{"name":"feedback","arguments":{}}"#,
        ),
    ];

    let mut calls: Vec<_> = cases
        .iter()
        .map(|&(label, params)| (label.to_owned(), params.to_owned()))
        .collect();
    for target in [
        "events",
        "footage",
        "recordings",
        "onvif",
        "qsr",
        "tracks",
        "reports",
        "evidence-hydration",
        "sources",
        "localizations",
        "cameras",
        "graph",
        "fusion",
        "holds",
        "privacy-masks",
    ] {
        calls.push((
            format!("query-{target}"),
            format!(r#"{{"name":"query","arguments":{{"target":"{target}"}}}}"#),
        ));
        calls.push((
            format!("query-{target}-extra"),
            format!(r#"{{"name":"query","arguments":{{"target":"{target}","bogus":true}}}}"#),
        ));
    }
    // Omit all approval and operation arguments. RC-T84 exercises the
    // independently authorized positive paths on its own fixtures.
    for (name, intent) in PlanIntentId::ALL
        .iter()
        .map(|i| ("plan", i.as_str()))
        .chain(CommitIntentId::ALL.iter().map(|i| ("commit", i.as_str())))
    {
        calls.push((
            format!("{name}-{intent}"),
            format!(r#"{{"name":"{name}","arguments":{{"intent":"{intent}"}}}}"#),
        ));
    }
    let started = Instant::now();
    for (idx, (case_id, params_json)) in calls.iter().enumerate() {
        let req = format!(
            r#"{{"jsonrpc":"2.0","id":{},"method":"tools/call","params":{params_json}}}"#,
            200 + idx
        );
        let rc = compact.call(&req)?;
        let ri = inline.call(&req)?;
        let pc = parse_mcp_reply(&rc)?;
        let pi = parse_mcp_reply(&ri)?;
        let oc = pc.object().ok_or("compact reply must be object")?;
        let oi = pi.object().ok_or("inline reply must be object")?;

        for reply in [oc, oi] {
            assert_eq!(
                reply.get("id").and_then(Value::integer),
                Some((200 + idx) as i128),
                "{case_id}"
            );
            assert_ne!(reply.contains_key("error"), reply.contains_key("result"));
        }
        let c_has_err = oc.contains_key("error");
        let i_has_err = oi.contains_key("error");
        let c_err_code = oc
            .get("error")
            .and_then(Value::object)
            .and_then(|e| e.get("code"))
            .and_then(Value::integer);
        let i_err_code = oi
            .get("error")
            .and_then(Value::object)
            .and_then(|e| e.get("code"))
            .and_then(Value::integer);
        let c_is_err = oc
            .get("result")
            .and_then(Value::object)
            .and_then(|r| r.get("isError"))
            .and_then(Value::boolean);
        let i_is_err = oi
            .get("result")
            .and_then(Value::object)
            .and_then(|r| r.get("isError"))
            .and_then(Value::boolean);

        assert_eq!(c_has_err, c_err_code.is_some(), "{case_id}");
        assert_ne!(c_has_err, c_is_err.is_some(), "{case_id}");
        if c_has_err != i_has_err || c_err_code != i_err_code || c_is_err != i_is_err {
            return Err(format!("differential mismatch on {case_id}").into());
        }
        if case_id.ends_with("-extra") || case_id.starts_with("commit-") {
            assert!(c_has_err || c_is_err == Some(true), "{case_id}");
        }
        if !c_has_err {
            let c = tool_content(&pc)?;
            let i = tool_content(&pi)?;
            let left = c.object().ok_or("missing compact envelope")?;
            let right = i.object().ok_or("missing inline envelope")?;
            for field in [
                "operationId",
                "outcome",
                "errorId",
                "safeRetry",
                "recoveryClass",
            ] {
                assert_eq!(left.get(field), right.get(field), "{case_id} {field}");
            }
        }
    }
    logger.emit(
        test_name,
        "differential_14_tool_matrix",
        "corr:t10a:diff:1",
        "agent",
        1304,
        started.elapsed().as_millis() as u64,
        0,
        format!("{}-case-14-tool-matrix", calls.len()).as_bytes(),
        b"100pct-parity",
        "pass",
        None,
        &format!(
            "all {} compact vs --inline-schemas calls matched 100%",
            calls.len()
        ),
    )?;
    Ok(())
}

fn tool_content(reply: &Value) -> TestResult<Value> {
    let text = reply
        .object()
        .and_then(|o| o.get("result"))
        .and_then(Value::object)
        .and_then(|o| o.get("content"))
        .and_then(Value::array)
        .and_then(|items| items.first())
        .and_then(Value::object)
        .and_then(|o| o.get("text"))
        .and_then(Value::text)
        .ok_or("missing tool content")?;
    Ok(parse_mcp_reply(text)?)
}
