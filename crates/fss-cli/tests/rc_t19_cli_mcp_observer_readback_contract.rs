#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `RC-26` (`fss-rc-bridge-epic-tzu2o.32`) & `RC-T19` (`fss-rc-bridge-epic-tzu2o.33`):
//! Live cross-process verification joining a real local synthetic camera stream on
//! `DaemonSupervisor` to anchored semantic observer outcomes across daemon restart,
//! crash-between-receipt-and-publication recovery, budget exhaustion, terminal reset,
//! late beat rejection (verifying late beats cannot reverse a terminal transition or
//! discharge an open obligation), privacy revocation, source deletion, and BOTH ordinary
//! production transports (`fss` CLI and `fss-mcp` stdio JSON-RPC) for BOTH an authorized
//! principal (`principal:local-operator`) and a second lower-privilege principal
//! (`principal:viewer-readonly`).

use std::collections::BTreeMap;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use fss_cli::escape_json_str;
use fss_core::json_input::{Value, parse_mcp_reply};
use fss_core::semantic_observer::{
    BoundAnswer, ObserverAnswerValue, ObserverBeatReceipt, ObserverExecutionTier, ObserverLineage,
    ObserverOutcomeKind, ObserverPlaneLocks, ObserverResetReason, ProviderRetentionClass,
};
use fss_core::{
    CaptureInterval, ClockBasis, ContentDigest, EffectIntent, IdempotencyKey, KnowledgeState,
    ObligationId, ObligationState, OperationId, ProvenanceClass, REDACTED_STATEMENT_MARKER,
    SensorId, TimestampNs,
};
use fss_daemon::observer_manifest::{
    DEFAULT_DAEMON_OBSERVER_DEADLINE_MS, DEFAULT_HEARTBEAT_INTERVAL_MS, DEFAULT_IDLE_QUIESCE_SECS,
    DEFAULT_MAX_GAP_FOR_MEMORY_NS, DEFAULT_MIN_DWELL_FAILBACK_SECS, ObserverBudgetConfig,
    ObserverOperatingMode, ObserverProviderEntry, ObserverSiteConfig, ObserverWatchContractEntry,
};
use fss_daemon::observer_supervisor::{
    LocalObserverObservation, ObserverAdjudicationResult, ObserverInboundBeat,
    ObserverSupervisorEvent,
};
use fss_daemon::{
    DaemonStartConfig, DaemonSupervisor, SiteManifest, SyntheticCameraControl,
    SyntheticCameraDriver, SyntheticFrameSpec,
};
use fss_ipc::ERR_OBSERVER_BUDGET_EXCEEDED_001;
use fss_reference::agent_follow::snapshot_anchor_token;
use fss_reference::agent_orient::{DeploymentHistory, OrientLimits};
use fss_reference::ingest::osd_mask::ImageRect;
use fss_reference::ingest::privacy_mask::PrivacyMaskPolicy;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

const PROTOCOL_VERSION: &str = "2025-06-18";
const NS_PER_SEC: i128 = 1_000_000_000;
const BASE_UNIX_NS: i128 = 1_760_000_000_i128 * NS_PER_SEC;
const RC_T19_SEED: u64 = 19_019;
const SECRET_CANARY: &str = "RC_T19_CLI_MCP_SECRET_CANARY_8831";
const WITHHELD_BEAT_CANARY: &str = "WITHHELD_CLI_MCP_BEAT_DETAIL_5512";

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> TestResult<Self> {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "fss-rc-t19-climcp-{tag}-{}-{seq}",
            std::process::id()
        ));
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

struct McpClient {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
    readonly: bool,
}

impl McpClient {
    fn spawn(root: &Path, principal: &str) -> TestResult<Self> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_fss-mcp"))
            .arg("--root")
            .arg(root)
            .arg("--principal")
            .arg(principal)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let stdin = child.stdin.take().ok_or("missing fss-mcp stdin")?;
        let stdout = BufReader::new(child.stdout.take().ok_or("missing fss-mcp stdout")?);
        let mut client = Self {
            child,
            stdin: Some(stdin),
            stdout,
            next_id: 1,
            readonly: principal == "principal:viewer-readonly",
        };
        let init = client.call_raw(&format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"{PROTOCOL_VERSION}","capabilities":{{}},"clientInfo":{{"name":"rc-t19","version":"1"}}}}}}"#
        ))?;
        if !init.contains("\"serverInfo\"") {
            return Err("unexpected fss-mcp initialize reply".into());
        }
        client.notify(r#"{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}"#)?;
        client.next_id = 2;
        Ok(client)
    }

    fn notify(&mut self, line: &str) -> TestResult {
        let stdin = self.stdin.as_mut().ok_or("fss-mcp stdin closed")?;
        stdin.write_all(line.as_bytes())?;
        stdin.write_all(b"\n")?;
        stdin.flush()?;
        Ok(())
    }

    fn call_raw(&mut self, line: &str) -> TestResult<String> {
        self.notify(line)?;
        let mut out = String::new();
        let n = self.stdout.read_line(&mut out)?;
        if n == 0 {
            return Err("fss-mcp EOF before reply".into());
        }
        Ok(out.trim_end_matches(['\r', '\n']).to_owned())
    }

    fn call_tool_envelope(&mut self, tool: &str, args_json: &str) -> TestResult<String> {
        self.read_envelope(tool, args_json, false)
    }

    fn read_envelope(&mut self, tool: &str, args_json: &str, refused: bool) -> TestResult<String> {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let req = format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"{}","arguments":{args_json}}}}}"#,
            escape_json_str(tool)
        );
        let raw = self.call_raw(&req)?;
        if raw.contains(SECRET_CANARY)
            || raw.contains("late_attempt_to_discharge")
            || (self.readonly && raw.contains(WITHHELD_BEAT_CANARY))
        {
            return Err("withheld detail leaked in fss-mcp wire reply".into());
        }
        let parsed = parse_mcp_reply(&raw)?;
        if parsed
            .object()
            .and_then(|r| r.get("id"))
            .and_then(Value::integer)
            != Some(id.into())
        {
            return Err("fss-mcp replied to another request".into());
        }
        let result = parsed
            .object()
            .and_then(|obj| obj.get("result"))
            .ok_or_else(|| format!("fss-mcp missing result for {tool}"))?;
        let is_err = result
            .object()
            .and_then(|obj| obj.get("isError"))
            .and_then(Value::boolean)
            .ok_or("fss-mcp reply missing isError")?;
        let content = result
            .object()
            .and_then(|obj| obj.get("content"))
            .and_then(Value::array)
            .and_then(|arr| arr.first())
            .and_then(Value::object)
            .and_then(|item| item.get("text"))
            .and_then(Value::text)
            .ok_or_else(|| format!("fss-mcp missing content[0].text for {tool}"))?;
        if is_err != refused {
            return Err(format!("fss-mcp {tool} returned isError={is_err}").into());
        }
        Ok(content.to_owned())
    }
}

impl Drop for McpClient {
    fn drop(&mut self) {
        self.stdin.take();
        let _ = self.child.wait();
    }
}

fn run_fss_cli(args: &[&str]) -> TestResult<String> {
    read_cli(args, 0)
}

fn read_cli(args: &[&str], expected_code: i32) -> TestResult<String> {
    let out = Command::new(env!("CARGO_BIN_EXE_fss"))
        .args(args)
        .output()?;
    let stdout = String::from_utf8(out.stdout)?;
    let stderr = String::from_utf8(out.stderr)?;
    for channel in [&stdout, &stderr] {
        if channel.contains(SECRET_CANARY)
            || channel.contains("late_attempt_to_discharge")
            || (args.contains(&"principal:viewer-readonly")
                && channel.contains(WITHHELD_BEAT_CANARY))
        {
            return Err("withheld detail leaked in fss CLI output".into());
        }
    }
    if out.status.code() != Some(expected_code) {
        return Err(format!("unexpected CLI exit {:?}", out.status.code()).into());
    }
    Ok(stdout)
}

fn extract_anchor_summary(envelope_json: &str) -> TestResult<(u64, String)> {
    let parsed = parse_mcp_reply(envelope_json)?;
    let root_obj = parsed.object().ok_or("envelope is not a JSON object")?;
    let anchor = root_obj
        .get("outputAnchor")
        .and_then(Value::object)
        .or_else(|| root_obj.get("inputAnchor").and_then(Value::object))
        .ok_or("missing inputAnchor/outputAnchor in envelope")?;
    let seq = anchor
        .get("capsuleSequence")
        .and_then(Value::integer)
        .and_then(|v| u64::try_from(v).ok())
        .ok_or("missing anchor.capsuleSequence")?;
    let root = anchor
        .get("authorityRoot")
        .and_then(Value::text)
        .ok_or("missing anchor.authorityRoot")?
        .to_owned();
    Ok((seq, root))
}

// Compare the typed replies to each other and to an independent cold read.
// Never print either payload on a mismatch.
fn compare_read(
    principal: &str,
    operation: &str,
    anchor: &(u64, String),
    cli: &str,
    mcp: &str,
) -> TestResult<u64> {
    if parse_mcp_reply(cli)? != parse_mcp_reply(mcp)? || extract_anchor_summary(cli)? != *anchor {
        return Err(format!("{operation} differs across readers or from cold history").into());
    }
    for page in [cli, mcp] {
        let visible = if principal == "principal:viewer-readonly" {
            !page.contains(WITHHELD_BEAT_CANARY)
                && page.contains(REDACTED_STATEMENT_MARKER)
                && page.contains("terminal=true")
        } else if operation == "follow_pulse" {
            page.contains("claim:observer:summary") && page.contains("terminal=true")
        } else {
            [
                WITHHELD_BEAT_CANARY,
                "zero_effect_authority=true",
                "advisory_action_refused=zero_effect_authority",
                "crash_recovery_gap",
                "budget_exhausted",
                "camera_reset",
            ]
            .iter()
            .all(|marker| page.contains(marker))
        };
        if !visible {
            return Err(
                format!("{operation} lost a protected fact or redaction for {principal}").into(),
            );
        }
    }
    println!(
        "RC_T19_PAIR {principal} {operation} {} {} {} {}",
        anchor.0,
        anchor.1,
        cli.len(),
        mcp.len()
    );
    Ok(u64::try_from(cli.len().max(mcp.len()))?)
}

fn query_follow(
    root: &str,
    since: &str,
    principal: &str,
    anchor: &(u64, String),
) -> TestResult<u64> {
    let mut mcp = McpClient::spawn(Path::new(root), principal)?;
    let query = run_fss_cli(&[
        "query",
        "--json",
        "--root",
        root,
        "--target",
        "events",
        "--principal",
        principal,
    ])?;
    let peer = mcp.call_tool_envelope("query", r#"{"target":"events"}"#)?;
    let result = compare_read(principal, "query", anchor, &query, &peer);
    let follows = [("follow_brief", "brief"), ("follow_pulse", "pulse")].map(
        |(operation, view)| -> TestResult<u64> {
            let cli = run_fss_cli(&[
                "follow",
                "--json",
                "--root",
                root,
                "--since",
                since,
                "--view",
                view,
                "--principal",
                principal,
            ])?;
            let peer = mcp.call_tool_envelope(
                "session_follow",
                &format!(
                    r#"{{"since":"{}","view":"{view}"}}"#,
                    escape_json_str(since)
                ),
            )?;
            compare_read(principal, operation, anchor, &cli, &peer)
        },
    );
    for report in follows {
        report?;
    }
    result
}

// Exercise the registered Pulse maximum, then repeat after a separate
// obligation makes that request unsafe. A Brief retry must pin the same head.
fn context_pair(
    root: &str,
    principal: &str,
    anchor: &(u64, String),
    obligation: bool,
    brief: bool,
) -> TestResult {
    let (view, budget) = if brief {
        ("brief", 1600)
    } else {
        ("pulse", 300)
    };
    let refused = obligation && !brief;
    let cli = read_cli(
        &[
            "orient",
            "--root",
            root,
            "--principal",
            principal,
            "--view",
            view,
            "--budget-tokens",
            &budget.to_string(),
            "--full",
            "--json",
        ],
        if refused { 5 } else { 0 },
    )?;
    let mut client = McpClient::spawn(Path::new(root), principal)?;
    let mcp = client.read_envelope(
        "session_orient",
        &format!(r#"{{"view":"{view}","budget_tokens":{budget},"compact":false}}"#),
        refused,
    )?;
    let page = parse_mcp_reply(&cli)?;
    if page != parse_mcp_reply(&mcp)? || extract_anchor_summary(&cli)? != *anchor {
        return Err("orient changed anchor or differed across transports".into());
    }
    for body in [&cli, &mcp] {
        if body.contains("late_attempt_to_discharge")
            || (principal == "principal:viewer-readonly" && body.contains(WITHHELD_BEAT_CANARY))
        {
            return Err("orient disclosed withheld or rejected detail".into());
        }
    }
    let envelope = page.object().ok_or("missing envelope")?;
    let cost = envelope
        .get("budgets")
        .and_then(Value::object)
        .and_then(|b| b.get("consumed"))
        .and_then(Value::object)
        .ok_or("missing cost")?;
    let number = |key: &str| {
        cost.get(key)
            .and_then(Value::integer)
            .ok_or("missing cost field")
    };
    let (tokens, bytes, reads) = (
        number("tokens")?,
        number("bytes")?,
        number("storageOperations")?,
    );
    if bytes <= 0 || reads <= 0 {
        return Err("unpriced orientation read".into());
    }
    let text = |key: &str| envelope.get(key).and_then(Value::text);
    if refused {
        if text("outcome") != Some("refused")
            || text("errorId") != Some("ERR-AGENT-CONTEXT-INCOMPLETE-001")
            || envelope.get("payload") != Some(&Value::Null)
        {
            return Err("critical context overflow was not refused intact".into());
        }
    } else {
        let payload = envelope
            .get("payload")
            .and_then(Value::object)
            .ok_or("missing payload")?;
        let duties = payload
            .get("obligations")
            .and_then(Value::array)
            .ok_or("missing duties")?;
        let handles = payload
            .get("compressionReceipt")
            .and_then(Value::object)
            .and_then(|r| r.get("expansionHandles"))
            .and_then(Value::array)
            .ok_or("missing expansion handles")?;
        if text("outcome") != Some("ok")
            || !(1..=budget).contains(&tokens)
            || duties.len() != usize::from(obligation)
            || (obligation && duties[0].text() != Some("obligation:rc-t19-open-verify"))
            || handles.is_empty()
        {
            return Err("invalid context cost, recovery, or obligation".into());
        }
        for handle in handles {
            let price = handle
                .object()
                .and_then(|h| h.get("estimatedCost"))
                .and_then(Value::object)
                .ok_or("unpriced handle")?;
            for key in ["tokens", "bytes", "storageOperations"] {
                if price
                    .get(key)
                    .and_then(Value::integer)
                    .is_none_or(|n| n <= 0)
                {
                    return Err("zero expansion price".into());
                }
            }
        }
    }
    println!(
        "RC_T19_READ {principal} {view} {obligation} {refused} {} {} {tokens} {bytes} {reads} {} {}",
        anchor.0,
        anchor.1,
        cli.len(),
        mcp.len()
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_stage_jsonl(
    case: &str,
    source_digest: ContentDigest,
    fixture_digest: ContentDigest,
    stream_generation: u64,
    memory_epoch: u64,
    mask_epoch: u64,
    expected_disposition: &str,
    observed_disposition: &str,
    wall_time_ms: u64,
    peak_bytes: u64,
    leaked_obligations: u64,
    exit_identity: &str,
) -> TestResult {
    let Ok(path) = std::env::var("FSS_RC_T19_JSONL") else {
        return Ok(());
    };
    if path.is_empty() {
        return Ok(());
    }
    if let Some(parent) = Path::new(&path).parent() {
        fs::create_dir_all(parent)?;
    }
    let replay_cmd = "RCH_ENABLED=false cargo test -p fss-cli --test rc_t19_cli_mcp_observer_readback_contract --locked --offline";
    let line = format!(
        "{{\"case\":\"{}\",\"seed\":{},\"source_digest\":\"{}\",\"fixture_digest\":\"{}\",\"generations\":{{\"stream_generation\":{},\"memory_epoch\":{},\"mask_epoch\":{}}},\"expected_disposition\":\"{}\",\"observed_disposition\":\"{}\",\"wall_time_ms\":{},\"peak_bytes\":{},\"leaked_obligations\":{},\"exit_identity\":\"{}\",\"replay_command\":\"{}\"}}\n",
        escape_json_str(case),
        RC_T19_SEED,
        source_digest.to_text(),
        fixture_digest.to_text(),
        stream_generation,
        memory_epoch,
        mask_epoch,
        escape_json_str(expected_disposition),
        escape_json_str(observed_disposition),
        wall_time_ms,
        peak_bytes,
        leaked_obligations,
        escape_json_str(exit_identity),
        escape_json_str(replay_cmd),
    );
    let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
    file.write_all(line.as_bytes())?;
    Ok(())
}

fn build_manifest(root: &Path, sensor_id: &SensorId) -> TestResult<SiteManifest> {
    let json = format!(
        r#"{{
  "schema": "fss.site_manifest.v1",
  "site_id": "site:rc-t19-climcp",
  "deployment_root": "{}",
  "ring_cap_bytes": 67108864,
  "soft_watermark_pct": 75,
  "hard_watermark_pct": 95,
  "pack_target_bytes": 65536,
  "scrub_budget_bytes_per_tick": 1048576,
  "cameras": [
    {{
      "sensor_id": "{}",
      "adapter": "synthetic",
      "endpoint": "synthetic://rc-t19-climcp",
      "priority_tier": "high_consequence_zone",
      "zone_id": "zone:driveway",
      "dimensions": [32, 32],
      "failure_domains": ["cam:driveway"],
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
}}"#,
        escape_json_str(&root.to_string_lossy()),
        escape_json_str(sensor_id.as_str()),
    );
    let mut manifest = SiteManifest::parse_json(&json)?;
    manifest.semantic_observer = Some(ObserverSiteConfig {
        providers: vec![ObserverProviderEntry {
            provider_id: "lan-sys1".to_owned(),
            driver_id: "systemone.lan.http.v1".to_owned(),
            tier: ObserverExecutionTier::OwnerHostedLanSidecar,
            endpoint: "http://127.0.0.1:18081/v1".to_owned(),
            model: "systemone-v2-2026-10-01".to_owned(),
            secret_ref: Some(format!("secret:observer:{SECRET_CANARY}")),
            tls_ca_bundle_path: None,
            allow_provider_logging: false,
            is_respan_gateway: false,
            prefer_binary_ws: false,
            deadline_ms: DEFAULT_DAEMON_OBSERVER_DEADLINE_MS,
            reasoning_budget_ms: 0,
            revoked: false,
        }],
        budget: ObserverBudgetConfig {
            session_cap_micro_usd: 100_000,
            daily_cap_micro_usd: 500_000,
            monthly_cap_micro_usd: 1_000_000,
            high_loss_reserve_pct: 10,
            ..ObserverBudgetConfig::default()
        },
        watch_contracts: vec![ObserverWatchContractEntry {
            contract_id: "wc:driveway".to_owned(),
            sensor_id: sensor_id.as_str().to_owned(),
            mode: ObserverOperatingMode::LocalOnly,
            provider_chain: vec!["lan-sys1".to_owned()],
            allow_tier_escalation_to_cloud: false,
            target_fps_millihz: 10_000,
            pre_roll_max_frames: 4,
            pre_roll_max_bytes: 2 * 1024 * 1024,
            pre_roll_frame_budget_bytes: 512 * 1024,
            heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
            idle_quiesce_secs: DEFAULT_IDLE_QUIESCE_SECS,
            max_gap_for_memory_ns: DEFAULT_MAX_GAP_FOR_MEMORY_NS,
            min_dwell_before_failback_secs: DEFAULT_MIN_DWELL_FAILBACK_SECS,
            schedule: None,
            rights_lease_expires_at_ns: None,
            osd_ignore_digest: ObserverWatchContractEntry::empty_osd_ignore_digest(),
            extra_mask_digests: Vec::new(),
            high_loss: false,
            revoked: false,
        }],
    });
    Ok(manifest)
}

fn start_supervisor(
    root: &Path,
    sensor_id: &SensorId,
    started_at_ns: i128,
) -> TestResult<(DaemonSupervisor, Arc<SyntheticCameraControl>)> {
    let manifest = build_manifest(root, sensor_id)?;
    let cam_entry = manifest
        .cameras
        .first()
        .ok_or("manifest missing camera entry")?
        .clone();
    let ctrl = SyntheticCameraControl::new(sensor_id.clone());
    let mut cfg = DaemonStartConfig::new(manifest);
    cfg.root_override = Some(root.to_path_buf());
    cfg.enable_ipc = false;
    cfg.handle_os_signals = false;
    cfg.started_at_ns = started_at_ns;
    cfg.custom_drivers.insert(
        sensor_id.clone(),
        Box::new(SyntheticCameraDriver::new(&cam_entry, Arc::clone(&ctrl))),
    );
    let sup = DaemonSupervisor::start(cfg)?;
    Ok((sup, ctrl))
}

#[allow(clippy::too_many_arguments)]
fn make_beat(
    sensor_id: &SensorId,
    session_id: &str,
    memory_epoch: u64,
    beat_seq: u64,
    frame: &LocalObserverObservation,
    frame_seq: u64,
    choice_label: &str,
    advisory_action: Option<&str>,
    now_ns: i128,
) -> TestResult<ObserverSupervisorEvent> {
    assert_eq!(sensor_id, &frame.sensor_id);
    let capture = TimestampNs(frame.host_receive_ns);
    let answered = TimestampNs(now_ns);
    let mask_binding_digest = frame.mask_binding_digest;
    let mut probs = BTreeMap::new();
    probs.insert(choice_label.to_owned(), 910_000);
    probs.insert("idle".to_owned(), 90_000);
    let receipt = ObserverBeatReceipt {
        session_id: session_id.to_owned(),
        memory_epoch,
        question_epoch: 1,
        beat_seq,
        sensor_id: sensor_id.clone(),
        frame_anchor_start: frame_seq,
        frame_anchor_end: frame_seq,
        source_frame_digest: frame.source_digest,
        redaction_receipt_digest: frame.privacy_receipt_digest.ok_or("missing mask receipt")?,
        mask_binding_digest,
        egress_extra_mask_digest: ContentDigest::sha256(b"extra-mask-empty"),
        osd_ignore_digest: ObserverWatchContractEntry::empty_osd_ignore_digest(),
        question_contract_digest: ContentDigest::sha256(b"qc:daemon-live-activity:v1"),
        lineage: ObserverLineage {
            tier: ObserverExecutionTier::OwnerHostedLanSidecar,
            provider_id: "lan-sys1".to_owned(),
            requested_model: "systemone-v2-2026-10-01".to_owned(),
            resolved_model: "systemone-v2-2026-10-01".to_owned(),
            model_family: "systemone".to_owned(),
            backbone_family: "vision-transformer".to_owned(),
            training_lineage: "systemone-v2".to_owned(),
            preprocess_id: "egress-rgb-v1".to_owned(),
            license_id: "Commercial-API-ToS".to_owned(),
            license_approved: true,
            commercial_use_allowed: true,
            terms_digest: ContentDigest::sha256(b"terms-systemone-v2"),
            unpinned_lab_alias: false,
        },
        provenance: ProvenanceClass::VendorClaimed,
        knowledge_state: KnowledgeState::Estimated,
        stateful_memory_active: true,
        frames_in_memory_epoch: beat_seq,
        capture: CaptureInterval::point(capture),
        clock_basis: ClockBasis::HostMonotonic,
        source_media_pts_ns: Some(frame.pts_ns),
        capture_monotonic_ns: capture,
        answered_monotonic_ns: answered,
        observation_lag_ns: fss_core::semantic_observer::compute_observation_lag_ns(
            capture, answered,
        )?,
        reasoning_budget_ms: Some(1_000),
        provider_latency_ms: Some(4),
        provider_log_id: Some(format!("climcp-beat-{beat_seq}")),
        provider_logging_opt_out_requested: true,
        provider_cache_opt_out_requested: true,
        provider_retention_contract: ProviderRetentionClass::OwnerLanNoThirdParty,
        cost_micro_usd: 120,
        input_tokens: 200,
        output_tokens: 24,
        reasoning_tokens: Some(800),
        answers: vec![BoundAnswer {
            question_id: "q_scene".to_owned(),
            value: ObserverAnswerValue::Choice {
                selected: choice_label.to_owned(),
                probabilities_ppm: probs,
                confidence_ppm: None,
            },
        }],
        transcript_capsule_digest: None,
        plane_locks: ObserverPlaneLocks::all_locked(),
    };
    receipt.validate()?;
    Ok(ObserverSupervisorEvent::BeatAccepted {
        sensor_id: sensor_id.as_str().to_owned(),
        beat: ObserverInboundBeat {
            session_id: session_id.to_owned(),
            memory_epoch,
            mask_binding_digest,
            egress_extra_mask_digest: receipt.egress_extra_mask_digest,
            osd_ignore_digest: receipt.osd_ignore_digest,
            billable_micro_usd: 120,
            billable_tokens: 224,
            reasoning_tokens_unbilled: 800,
            receipt: Some(receipt),
            advisory_recommended_action: advisory_action.map(str::to_owned),
        },
    })
}

#[test]
fn rc_t19_cli_and_mcp_cross_transport_anchored_readback_gaps_and_lower_privilege() -> TestResult {
    let tmp = TempDir::new("e2e")?;
    let root = tmp.path();
    let root_s = root.to_str().ok_or("non-UTF-8 root")?;
    let sensor = SensorId::parse("sensor:driveway")?;
    let fixture_digest = ContentDigest::sha256(b"rc-t19-cli-mcp-fixture-v1");

    // Stage 1: Real local synthetic stream + privacy mask on DaemonSupervisor.
    let (mut sup, ctrl) = start_supervisor(root, &sensor, BASE_UNIX_NS)?;
    let mask = PrivacyMaskPolicy::new(sensor.clone(), [32, 32], &[[0, 0, 8, 8]])?;
    let _ = sup.declare_privacy_mask(&mask, BASE_UNIX_NS + NS_PER_SEC)?;
    let _ = sup.step_tick(BASE_UNIX_NS + 2 * NS_PER_SEC)?;
    for _ in 0..2 {
        ctrl.push_spec(SyntheticFrameSpec::MotionBurst {
            motion_rect: ImageRect {
                x: 12,
                y: 12,
                width: 12,
                height: 12,
            },
            luma_value: 150,
            extra_payload_bytes: 0,
            is_keyframe: true,
            detections: Vec::new(),
        });
    }
    let _ = sup.step_tick(BASE_UNIX_NS + 3 * NS_PER_SEC)?;
    let _ = sup.step_tick(BASE_UNIX_NS + 4 * NS_PER_SEC)?;
    let observations = sup.observer_local_observations(&sensor);
    let [_, first, second, ..] = observations.as_slice() else {
        return Err("missing motion frames at local observer".into());
    };
    assert_eq!(first.stream_generation, second.stream_generation);
    assert_eq!(first.host_receive_ns, second.host_receive_ns);
    assert!(first.pts_ns < second.pts_ns);
    assert_ne!(first.source_digest, second.source_digest);
    let active_mem_epoch = sup
        .observer_memory_epoch(&sensor)
        .ok_or("expected active observer memory_epoch")?;

    // Baseline anchor A0 before observer outcomes.
    let limits = OrientLimits::default();
    let h0 = DeploymentHistory::read_metadata_bounded(root, &limits)?;
    let s0 = h0.snapshot_at(h0.head())?;
    let anchor_0 = snapshot_anchor_token(&s0);

    // Stage 2: Commit active derived beat (recommending action "dispatch_alert_now"),
    //          witnessed-case adjudication (PROV-006), budget exhaustion, terminal reset,
    //          crash between receipt & publication, then restart DaemonSupervisor!
    let t_live = Instant::now();
    let beat_1 = make_beat(
        &sensor,
        "obs:climcp-1",
        active_mem_epoch,
        1,
        first,
        2,
        WITHHELD_BEAT_CANARY,
        Some("dispatch_alert_now"),
        BASE_UNIX_NS + 5 * NS_PER_SEC,
    )?;
    assert_eq!(
        sup.consume_observer_events(vec![beat_1], BASE_UNIX_NS + 5 * NS_PER_SEC)?,
        1
    );
    let case_witness = ContentDigest::sha256(b"climcp-case-witness-1");
    assert_eq!(
        sup.consume_observer_events(
            vec![ObserverSupervisorEvent::AdjudicationCompleted(
                ObserverAdjudicationResult {
                    request_id: "adj:climcp-1".to_owned(),
                    memory_epoch: active_mem_epoch,
                    sensor_id: sensor.as_str().to_owned(),
                    case_id: "case:driveway-01".to_owned(),
                    case_witness_digest: case_witness,
                    world_id: "world:observer:sensor:driveway".to_owned(),
                    billable_micro_usd: 200,
                    billable_tokens: 150,
                    reasoning_tokens_unbilled: 2_048,
                    accepted: true,
                    error_id: None,
                    transcript_capsule_digest: None,
                    transcript_omission_reason: Some("sso12_omitted_climcp".to_owned()),
                    recommended_action: Some("dispatch_alert_now".to_owned()),
                },
            )],
            BASE_UNIX_NS + 6 * NS_PER_SEC,
        )?,
        1
    );

    // Trigger crash-between-receipt-and-publication on beat 2, then restart daemon!
    sup.inject_next_observer_publish_crash();
    let beat_crash = make_beat(
        &sensor,
        "obs:climcp-1",
        active_mem_epoch,
        2,
        second,
        3,
        "crashed_before_publish",
        None,
        BASE_UNIX_NS + 7 * NS_PER_SEC,
    )?;
    assert!(
        sup.consume_observer_events(vec![beat_crash], BASE_UNIX_NS + 7 * NS_PER_SEC)
            .is_err()
    );
    let shut_1 = sup.shutdown_graceful()?;
    assert_eq!(shut_1.leaked_obligations, 0);

    // Restart supervisor on exact same root -> reconciles staged crash gap!
    let (mut sup2, ctrl2) = start_supervisor(root, &sensor, BASE_UNIX_NS + 15 * NS_PER_SEC)?;
    assert!(
        sup2.observer_outcomes()
            .records
            .iter()
            .any(|r| r.kind == ObserverOutcomeKind::CrashRecoveryGap
                && r.source_frame_digest == Some(second.source_digest))
    );

    // Record durable budget exhaustion + terminal camera reset + late beat that CANNOT reverse reset!
    let reset_epoch = active_mem_epoch.saturating_add(1);
    let _ = sup2.consume_observer_events(
        vec![
            ObserverSupervisorEvent::BudgetExceeded {
                sensor_id: sensor.as_str().to_owned(),
                error_id: ERR_OBSERVER_BUDGET_EXCEEDED_001,
                rung: 4,
            },
            ObserverSupervisorEvent::CameraReset {
                sensor_id: sensor.as_str().to_owned(),
                reason: ObserverResetReason::PeriodicMemoryHygiene,
                memory_epoch: reset_epoch,
                mask_epoch: 1,
            },
        ],
        BASE_UNIX_NS + 16 * NS_PER_SEC,
    )?;
    // Emit a fresh active beat on new epoch so authorized vs lower-privilege principal contrast
    // is directly observable on BOTH `fss` CLI and `fss-mcp`!
    ctrl2.push_spec(SyntheticFrameSpec::MotionBurst {
        motion_rect: ImageRect {
            x: 12,
            y: 12,
            width: 12,
            height: 12,
        },
        luma_value: 175,
        extra_payload_bytes: 0,
        is_keyframe: true,
        detections: Vec::new(),
    });
    sup2.step_tick(BASE_UNIX_NS + 16 * NS_PER_SEC + NS_PER_SEC / 2)?;
    let fresh = sup2
        .observer_local_observations(&sensor)
        .into_iter()
        .next()
        .ok_or("missing local frame on restart")?;
    let active_beat_digest = fresh.source_digest;
    assert!(fresh.stream_generation > first.stream_generation);
    assert_ne!(active_beat_digest, first.source_digest);
    let post_reset_epoch = reset_epoch.saturating_add(1);
    let fresh_beat = make_beat(
        &sensor,
        "obs:climcp-2",
        post_reset_epoch,
        1,
        &fresh,
        1,
        WITHHELD_BEAT_CANARY,
        Some("dispatch_alert_now"),
        BASE_UNIX_NS + 17 * NS_PER_SEC,
    )?;
    assert_eq!(
        sup2.consume_observer_events(vec![fresh_beat], BASE_UNIX_NS + 17 * NS_PER_SEC)?,
        1
    );
    let shut_2 = sup2.shutdown_graceful()?;
    assert_eq!(shut_2.leaked_obligations, 0);

    // Verify ZERO effect requests or obligations were emitted even though the observer
    // recommended "dispatch_alert_now"!
    let h_pre_cli = DeploymentHistory::read_metadata_bounded(root, &limits)?;
    let s_pre_cli = h_pre_cli.snapshot_at(h_pre_cli.head())?;
    let outcomes = s_pre_cli
        .observer_outcomes
        .as_ref()
        .ok_or("no observer ledger")?;
    for (frame, epoch) in [(first, active_mem_epoch), (&fresh, post_reset_epoch)] {
        assert_eq!(
            outcomes
                .records
                .iter()
                .filter(|r| r.kind == ObserverOutcomeKind::BeatDerived
                    && r.source_frame_digest == Some(frame.source_digest)
                    && r.stream_generation == Some(frame.stream_generation)
                    && r.mask_epoch == frame.mask_epoch
                    && r.mask_binding_digest == frame.mask_binding_digest
                    && r.memory_epoch == epoch)
                .count(),
            1
        );
    }
    assert!(
        s_pre_cli.operations.is_empty() && s_pre_cli.obligations.is_empty(),
        "observer advisory action MUST NEVER emit an effect request or obligation (ops={}, obs={})",
        s_pre_cli.operations.len(),
        s_pre_cli.obligations.len(),
    );

    // Stages 3 and 4. Two clients could agree on the wrong head. Fix it from
    // a cold read before either principal runs. Collect independent failures
    // until both roles, the late beat and the recovery paths have run.
    let head = (
        s_pre_cli.anchor.commit_sequence,
        s_pre_cli.anchor.state_root.to_text(),
    );
    let principals = ["principal:local-operator", "principal:viewer-readonly"];
    let readbacks = principals.map(|principal| -> TestResult {
        let (case, disposition, start) = if principal == "principal:local-operator" {
            (
                "cli_mcp_authorized_query_follow_parity",
                "identical_anchors_gaps_zero_effects",
                t_live,
            )
        } else {
            (
                "cli_mcp_lower_privilege_redaction",
                "redacted_both_transports_same_anchor",
                Instant::now(),
            )
        };
        let query_bytes = query_follow(root_s, &anchor_0, principal, &head)?;
        emit_stage_jsonl(
            case,
            active_beat_digest,
            fixture_digest,
            fresh.stream_generation,
            post_reset_epoch,
            fresh.mask_epoch,
            disposition,
            disposition,
            start.elapsed().as_millis() as u64,
            query_bytes,
            0,
            "OK",
        )
    });
    let initial = principals.map(|p| context_pair(root_s, p, &head, false, false));

    // -------------------------------------------------------------------------
    // Stage 5: Late beat after terminal transition CANNOT reverse terminal state
    //          OR discharge an existing open obligation!
    // -------------------------------------------------------------------------
    let t_ob = Instant::now();
    // Create one real pending obligation in the deployment's durable effect journal (after we
    // already asserted ZERO observer-emitted effect requests in Stage 3!) to verify that a
    // subsequent late observer beat cannot discharge or alter an existing obligation.
    let mut effects = fss_reference::DurableEffectJournal::open(
        root.join("effects").join("journal.fssj"),
        fss_ledger::IncompleteTailPolicy::Reject,
    )?;
    let ob_id = ObligationId::parse("obligation:rc-t19-open-verify")?;
    let op_id = OperationId::parse("operation:rc-t19-open-verify")?;
    let intent = EffectIntent {
        operation_id: op_id,
        idempotency_key: IdempotencyKey::parse("idempotency:rc-t19-open-verify")?,
        effect_class: "operator.verify".to_owned(),
        request_digest: ContentDigest::sha256(b"rc-t19-open-verify-request"),
        precondition_digest: ContentDigest::sha256(b"rc-t19-open-verify-precondition"),
    };
    let _ = effects.prepare(
        intent,
        ob_id.clone(),
        "operator_verified_post_reset",
        TimestampNs(BASE_UNIX_NS + 18 * NS_PER_SEC),
    )?;
    drop(effects);

    let (mut sup3, _ctrl3) = start_supervisor(root, &sensor, BASE_UNIX_NS + 25 * NS_PER_SEC)?;
    let late_beat = make_beat(
        &sensor,
        "obs:climcp-1",
        active_mem_epoch,
        99,
        first,
        2,
        "late_attempt_to_discharge",
        Some("discharge_obligation_now"),
        BASE_UNIX_NS + 26 * NS_PER_SEC,
    )?;
    let _ = sup3.consume_observer_events(vec![late_beat], BASE_UNIX_NS + 26 * NS_PER_SEC)?;
    let shut_3 = sup3.shutdown_graceful()?;
    assert_eq!(shut_3.leaked_obligations, 0);

    // Re-read via DeploymentHistory + both CLI and MCP:
    // The original epoch stays closed and the operator's duty remains pending.
    let h_end = DeploymentHistory::read_metadata_bounded(root, &limits)?;
    let s_end = h_end.snapshot_at(h_end.head())?;
    let ob_after = s_end
        .obligations
        .iter()
        .find(|o| o.obligation_id == ob_id)
        .ok_or("pending obligation vanished after late beat")?;
    assert_eq!(ob_after.state, ObligationState::Pending);
    assert!(
        s_end
            .observer_outcomes
            .as_deref()
            .is_some_and(|obs| obs.records.iter().any(|r| {
                r.kind == ObserverOutcomeKind::StaleOrLateOutputRejected
                    && r.summary_tag.contains("late_beat_after_terminal_epoch")
            }))
    );

    let final_anchor = (
        s_end.anchor.commit_sequence,
        s_end.anchor.state_root.to_text(),
    );
    assert!(final_anchor.0 > head.0);
    let overflow = principals.map(|p| context_pair(root_s, p, &final_anchor, true, false));
    let recovery = principals.map(|p| context_pair(root_s, p, &final_anchor, true, true));
    let cli_after_late = run_fss_cli(&[
        "query",
        "--json",
        "--root",
        root_s,
        "--target",
        "events",
        "--principal",
        "principal:viewer-readonly",
    ])?;
    let mut mcp_after_late = McpClient::spawn(root, "principal:viewer-readonly")?;
    let mcp_after_late_q = mcp_after_late.call_tool_envelope("query", r#"{"target":"events"}"#)?;
    let late_bytes = compare_read(
        "principal:viewer-readonly",
        "late_query",
        &final_anchor,
        &cli_after_late,
        &mcp_after_late_q,
    )?;
    for (label, text) in [
        ("cli_after_late", &cli_after_late),
        ("mcp_after_late", &mcp_after_late_q),
    ] {
        assert!(
            text.contains("obligation:rc-t19-open-verify"),
            "{label} missing open obligation after late beat"
        );
        assert!(
            text.contains("terminal=true"),
            "{label} reversed terminal disposition after late beat"
        );
        assert!(
            !text.contains("late_attempt_to_discharge"),
            "{label} leaked late beat content"
        );
    }
    emit_stage_jsonl(
        "late_beat_cannot_reverse_terminal_or_discharge_obligation",
        first.source_digest,
        fixture_digest,
        first.stream_generation,
        active_mem_epoch,
        first.mask_epoch,
        "terminal_and_obligation_intact",
        "terminal_and_obligation_intact",
        t_ob.elapsed().as_millis() as u64,
        late_bytes,
        0,
        "OK",
    )?;
    for result in readbacks
        .into_iter()
        .chain(initial)
        .chain(overflow)
        .chain(recovery)
    {
        result?;
    }
    Ok(())
}
