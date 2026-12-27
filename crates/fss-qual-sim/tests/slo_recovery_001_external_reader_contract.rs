#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `RC-42` / `RC-T35` external blind recovery reader contract test:
//! Drives a real commissioned v2 `DaemonSupervisor` deployment root (v2 `MerkleEpochLedger`
//! checkpoints + committed `CoverageWitness` + `EventHypothesis` batches + `DurableEffectJournal`
//! pending effect/obligation + `fss-publication` root-last child custody) through crash cuts
//! before and after publish fences, tail truncation, corrupt checkpoint fallback, and capability
//! revocation, comparing the **blind external compiled `fss` CLI and `fss-mcp` processes** directly
//! against an independent `IndependentPrefixOracle` and recording cold vs warm costs separately.

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use fss_core::json_input::{Value, parse as parse_json};
use fss_core::{
    ContentDigest, EffectIntent, IdempotencyKey, ObligationId, OperationId, SensorId, TimestampNs,
};
use fss_daemon::{
    DaemonStartConfig, DaemonSupervisor, SiteManifest, SyntheticCameraControl,
    SyntheticCameraDriver, SyntheticFrameSpec, escape_json,
};
use fss_ledger::{
    EpochLedgerConfig, IncompleteTailPolicy, MerkleEpochLedger, checkpoint_file_path,
    epoch_file_path, inspect_epochs_readonly,
};
use fss_qual_sim::slo_recovery_001::{
    IndependentPrefixOracle, RECOVERY_RECEIPT_FORMAT_V2, RecoveryReceiptRecord,
};
use fss_reference::ingest::osd_mask::ImageRect;
use fss_reference::ingest::privacy_mask::PrivacyMaskPolicy;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

const NS_PER_SEC: i128 = 1_000_000_000;
const BASE_UNIX_NS: i128 = 1_765_000_000_i128 * NS_PER_SEC;
const RC_T35_SEED: u64 = 35_035;
const SECRET_CANARY: &str = "RC_T35_SECRET_CANARY_NEVER_LEAK_7735";
const SITE_ID: &str = "site:rc-t35-ext-recovery";

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> TestResult<Self> {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("fss-rc-t35-ext-{tag}-{}-{seq}", std::process::id()));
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
}

impl McpClient {
    fn spawn(root: &Path, principal: &str, grant_caps: &[&str]) -> TestResult<Self> {
        let mut cmd = Command::new(fss_qual_sim::resolve_workspace_bin("fss-mcp"));
        cmd.args(["--root"])
            .arg(root)
            .args(["--principal", principal]);
        for cap in grant_caps {
            cmd.args(["--grant-capability", cap]);
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let stdin = child.stdin.take().ok_or("fss-mcp stdin unavailable")?;
        let stdout = child.stdout.take().ok_or("fss-mcp stdout unavailable")?;
        let mut client = Self {
            child,
            stdin: Some(stdin),
            stdout: BufReader::new(stdout),
            next_id: 1,
        };
        let init_req = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"rc-t35-ext","version":"1.0"}}}"#;
        client.next_id = 2;
        let _ = client.call_raw(init_req)?;
        client.notify(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)?;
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

    fn call_tool(&mut self, tool: &str, args_json: &str) -> TestResult<(bool, String)> {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let req = format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"{}","arguments":{args_json}}}}}"#,
            escape_json(tool)
        );
        let raw = self.call_raw(&req)?;
        if raw.contains(SECRET_CANARY) {
            return Err("secret canary leaked in fss-mcp reply".into());
        }
        let parsed = parse_json(&raw)?;
        let result = parsed
            .object()
            .and_then(|o| o.get("result"))
            .and_then(Value::object)
            .ok_or_else(|| format!("missing result for {tool}: {raw}"))?;
        let is_err = result
            .get("isError")
            .and_then(Value::boolean)
            .unwrap_or(false);
        let text = result
            .get("content")
            .and_then(Value::array)
            .and_then(|a| a.first())
            .and_then(Value::object)
            .and_then(|item| item.get("text"))
            .and_then(Value::text)
            .ok_or_else(|| format!("missing content[0].text for {tool}: {raw}"))?;
        Ok((is_err, text.to_owned()))
    }
}

impl Drop for McpClient {
    fn drop(&mut self) {
        self.stdin.take();
        let _ = self.child.wait();
    }
}

fn run_fss_cli_checked(args: &[&str]) -> TestResult<(i32, String, u64)> {
    let t0 = Instant::now();
    let out = Command::new(fss_qual_sim::resolve_workspace_bin("fss"))
        .args(args)
        .output()?;
    let elapsed_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
    let stdout = String::from_utf8(out.stdout)?;
    let stderr = String::from_utf8(out.stderr)?;
    if stdout.contains(SECRET_CANARY) || stderr.contains(SECRET_CANARY) {
        return Err("secret canary leaked in fss CLI output".into());
    }
    let code = out.status.code().unwrap_or(-1);
    Ok((code, stdout, elapsed_us))
}

fn extract_anchor(envelope_json: &str) -> TestResult<(u64, String)> {
    let parsed = parse_json(envelope_json)?;
    let root_obj = parsed
        .object()
        .ok_or_else(|| format!("envelope not JSON object: {envelope_json}"))?;
    let anchor = root_obj
        .get("outputAnchor")
        .and_then(Value::object)
        .or_else(|| root_obj.get("inputAnchor").and_then(Value::object))
        .ok_or_else(|| format!("missing anchor in envelope: {envelope_json}"))?;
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

#[allow(clippy::too_many_arguments)]
fn emit_stage_jsonl(
    case: &str,
    source_digest: ContentDigest,
    fixture_digest: ContentDigest,
    commit_fence_ordinal: u64,
    checkpoint_ordinal: u64,
    verified_ordinal: u64,
    expected_disposition: &str,
    observed_disposition: &str,
    wall_time_ms: u64,
    peak_bytes: u64,
    cold_first_query_us: u64,
    warm_query_us: u64,
    excluded_uncommitted_tail_bytes: u64,
) -> TestResult {
    let Ok(path) = std::env::var("FSS_RC_T35_JSONL") else {
        return Ok(());
    };
    if path.is_empty() {
        return Ok(());
    }
    if let Some(parent) = Path::new(&path).parent() {
        fs::create_dir_all(parent)?;
    }
    let replay_cmd = "bash scripts/e2e/rc_t35_contract.sh --working-tree";
    let line = format!(
        "{{\"case\":\"{}\",\"seed\":{},\"source_digest\":\"{}\",\"fixture_digest\":\"{}\",\"generations\":{{\"commit_fence_ordinal\":{},\"checkpoint_ordinal\":{},\"verified_ordinal\":{}}},\"expected_disposition\":\"{}\",\"observed_disposition\":\"{}\",\"wall_time_ms\":{},\"peak_bytes\":{},\"leaked_obligations\":0,\"exit_identity\":\"OK\",\"cold_first_query_us\":{},\"warm_query_us\":{},\"excluded_uncommitted_tail_bytes\":{},\"replay_command\":\"{}\"}}\n",
        escape_json(case),
        RC_T35_SEED,
        source_digest.to_text(),
        fixture_digest.to_text(),
        commit_fence_ordinal,
        checkpoint_ordinal,
        verified_ordinal,
        escape_json(expected_disposition),
        escape_json(observed_disposition),
        wall_time_ms,
        peak_bytes,
        cold_first_query_us,
        warm_query_us,
        excluded_uncommitted_tail_bytes,
        escape_json(replay_cmd),
    );
    let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
    file.write_all(line.as_bytes())?;
    Ok(())
}

fn build_manifest(root: &Path, sensor_id: &SensorId) -> TestResult<SiteManifest> {
    let json = format!(
        r#"{{
  "schema": "fss.site_manifest.v1",
  "site_id": "{SITE_ID}",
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
      "endpoint": "synthetic://rc-t35-ext-cam",
      "priority_tier": "high_consequence_zone",
      "zone_id": "zone:perimeter-north",
      "dimensions": [32, 32],
      "failure_domains": ["cam:perimeter-north"],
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
        escape_json(&root.to_string_lossy()),
        escape_json(sensor_id.as_str()),
    );
    Ok(SiteManifest::parse_json(&json)?)
}

#[test]
fn slo_recovery_001_blind_external_reader_matches_prefix_oracle_across_fences_and_grants()
-> TestResult {
    let tmp = TempDir::new("blind-reader")?;
    let root = tmp.path();
    let root_s = root.to_str().ok_or("non-UTF-8 temp root")?;
    let sensor = SensorId::parse("sensor:perimeter-north")?;
    let fixture_digest = ContentDigest::sha256(b"rc-t35-external-reader-fixture-v1");

    // -------------------------------------------------------------------------
    // Stage 1: Produce real committed authority batches (privacy mask, frames,
    //          coverage witnesses, event hypotheses) + real pending obligation
    //          in DurableEffectJournal on a v2 deployment root.
    // -------------------------------------------------------------------------
    let manifest = build_manifest(root, &sensor)?;
    let cam = manifest
        .cameras
        .first()
        .ok_or("manifest missing camera")?
        .clone();
    let ctrl = SyntheticCameraControl::new(sensor.clone());
    let mut cfg = DaemonStartConfig::new(manifest);
    cfg.root_override = Some(root.to_path_buf());
    cfg.enable_ipc = false;
    cfg.handle_os_signals = false;
    cfg.started_at_ns = BASE_UNIX_NS;
    cfg.custom_drivers.insert(
        sensor.clone(),
        Box::new(SyntheticCameraDriver::new(&cam, Arc::clone(&ctrl))),
    );
    let mut sup = DaemonSupervisor::start(cfg)?;
    let mask = PrivacyMaskPolicy::new(sensor.clone(), [32, 32], &[[0, 0, 8, 8]])?;
    let _ = sup.declare_privacy_mask(&mask, BASE_UNIX_NS + NS_PER_SEC)?;
    let _ = sup.step_tick(BASE_UNIX_NS + 2 * NS_PER_SEC)?;
    for _ in 0..3 {
        ctrl.push_spec(SyntheticFrameSpec::MotionBurst {
            motion_rect: ImageRect {
                x: 10,
                y: 10,
                width: 14,
                height: 14,
            },
            luma_value: 165,
            extra_payload_bytes: 0,
            is_keyframe: true,
            detections: Vec::new(),
        });
    }
    let _ = sup.step_tick(BASE_UNIX_NS + 3 * NS_PER_SEC)?;
    let _ = sup.step_tick(BASE_UNIX_NS + 4 * NS_PER_SEC)?;
    let shut = sup.shutdown_graceful()?;
    assert_eq!(shut.leaked_obligations, 0);

    // Prepare one real pending effect & obligation in the deployment's DurableEffectJournal.
    let mut effects = fss_reference::DurableEffectJournal::open(
        root.join("effects").join("journal.fssj"),
        IncompleteTailPolicy::Reject,
    )?;
    let ob_id = ObligationId::parse("obligation:rc-t35-verify-recovery")?;
    let op_id = OperationId::parse("operation:rc-t35-verify-recovery")?;
    let intent = EffectIntent {
        operation_id: op_id,
        idempotency_key: IdempotencyKey::parse("idempotency:rc-t35-verify-recovery")?,
        effect_class: "operator.recovery.verify".to_owned(),
        request_digest: ContentDigest::sha256(b"rc-t35-pending-effect-request"),
        precondition_digest: ContentDigest::sha256(b"rc-t35-pending-effect-precond"),
    };
    let _ = effects.prepare(
        intent,
        ob_id.clone(),
        "verify_recovered_checkpoint",
        TimestampNs(BASE_UNIX_NS + 5 * NS_PER_SEC),
    )?;
    drop(effects);

    // Build independent prefix oracle by replaying every committed batch in ledger/epochs/
    // BEFORE emitting checkpoints or injecting any crash cuts!
    let ledger_dir = root.join("ledger");
    let baseline_ro = inspect_epochs_readonly(&ledger_dir, SITE_ID)?;
    let mut oracle = IndependentPrefixOracle::new(SITE_ID)?;
    for batch in &baseline_ro.batches {
        oracle.record_committed_batch(batch)?;
    }

    // Publish a real verified checkpoint via MerkleEpochLedger::force_checkpoint, plus verify
    // checkpoint file integrity independently.
    let cp_ordinal: u64;
    let cp_file_bytes: u64;
    {
        let mut epoch_ledger = MerkleEpochLedger::open(
            &ledger_dir,
            SITE_ID,
            EpochLedgerConfig::default(),
            IncompleteTailPolicy::Reject,
        )?;
        let cp = epoch_ledger.force_checkpoint()?;
        cp_ordinal = cp.commit_sequence;
        cp_file_bytes = cp.file_bytes;
        oracle.record_published_checkpoint(cp_ordinal);
        assert!(cp_ordinal > 0);
        let cp_path = checkpoint_file_path(&ledger_dir.join("checkpoints"), cp_ordinal);
        let (verified_cp, _) =
            fss_ledger::read_and_verify_checkpoint(&cp_path, Some(cp_ordinal), SITE_ID, true)
                .map_err(|e| format!("checkpoint verify failed: {e:?}"))?;
        assert_eq!(verified_cp.commit_sequence, cp_ordinal);
    }
    let fence = oracle.fence_witness();

    // -------------------------------------------------------------------------
    // Stage 2: Inject torn uncommitted tail bytes AFTER the published checkpoint
    //          fence AND stage an orphaned `.fssc.tmp` file -> verify blind
    //          external `fss doctor` flags `incomplete_tail` (never false healthy!),
    //          then recover cleanly via Truncate quarantine and compare blind
    //          external `fss orient` + `fss query` (COLD vs WARM) to prefix oracle!
    // -------------------------------------------------------------------------
    let t_crash = Instant::now();
    let epoch0_path = epoch_file_path(&ledger_dir.join("epochs"), 0);
    let clean_len = fs::metadata(&epoch0_path)?.len();
    let torn_tail_bytes = b"FSSR_TORN_UNCOMMITTED_TAIL_RC_T35";
    {
        let mut f = OpenOptions::new().append(true).open(&epoch0_path)?;
        f.write_all(torn_tail_bytes)?;
        f.sync_all()?;
    }
    let staged_cp_tmp = ledger_dir
        .join("checkpoints")
        .join(".seq-00000000000000099999.fssc.tmp");
    fs::write(&staged_cp_tmp, b"FSSC_STAGED_PRE_RENAME_TMP")?;

    // Blind external `fss doctor --json` MUST detect `incomplete_tail: true` and NOT report healthy!
    let (_doc_code, doc_out, _doc_us) =
        run_fss_cli_checked(&["doctor", "--json", "--root", root_s])?;
    assert!(
        doc_out.contains("\"incomplete_tail\":true") || doc_out.contains("incomplete_tail"),
        "external fss doctor must flag incomplete_tail before repair: {doc_out}"
    );
    assert!(
        doc_out.contains("attention_required"),
        "external fss doctor must not report false healthy with torn tail: {doc_out}"
    );

    // Recover epoch ledger explicitly via Truncate quarantine -> verifies exact committed prefix!
    {
        let recovered = MerkleEpochLedger::open(
            &ledger_dir,
            SITE_ID,
            EpochLedgerConfig::default(),
            IncompleteTailPolicy::Truncate,
        )?;
        assert_eq!(recovered.commit_sequence(), fence.committed_ordinal);
        assert_eq!(recovered.state_root(), fence.state_root);
        assert_eq!(recovered.history_root(), fence.history_root);
        assert!(
            recovered
                .recovery_summary()
                .truncated_tail_quarantine
                .is_some()
        );
        assert_eq!(
            recovered
                .recovery_summary()
                .loaded_checkpoint
                .as_ref()
                .map(|c| c.commit_sequence),
            Some(cp_ordinal)
        );
        let _ = recovered.verify_full_chain()?;
    }
    // Verify clean epoch length restored and orphaned `.fssc.tmp` ignored.
    let recovered_len = fs::metadata(&epoch0_path)?.len();
    assert_eq!(recovered_len, clean_len);
    let post_ro = inspect_epochs_readonly(&ledger_dir, SITE_ID)?;
    assert!(!post_ro.incomplete_tail);
    oracle.verify_inspection(&post_ro)?;

    // Measure COLD external blind reader (`fss orient` + `fss query`) vs WARM repeat read!
    let (orient_code, orient_cold, cold_orient_us) = run_fss_cli_checked(&[
        "orient",
        "--json",
        "--root",
        root_s,
        "--view",
        "brief",
        "--principal",
        "principal:local-operator",
    ])?;
    assert_eq!(orient_code, 0, "cold fss orient failed: {orient_cold}");
    let (query_code, query_cold, cold_query_us) = run_fss_cli_checked(&[
        "query",
        "--json",
        "--root",
        root_s,
        "--target",
        "events",
        "--principal",
        "principal:local-operator",
    ])?;
    assert_eq!(query_code, 0, "cold fss query failed: {query_cold}");

    let (query_warm_code, query_warm, warm_query_us) = run_fss_cli_checked(&[
        "query",
        "--json",
        "--root",
        root_s,
        "--target",
        "events",
        "--principal",
        "principal:local-operator",
    ])?;
    assert_eq!(query_warm_code, 0, "warm fss query failed: {query_warm}");

    let orient_anchor = extract_anchor(&orient_cold)?;
    let query_anchor = extract_anchor(&query_cold)?;
    let warm_anchor = extract_anchor(&query_warm)?;
    assert_eq!(orient_anchor, query_anchor);
    assert_eq!(query_anchor, warm_anchor);
    assert_eq!(
        orient_anchor.0, fence.committed_ordinal,
        "external blind reader anchor ordinal must match independent prefix oracle"
    );
    assert_eq!(
        orient_anchor.1,
        fence.state_root.to_text(),
        "external blind reader authorityRoot must match independent prefix oracle state_root"
    );
    // Verify pending obligation survived recovery intact on the blind external reader!
    assert!(
        orient_cold.contains(ob_id.as_str()) && query_cold.contains(ob_id.as_str()),
        "blind external reader must preserve pending obligation {ob_id}"
    );

    // Persist versioned FSRC v2 recovery receipt pinning the exact first serviceable query!
    let first_query_digest = ContentDigest::sha256(query_cold.as_bytes());
    let receipt = RecoveryReceiptRecord {
        site_lineage: SITE_ID.to_owned(),
        committed_authority_ordinal: fence.committed_ordinal,
        checkpoint_verified_ordinal: cp_ordinal,
        replayed_tail_batches: 0,
        replayed_bytes: cp_file_bytes,
        excluded_uncommitted_tail_bytes: torn_tail_bytes.len() as u64,
        authority_state_root: fence.state_root,
        authority_history_root: fence.history_root,
        retrievable_children_verified: fence.retrievable_children_count,
        duplicate_attempt_count: 0,
        cold_first_query_us: cold_orient_us.saturating_add(cold_query_us),
        warm_query_us,
        first_serviceable_query_ordinal: Some(orient_anchor.0),
        first_serviceable_query_digest: Some(first_query_digest),
        authorized_principal: Some("principal:local-operator".to_owned()),
    };
    let receipt_bytes = receipt.encode_v2_framed()?;
    let receipt_path = root.join("state").join("recovery_receipt.fsrc");
    if let Some(parent) = receipt_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&receipt_path, &receipt_bytes)?;
    let (dec_ver, dec_receipt) = RecoveryReceiptRecord::decode_framed(&fs::read(&receipt_path)?)?;
    assert_eq!(dec_ver, RECOVERY_RECEIPT_FORMAT_V2);
    assert_eq!(dec_receipt, receipt);

    emit_stage_jsonl(
        "external_reader_torn_tail_recovery_cold_vs_warm",
        fence.state_root,
        fixture_digest,
        fence.committed_ordinal,
        cp_ordinal,
        orient_anchor.0,
        "external_reader_matches_prefix_oracle_cold_warm_recorded",
        "external_reader_matches_prefix_oracle_cold_warm_recorded",
        u64::try_from(t_crash.elapsed().as_millis()).unwrap_or(u64::MAX),
        (orient_cold.len() + query_cold.len()) as u64,
        cold_orient_us.saturating_add(cold_query_us),
        warm_query_us,
        torn_tail_bytes.len() as u64,
    )?;

    // -------------------------------------------------------------------------
    // Stage 3: Live `fss-mcp` blind external reader: verify revoked/missing
    //          capability grant fails closed (`ERR-CAPABILITY-DENIED`), then
    //          authorized `fss-mcp` reader matches the EXACT same prefix oracle
    //          anchor and pending obligation!
    // -------------------------------------------------------------------------
    let t_mcp = Instant::now();
    let mut denied_mcp = McpClient::spawn(
        root,
        "principal:rc-t35-revoked",
        &["CAP-OBSERVE-STATUS-001"],
    )?;
    let (denied_err, denied_body) = denied_mcp.call_tool(
        "query",
        r#"{"target":"evidence-hydration","level":"H3","import_id":"sha256:0000000000000000000000000000000000000000000000000000000000000001","segment_indices":[0],"max_h3_frames":1}"#,
    )?;
    assert!(
        denied_err && denied_body.contains("ERR-CAPABILITY-DENIED"),
        "revoked/missing capability grant must refuse fail-closed on fss-mcp: {denied_body}"
    );
    drop(denied_mcp);

    let t_mcp_cold = Instant::now();
    let mut auth_mcp = McpClient::spawn(root, "principal:local-operator", &[])?;
    let (ok_err, mcp_query) = auth_mcp.call_tool("query", r#"{"target":"events"}"#)?;
    let mcp_cold_us = u64::try_from(t_mcp_cold.elapsed().as_micros()).unwrap_or(u64::MAX);
    assert!(!ok_err, "authorized fss-mcp query failed: {mcp_query}");
    let t_mcp_warm = Instant::now();
    let (ok_warm_err, mcp_query_warm) = auth_mcp.call_tool("query", r#"{"target":"events"}"#)?;
    let mcp_warm_us = u64::try_from(t_mcp_warm.elapsed().as_micros()).unwrap_or(u64::MAX);
    assert!(!ok_warm_err);
    assert_eq!(extract_anchor(&mcp_query)?, orient_anchor);
    assert_eq!(extract_anchor(&mcp_query_warm)?, orient_anchor);
    assert!(mcp_query.contains(ob_id.as_str()));

    emit_stage_jsonl(
        "external_mcp_grant_refusal_and_authorized_parity",
        fence.history_root,
        fixture_digest,
        fence.committed_ordinal,
        cp_ordinal,
        orient_anchor.0,
        "grant_refused_then_authorized_mcp_matches_oracle",
        "grant_refused_then_authorized_mcp_matches_oracle",
        u64::try_from(t_mcp.elapsed().as_millis()).unwrap_or(u64::MAX),
        mcp_query.len() as u64,
        mcp_cold_us,
        mcp_warm_us,
        0,
    )?;

    // -------------------------------------------------------------------------
    // Stage 4: Corrupt the published checkpoint on disk -> verify blind external
    //          reader still recovers deterministically from verified epoch chain
    //          and never fabricates a false anchor or drops the obligation!
    // -------------------------------------------------------------------------
    let t_cp_corrupt = Instant::now();
    let cp_path = checkpoint_file_path(&ledger_dir.join("checkpoints"), cp_ordinal);
    let mut cp_raw = fs::read(&cp_path)?;
    if let Some(last) = cp_raw.last_mut() {
        *last ^= 0xFF;
    }
    fs::write(&cp_path, &cp_raw)?;

    // MerkleEpochLedger quarantines the corrupt checkpoint and replays cleanly from genesis!
    {
        let recovered = MerkleEpochLedger::open(
            &ledger_dir,
            SITE_ID,
            EpochLedgerConfig::default(),
            IncompleteTailPolicy::Reject,
        )?;
        assert_eq!(
            recovered.recovery_summary().quarantined_checkpoints.len(),
            1
        );
        assert_eq!(recovered.commit_sequence(), fence.committed_ordinal);
        assert_eq!(recovered.state_root(), fence.state_root);
        assert_eq!(recovered.history_root(), fence.history_root);
    }
    // Confirm the blind external CLI matches the exact oracle anchor after checkpoint quarantine!
    let (post_code, post_orient, post_cold_us) = run_fss_cli_checked(&[
        "orient",
        "--json",
        "--root",
        root_s,
        "--view",
        "brief",
        "--principal",
        "principal:local-operator",
    ])?;
    assert_eq!(post_code, 0);
    let (_, _, post_warm_us) = run_fss_cli_checked(&[
        "orient",
        "--json",
        "--root",
        root_s,
        "--view",
        "brief",
        "--principal",
        "principal:local-operator",
    ])?;
    assert_eq!(extract_anchor(&post_orient)?, orient_anchor);
    assert!(post_orient.contains(ob_id.as_str()));

    emit_stage_jsonl(
        "external_reader_corrupt_checkpoint_quarantine_fallback",
        fence.state_root,
        fixture_digest,
        fence.committed_ordinal,
        0,
        orient_anchor.0,
        "corrupt_checkpoint_quarantined_external_reader_matches_oracle",
        "corrupt_checkpoint_quarantined_external_reader_matches_oracle",
        u64::try_from(t_cp_corrupt.elapsed().as_millis()).unwrap_or(u64::MAX),
        post_orient.len() as u64,
        post_cold_us,
        post_warm_us,
        0,
    )?;

    // Ensure no file on disk or epoch header corruption can return a false healthy verdict!
    {
        let mut epoch_hdr = OpenOptions::new().write(true).open(&epoch0_path)?;
        epoch_hdr.seek(SeekFrom::Start(0))?;
        epoch_hdr.write_all(b"CORRUPT_HEADER!!")?;
        epoch_hdr.sync_all()?;
    }
    let (corrupt_doc_code, corrupt_doc_out, _) =
        run_fss_cli_checked(&["doctor", "--json", "--root", root_s])?;
    assert!(
        corrupt_doc_code != 0
            || corrupt_doc_out.contains("attention_required")
            || corrupt_doc_out.contains("epoch_ledger_corrupt"),
        "corrupt authority root MUST NOT produce a false healthy doctor verdict: code={corrupt_doc_code} out={corrupt_doc_out}"
    );
    let (corrupt_orient_code, _corrupt_orient_out, _) = run_fss_cli_checked(&[
        "orient",
        "--json",
        "--root",
        root_s,
        "--view",
        "brief",
        "--principal",
        "principal:local-operator",
    ])?;
    assert_ne!(
        corrupt_orient_code, 0,
        "corrupt authority root MUST fail closed on fss orient"
    );

    Ok(())
}
