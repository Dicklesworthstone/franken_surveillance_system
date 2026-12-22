#![forbid(unsafe_code)]
//! Zero-mock adversarial proof suite for `RC-90` / `RC-T83`:
//! - Case 1: Exact Dec 18 800-token regression replay (`open -> handoff -> resume -> orient`) on real `fss` binary
//! - Case 2: Exhaustive 6-interleaving concurrency oracle (6/6 zero overspend fenced vs 4/6 unfenced negative control)
//! - Case 3: Mid-reply closed pipe, affine RAII Drop unwind, and SIGKILL cold recovery
//! - Case 4: H0 (5,000) + H1 (16,000) cumulative debit across canonical zero-Serde snapshot handoff + tamper refusal
//! - Case 5: Live CLI vs `fss-mcp` stdio parity on identical session journal prefix
//! - Case 6: Crashed reader 200-token escrow lease TTL reclaim (unused reclaimed, committed-unacked pinned indeterminate)
//! - Case 7: 1,000 randomized multi-dimension conservation fuzz traces asserting `conservation_residual == 0`

use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::budget_ledger::{
    BUDGET_DIMENSION_COUNT, BudgetDimensions9, BudgetLedgerError, IndeterminateHoldReason,
    IndeterminateReconcileOutcome, ReservationReleaseReason,
};
use fss_core::json_input::{Value, parse_mcp_reply};
use fss_core::{
    BudgetVector, ContentDigest, ContextAuthority, OperationId, ResourcePressure,
    RootAuthoritySpec, SessionId, TimestampNs,
};
use fss_reference::budget_journal::{BudgetJournalOwner, ReserveGuardOutcome};
use fss_reference::{ADP_REPLAY_ROW_ID, ReferenceDeployment, ReplayCx, ReplayIoAuthority};
use fss_runtime::affine_escrow::{
    EscrowError, EscrowLedger, EscrowLedgerSnapshot, TwoConsumerInterleaving,
    simulate_two_consumer_race,
};
use fss_runtime::budget::METERED;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> TestResult<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("fss-rc-t83-{label}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn create_real_deployment(base: &Path) -> TestResult<PathBuf> {
    let root = base.join("site");
    let spec = RootAuthoritySpec {
        trace_id: "trace:rc-t83-init".to_owned(),
        operation_id: OperationId::parse("operation:rc-t83-init")?,
        principal: "operator:rc-t83".to_owned(),
        capabilities: vec![ADP_REPLAY_ROW_ID.to_owned()],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::default(),
        privacy_scope: "privacy:internal".to_owned(),
        retention_scope: "retention:ephemeral".to_owned(),
        anchor_universe: ContentDigest::sha256(b"rc-t83"),
        generation: 1,
    };
    let authority = ContextAuthority::new_root(spec)?;
    let cx = ReplayCx::new(ReplayIoAuthority::from_context_authority(
        &authority,
        base.join("cx"),
    )?);
    drop(ReferenceDeployment::open(&root, "site:rc-t83-budget", &cx)?);
    Ok(root)
}

fn run_fss(args: &[&str]) -> TestResult<(i32, String, String)> {
    let out = Command::new(env!("CARGO_BIN_EXE_fss"))
        .args(args)
        .output()?;
    Ok((
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

fn field<'a>(page: &'a Value, path: &[&str]) -> TestResult<&'a Value> {
    path.iter()
        .try_fold(page, |item, key| item.object()?.get(*key))
        .ok_or_else(|| format!("missing {}", path.join(".")).into())
}

// Value::integer also accepts decimal strings on other protocol surfaces.
// These envelope counters and the IDs of the two calls below are JSON numbers.
fn number(page: &Value, path: &[&str]) -> TestResult<i128> {
    let value = field(page, path)?;
    if let Value::Number(_) = value
        && let Some(n) = value.integer()
    {
        return Ok(n);
    }
    Err(format!("invalid integer at {}", path.join(".")).into())
}

fn verify_grant(page: &Value, op: &str, session: &str) -> TestResult {
    if field(page, &["sessionId"])?.text() != Some(session)
        || field(page, &["operationId"])?.text() != Some(op)
        || field(page, &["outcome"])?.text() != Some("ok")
    {
        return Err("wrong session, operation or outcome".into());
    }
    for (section, expected) in [("requested", 800), ("consumed", 0), ("remaining", 800)] {
        if number(page, &["budgets", section, "tokens"])? != expected {
            return Err(format!("unexpected {section} token balance").into());
        }
    }
    if op == "AOP-012" {
        if field(page, &["payload", "sourceSessionId"])?.text() != Some(session) {
            return Err("handoff names another source".into());
        }
    } else if field(page, &["payload", "sessionId"])?.text() != Some(session)
        || number(page, &["payload", "resourceState", "available", "tokens"])? != 800
    {
        return Err("session resource state disagrees with the ledger".into());
    }
    Ok(())
}

fn orient_reply(stdout: &str) -> TestResult<Value> {
    let mut lines = stdout.lines();
    let init = parse_mcp_reply(lines.next().ok_or("no initialization reply")?)?;
    let call = parse_mcp_reply(lines.next().ok_or("no session_orient reply")?)?;
    if lines.next().is_some()
        || number(&init, &["id"])? != 1
        || field(&init, &["jsonrpc"])?.text() != Some("2.0")
        || init.object().is_some_and(|o| o.contains_key("error"))
        || field(&init, &["result", "serverInfo"])?.object().is_none()
        || number(&call, &["id"])? != 2
        || field(&call, &["jsonrpc"])?.text() != Some("2.0")
        || call.object().is_some_and(|o| o.contains_key("error"))
        || field(&call, &["result", "isError"])?.boolean() != Some(false)
    {
        return Err("unexpected MCP reply sequence or tool error".into());
    }
    let Some([item]) = field(&call, &["result", "content"])?.array() else {
        return Err("expected one session_orient response".into());
    };
    if field(item, &["type"])?.text() != Some("text") {
        return Err("unexpected session_orient content type".into());
    }
    let body = field(item, &["text"])?.text().ok_or("missing text")?;
    Ok(parse_mcp_reply(body)?)
}

fn tokens(n: u64) -> BudgetVector {
    let mut v = BudgetVector::ZERO;
    v.tokens = n;
    v
}

#[test]
fn case_1_and_5_live_cli_and_mcp_800_token_regression_and_parity() -> TestResult {
    let tmp = TempDir::new("cli-mcp-800")?;
    let root = create_real_deployment(tmp.path())?;
    let root_s = root.to_str().ok_or("non-utf8 root")?;

    // 1. session open --budget-tokens 800
    let (rc_open, out_open, _) = run_fss(&[
        "session",
        "open",
        "--json",
        "--root",
        root_s,
        "--mission",
        "Watch north perimeter gate",
        "--objective",
        "Detect unauthorized entry",
        "--budget-tokens",
        "800",
    ])?;
    assert_eq!(rc_open, 0);
    let open = parse_mcp_reply(&out_open)?;
    let session_id = field(&open, &["sessionId"])?
        .text()
        .ok_or("missing sessionId in open")?;
    verify_grant(&open, "AOP-001", session_id)?;

    // 2. session handoff
    let (rc_handoff, out_handoff, _) = run_fss(&[
        "session",
        "handoff",
        "--json",
        "--root",
        root_s,
        "--session",
        session_id,
        "--note",
        "shift handoff",
    ])?;
    assert_eq!(rc_handoff, 0);
    let handoff = parse_mcp_reply(&out_handoff)?;
    verify_grant(&handoff, "AOP-012", session_id)?;
    let handoff_id = field(&handoff, &["payload", "handoffId"])?
        .text()
        .ok_or("missing handoffId")?;

    // 3. session resume — MUST NEVER double requested tokens to 1600!
    let (rc_resume, out_resume, _) = run_fss(&[
        "session",
        "resume",
        "--json",
        "--root",
        root_s,
        "--handoff",
        handoff_id,
    ])?;
    assert_eq!(rc_resume, 0);
    verify_grant(&parse_mcp_reply(&out_resume)?, "AOP-002", session_id)?;

    // 4. session orient on CLI
    let (rc_orient, out_orient, _) = run_fss(&[
        "session",
        "orient",
        "--json",
        "--root",
        root_s,
        "--session",
        session_id,
    ])?;
    assert_eq!(rc_orient, 0);
    let cli = parse_mcp_reply(&out_orient)?;
    verify_grant(&cli, "AOP-003", session_id)?;

    // 5. Case 5: Live `fss-mcp` stdio parity on the exact same session & root!
    let mut mcp = Command::new(env!("CARGO_BIN_EXE_fss-mcp"))
        .args(["--root", root_s])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    {
        let stdin = mcp.stdin.as_mut().ok_or("mcp stdin")?;
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{{}},\"clientInfo\":{{\"name\":\"rc-t83\",\"version\":\"1\"}}}}}}"
        )?;
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}}"
        )?;
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{{\"name\":\"session_orient\",\"arguments\":{{\"session\":\"{session_id}\"}}}}}}"
        )?;
    }
    let mcp_out = mcp.wait_with_output()?;
    assert!(mcp_out.status.success());
    let mcp_page = orient_reply(std::str::from_utf8(&mcp_out.stdout)?)?;
    verify_grant(&mcp_page, "AOP-003", session_id)?;
    for path in [&["budgets"][..], &["payload", "resourceState", "available"]] {
        assert_eq!(field(&cli, path)?, field(&mcp_page, path)?);
    }
    Ok(())
}

#[test]
fn grant_checks_do_not_search_ids_or_other_balances_for_digits() -> TestResult {
    let sample = r#"{
        "sessionId":"session:1600","operationId":"AOP-003","outcome":"ok",
        "payloadDigest":"sha256:2a988f0b5c09f19c036120c31d8e65ee6e416001a6dd7f2eb92b1181627ea048",
        "payload":{"sessionId":"session:1600","resourceState":{"available":{"tokens":800}}},
        "budgets":{"requested":{"tokens":800},"consumed":{"tokens":0},"remaining":{"tokens":800}}
    }"#;
    let page = parse_mcp_reply(sample)?;
    verify_grant(&page, "AOP-003", "session:1600")?;
    assert!(verify_grant(&page, "AOP-003", "session:800").is_err());
    for key in ["requested", "available", "remaining"] {
        let field = format!(r#""{key}":{{"tokens":800}}"#);
        for bad in ["1600", "799", "null", "\"800\""] {
            let changed = sample.replace(&field, &field.replace("800", bad));
            let parsed = parse_mcp_reply(&changed)?;
            assert!(verify_grant(&parsed, "AOP-003", "session:1600").is_err());
        }
    }
    Ok(())
}

#[test]
fn case_2_exhaustive_six_interleavings_fence_vs_unfenced_control() {
    let fenced_overspends = TwoConsumerInterleaving::ALL_SIX
        .iter()
        .filter(|&&i| simulate_two_consumer_race(i, true).overspent)
        .count();
    assert_eq!(
        fenced_overspends, 0,
        "indivisible settlement fence MUST prevent overspend in 6/6 interleavings"
    );

    let unfenced_overspends = TwoConsumerInterleaving::ALL_SIX
        .iter()
        .filter(|&&i| simulate_two_consumer_race(i, false).overspent)
        .count();
    assert_eq!(
        unfenced_overspends, 4,
        "negative control with fence disabled must overspend in 4/6 interleavings"
    );
}

#[test]
fn case_3_closed_pipe_drop_unwind_and_sigkill_cold_recovery() -> TestResult {
    let ledger = EscrowLedger::open("sess:rc-t83-crash", tokens(800));

    // (a) Mid-reply closed stdout pipe -> explicit mark_indeterminate
    let res_pipe = ledger.reserve("reader:cli", "orient", tokens(100), 10, 1_000)?;
    let hold_pipe = res_pipe.mark_indeterminate("stdout_broken_pipe_epipe")?;
    assert_eq!(hold_pipe.held.tokens, 100);

    // (b) Unexpected drop without calling terminalizer -> Drop pins indeterminate hold!
    {
        let _unwound = ledger.reserve("reader:cli", "follow", tokens(150), 20, 1_000)?;
    }

    // (c) SIGKILL between reservation & settlement -> snapshot taken while reservation live!
    let res_live = ledger.reserve("reader:cli", "hydrate:H0", tokens(200), 30, 1_000)?;
    let pre_crash_bytes = ledger.snapshot().to_canonical_bytes();
    // Simulate process exit without running Drop on `res_live` (in real SIGKILL process dies).
    // Here we explicitly release on the in-memory old handle only after capturing pre-crash bytes.
    let _ = res_live.release("simulated_old_process_gone");

    let decoded = EscrowLedgerSnapshot::from_canonical_bytes(&pre_crash_bytes)?;
    let recovered = EscrowLedger::recover_from_snapshot(decoded, true)?;
    let card = recovered.transparency_card(tokens(754));
    assert_eq!(card.granted.tokens, 800);
    assert_eq!(card.indeterminate.tokens, 100 + 150 + 200);
    assert_eq!(card.available.tokens, 350);
    assert_eq!(card.reserved.tokens, 0);
    assert_eq!(card.max_abs_conservation_residual, 0);
    Ok(())
}

#[test]
fn case_4_h0_h1_hydration_and_handoff_cold_recovery_and_tamper_refusal() -> TestResult {
    let ledger = EscrowLedger::open("sess:rc-t83-hydrate", tokens(30_000));
    let h0 = ledger.reserve("reader:1", "hydrate:H0", tokens(5_000), 100, 10_000)?;
    let r0 = h0.settle(tokens(5_000))?;
    assert_eq!(r0.refunded.tokens, 0);

    let h1 = ledger.reserve("reader:1", "hydrate:H1", tokens(16_000), 200, 10_000)?;
    let r1 = h1.settle(tokens(16_000))?;
    assert_eq!(r1.settled.tokens, 16_000);

    let snap_bytes = ledger.snapshot().to_canonical_bytes();
    let recovered = EscrowLedger::recover_from_snapshot(
        EscrowLedgerSnapshot::from_canonical_bytes(&snap_bytes)?,
        true,
    )?;
    let card = recovered.transparency_card(tokens(754));
    assert_eq!(card.granted.tokens, 30_000);
    assert_eq!(card.settled.tokens, 21_000);
    assert_eq!(card.available.tokens, 9_000);
    assert_eq!(card.max_abs_conservation_residual, 0);

    // Overdraft attempt beyond 9,000 fails closed without mutating balance!
    assert!(matches!(
        recovered.try_spend_atomic(tokens(9_001)),
        Err(EscrowError::Overdraft {
            requested: 9_001,
            available: 9_000,
            ..
        })
    ));
    assert_eq!(recovered.available().tokens, 9_000);

    // 1-byte tamper on durable snapshot fails closed with ERR-AGENT-SESSION-STORE-INVALID-001!
    let mut tampered = snap_bytes;
    tampered[12] ^= 0xFF;
    let err = EscrowLedgerSnapshot::from_canonical_bytes(&tampered)
        .expect_err("tampered snapshot must fail closed");
    assert!(
        err.to_string()
            .contains("ERR-AGENT-SESSION-STORE-INVALID-001")
    );
    Ok(())
}

#[test]
fn case_6_crashed_reader_escrow_lease_ttl_reclaim() -> TestResult {
    let ledger = EscrowLedger::open("sess:rc-t83-escrow", tokens(800));
    // Reader A allocates 200-token escrow sub-grant with TTL = 1_000ns.
    let lease_a = ledger.allocate_escrow("reader:A", tokens(200), 100, 1_000)?;
    assert_eq!(ledger.available().tokens, 600);

    // Reader A durably commits 50 tokens before SIGKILL without acknowledging.
    ledger.record_escrow_committed_unacked(lease_a, tokens(50))?;
    assert_eq!(ledger.available().tokens, 600);

    // Before TTL expiry (t = 500): nothing reclaimed.
    let early = ledger.reclaim_expired_escrows(500);
    assert_eq!(early.leases_reclaimed, 0);

    // Past TTL expiry (t = 1_500): Reader B deterministically reclaims 150 unused tokens
    // while 50 committed-but-unacknowledged tokens stay pinned as an IndeterminateHold!
    let report = ledger.reclaim_expired_escrows(1_500);
    assert_eq!(report.leases_reclaimed, 1);
    assert_eq!(report.reclaimed_to_available.tokens, 150);
    assert_eq!(report.pinned_indeterminate.tokens, 50);
    assert_eq!(report.hold_ids.len(), 1);

    let card = ledger.transparency_card(BudgetVector::ZERO);
    assert_eq!(card.granted.tokens, 800);
    assert_eq!(card.available.tokens, 750);
    assert_eq!(card.indeterminate.tokens, 50);
    assert_eq!(card.reserved.tokens, 0);
    assert_eq!(card.max_abs_conservation_residual, 0);
    Ok(())
}

#[test]
fn case_7_property_based_1000_trace_conservation_fuzz_and_repro_pack() -> TestResult {
    let started = Instant::now();
    let mut rng: u64 = 0x5EED_8307_CAFE_BABEu64;
    let mut next_u64 = || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };

    let mut total_transitions = 0usize;
    for trace_idx in 0..1_000u64 {
        let mut init = BudgetVector::ZERO;
        init.tokens = 500 + (next_u64() % 2_000);
        init.bytes = 1_000 + (next_u64() % 10_000);
        init.model_calls = 5 + ((next_u64() % 20) as u32);
        init.storage_operations = 10 + (next_u64() % 50);
        let mut ledger = EscrowLedger::open(format!("sess:fuzz-{trace_idx}"), init);

        let mut now_ns = 1_000u64;
        let mut active_leases: Vec<u64> = Vec::new();
        for _step in 0..16 {
            now_ns += 100 + (next_u64() % 500);
            let op = next_u64() % 8;
            let mut amt = BudgetVector::ZERO;
            amt.tokens = 1 + (next_u64() % 250);
            amt.bytes = next_u64() % 500;
            amt.model_calls = (next_u64() % 3) as u32;
            amt.storage_operations = next_u64() % 5;

            match op {
                0 => {
                    let _ = ledger.add_grant(amt);
                }
                1 => {
                    if let Ok(res) = ledger.reserve("r", "orient", amt, now_ns, 1_000) {
                        let mut settled = BudgetVector::ZERO;
                        settled.tokens = amt.tokens / 2;
                        settled.bytes = amt.bytes / 2;
                        settled.model_calls = amt.model_calls / 2;
                        settled.storage_operations = amt.storage_operations / 2;
                        let _ = res.settle(settled);
                    }
                }
                2 => {
                    if let Ok(res) = ledger.reserve("r", "follow", amt, now_ns, 1_000) {
                        let _ = res.release("pre_binding_refusal");
                    }
                }
                3 => {
                    if let Ok(res) = ledger.reserve("r", "hydrate", amt, now_ns, 1_000) {
                        let _ = res.mark_indeterminate("pipe_closed");
                    }
                }
                4 => {
                    if let Ok(res) = ledger.reserve("r", "unwind", amt, now_ns, 1_000) {
                        drop(res);
                    }
                }
                5 => {
                    if let Ok(lid) = ledger.allocate_escrow("reader:x", amt, now_ns, 400) {
                        let mut commit = BudgetVector::ZERO;
                        commit.tokens = amt.tokens / 3;
                        let _ = ledger.record_escrow_committed_unacked(lid, commit);
                        active_leases.push(lid);
                    }
                }
                6 => {
                    let _ = ledger.reclaim_expired_escrows(now_ns);
                }
                _ => {
                    let bytes = ledger.snapshot().to_canonical_bytes();
                    let snap = EscrowLedgerSnapshot::from_canonical_bytes(&bytes)?;
                    ledger = EscrowLedger::recover_from_snapshot(snap, true)?;
                }
            }

            total_transitions += 1;
            for dim in METERED {
                assert_eq!(
                    ledger.conservation_residual(dim),
                    0,
                    "trace {trace_idx} violated conservation in {}",
                    dim.as_str()
                );
            }
        }
    }

    assert_eq!(total_transitions, 16_000);
    let elapsed_us = started.elapsed().as_micros();
    let repro_lock = format!(
        "{{\"schema\":\"fss.rc_t83_repro_lock.v1\",\"traces\":1000,\"transitions\":{total_transitions},\"elapsed_us\":{elapsed_us},\"max_conservation_residual\":0}}"
    );
    let digest = ContentDigest::sha256(repro_lock.as_bytes());
    assert!(digest.to_string().starts_with("sha256:"));
    Ok(())
}

#[test]
fn case_8_durable_cross_writer_last_unit_race_and_request_id_idempotency() -> TestResult {
    let tmp = TempDir::new("durable-race-idempotency")?;
    let journal_path = tmp.path().join("session-budget.fssbl");
    let jsonl_path = tmp.path().join("rc_t83_durable_telemetry.jsonl");
    let owner = BudgetJournalOwner::open_or_create(&journal_path)?;
    let sid = SessionId::parse("sess:rc90:durable-race")?;

    // All 9 dimensions granted cleanly, with exactly 1 unit in `tokens` and `model_calls`!
    let grant = BudgetDimensions9 {
        latency_ms: 1_000,
        tokens: 1,
        bytes: 4_096,
        model_calls: 1,
        cpu_millis: 500,
        accelerator_millis: 250,
        energy_millijoules: 10_000,
        network_bytes: 2_048,
        storage_operations: 5,
    };
    let opened = owner.open_grant(sid.clone(), grant, TimestampNs(100))?;
    assert_eq!(opened.conservation_residual(), [0; BUDGET_DIMENSION_COUNT]);

    // Race 8 concurrent OS threads (each opening an independent BudgetJournalOwner handle on disk)
    // for the last 1 token + 1 model_call under distinct caller request IDs!
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
    let mut handles = Vec::new();
    for worker_idx in 0..8_u64 {
        let p = journal_path.clone();
        let s = sid.clone();
        let b = std::sync::Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || -> Result<bool, String> {
            let local_owner = BudgetJournalOwner::open_existing(&p).map_err(|e| e.to_string())?;
            b.wait();
            let req = format!("req:last-unit:worker-{worker_idx}");
            let cost = BudgetDimensions9 {
                tokens: 1,
                model_calls: 1,
                storage_operations: 1,
                ..BudgetDimensions9::ZERO
            };
            match local_owner.reserve(&s, &req, cost, None, 5_000, TimestampNs(200)) {
                Ok(ReserveGuardOutcome::Reserved(guard)) => {
                    let _ = guard
                        .settle(cost, TimestampNs(200))
                        .map_err(|e| e.to_string())?;
                    Ok(true)
                }
                Ok(ReserveGuardOutcome::AlreadySettled(_)) => Ok(false),
                Err(BudgetLedgerError::InsufficientBalance { .. }) => Ok(false),
                Err(other) => Err(format!("unexpected race error: {other}")),
            }
        }));
    }

    let mut winners = 0_usize;
    for h in handles {
        if h.join().map_err(|_| "worker panicked")?? {
            winners += 1;
        }
    }
    assert_eq!(
        winners, 1,
        "exactly one writer may claim the last remaining unit across concurrent OS handles"
    );

    // Independent cold fold with zero warm cache verifies exact 9-dimension conservation!
    let cold = BudgetJournalOwner::cold_fold_read_only(&journal_path)?;
    let snap = cold.ledger.snapshot(&sid)?;
    assert_eq!(snap.conservation_residual(), [0; BUDGET_DIMENSION_COUNT]);
    assert_eq!(snap.available.tokens, 0);
    assert_eq!(snap.settled.tokens, 1);
    assert_eq!(snap.available.model_calls, 0);
    assert_eq!(snap.settled.model_calls, 1);

    // Top up 500 tokens idempotently (replaying the exact top-up request_id must NOT double-credit).
    let after_top1 = owner.add_grant(
        &sid,
        "req:topup:1",
        BudgetDimensions9::tokens_only(500),
        TimestampNs(300),
    )?;
    let after_top2 = owner.add_grant(
        &sid,
        "req:topup:1",
        BudgetDimensions9::tokens_only(500),
        TimestampNs(305),
    )?;
    assert_eq!(after_top1.available.tokens, 500);
    assert_eq!(after_top2.available.tokens, 500);

    // Exercise caller request_id across:
    // (a) pre-binding release (zero spend),
    // (b) settled replay (zero double debit),
    // (c) output pipe close -> indeterminate hold -> refusal on replay -> evidence-backed reconciliation!
    let cost_100 = BudgetDimensions9::tokens_only(100);
    let ReserveGuardOutcome::Reserved(r_rel) = owner.reserve(
        &sid,
        "req:prebind:1",
        cost_100,
        None,
        1_000,
        TimestampNs(310),
    )?
    else {
        return Err("expected pre-binding reservation".into());
    };
    let rel_receipt = r_rel.release(
        ReservationReleaseReason::PreBindingRefusal,
        TimestampNs(315),
    )?;
    assert_eq!(rel_receipt.released_amount.tokens, 100);

    let ReserveGuardOutcome::Reserved(r_ok) =
        owner.reserve(&sid, "req:paid:1", cost_100, None, 1_000, TimestampNs(320))?
    else {
        return Err("expected paid reservation".into());
    };
    let settled_first = r_ok.settle(BudgetDimensions9::tokens_only(80), TimestampNs(325))?;
    assert_eq!(settled_first.settled_amount.tokens, 80);
    assert_eq!(settled_first.returned_amount.tokens, 20);

    // Replaying `req:paid:1` after restart returns AlreadySettled without debiting a second time!
    let reopened = BudgetJournalOwner::open_existing(&journal_path)?;
    let replayed = reopened.reserve(&sid, "req:paid:1", cost_100, None, 1_000, TimestampNs(330))?;
    assert!(matches!(
        replayed,
        ReserveGuardOutcome::AlreadySettled(r) if r.replayed && r.settled_amount.tokens == 80
    ));

    // Output loss barrier: reserve `req:pipe:1`, close pipe -> mark_indeterminate!
    let ReserveGuardOutcome::Reserved(r_pipe) =
        reopened.reserve(&sid, "req:pipe:1", cost_100, None, 1_000, TimestampNs(340))?
    else {
        return Err("expected pipe reservation".into());
    };
    let _hold =
        r_pipe.mark_indeterminate(IndeterminateHoldReason::OutputPipeClosed, TimestampNs(345))?;

    // Unrelated cold reopen sees 100 pinned indeterminate and refuses free replay!
    let cold_mid = BudgetJournalOwner::cold_fold_read_only(&journal_path)?;
    let snap_mid = cold_mid.ledger.snapshot(&sid)?;
    assert_eq!(snap_mid.available.tokens, 320);
    assert_eq!(snap_mid.settled.tokens, 81);
    assert_eq!(snap_mid.indeterminate.tokens, 100);
    assert_eq!(
        snap_mid.conservation_residual(),
        [0; BUDGET_DIMENSION_COUNT]
    );
    assert_eq!(
        reopened
            .reserve(&sid, "req:pipe:1", cost_100, None, 1_000, TimestampNs(350))
            .map(|_| ()),
        Err(BudgetLedgerError::IndeterminateReconciliationRequired)
    );

    // Verify ResourceState projection agrees with BudgetAccountSnapshot (available - reserved == spendable).
    let rs = snap_mid.to_resource_state(ResourcePressure::Nominal, Vec::<String>::new())?;
    assert_eq!(
        rs.available.tokens - rs.reserved.tokens,
        snap_mid.available.tokens
    );
    assert_eq!(rs.reserved.tokens, snap_mid.indeterminate.tokens);

    // Reconcile indeterminate hold with explicit non-zero evidence digest (confirmed settled 60 tokens).
    let evidence = ContentDigest::sha256(b"rc-t83-reconcile-evidence-v1");
    let after_rec = reopened.reconcile_indeterminate(
        &sid,
        "req:pipe:1",
        IndeterminateReconcileOutcome::ConfirmedSettled,
        BudgetDimensions9::tokens_only(60),
        evidence,
        TimestampNs(360),
    )?;
    assert_eq!(after_rec.settled.tokens, 141);
    assert_eq!(after_rec.indeterminate.tokens, 0);
    assert_eq!(after_rec.available.tokens, 360);
    assert_eq!(
        after_rec.conservation_residual(),
        [0; BUDGET_DIMENSION_COUNT]
    );
    assert!(
        after_rec
            .transparency_card(754)
            .contains("call_reconstruction_cost=754")
    );

    // Write bounded redacted JSONL record and verify parseability.
    let row = format!(
        "{{\"scenario\":\"case_8_durable_race_and_idempotency\",\"request_id\":\"req:pipe:1\",\"granted\":{},\"added\":{},\"settled\":{},\"reserved\":{},\"indeterminate\":{},\"available\":{},\"residual\":{:?},\"outcome\":\"reconciled_settled\"}}\n",
        after_rec.granted.tokens,
        after_rec.added.tokens,
        after_rec.settled.tokens,
        after_rec.reserved.tokens,
        after_rec.indeterminate.tokens,
        after_rec.available.tokens,
        after_rec.conservation_residual()
    );
    fs::write(&jsonl_path, row.as_bytes())?;
    assert!(fs::read_to_string(&jsonl_path)?.contains("\"outcome\":\"reconciled_settled\""));
    Ok(())
}

#[test]
fn case_9_zero_grant_escrow_cancel_torn_tail_and_legacy_journal_refusal() -> TestResult {
    let tmp = TempDir::new("zero-cancel-torn-legacy")?;
    let journal_path = tmp.path().join("session-budget.fssbl");
    let owner = BudgetJournalOwner::open_or_create(&journal_path)?;

    // 1. Exact zero grant immediately refuses any non-zero spend while remaining conserved.
    let s_zero = SessionId::parse("sess:rc90:zero")?;
    let z_snap = owner.open_grant(s_zero.clone(), BudgetDimensions9::ZERO, TimestampNs(10))?;
    assert_eq!(z_snap.conservation_residual(), [0; BUDGET_DIMENSION_COUNT]);
    assert!(matches!(
        owner.reserve(
            &s_zero,
            "req:zero:1",
            BudgetDimensions9::tokens_only(1),
            None,
            100,
            TimestampNs(11),
        ),
        Err(BudgetLedgerError::InsufficientBalance {
            dimension: "tokens"
        })
    ));

    // 2. Escrow lease expiry + explicit cancellation preserves indeterminate holds and reclaims unused escrow.
    let s_live = SessionId::parse("sess:rc90:cancel")?;
    owner.open_grant(
        s_live.clone(),
        BudgetDimensions9::tokens_only(800),
        TimestampNs(20),
    )?;
    let esc = owner.allocate_escrow(
        &s_live,
        "reader:mcp",
        BudgetDimensions9::tokens_only(200),
        100,
        TimestampNs(30),
    )?;
    // Reserve 50 from escrow and drop without terminalizer -> pins 50 indeterminate!
    {
        let ReserveGuardOutcome::Reserved(_dropped) = owner.reserve(
            &s_live,
            "req:drop:escrow",
            BudgetDimensions9::tokens_only(50),
            Some(esc.escrow_id),
            50,
            TimestampNs(40),
        )?
        else {
            return Err("expected escrow reservation".into());
        };
    }
    // Reclaim expired escrow past TTL (t=130): 150 unused returned, 50 indeterminate stays pinned!
    let reclaimed = owner.reclaim_expired_escrows(&s_live, TimestampNs(130))?;
    assert_eq!(reclaimed, 1);
    let after_reclaim = owner.snapshot(&s_live)?;
    assert_eq!(after_reclaim.available.tokens, 750);
    assert_eq!(after_reclaim.indeterminate.tokens, 50);
    assert_eq!(
        after_reclaim.conservation_residual(),
        [0; BUDGET_DIMENSION_COUNT]
    );

    // Cancel session -> forbids any new reservations while preserving indeterminate hold!
    let cancelled = owner.cancel_session(&s_live, "operator_cancelled", TimestampNs(140))?;
    assert!(cancelled.cancelled);
    assert_eq!(cancelled.indeterminate.tokens, 50);
    assert_eq!(
        cancelled.conservation_residual(),
        [0; BUDGET_DIMENSION_COUNT]
    );
    assert!(matches!(
        owner.reserve(
            &s_live,
            "req:after-cancel",
            BudgetDimensions9::tokens_only(1),
            None,
            100,
            TimestampNs(150),
        ),
        Err(BudgetLedgerError::SessionCancelled)
    ));

    // 3. Torn tail fails closed with ERR-AGENT-SESSION-STORE-INVALID-001!
    let mut f = fs::OpenOptions::new().append(true).open(&journal_path)?;
    f.write_all(&[0, 0, 0, 99, 0xAA, 0xBB, 0xCC])?;
    f.sync_data()?;
    let Err(torn_err) = BudgetJournalOwner::cold_fold_read_only(&journal_path) else {
        return Err("torn tail must fail closed".into());
    };
    assert_eq!(torn_err.error_id(), "ERR-AGENT-SESSION-STORE-INVALID-001");

    // 4. Legacy journal without FSSBL1 conservation framing refuses with explicit renewal error!
    let legacy_path = tmp.path().join("legacy-session.journal");
    fs::write(
        &legacy_path,
        b"FSSJ\x00\x00\x00\x01fss.reference_session_checkpoint.v1",
    )?;
    let Err(legacy_err) = BudgetJournalOwner::open_existing(&legacy_path) else {
        return Err("legacy journal must require explicit renewal".into());
    };
    assert_eq!(legacy_err.error_id(), "ERR-AGENT-BUDGET-LEGACY-RENEWAL-001");
    Ok(())
}

#[test]
fn case_10_real_cli_child_closed_stdout_pipe_preserves_intact_session_journal() -> TestResult {
    let tmp = TempDir::new("cli-closed-pipe")?;
    let root = create_real_deployment(tmp.path())?;
    let root_s = root.to_str().ok_or("non-utf8 root")?;

    let (rc_open, out_open, _) = run_fss(&[
        "session",
        "open",
        "--json",
        "--root",
        root_s,
        "--mission",
        "Closed pipe resilience check",
        "--objective",
        "Preserve durable session conservation on closed stdout",
        "--budget-tokens",
        "800",
    ])?;
    assert_eq!(rc_open, 0);
    let open = parse_mcp_reply(&out_open)?;
    let session_id = field(&open, &["sessionId"])?
        .text()
        .ok_or("missing sessionId")?;

    // Spawn real `fss session orient --json` and IMMEDIATELY close our read end of its stdout pipe!
    let mut child = Command::new(env!("CARGO_BIN_EXE_fss"))
        .args([
            "session",
            "orient",
            "--json",
            "--root",
            root_s,
            "--session",
            session_id,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    drop(child.stdout.take());
    let _status = child.wait()?;

    // Reopen from a completely unrelated fresh process and verify session grant is intact & conserved!
    let (rc_after, out_after, err_after) = run_fss(&[
        "session",
        "orient",
        "--json",
        "--root",
        root_s,
        "--session",
        session_id,
    ])?;
    assert_eq!(rc_after, 0, "post-pipe-close orient failed: {err_after}");
    let after = parse_mcp_reply(&out_after)?;
    verify_grant(&after, "AOP-003", session_id)?;
    Ok(())
}
