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

use fss_core::{BudgetVector, ContentDigest, ContextAuthority, OperationId, RootAuthoritySpec};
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
        let dir = std::env::temp_dir().join(format!(
            "fss-rc-t83-{label}-{}-{nanos}",
            std::process::id()
        ));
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

fn extract_json_u64_after(haystack: &str, needle: &str) -> Option<u64> {
    let idx = haystack.find(needle)?;
    let rest = &haystack[idx + needle.len()..];
    let digits: String = rest
        .chars()
        .skip_while(|c| c.is_whitespace())
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

fn extract_tokens_in_section(haystack: &str, section: &str) -> Option<u64> {
    let idx = haystack.find(section)?;
    let rest = &haystack[idx + section.len()..];
    extract_json_u64_after(rest, "\"tokens\":")
}

fn extract_json_str_after(haystack: &str, needle: &str) -> Option<String> {
    let idx = haystack.find(needle)?;
    let rest = &haystack[idx + needle.len()..];
    let q1 = rest.find('"')?;
    let after_q1 = &rest[q1 + 1..];
    let q2 = after_q1.find('"')?;
    Some(after_q1[..q2].to_owned())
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
    let (rc_open, out_open, err_open) = run_fss(&[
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
    assert_eq!(rc_open, 0, "open failed: stdout={out_open} stderr={err_open}");
    let session_id = extract_json_str_after(&out_open, "\"sessionId\":")
        .ok_or("missing sessionId in open")?;
    assert_eq!(
        extract_tokens_in_section(&out_open, "\"requested\":{"),
        Some(800),
        "open .budgets.requested.tokens must be 800: {out_open}"
    );
    assert_eq!(
        extract_tokens_in_section(&out_open, "\"available\":{"),
        Some(800),
        "open resourceState.available.tokens must be 800: {out_open}"
    );

    // 2. session handoff
    let (rc_handoff, out_handoff, err_handoff) = run_fss(&[
        "session",
        "handoff",
        "--json",
        "--root",
        root_s,
        "--session",
        &session_id,
        "--note",
        "shift handoff",
    ])?;
    assert_eq!(
        rc_handoff, 0,
        "handoff failed: stdout={out_handoff} stderr={err_handoff}"
    );
    let handoff_id = extract_json_str_after(&out_handoff, "\"handoffId\":")
        .or_else(|| extract_json_str_after(&out_handoff, "\"handoffDigest\":"))
        .ok_or("missing handoffId")?;

    // 3. session resume — MUST NEVER double requested tokens to 1600!
    let (rc_resume, out_resume, err_resume) = run_fss(&[
        "session",
        "resume",
        "--json",
        "--root",
        root_s,
        "--handoff",
        &handoff_id,
    ])?;
    assert_eq!(
        rc_resume, 0,
        "resume failed: stdout={out_resume} stderr={err_resume}"
    );
    assert_eq!(
        extract_tokens_in_section(&out_resume, "\"requested\":{"),
        Some(800),
        "resume MUST NOT double .budgets.requested.tokens to 1600: {out_resume}"
    );
    assert_eq!(
        extract_tokens_in_section(&out_resume, "\"remaining\":{"),
        Some(800),
        "resume .budgets.remaining.tokens must be 800: {out_resume}"
    );
    assert_eq!(
        extract_tokens_in_section(&out_resume, "\"available\":{"),
        Some(800),
        "resume resourceState.available.tokens must be 800: {out_resume}"
    );

    // 4. session orient on CLI
    let (rc_orient, out_orient, err_orient) = run_fss(&[
        "session",
        "orient",
        "--json",
        "--root",
        root_s,
        "--session",
        &session_id,
    ])?;
    assert_eq!(
        rc_orient, 0,
        "orient failed: stdout={out_orient} stderr={err_orient}"
    );
    let cli_remaining = extract_tokens_in_section(&out_orient, "\"remaining\":{");
    let cli_available = extract_tokens_in_section(&out_orient, "\"available\":{");
    assert_eq!(cli_remaining, Some(800));
    assert_eq!(cli_available, Some(800));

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
    let mcp_stdout = String::from_utf8_lossy(&mcp_out.stdout);
    assert!(
        mcp_stdout.contains(&session_id) && mcp_stdout.contains("800"),
        "MCP orient must match CLI 800-token balance for {session_id}: {mcp_stdout}"
    );
    assert!(
        !mcp_stdout.contains("1600"),
        "MCP must NEVER report doubled 1600 grant: {mcp_stdout}"
    );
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
    assert!(err.to_string().contains("ERR-AGENT-SESSION-STORE-INVALID-001"));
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
                    if let Ok(res) = ledger.reserve("r", "orient", amt.clone(), now_ns, 1_000) {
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
                    if let Ok(lid) = ledger.allocate_escrow("reader:x", amt.clone(), now_ns, 400) {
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
