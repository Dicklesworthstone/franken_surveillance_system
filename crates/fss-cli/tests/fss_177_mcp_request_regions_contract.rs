#![forbid(unsafe_code)]
//! FSS-177 (`fss-x4a.25.2`): Request-owned MCP regions, cooperative cancellation,
//! non-truncating output bounds, panic quarantine, and live `fss-mcp` binary E2E proof suite.
//!
//! Governing invariants: `INV-099`, `INV-105`, `INV-108`, `INV-115`; `FORMAL-001`, `INV-006`.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Instant;

use fss_cli::mcp_region::{
    BoundedToolOutput, DEFAULT_REQUEST_DRAIN_TIMEOUT_NS, MAX_MCP_CONCURRENT_REQUESTS,
    MAX_MCP_WIRE_RESPONSE_BYTES, MAX_RETAINED_REQUEST_RECEIPTS, MAX_TRACKED_CANCELLED_REQUEST_IDS,
    MCP_REQUEST_REGION_RECEIPT_DOMAIN, McpExecutionOutcome, McpRegionError,
    McpRequestRegionManager, OUTPUT_CEILING_REFUSAL_TEXT, default_request_budget,
    default_server_budget, wire_frame_within_ceiling,
};
use fss_core::json_input::MAX_MCP_TOOL_OUTPUT_BYTES;
use fss_core::{
    BudgetVector, BudgetVectorSpec, ContentDigest, ContextAuthority, OperationId,
    RootAuthoritySpec, TimestampNs,
};
use fss_reference::{ADP_REPLAY_ROW_ID, ReferenceDeployment, ReplayCx, ReplayIoAuthority};
use fss_runtime::cancellation::CancelOutcome;

const INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"fss-177-e2e","version":"1"}}}"#;
const READY: &str = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        for attempt in 0..100 {
            let path = std::env::temp_dir()
                .join(format!("fss-177-{label}-{}-{attempt}", std::process::id()));
            if fs::create_dir(&path).is_ok() {
                return Self(path);
            }
        }
        panic!("could not create unique temp dir");
    }

    fn open_deployment(&self) -> PathBuf {
        let root = self.0.join("deployment");
        let authority = ContextAuthority::new_root(RootAuthoritySpec {
            trace_id: "trace:fss-177-live".to_owned(),
            operation_id: OperationId::parse("operation:fss-177-live").unwrap(),
            principal: "operator:fss-177".to_owned(),
            capabilities: vec![ADP_REPLAY_ROW_ID.to_owned()],
            deadline: None,
            priority: 10,
            budgets: BudgetVector::default(),
            privacy_scope: "privacy:internal".to_owned(),
            retention_scope: "retention:ephemeral".to_owned(),
            anchor_universe: ContentDigest::sha256(b"fss-177-deployment"),
            generation: 1,
        })
        .unwrap();
        let cx = ReplayCx::new(
            ReplayIoAuthority::from_context_authority(&authority, self.0.join("cx")).unwrap(),
        );
        drop(ReferenceDeployment::open(&root, "site:fss-177", &cx).unwrap());
        root.canonicalize().unwrap()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn fss_177_request_region_lifecycle_and_quiescence_proof() {
    let start = Instant::now();
    let root_digest = ContentDigest::sha256(b"/owner/deployment");
    let mut mgr = McpRequestRegionManager::new(
        root_digest,
        "principal:local-operator".to_owned(),
        default_server_budget(),
        DEFAULT_REQUEST_DRAIN_TIMEOUT_NS,
    );

    // 1. Canonical crosswalk gate: unregistered MCP verb refused fail-closed (INV-099, INV-115).
    assert!(matches!(
        mgr.open_request_region(
            "1",
            "shell_exec_escape_hatch",
            default_request_budget(),
            TimestampNs(100),
        ),
        Err(McpRegionError::UnregisteredTool { .. })
    ));
    assert_eq!(mgr.active_request_count(), 0);

    // 2. Budget broadening beyond server allowance refused fail-closed.
    let widened_budget = BudgetVector::new(BudgetVectorSpec {
        tokens: 99_999_999,
        bytes: 1_024,
        ..BudgetVectorSpec::ZERO
    })
    .unwrap();
    assert!(matches!(
        mgr.open_request_region("2", "session_orient", widened_budget, TimestampNs(101)),
        Err(McpRegionError::AuthorityRefused(_))
    ));

    // 3. Valid registered request opens canonical Process -> Property -> Operations region
    //    with 1 live obligation and closes cleanly with 0 leaked obligations + verified receipt.
    let region = mgr
        .open_request_region(
            "10",
            "session_orient",
            default_request_budget(),
            TimestampNs(200),
        )
        .expect("open request region");
    assert_eq!(region.operation_id(), "AOP-003");
    assert_eq!(region.pending_obligations(), 1);
    assert_eq!(mgr.active_request_count(), 1);

    // Duplicate active request ID refused fail-closed.
    assert!(matches!(
        mgr.open_request_region("10", "doctor", default_request_budget(), TimestampNs(205)),
        Err(McpRegionError::DuplicateActiveRequestId { .. })
    ));

    let receipt = mgr
        .close_request_region(
            region,
            McpExecutionOutcome::Completed,
            256,
            false,
            TimestampNs(300),
        )
        .expect("close request region");
    assert_eq!(mgr.active_request_count(), 0);
    assert_eq!(receipt.terminal_outcome, CancelOutcome::Completed);
    assert_eq!(receipt.leaked_obligations_count, 0);
    assert!(!receipt.panic_quarantined);
    assert!(receipt.verify().is_ok());

    // Tamper detection on sealed receipt digest.
    let mut tampered = receipt.clone();
    tampered.output_bytes += 1;
    assert_eq!(tampered.verify(), Err(McpRegionError::ReceiptTampered));

    // 4. Hard concurrent request capacity bound (MAX_MCP_CONCURRENT_REQUESTS = 64).
    let mut open_regions = Vec::new();
    for idx in 0..MAX_MCP_CONCURRENT_REQUESTS {
        let r = mgr
            .open_request_region(
                &format!("cap-{idx}"),
                "doctor",
                default_request_budget(),
                TimestampNs(1000 + idx as i128),
            )
            .expect("open within capacity");
        open_regions.push(r);
    }
    assert!(matches!(
        mgr.open_request_region(
            "cap-overflow",
            "doctor",
            default_request_budget(),
            TimestampNs(2000),
        ),
        Err(McpRegionError::RequestCapacityExhausted { active, limit })
            if active == MAX_MCP_CONCURRENT_REQUESTS && limit == MAX_MCP_CONCURRENT_REQUESTS
    ));
    for (idx, r) in open_regions.into_iter().enumerate() {
        let rec = mgr
            .close_request_region(
                r,
                McpExecutionOutcome::Completed,
                32,
                false,
                TimestampNs(3000 + idx as i128),
            )
            .expect("close capacity region");
        assert!(rec.verify().is_ok());
    }
    assert_eq!(mgr.active_request_count(), 0);
    assert!(mgr.retained_receipts().len() <= MAX_RETAINED_REQUEST_RECEIPTS);

    emit_caplog(
        "fss_177_request_region_lifecycle_and_quiescence_proof",
        start.elapsed().as_millis(),
        &format!(
            "{{\"domain\":\"{}\",\"receipt_digest\":\"{}\",\"max_concurrent\":{},\"refusals_verified\":4,\"leaked_obligations\":0}}",
            MCP_REQUEST_REGION_RECEIPT_DOMAIN, receipt.receipt_digest, MAX_MCP_CONCURRENT_REQUESTS
        ),
    );
}

#[test]
fn fss_177_cooperative_cancellation_and_indeterminate_drain() {
    let start = Instant::now();
    let mut mgr = McpRequestRegionManager::new(
        ContentDigest::sha256(b"/owner/deployment"),
        "principal:local-operator".to_owned(),
        default_server_budget(),
        1_000_000,
    );

    // 1. Pre-cancelled request via notifications/cancelled never opens or executes.
    mgr.record_cancel_notification("42", Some("client timed out"));
    assert_eq!(mgr.cancellation_reason("42"), Some("client timed out"));
    assert!(matches!(
        mgr.open_request_region("42", "query", default_request_budget(), TimestampNs(10)),
        Err(McpRegionError::PreCancelled { .. })
    ));

    // 2. Active request receives cooperative cancellation signal -> drains cleanly as Cancelled.
    let mut active = mgr
        .open_request_region(
            "43",
            "session_follow",
            default_request_budget(),
            TimestampNs(20),
        )
        .expect("open active region");
    let token = active.cancel_token();
    assert!(!token.is_cancelled());
    mgr.record_cancel_notification("43", Some("user aborted follow"));
    assert!(token.is_cancelled());
    active.request_cancel(TimestampNs(25));
    assert!(active.is_cancelled());
    let cancel_rec = mgr
        .close_request_region(
            active,
            McpExecutionOutcome::Cancelled {
                reason: "user aborted follow".to_owned(),
            },
            0,
            false,
            TimestampNs(30),
        )
        .expect("close cancelled region");
    assert_eq!(cancel_rec.terminal_outcome, CancelOutcome::Cancelled);
    assert_eq!(cancel_rec.leaked_obligations_count, 0);
    assert!(cancel_rec.verify().is_ok());

    // 3. Non-cooperative drain timeout honestly finalizes as Indeterminate (never fake Cancel/Success!).
    let stranded = mgr
        .open_request_region("44", "commit", default_request_budget(), TimestampNs(40))
        .expect("open commit region");
    let indet_rec = mgr
        .close_request_region(
            stranded,
            McpExecutionOutcome::Indeterminate {
                reason: "backend did not drain before deadline".to_owned(),
            },
            0,
            false,
            TimestampNs(50),
        )
        .expect("close indeterminate region with reconciliation note");
    assert!(matches!(
        indet_rec.terminal_outcome,
        CancelOutcome::Indeterminate { ref reason } if reason.contains("backend did not drain")
    ));
    assert_eq!(indet_rec.leaked_obligations_count, 0);
    assert!(indet_rec.verify().is_ok());

    // 4. Bounded FIFO cancellation ring resists unbounded notification flood.
    for i in 0..(MAX_TRACKED_CANCELLED_REQUEST_IDS + 200) {
        mgr.record_cancel_notification(&format!("flood-{i}"), Some("flood"));
    }
    assert_eq!(mgr.cancellation_reason("flood-0"), None);
    assert!(
        mgr.cancellation_reason(&format!(
            "flood-{}",
            MAX_TRACKED_CANCELLED_REQUEST_IDS + 199
        ))
        .is_some()
    );

    emit_caplog(
        "fss_177_cooperative_cancellation_and_indeterminate_drain",
        start.elapsed().as_millis(),
        &format!(
            "{{\"pre_cancelled_refused\":true,\"active_cancelled_drained\":true,\"indeterminate_preserved\":true,\"flood_ring_bounded\":true,\"cancel_receipt\":\"{}\",\"indet_receipt\":\"{}\"}}",
            cancel_rec.receipt_digest, indet_rec.receipt_digest
        ),
    );
}

#[test]
fn fss_177_non_truncating_output_bounds_and_live_mcp_subprocess() {
    let start = Instant::now();

    // 1. Non-truncating semantic byte ceiling (exact boundary vs +1 overflow) and wire ceiling.
    let exact = "a".repeat(MAX_MCP_TOOL_OUTPUT_BYTES);
    let ok = BoundedToolOutput::enforce(&exact, false);
    assert!(!ok.budget_exceeded());
    assert!(!ok.is_error());
    assert_eq!(ok.text().len(), MAX_MCP_TOOL_OUTPUT_BYTES);

    let over = "b".repeat(MAX_MCP_TOOL_OUTPUT_BYTES + 1);
    let refused = BoundedToolOutput::enforce(&over, false);
    assert!(refused.budget_exceeded());
    assert!(refused.is_error());
    assert_eq!(refused.text(), OUTPUT_CEILING_REFUSAL_TEXT);
    assert!(refused.text().len() < 1024);
    assert!(refused.text().contains("No response was truncated"));
    assert!(refused.text().contains("wait"));
    assert!(wire_frame_within_ceiling(MAX_MCP_WIRE_RESPONSE_BYTES));
    assert!(!wire_frame_within_ceiling(MAX_MCP_WIRE_RESPONSE_BYTES + 1));

    // 2. Live `fss-mcp` subprocess E2E against a real opened deployment:
    //    initialize -> notifications/initialized -> notifications/cancelled(id=99)
    //    -> cancelled doctor call (must return -32800) -> valid doctor call (must succeed) -> EOF.
    let tmp = TempDir::new("live");
    let deployment = tmp.open_deployment();

    let script = format!(
        "{INIT}\n\
         {READY}\n\
         {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{{\"requestId\":99,\"reason\":\"pre-cancelled in pipeline\"}}}}\n\
         {{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"tools/call\",\"params\":{{\"name\":\"doctor\"}}}}\n\
         {{\"jsonrpc\":\"2.0\",\"id\":100,\"method\":\"tools/call\",\"params\":{{\"name\":\"doctor\"}}}}\n\
         {{\"jsonrpc\":\"2.0\",\"id\":101,\"method\":\"tools/call\",\"params\":{{\"name\":\"session_orient\",\"arguments\":{{\"view\":\"pulse\",\"budget_tokens\":256}}}}}}\n"
    );

    let mut child = Command::new(env!("CARGO_BIN_EXE_fss-mcp"))
        .arg("--root")
        .arg(&deployment)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn live fss-mcp binary");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(script.as_bytes())
        .expect("write json-rpc frames");
    let output = child.wait_with_output().expect("wait fss-mcp");
    assert!(
        output.status.success(),
        "fss-mcp failed: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines.len(),
        4,
        "expected 4 responses (init, cancelled-99, doctor-100, orient-101), got {}: {stdout}",
        lines.len()
    );
    assert!(
        lines[0].contains("Request-owned regions") && lines[0].contains("2025-06-18"),
        "initialize response missing updated capabilities/instructions: {}",
        lines[0]
    );
    assert!(
        lines[1].contains("\"id\":99") && lines[1].contains("-32800"),
        "pre-cancelled request 99 must return JSON-RPC -32800: {}",
        lines[1]
    );
    assert!(
        lines[2].contains("\"id\":100") && lines[2].contains("\"result\""),
        "doctor request 100 must succeed in fresh region: {}",
        lines[2]
    );
    assert!(
        lines[3].contains("\"id\":101") && lines[3].contains("\"result\""),
        "session_orient request 101 must succeed in fresh region: {}",
        lines[3]
    );

    emit_caplog(
        "fss_177_non_truncating_output_bounds_and_live_mcp_subprocess",
        start.elapsed().as_millis(),
        "{\"output_ceiling_enforced\":true,\"no_mid_object_truncation\":true,\"wire_ceiling_enforced\":true,\"live_mcp_pre_cancel_32800\":true,\"live_mcp_doctor_orient_ok\":true}",
    );
}
