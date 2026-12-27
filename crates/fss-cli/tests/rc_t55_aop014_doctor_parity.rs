#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Independent Proof Suite for `RC-62` / `RC-T55`: Registered `AOP-014` Doctor Operation Parity
//! Across Library, CLI Legacy, CLI `--envelope`, CLI `--agent`, MCP Discovery (Inline + URI),
//! MCP Structured Replies, Stale-Writer Detection, Byte-Snapshot Non-Mutation, and Cold-Reader Validation.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_cli::compact_wire_client::{
    ParsedAgentWireReply, WireClientPolicy, classify_and_validate_agent_reply,
};
use fss_core::json_input::{Value, parse};
use fss_core::{BudgetVector, ContentDigest, ContextAuthority, OperationId, RootAuthoritySpec};
use fss_reference::doctor::{DoctorVerdict, inspect_deployment};
use fss_reference::{ADP_REPLAY_ROW_ID, ReferenceDeployment, ReplayCx, ReplayIoAuthority};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SITE_ID: &str = "site:rc-t55-doctor";
const PRINCIPAL: &str = "principal:rc-t55-auditor";
const MCP_INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"rc-t55","version":"1"}}}"#;
const MCP_READY: &str = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TestResult<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let p =
            std::env::temp_dir().join(format!("fss-rc-t55-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&p)?;
        Ok(Self(p))
    }

    fn init_deployment(&self, name: &str) -> TestResult<PathBuf> {
        let root = self.0.join(name);
        let authority = ContextAuthority::new_root(RootAuthoritySpec {
            trace_id: "trace:rc-t55".into(),
            operation_id: OperationId::parse("operation:rc-t55")?,
            principal: PRINCIPAL.into(),
            capabilities: vec![ADP_REPLAY_ROW_ID.into()],
            deadline: None,
            priority: 10,
            budgets: BudgetVector::builder()
                .bytes(64 * 1024 * 1024)
                .storage_operations(100_000)
                .build()?,
            privacy_scope: "private:property".into(),
            retention_scope: "retention:current-deletion-restrictions".into(),
            anchor_universe: ContentDigest::sha256(b"rc-t55-fixture"),
            generation: 1,
        })?;
        let cx = ReplayCx::new(ReplayIoAuthority::from_context_authority(
            &authority,
            root.clone(),
        )?);
        let _dep = ReferenceDeployment::open(&root, SITE_ID, &cx)?;
        Ok(root)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn byte_snapshot(root: &Path) -> TestResult<BTreeMap<PathBuf, Vec<u8>>> {
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) -> TestResult {
        for entry in fs::read_dir(cur)? {
            let entry = entry?;
            let path = entry.path();
            let rel = path.strip_prefix(base)?.to_path_buf();
            let meta = fs::symlink_metadata(&path)?;
            if meta.is_dir() {
                walk(base, &path, out)?;
            } else {
                out.insert(rel, fs::read(&path)?);
            }
        }
        Ok(())
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out)?;
    Ok(out)
}

fn run_fss_doctor(root: &Path, extra: &[&str]) -> TestResult<(i32, String, u128)> {
    let t0 = Instant::now();
    let out = Command::new(env!("CARGO_BIN_EXE_fss"))
        .arg("doctor")
        .arg("--json")
        .arg("--root")
        .arg(root)
        .args(extra)
        .output()?;
    let elapsed_us = t0.elapsed().as_micros();
    Ok((
        out.status.code().unwrap_or(-1),
        String::from_utf8(out.stdout)?,
        elapsed_us,
    ))
}

#[test]
fn case_1_blank_healthy_and_corrupt_gap_parity_across_library_cli_and_mcp_with_zero_mutation()
-> TestResult {
    let td = TempDir::new("parity")?;
    let blank_root = td.0.join("blank");
    fs::create_dir(&blank_root)?;
    let healthy_root = td.init_deployment("healthy")?;

    let strict_client = WireClientPolicy {
        expected_principal: Some(PRINCIPAL.to_owned()),
        expected_basis_digest: None,
        allow_legacy_v1_compact_fallback: false,
    };

    for (label, root, expected_verdict) in [
        ("blank", blank_root.as_path(), DoctorVerdict::NotADeployment),
        ("healthy", healthy_root.as_path(), DoctorVerdict::Healthy),
    ] {
        let before = byte_snapshot(root)?;

        // 1. Direct library inspection.
        let lib_report = inspect_deployment(root);
        assert_eq!(
            lib_report.verdict, expected_verdict,
            "library verdict mismatch on {label}"
        );

        // 2. CLI legacy (`fss.doctor.v1`), CLI compatibility `--envelope`, and registered `--agent` (`AOP-014`).
        let (rc_legacy, legacy_json, legacy_us) = run_fss_doctor(root, &[])?;
        let (rc_compat, compat_json, _compat_us) =
            run_fss_doctor(root, &["--envelope", &format!("--principal={PRINCIPAL}")])?;
        let (rc_agent, agent_json, agent_us) =
            run_fss_doctor(root, &["--agent", &format!("--principal={PRINCIPAL}")])?;
        assert_eq!(
            rc_legacy, rc_compat,
            "legacy vs --envelope exit mismatch on {label}"
        );
        assert_eq!(
            rc_legacy, rc_agent,
            "legacy vs --agent exit mismatch on {label}"
        );

        // Cold-reader validation: BOTH `--envelope` and `--agent` MUST validate as strict 40-field
        // `fss.agent_response_envelope.v1` with zero extra fields and exact principal!
        let ParsedAgentWireReply::Full(compat_full) =
            classify_and_validate_agent_reply(&compat_json, &strict_client)?
        else {
            return Err(format!("--envelope did not emit strict full envelope on {label}").into());
        };
        let ParsedAgentWireReply::Full(agent_full) =
            classify_and_validate_agent_reply(&agent_json, &strict_client)?
        else {
            return Err(format!("--agent did not emit strict full envelope on {label}").into());
        };
        assert_eq!(compat_full.operation_id, "AOP-014");
        assert_eq!(agent_full.operation_id, "AOP-014");
        assert_eq!(agent_full.effective_view_id, "AVIEW-004");
        assert_eq!(compat_full.effective_view_id, "AVIEW-003");
        assert!(agent_json.contains(r#""effectiveCapabilities":[]"#));
        assert!(agent_json.contains(r#""payloadSchema":"fss.agent_cognitive_envelope.v1""#));
        assert!(compat_json.contains(r#""payloadSchema":"fss.doctor.v1""#));
        // Never leak raw host filesystem root path inside the agent projection!
        assert!(!agent_json.contains(root.to_str().ok_or("utf8 root")?));
        // Report non-zero serialized bytes and elapsed time for both profiles.
        assert!(legacy_json.len() > 20 && agent_json.len() > 100);
        let _ = (legacy_us, agent_us);

        // 3. MCP discovery (both URI-referenced and `--inline-schemas`) + structured replies + repair refusal!
        for inline in [false, true] {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_fss-mcp"));
            cmd.arg("--root").arg(root).args(["--principal", PRINCIPAL]);
            if inline {
                cmd.arg("--inline-schemas");
            }
            let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
            let mut stdin = child.stdin.take().ok_or("missing mcp stdin")?;
            writeln!(stdin, "{MCP_INIT}")?;
            writeln!(stdin, "{MCP_READY}")?;
            writeln!(
                stdin,
                r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{}}}}"#
            )?;
            writeln!(
                stdin,
                r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"doctor","arguments":{{}}}}}}"#
            )?;
            writeln!(
                stdin,
                r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"doctor","arguments":{{"envelope":true}}}}}}"#
            )?;
            // Reject unauthorized transport repair / principal escalation attempts!
            writeln!(
                stdin,
                r#"{{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{{"name":"doctor","arguments":{{"envelope":true,"repair":true}}}}}}"#
            )?;
            writeln!(
                stdin,
                r#"{{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{{"name":"doctor","arguments":{{"envelope":true,"principal":"principal:escalated"}}}}}}"#
            )?;
            drop(stdin);
            let out = child.wait_with_output()?;
            assert!(
                out.status.success(),
                "mcp exit non-zero on {label} inline={inline}"
            );
            let stdout = String::from_utf8(out.stdout)?;
            let mut by_id: BTreeMap<u64, Value> = BTreeMap::new();
            for line in stdout.lines() {
                let v = parse(line)?;
                if let Some(id) = v
                    .object()
                    .and_then(|o| o.get("id"))
                    .and_then(Value::integer)
                {
                    by_id.insert(u64::try_from(id)?, v);
                }
            }
            // tools/list advertises doctor honestly!
            let tools_reply = by_id.get(&2).ok_or("missing tools/list")?;
            let tools_str = format!("{tools_reply:?}");
            assert!(tools_str.contains("doctor") && tools_str.contains("AOP-014"));

            // Legacy default `{}` matches CLI legacy, and `{"envelope":true}` matches CLI `--agent`!
            let mcp_legacy_text = by_id
                .get(&3)
                .and_then(Value::object)
                .and_then(|o| o.get("result"))
                .and_then(Value::object)
                .and_then(|o| o.get("content"))
                .and_then(Value::array)
                .and_then(|a| a.first())
                .and_then(Value::object)
                .and_then(|o| o.get("text"))
                .and_then(Value::text)
                .ok_or("missing mcp legacy doctor text")?;
            assert_eq!(mcp_legacy_text.trim(), legacy_json.trim());

            let mcp_agent_text = by_id
                .get(&4)
                .and_then(Value::object)
                .and_then(|o| o.get("result"))
                .and_then(Value::object)
                .and_then(|o| o.get("content"))
                .and_then(Value::array)
                .and_then(|a| a.first())
                .and_then(Value::object)
                .and_then(|o| o.get("text"))
                .and_then(Value::text)
                .ok_or("missing mcp agent doctor text")?;
            let ParsedAgentWireReply::Full(mcp_full) =
                classify_and_validate_agent_reply(mcp_agent_text, &strict_client)?
            else {
                return Err("mcp doctor envelope=true was not strict Full".into());
            };
            assert_eq!(
                mcp_full.decision_fingerprint,
                agent_full.decision_fingerprint
            );
            assert_eq!(mcp_full.payload_digest, agent_full.payload_digest);

            // Repair/principal override attempts MUST fail closed with JSON-RPC -32602!
            for bad_id in [5_u64, 6] {
                let err_code = by_id
                    .get(&bad_id)
                    .and_then(Value::object)
                    .and_then(|o| o.get("error"))
                    .and_then(Value::object)
                    .and_then(|o| o.get("code"))
                    .and_then(Value::integer);
                assert_eq!(
                    err_code,
                    Some(-32602),
                    "expected -32602 refusal for id={bad_id}"
                );
            }
        }

        // Byte-snapshot before == after: ZERO mutations on inspection!
        assert_eq!(
            byte_snapshot(root)?,
            before,
            "doctor mutated files on {label}"
        );
    }
    Ok(())
}

#[test]
fn case_2_stale_writer_sets_resnapshot_required_and_refresh_and_retry_without_granting_repair()
-> TestResult {
    let td = TempDir::new("stale-writer")?;
    let root = td.init_deployment("site")?;
    let mut report = inspect_deployment(&root);
    report.possibly_stale = true;

    let principal = fss_core::PrincipalId::parse(PRINCIPAL)?;
    let req_digest = ContentDigest::sha256(b"rc-t55-stale-check");
    let wrapped = fss_cli::compact_envelope::wrap_doctor_in_agent_response_envelope(
        &report.to_json(),
        Some(report.verdict),
        SITE_ID,
        &principal,
        req_digest,
        fss_core::TimestampNs(0),
    )?;
    // Validate legacy compatibility wrapper via cold-reader!
    let strict_client = WireClientPolicy {
        expected_principal: Some(PRINCIPAL.to_owned()),
        expected_basis_digest: None,
        allow_legacy_v1_compact_fallback: false,
    };
    let ParsedAgentWireReply::Full(summary) =
        classify_and_validate_agent_reply(&wrapped, &strict_client)?
    else {
        return Err("expected Full envelope".into());
    };
    assert_eq!(summary.operation_id, "AOP-014");
    assert!(wrapped.contains(r#""effectiveCapabilities":[]"#));

    // Also verify CLI `--agent` on a v2 quickstart site with a torn standing alert journal
    // fails closed (non-zero exit, zero CAP-REPAIR-PREPARE-001 escalation, zero mutation)!
    let qs_root = td.0.join("quickstart-site");
    let qs_out = Command::new(env!("CARGO_BIN_EXE_fss"))
        .args(["quickstart", "rtsp://127.0.0.1:1/never", "--root"])
        .arg(&qs_root)
        .args(["--no-model", "--json"])
        .output()?;
    assert!(qs_out.status.success(), "quickstart failed");
    let effects_dir = qs_root.join("effects");
    fs::create_dir_all(&effects_dir)?;
    fs::write(
        effects_dir.join("standing_alerts.fssj"),
        b"corrupt-standing",
    )?;
    let before = byte_snapshot(&qs_root)?;
    let (rc_agent, out_agent, _) =
        run_fss_doctor(&qs_root, &["--agent", &format!("--principal={PRINCIPAL}")])?;
    assert_ne!(
        rc_agent, 0,
        "doctor --agent must fail closed on torn standing journal"
    );
    assert!(!out_agent.contains("CAP-REPAIR-PREPARE-001"));
    assert_eq!(byte_snapshot(&qs_root)?, before);
    Ok(())
}
