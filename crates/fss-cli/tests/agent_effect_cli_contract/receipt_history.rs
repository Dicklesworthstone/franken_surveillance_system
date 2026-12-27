#![forbid(unsafe_code)]
//! RC-T153. Identical receipts must stay observable across re-anchoring,
//! without restoring the original writer's permission to send.

use super::*;
use fss_reference::agent_orient::{OrientLimits, read_deployment};

// Reframe real transitions using the journal owner. The two histories
// contain identical per-operation receipts, in different global orders.
pub(super) fn check_unrelated_prefix(
    agent: &Agent,
    operation: &str,
    pending: &[u8],
    accepted: &[u8],
) -> TestResult {
    use fss_core::{EffectIntent, IdempotencyKey, ObligationId, OperationId};
    use fss_ledger::{IncompleteTailPolicy, Journal, recover_bytes};
    let path = agent.root.join("effects/journal.fssj");
    // Append an unrelated, local test obligation through the real owner.
    // Preparing it cannot authorize a second delivery of the original event.
    {
        let mut owner = fss_reference::DurableEffectJournal::open_exclusive(&path)?;
        let now = owner
            .operation(&OperationId::parse(operation)?)
            .ok_or("missing accepted operation")?
            .updated_at;
        owner.prepare(
            EffectIntent {
                operation_id: OperationId::parse("operation:unrelated")?,
                idempotency_key: IdempotencyKey::parse("idempotency:unrelated")?,
                effect_class: "fixture:local-review".to_owned(),
                request_digest: fss_core::ContentDigest::sha256(b"unrelated-review"),
                precondition_digest: fss_core::ContentDigest::sha256(b"fixture-only"),
            },
            ObligationId::parse("obligation:unrelated")?,
            "owner reviewed",
            now,
        )?;
    }
    let ordered = fs::read(&path)?;
    assert!(ordered.starts_with(accepted));
    let count = recover_bytes(pending)?.records().len();
    let committed = recover_bytes(accepted)?;
    let both = recover_bytes(&ordered)?;
    let transition = &both.records()[committed.records().len()..];
    assert_eq!(transition.len(), 1);
    fs::write(&path, pending)?;
    {
        let mut writer = Journal::open(&path, IncompleteTailPolicy::Reject)?;
        for record in transition.iter().chain(&committed.records()[count..]) {
            writer.append(record.kind(), record.payload())?;
        }
    }
    let interleaved = fs::read(&path)?;
    assert_ne!(interleaved, ordered);
    // A genuine extension may include an unrelated preparation.
    let (code, progress) = poll_across_journals(agent, operation, pending, &interleaved)?;
    assert_eq!(code, 0);
    assert_eq!(text(&progress, &["payload", "state"])?, "adapter_accepted");
    let (code, stable) = poll_across_journals(agent, operation, accepted, &ordered)?;
    assert_eq!(code, 0);
    assert_eq!(text(&stable, &["errorId"])?, "ERR-OP-TIMEOUT-001");
    // Same receipt at both heads. Only the prefix identifies the fork.
    assert_receipt_lost(poll_across_journals(
        agent,
        operation,
        &interleaved,
        &ordered,
    )?)?;
    Ok(())
}

fn invoke(args: &[&str]) -> TestResult<Value> {
    let argv = args
        .iter()
        .copied()
        .chain(["--json"])
        .map(OsString::from)
        .collect::<Vec<_>>();
    let (code, raw) = run_fss(&argv)?;
    let value = parse(raw.trim())?;
    if code != Some(0) {
        return Err(format!(
            "{} failed with {code:?} ({:?})",
            args[0],
            text(&value, &["error_id"]).or_else(|_| text(&value, &["errorId"]))
        )
        .into());
    }
    Ok(value)
}

fn restore(source: &Path, destination: &Path) -> TestResult<String> {
    let bundle = destination.with_extension("bundle");
    let source = source.to_str().ok_or("source path")?;
    let destination = destination.to_str().ok_or("destination path")?;
    let bundle = bundle.to_str().ok_or("bundle path")?;
    let args = ["--allow-originals", "--bundle", bundle];
    let plan = invoke(&[&["backup", "plan", "--root", source][..], &args].concat())?;
    let pin = text(&plan, &["manifest_digest"])?;
    invoke(
        &[
            &["backup", "create", "--root", source][..],
            &args,
            &["--approve", pin],
        ]
        .concat(),
    )?;
    let outcome = invoke(
        &[
            &["backup", "restore", "--root", destination][..],
            &args,
            &["--expect", pin],
        ]
        .concat(),
    )?;
    assert_eq!(text(&outcome, &["status"])?, "restored");
    Ok(pin.to_owned())
}

fn observations(agent: &Agent, operation: &str, state: &str) -> TestResult {
    let directory = agent.scratch.join(state);
    fs::create_dir(&directory)?;
    let v1 = directory.join("v1-history");
    let v2 = directory.join("v2");
    let saved = directory.join("v2-history");
    let read = |root: &Path| read_deployment(root, &OrientLimits::default());
    let original = read(&agent.root)?;
    let pin = restore(&agent.root, &v1)?;
    invoke(&[
        "migrate",
        "--from",
        agent.root.to_str().ok_or("v1 path")?,
        "--to",
        v2.to_str().ok_or("v2 path")?,
        "--allow-originals",
        "--agent-history",
        &pin,
    ])?;
    restore(&v2, &saved)?;
    for root in [&agent.root, &v1, &v2, &saved] {
        let observer = Agent {
            root: root.to_path_buf(),
            scratch: agent.scratch.clone(),
            session: agent.session.clone(),
        };
        let before = read(root)?;
        assert_eq!(before.operations, original.operations);
        assert_eq!(before.open_obligations(), original.open_obligations());
        wait_across_readers(&observer, "operation:nonexistent:9999", None)?;
        wait_across_readers(&observer, operation, Some(state))?;
        let after = read(root)?;
        assert_eq!(after.anchor, before.anchor);
        assert_eq!(after.operations, before.operations);
        assert_eq!(after.obligations, before.obligations);
        assert_eq!(after.effect_journal_digest, before.effect_journal_digest);
        if root == &v2 && state == "prepared" {
            // A surviving standing journal cannot explain a missing primary
            // receipt. Keep the original private fixture bytes for comparison.
            let standing = root.join("effects/standing_alerts.fssj");
            drop(fss_ledger::Journal::open(
                &standing,
                fss_ledger::IncompleteTailPolicy::Reject,
            )?);
            let separate = fs::read(&standing)?;
            let journal = root.join("effects/journal.fssj");
            let original_bytes = fs::read(&journal)?;
            let parked = directory.join("original.fssj");
            let reply =
                poll_after_observation(&observer, operation, || fs::rename(&journal, &parked))?;
            assert!(!journal.try_exists()?);
            assert_eq!(fs::read(&parked)?, original_bytes);
            assert_eq!(fs::read(&standing)?, separate);
            fs::rename(&parked, &journal)?;
            assert_receipt_lost(reply)?;
        }
    }
    Ok(())
}

#[test]
fn receipts_survive_migration_restore_and_reader_cancellation() -> TestResult {
    for (label, reply, expected_exit) in [
        (
            "adapter_accepted",
            Some(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n".as_slice()),
            0,
        ),
        ("indeterminate", None, 1),
    ] {
        let (directory, event) = corroborated_event(&format!("receipt-history-{label}"))?;
        let agent = Agent::open(&directory)?;
        let relay = Relay::spawn(reply)?;
        let (_, plan) = agent.plan(&event, relay.address, &[])?;
        let (_, approval, _) = approvals(&plan)?;
        let (_, prepared) = agent.plan(&event, relay.address, &["--approve", &approval])?;
        let operation = operation_of(&prepared)?;
        let (id, _, dispatch) = approvals(&prepared)?;
        if reply.is_some() {
            observations(&agent, &operation, "prepared")?;
            assert_eq!(relay.connections(), 0);
        }
        let (exit, response) = agent.run("commit", &["--plan", &id, "--approve", &dispatch])?;
        assert_eq!(exit, Some(expected_exit));
        assert_eq!(text(&response, &["payload", "state"])?, label);
        observations(&agent, &operation, label)?;
        assert_eq!(relay.requests()?, 1);
        assert_eq!(relay.connections(), 1);
    }
    Ok(())
}
