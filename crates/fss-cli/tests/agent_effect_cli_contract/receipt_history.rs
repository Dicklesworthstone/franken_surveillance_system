#![forbid(unsafe_code)]
//! RC-T153. Identical receipts must stay observable across re-anchoring,
//! without restoring the original writer's permission to send.

use super::*;
use fss_reference::agent_orient::{DeploymentHistory, OrientLimits, read_deployment};

// Count the real checkpoints on this immutable fixture. Layouts and restored
// histories need different amounts of verification. Do not rely on a sleep or
// make the production reader accept a test-only event.
pub(super) fn first_poll(root: &Path) -> TestResult<usize> {
    let checks = AtomicUsize::new(0);
    let record = || {
        checks.fetch_add(1, Ordering::Relaxed);
        false
    };
    let history = DeploymentHistory::read_cancellable(root, &OrientLimits::default(), &record)?;
    history.receipt_snapshot(None, &record)?;
    // Live command dispatch and wait admission precede the reader.
    Ok(2 + checks.load(Ordering::Relaxed))
}

pub(super) fn check_cancelled_before_snapshot(agent: &Agent, raw: &str) -> TestResult {
    let value = parse(raw.trim())?;
    assert_eq!(text(&value, &["schema"])?, "fss.cli_diagnostic.v1");
    assert_eq!(text(&value, &["command"])?, "wait");
    assert_eq!(
        text(&value, &["error_id"])?,
        fss_cli::ERR_CLI_READ_CANCELLED
    );
    assert_eq!(
        text(&value, &["exit_id"])?,
        fss_cli::ExitIdentity::AGENT_REFUSED.identifier
    );
    assert_eq!(field(&value, &["effect_started"])?.boolean(), Some(false));
    assert_eq!(field(&value, &["retryable"])?.boolean(), Some(false));
    assert_conforms("cli_diagnostic.v1.json", raw.trim(), &agent.scratch)?;
    Ok(())
}

fn check_wait_admission(
    agent: &Agent,
    operation: &str,
    stop_at: usize,
    observation: &str,
) -> TestResult {
    use fss_cli::envelope_dispatch::{
        DispatchAuthority, RequestEnvelopeSpec, dispatch_envelope_json_with_control,
    };
    use fss_cli::{
        ERR_CLI_READ_CANCELLED, ExitIdentity, RequestControl, execute_live_fss_with_control,
        parse_fss_args,
    };
    use fss_core::{AgentOperation, PrincipalId};

    let args = agent.args("wait", &["--operation", operation, "--deadline-ms=50"]);
    let command = parse_fss_args(args)?;
    let calls = AtomicUsize::new(0);
    let stop = || calls.fetch_add(1, Ordering::Relaxed) >= stop_at;
    let start = Instant::now();
    let result = execute_live_fss_with_control(command, &RequestControl::new(&stop));
    if stop_at == 0 {
        assert!(result.is_none());
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        return Ok(());
    }
    let (raw, exit) = result.ok_or("already dispatched")?;
    let elapsed = start.elapsed();
    assert_eq!(exit, ExitIdentity::AGENT_REFUSED);
    check_cancelled_before_snapshot(agent, &raw)?;

    let authority = DispatchAuthority::owner_standard(
        agent.root.clone(),
        PrincipalId::parse("principal:receipt-observer")?,
    );
    let request = RequestEnvelopeSpec::for_operation(
        AgentOperation::Wait,
        "req:admission",
        authority.principal.clone(),
        format!(
            r#"{{"operation_id":{},"deadline_ms":50}}"#,
            learning_quote(operation)
        ),
    );
    let request = request.to_json();
    let steps = AtomicUsize::new(0);
    // The universal dispatcher checks before and after request validation.
    let interrupt = || steps.fetch_add(1, Ordering::Relaxed) >= stop_at + 2;
    let start = Instant::now();
    let answer =
        dispatch_envelope_json_with_control(&authority, &request, &RequestControl::new(&interrupt));
    let dispatch_elapsed = start.elapsed();
    assert_eq!(answer.exit_identity, exit);
    assert_eq!(answer.receipt.outcome, "cancelled");
    assert_eq!(
        answer.receipt.error_id.as_deref(),
        Some(ERR_CLI_READ_CANCELLED)
    );
    let (_, body) = agent.answer(Some(i32::from(exit.code)), &answer.response_json)?;
    assert_eq!(text(&body, &["operationId"])?, "AOP-009");
    assert_eq!(text(&body, &["outcome"])?, "cancelled");
    assert_eq!(text(&body, &["errorId"])?, ERR_CLI_READ_CANCELLED);
    assert_eq!(field(&body, &["payload"])?, &Value::Null);
    assert_eq!(text(&body, &["safeRetry"])?, "no");
    assert!(texts(&body, &["executionBoundary", "possiblyOccurred"])?.is_empty());
    assert_eq!(text(&body, &["epistemicState"])?, "unknown");
    assert!(texts(&body, &["proofPointers"])?.is_empty());
    assert!(
        texts(&body, &["warnings"])?
            .iter()
            .any(|s| s.contains("Do not resend"))
    );
    eprintln!(
        "wait admission {observation} stop_at={stop_at} native_checks={} native_ns={} native_bytes={} dispatch_checks={} dispatch_ns={} dispatch_bytes={}",
        calls.load(Ordering::Relaxed),
        elapsed.as_nanos(),
        raw.len(),
        steps.load(Ordering::Relaxed),
        dispatch_elapsed.as_nanos(),
        answer.response_json.len()
    );
    Ok(())
}

#[test]
fn wait_cancelled_before_snapshot_does_not_open_a_missing_site() -> TestResult {
    let directory = OwnedDirectory::new("wait-cancel")?;
    let agent = Agent {
        root: directory.root(),
        scratch: directory.0.clone(),
        session: String::new(),
    };
    for stop_at in 0..=2 {
        check_wait_admission(
            &agent,
            "operation:absent",
            stop_at,
            "layout=missing known=false",
        )?;
        assert!(!agent.root.try_exists()?);
    }
    Ok(())
}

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

// A valid primary receipt alone cannot establish continuity. Native notifications
// advance independently of the ledger and the primary effects journal.
fn check_standing_prefix(agent: &Agent, primary: &str, path: &Path) -> TestResult {
    use fss_core::{EffectIntent, IdempotencyKey, ObligationId, OperationId, TimestampNs};
    use fss_reference::DurableEffectJournal;
    use fss_reference::notify::escalation::{NOTIFY_EFFECT_CLASS, NOTIFY_TERMINAL_PREDICATE};

    let empty = fs::read(path)?;
    let prepare = |number: u64| -> TestResult<OperationId> {
        fs::write(path, &empty)?;
        let id = OperationId::parse(format!("op:standing:{number:032x}"))?;
        let binding = ContentDigest::sha256(id.as_str().as_bytes()).to_text();
        DurableEffectJournal::open_exclusive(path)?.prepare(
            EffectIntent {
                operation_id: id.clone(),
                idempotency_key: IdempotencyKey::parse(format!("idem:standing:{number:032x}"))?,
                effect_class: NOTIFY_EFFECT_CLASS.to_owned(),
                request_digest: ContentDigest::sha256(&number.to_be_bytes()),
                precondition_digest: ContentDigest::sha256(b"local standing fixture"),
            },
            ObligationId::parse(format!("ob:standing:{}", &binding[7..39]))?,
            NOTIFY_TERMINAL_PREDICATE,
            TimestampNs(10),
        )?;
        Ok(id)
    };
    let alternative = prepare(2)?;
    let changed = fs::read(path)?;
    let other = read_deployment(&agent.root, &OrientLimits::default())?;
    assert!(
        other
            .operations
            .iter()
            .any(|op| op.intent.operation_id == alternative)
    );
    let id = prepare(1)?;
    let pending = fs::read(path)?;
    assert_eq!(changed.len(), pending.len());
    assert_ne!(changed, pending);
    let initial = read_deployment(&agent.root, &OrientLimits::default())?;
    assert_ne!(initial.effect_journal_digest, other.effect_journal_digest);
    DurableEffectJournal::open_exclusive(path)?.cancel(
        &id,
        TimestampNs(11),
        ContentDigest::sha256(b"cancel unissued fixture notification"),
        None,
    )?;
    let cancelled = fs::read(path)?;
    assert!(cancelled.starts_with(&pending));
    let poll = |target: &str, first: &[u8], second: &[u8]| -> TestResult<(u8, Value)> {
        fs::write(path, first)?;
        let reply = poll_after_observation(agent, target, || fs::write(path, second))?;
        assert_eq!(fs::read(path)?, second);
        Ok(reply)
    };
    let (code, progress) = poll(id.as_str(), &pending, &cancelled)?;
    assert_eq!(code, 0);
    assert_eq!(text(&progress, &["outcome"])?, "ok");
    assert_eq!(text(&progress, &["payload", "state"])?, "cancelled");
    let (code, stable) = poll(primary, &pending, &cancelled)?;
    assert_eq!(code, 0);
    assert_eq!(text(&stable, &["errorId"])?, "ERR-OP-TIMEOUT-001");
    assert_eq!(text(&stable, &["payload", "state"])?, "prepared");
    assert_receipt_lost(poll(primary, &pending, &changed)?)?;
    assert_receipt_lost(poll(primary, &cancelled, &pending)?)?;
    assert_receipt_lost(poll(id.as_str(), &cancelled, &pending)?)?;
    let parked = path.with_extension("parked");
    let lost = poll_after_observation(agent, primary, || fs::rename(path, &parked))?;
    assert!(!path.try_exists()?);
    assert_eq!(fs::read(&parked)?, pending);
    fs::rename(&parked, path)?;
    assert_receipt_lost(lost)?;
    Ok(())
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
    for (layout, root) in [
        ("v1", &agent.root),
        ("restored-v1", &v1),
        ("v2", &v2),
        ("restored-v2", &saved),
    ] {
        let observer = Agent {
            root: root.to_path_buf(),
            scratch: agent.scratch.clone(),
            session: agent.session.clone(),
        };
        let before = read(root)?;
        assert_eq!(before.operations, original.operations);
        assert_eq!(before.open_obligations(), original.open_obligations());
        let path = root.join("effects/journal.fssj");
        let bytes = fs::read(&path)?;
        let observation = format!(
            "layout={layout} state={state} root={} effects={} journal={} journal_bytes={}",
            before.anchor.state_root.to_text(),
            before.effect_journal_digest.to_text(),
            ContentDigest::sha256(&bytes).to_text(),
            bytes.len(),
        );
        {
            let owner = fs::File::open(&path)?;
            owner.try_lock()?;
            let cutoff = first_poll(root)?;
            assert!(cutoff > 4);
            for (known, id) in [(true, operation), (false, "operation:absent")] {
                let context = format!("{observation} known={known} first_poll={cutoff}");
                for stop_at in [2, cutoff / 2, cutoff - 1] {
                    check_wait_admission(&observer, id, stop_at, &context)?;
                    assert_eq!(fs::read(&path)?, bytes);
                }
            }
        }
        wait_across_readers(&observer, "operation:nonexistent:9999", None, &observation)?;
        wait_across_readers(&observer, operation, Some(state), &observation)?;
        assert_eq!(fs::read(&path)?, bytes);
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
            check_standing_prefix(&observer, operation, &standing)?;
            assert_eq!(fs::read(&journal)?, original_bytes);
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
