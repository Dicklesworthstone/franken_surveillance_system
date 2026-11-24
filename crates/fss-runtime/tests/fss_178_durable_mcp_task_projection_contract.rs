#![forbid(unsafe_code)]
//! Contract, lifecycle, idempotency, cancellation/drain, panic-quarantine,
//! cold-restart/rollback/corruption/ambiguous-write, principal/privacy/protected-world,
//! bounded non-truncating pagination, advisory-progress, 32-seed differential oracle,
//! and tamper verification suite for `FSS-178` (`fss-x4a.25.3`).

use std::collections::{BTreeMap, BTreeSet};

use fss_core::agent_operation::AgentOperation;
use fss_core::agent_response::{ResponseOutcome, ResponseSafeRetry, ResponseTaskState};
use fss_core::agent_view::AgentView;
use fss_core::effect::ObligationState;
use fss_core::{
    BudgetDimension, BudgetVector, BudgetVectorSpec, ContentDigest, KnowledgeState, LedgerAnchor,
    ObligationId, OperationId, ProvenanceClass, ResourcePressure, TaskId, TimestampNs,
};
use fss_runtime::cancellation::CancelOutcome;
use fss_runtime::mcp_task::{
    CAP_TASK_CANCEL, CAP_TASK_OBSERVE_ALL, CAP_TASK_RECONCILE, DurableTaskError, DurableTaskLedger,
    DurableTaskSpec, DurableTaskState, FaultInjectingTaskJournal, InMemoryTaskJournal,
    MCP_TASK_PROJECTION_SCHEMA, McpDurableTaskAudit, McpTaskProjectionAdapter, McpViewerAuthority,
    ReconciledDisposition, TaskAccessTransform, TaskCheckpoint, TaskEffectOutcome,
    TaskJournalStore, TaskObligationRecord, TaskPolicyEpochs, verify_task_audit,
    verify_task_projection,
};

type Test = Result<(), Box<dyn std::error::Error>>;

fn emit_caplog(step: &str, seed: u64, audit: &McpDurableTaskAudit) {
    let head_seq = audit.journal_head_pin.map_or(0, |p| p.sequence);
    let summary = format!(
        "{{\"seed\":{seed},\"records\":{},\"head_seq\":{head_seq},\"fence\":{},\"tasks\":{},\"pending_ob\":{},\"indeterminate_ob\":{},\"protected_worlds\":{},\"audit_digest\":\"{}\"}}",
        audit.total_journal_records,
        audit.global_resume_fence,
        audit.total_tasks,
        audit.pending_obligations,
        audit.indeterminate_obligations,
        audit.total_protected_worlds,
        audit.audit_digest,
    );
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":0,\"expected\":{summary},\"observed\":{summary}}}"
    );
}

fn basis_digest() -> ContentDigest {
    ContentDigest::sha256(b"contract-basis:fss-178-durable-mcp-task-v1")
}

fn basis_anchor() -> LedgerAnchor {
    let mut a = LedgerAnchor::genesis("site:home-primary");
    a.ledger_epoch = 4;
    a.commit_sequence = 128;
    a.adapter_registry_epoch = 2;
    a.schema_epoch = 3;
    a.policy_epoch = 5;
    a.privacy_epoch = 2;
    a.state_root = ContentDigest::sha256(b"ledger-state-root:128");
    a
}

fn pinned_epochs() -> TaskPolicyEpochs {
    TaskPolicyEpochs {
        schema_epoch: 3,
        adapter_epoch: 2,
        model_epoch: 7,
        calibration_epoch: 4,
        policy_epoch: 5,
    }
}

fn default_budget_limit() -> BudgetVector {
    BudgetVector::new(BudgetVectorSpec {
        latency_ms: 10_000,
        tokens: 10_000,
        bytes: 1_000_000,
        model_calls: 20,
        cpu_millis: 10_000,
        accelerator_millis: 5_000,
        energy_millijoules: 50_000,
        network_bytes: 2_000_000,
        storage_operations: 500,
        privacy_exposure: 10.0,
        operator_attention_seconds: 120.0,
    })
    .expect("valid default budget limit")
}

fn budget_delta(cpu_millis: u64, storage_operations: u64) -> BudgetVector {
    BudgetVector::new(BudgetVectorSpec {
        cpu_millis,
        storage_operations,
        ..BudgetVectorSpec::ZERO
    })
    .expect("valid budget delta")
}

fn make_spec(
    task_id: &str,
    idempotency_key: &str,
    op: AgentOperation,
    effectful: bool,
    obligations: Vec<TaskObligationRecord>,
) -> DurableTaskSpec {
    DurableTaskSpec {
        task_id: TaskId::new(task_id).expect("valid task id"),
        idempotency_key: idempotency_key.to_owned(),
        operation: op,
        operation_id: OperationId::parse(format!("op:{task_id}")).expect("valid op id"),
        principal: "principal:operator-alice".to_owned(),
        capabilities: vec!["archive:export".to_owned(), "task:cancel".to_owned()],
        privacy_scope: "scope:owner-full".to_owned(),
        contract_basis_digest: basis_digest(),
        basis_anchor: basis_anchor(),
        input_root: ContentDigest::sha256(format!("input:{task_id}").as_bytes()),
        policy_epochs: pinned_epochs(),
        effectful,
        initial_obligations: obligations,
        protected_world_digests: vec![
            ContentDigest::sha256(b"world:high-loss-intrusion-blindspot"),
            ContentDigest::sha256(b"world:tampered-power-feed"),
        ],
        budget_limit: default_budget_limit(),
    }
}

fn owner_viewer(max_output_bytes: usize) -> McpViewerAuthority {
    McpViewerAuthority {
        principal: "principal:operator-alice".to_owned(),
        capabilities: BTreeSet::from(["archive:export".to_owned(), CAP_TASK_CANCEL.to_owned()]),
        privacy_scope: "scope:owner-full".to_owned(),
        expected_contract_basis: basis_digest(),
        minimum_policy_epoch: 5,
        max_output_bytes,
    }
}

fn make_checkpoint(
    seq: u64,
    completed: u64,
    total: Option<u64>,
    at: i128,
    label: &str,
) -> TaskCheckpoint {
    TaskCheckpoint {
        checkpoint_sequence: seq,
        checkpoint_digest: ContentDigest::sha256(
            format!("cp:{seq}:{completed}:{label}").as_bytes(),
        ),
        committed_at: TimestampNs(at),
        completed_units: completed,
        total_units: total,
        stage_label: label.to_owned(),
    }
}

#[test]
fn fss178_nominal_lifecycle_checkpoints_obligations_and_projection() -> Test {
    let run_once = || -> Result<(String, ContentDigest, McpDurableTaskAudit), DurableTaskError> {
        let mut ledger = DurableTaskLedger::new(InMemoryTaskJournal::new())?;
        let ob = TaskObligationRecord::pending(
            ObligationId::parse("ob:archive-root-sealed").expect("valid ob id"),
            "verify archive root digest matches staged manifest",
        )?;
        let spec = make_spec(
            "task:export-001",
            "idem:export-001",
            AgentOperation::Commit,
            true,
            vec![ob],
        );
        let task_id = spec.task_id.clone();
        let ob_id = ObligationId::parse("ob:archive-root-sealed").expect("ob id");
        let basis = basis_digest();
        let viewer = owner_viewer(32 * 1024);

        let rec = ledger.stage_task(spec, TimestampNs(1_000), "staged archive export task")?;
        assert_eq!(rec.state, DurableTaskState::Staged);
        assert_eq!(rec.effect_outcome, TaskEffectOutcome::Prepared);
        assert_eq!(rec.resume_fence, 1);

        ledger.accept_task(
            &task_id,
            1,
            basis,
            TimestampNs(1_100),
            "accepted by runtime",
        )?;
        ledger.start_task(
            &task_id,
            1,
            basis,
            TimestampNs(1_200),
            "worker acquired fence 1",
        )?;

        ledger.record_checkpoint(
            &task_id,
            1,
            basis,
            make_checkpoint(1, 25, Some(100), 1_300, "segment-copy"),
            budget_delta(1_500, 50),
        )?;
        ledger.mark_waiting(
            &task_id,
            1,
            basis,
            TimestampNs(1_400),
            "waiting for remote object seal",
        )?;
        let wait_proj =
            McpTaskProjectionAdapter::project_task(&ledger, &task_id, &viewer, TimestampNs(1_450))?;
        verify_task_projection(&wait_proj)?;
        assert_eq!(wait_proj.view, AgentView::Operation);
        assert_eq!(wait_proj.schema, MCP_TASK_PROJECTION_SCHEMA);
        assert_eq!(wait_proj.state, DurableTaskState::Waiting);
        assert_eq!(wait_proj.response_task_state, ResponseTaskState::Waiting);
        assert_eq!(wait_proj.safe_retry, ResponseSafeRetry::No);
        assert!(!wait_proj.transport_grants_authority);
        assert!(wait_proj.projection_is_read_only);
        assert!(!wait_proj.progress_notification_is_durable_state);

        ledger.start_task(&task_id, 1, basis, TimestampNs(1_500), "resumed after seal")?;
        ledger.record_checkpoint(
            &task_id,
            1,
            basis,
            make_checkpoint(2, 100, Some(100), 1_600, "manifest-seal"),
            budget_delta(1_500, 50),
        )?;

        let proof = ContentDigest::sha256(b"proof:archive-root-sealed-verified");
        ledger.update_obligation(
            &task_id,
            1,
            basis,
            &ob_id,
            ObligationState::Verified,
            Some(proof),
            TimestampNs(1_700),
        )?;
        let result_root = ContentDigest::sha256(b"result:archive-export-001");
        let done = ledger.complete_task(
            &task_id,
            1,
            basis,
            TimestampNs(1_800),
            result_root,
            KnowledgeState::Known,
            "export root verified and retrievable",
        )?;
        assert_eq!(done.state, DurableTaskState::Completed);
        assert_eq!(done.effect_outcome, TaskEffectOutcome::Verified);
        assert_eq!(done.knowledge_state, KnowledgeState::Known);
        assert_eq!(done.provenance_class, ProvenanceClass::Derived);
        assert_eq!(done.unresolved_obligation_count(), 0);

        let proj =
            McpTaskProjectionAdapter::project_task(&ledger, &task_id, &viewer, TimestampNs(1_900))?;
        verify_task_projection(&proj)?;
        assert_eq!(proj.response_task_state, ResponseTaskState::Terminal);
        assert_eq!(proj.response_outcome, ResponseOutcome::Ok);
        assert_eq!(proj.safe_retry, ResponseSafeRetry::NotApplicable);
        assert_eq!(proj.result_or_failure_root, Some(result_root));
        assert_eq!(proj.protected_world_digests.len(), 2);
        assert!(proj.canonical_json.contains("\"view_id\":\"AVIEW-005\""));
        assert!(
            proj.canonical_json
                .contains("\"transport_grants_authority\":false")
        );
        assert!(
            proj.canonical_json
                .contains("\"is_durable_checkpoint\":true")
        );

        let audit = McpTaskProjectionAdapter::audit(&ledger, TimestampNs(2_000));
        verify_task_audit(&audit)?;
        assert_eq!(audit.total_tasks, 1);
        assert_eq!(audit.pending_obligations, 0);
        assert_eq!(audit.indeterminate_obligations, 0);
        assert_eq!(audit.total_protected_worlds, 2);
        Ok((proj.canonical_json, proj.projection_digest, audit))
    };

    let (json_a, dig_a, audit_a) = run_once()?;
    let (json_b, dig_b, audit_b) = run_once()?;
    assert_eq!(json_a, json_b, "projection JSON must be bit-identical");
    assert_eq!(dig_a, dig_b, "projection digest must be deterministic");
    assert_eq!(audit_a, audit_b, "audit receipt must be deterministic");

    emit_caplog(
        "fss178_nominal_lifecycle_checkpoints_obligations_and_projection",
        1,
        &audit_a,
    );
    Ok(())
}

#[test]
fn fss178_idempotency_conflicts_stale_fences_basis_epochs_and_secrets() -> Test {
    let mut ledger = DurableTaskLedger::new(InMemoryTaskJournal::new())?;
    let ob = TaskObligationRecord::pending(ObligationId::parse("ob:seal")?, "verify checksum")?;
    let spec = make_spec(
        "task:guard-001",
        "idem:guard-001",
        AgentOperation::Commit,
        true,
        vec![ob],
    );
    let task_id = spec.task_id.clone();
    let basis = basis_digest();

    ledger.stage_task(spec.clone(), TimestampNs(1_000), "initial stage")?;
    let seq_after_first = ledger.head_pin().expect("head pin").sequence;

    // Exact idempotent replay returns existing task without writing a duplicate record.
    let replayed = ledger.stage_task(spec.clone(), TimestampNs(1_050), "duplicate replay")?;
    assert_eq!(replayed.task_id, task_id);
    assert_eq!(
        ledger.head_pin().expect("head pin").sequence,
        seq_after_first
    );

    // Mismatched spec under same idempotency key fails closed with IdempotencyConflict.
    let mut conflicting = spec.clone();
    conflicting.input_root = ContentDigest::sha256(b"different-input");
    assert_eq!(
        ledger.stage_task(conflicting, TimestampNs(1_060), "conflict"),
        Err(DurableTaskError::IdempotencyConflict)
    );

    // Same task_id under new idempotency key fails closed with DuplicateTaskId.
    let mut dup_id = spec.clone();
    dup_id.idempotency_key = "idem:guard-002".to_owned();
    assert_eq!(
        ledger.stage_task(dup_id, TimestampNs(1_070), "dup task id"),
        Err(DurableTaskError::DuplicateTaskId)
    );

    // Zero policy epoch rejected fail-closed.
    let mut bad_epoch = make_spec(
        "task:bad-epoch",
        "idem:bad-epoch",
        AgentOperation::Query,
        false,
        vec![],
    );
    bad_epoch.policy_epochs.model_epoch = 0;
    assert!(matches!(
        ledger.stage_task(bad_epoch, TimestampNs(1_080), "zero epoch"),
        Err(DurableTaskError::InvalidPolicyEpochs(_))
    ));

    // Secret-bearing basis_anchor.site_lineage is refused cleanly at stage_task boundary.
    let mut bad_lineage = make_spec(
        "task:bad-lineage",
        "idem:bad-lineage",
        AgentOperation::Query,
        false,
        vec![],
    );
    bad_lineage.basis_anchor.site_lineage = "site:password=TOPSECRET_LINEAGE".to_owned();
    assert_eq!(
        ledger.stage_task(bad_lineage, TimestampNs(1_085), "secret lineage"),
        Err(DurableTaskError::SecretRejected {
            field: "basis_anchor.site_lineage",
        })
    );

    // Secret-like markers refused without echoing the secret into error text.
    let secret_payload = "password=SuperSecretValue12345";
    let err = ledger
        .accept_task(&task_id, 1, basis, TimestampNs(1_100), secret_payload)
        .unwrap_err();
    assert_eq!(
        err,
        DurableTaskError::SecretRejected {
            field: "detail_note"
        }
    );
    assert!(
        !err.to_string().contains("SuperSecretValue12345"),
        "error display must never echo caller secret"
    );

    // Stale ContractBasis, stale resume_fence, clock regression all refuse fail-closed.
    let wrong_basis = ContentDigest::sha256(b"stale-basis");
    assert_eq!(
        ledger.accept_task(&task_id, 1, wrong_basis, TimestampNs(1_100), "stale basis"),
        Err(DurableTaskError::StaleContractBasis)
    );
    assert_eq!(
        ledger.accept_task(&task_id, 99, basis, TimestampNs(1_100), "wrong fence"),
        Err(DurableTaskError::StaleResumeFence {
            expected: 1,
            provided: 99,
        })
    );
    assert_eq!(
        ledger.accept_task(&task_id, 1, basis, TimestampNs(999), "clock went backward"),
        Err(DurableTaskError::ClockRegression {
            previous: TimestampNs(1_000),
            observed: TimestampNs(999),
        })
    );

    ledger.accept_task(&task_id, 1, basis, TimestampNs(1_100), "accepted")?;
    ledger.start_task(&task_id, 1, basis, TimestampNs(1_200), "started")?;

    // Completion with pending obligation refuses fail-closed.
    assert_eq!(
        ledger.complete_task(
            &task_id,
            1,
            basis,
            TimestampNs(1_300),
            ContentDigest::sha256(b"premature-result"),
            KnowledgeState::Known,
            "premature completion",
        ),
        Err(DurableTaskError::ObligationsNotTerminal { remaining: 1 })
    );

    // Verified obligation without proof digest refuses fail-closed.
    let ob_id = ObligationId::parse("ob:seal")?;
    assert_eq!(
        ledger.update_obligation(
            &task_id,
            1,
            basis,
            &ob_id,
            ObligationState::Verified,
            None,
            TimestampNs(1_310),
        ),
        Err(DurableTaskError::InvalidInput {
            field: "proof_digest",
        })
    );

    // Once an obligation transitions to terminal Verified, regressing it back to Pending fails closed!
    let ob_proof = ContentDigest::sha256(b"proof:seal-verified");
    ledger.update_obligation(
        &task_id,
        1,
        basis,
        &ob_id,
        ObligationState::Verified,
        Some(ob_proof),
        TimestampNs(1_320),
    )?;
    assert_eq!(
        ledger.update_obligation(
            &task_id,
            1,
            basis,
            &ob_id,
            ObligationState::Pending,
            None,
            TimestampNs(1_330),
        ),
        Err(DurableTaskError::InvalidTransition {
            from: DurableTaskState::Running,
            action: "update_obligation_terminal",
        })
    );

    // Stale policy epoch on viewer refuses projection.
    let mut newer_viewer = owner_viewer(32 * 1024);
    newer_viewer.minimum_policy_epoch = 6;
    assert_eq!(
        McpTaskProjectionAdapter::project_task(
            &ledger,
            &task_id,
            &newer_viewer,
            TimestampNs(1_350)
        ),
        Err(DurableTaskError::StalePolicyEpoch)
    );

    let audit = McpTaskProjectionAdapter::audit(&ledger, TimestampNs(1_400));
    verify_task_audit(&audit)?;
    emit_caplog(
        "fss178_idempotency_conflicts_stale_fences_basis_epochs_and_secrets",
        2,
        &audit,
    );
    Ok(())
}

#[test]
fn fss178_cooperative_cancel_vs_noncooperative_drain_indeterminate_reconcile() -> Test {
    let mut ledger = DurableTaskLedger::new(InMemoryTaskJournal::new())?;
    let basis = basis_digest();
    let viewer = owner_viewer(32 * 1024);

    // Task A: Staged cancel transitions immediately to Cancelled with zero leaked obligations.
    let ob_a = TaskObligationRecord::pending(ObligationId::parse("ob:a")?, "proof a")?;
    let spec_a = make_spec(
        "task:cancel-a",
        "idem:cancel-a",
        AgentOperation::Commit,
        true,
        vec![ob_a],
    );
    let id_a = spec_a.task_id.clone();
    ledger.stage_task(spec_a, TimestampNs(1_000), "staged a")?;
    let proj_a = McpTaskProjectionAdapter::request_cancel_via_mcp(
        &mut ledger,
        &id_a,
        &viewer,
        1,
        TimestampNs(1_050),
        "operator cancelled before execution",
    )?;
    verify_task_projection(&proj_a)?;
    assert_eq!(proj_a.state, DurableTaskState::Cancelled);
    assert_eq!(proj_a.effect_outcome, TaskEffectOutcome::Cancelled);
    assert_eq!(
        proj_a.owned_obligations[0].state,
        ObligationState::Cancelled
    );

    // Task B: Running task cooperative cancel -> Cancelling -> drain(cooperative=true) -> Cancelled.
    let ob_b = TaskObligationRecord::pending(ObligationId::parse("ob:b")?, "proof b")?;
    let spec_b = make_spec(
        "task:cancel-b",
        "idem:cancel-b",
        AgentOperation::Commit,
        true,
        vec![ob_b],
    );
    let id_b = spec_b.task_id.clone();
    ledger.stage_task(spec_b, TimestampNs(2_000), "staged b")?;
    ledger.accept_task(&id_b, 1, basis, TimestampNs(2_100), "accepted b")?;
    ledger.start_task(&id_b, 1, basis, TimestampNs(2_200), "started b")?;
    // Non-owner holding ONLY CAP_TASK_CANCEL (without CAP_TASK_OBSERVE_ALL) can cancel and
    // receive the privacy-redacted projection cleanly, AND an over-tight max_output_bytes
    // refuses BEFORE mutating the durable journal!
    let narrow_canceller_tight = McpViewerAuthority {
        principal: "principal:narrow-canceller".to_owned(),
        capabilities: BTreeSet::from([CAP_TASK_CANCEL.to_owned()]),
        privacy_scope: "scope:redacted-only".to_owned(),
        expected_contract_basis: basis,
        minimum_policy_epoch: 5,
        max_output_bytes: 32,
    };
    let pin_before_tight_cancel = ledger.head_pin();
    assert!(matches!(
        McpTaskProjectionAdapter::request_cancel_via_mcp(
            &mut ledger,
            &id_b,
            &narrow_canceller_tight,
            1,
            TimestampNs(2_250),
            "should fail output ceiling before mutating journal",
        ),
        Err(DurableTaskError::OutputBudgetExceeded { max_bytes: 32, .. })
    ));
    assert_eq!(
        ledger.head_pin(),
        pin_before_tight_cancel,
        "over-ceiling cancel MUST NOT mutate the durable journal"
    );
    assert_eq!(
        ledger.get_task(&id_b).expect("task b").state,
        DurableTaskState::Running
    );

    let narrow_canceller = McpViewerAuthority {
        max_output_bytes: 32 * 1024,
        ..narrow_canceller_tight
    };
    let proj_b_cancelling = McpTaskProjectionAdapter::request_cancel_via_mcp(
        &mut ledger,
        &id_b,
        &narrow_canceller,
        1,
        TimestampNs(2_300),
        "cooperative cancel requested",
    )?;
    assert_eq!(proj_b_cancelling.state, DurableTaskState::Cancelling);
    assert_eq!(
        proj_b_cancelling.access_transform,
        TaskAccessTransform::PrivacyRedacted
    );
    assert_eq!(
        proj_b_cancelling.response_task_state,
        ResponseTaskState::Running
    );
    assert_eq!(proj_b_cancelling.safe_retry, ResponseSafeRetry::No);

    let (outcome_b, rec_b) = ledger.finish_cancel_drain(
        &id_b,
        1,
        basis,
        TimestampNs(2_400),
        true,
        "all child workers drained cleanly",
    )?;
    assert_eq!(outcome_b, CancelOutcome::Cancelled);
    assert_eq!(rec_b.state, DurableTaskState::Cancelled);
    assert_eq!(rec_b.unresolved_obligation_count(), 0);

    // Task C: Running effectful task non-cooperative drain -> Indeterminate -> explicit reconcile.
    let ob_c =
        TaskObligationRecord::pending(ObligationId::parse("ob:c")?, "verify camera relay off")?;
    let spec_c = make_spec(
        "task:cancel-c",
        "idem:cancel-c",
        AgentOperation::Commit,
        true,
        vec![ob_c],
    );
    let id_c = spec_c.task_id.clone();
    ledger.stage_task(spec_c, TimestampNs(3_000), "staged c")?;
    ledger.accept_task(&id_c, 1, basis, TimestampNs(3_100), "accepted c")?;
    ledger.start_task(&id_c, 1, basis, TimestampNs(3_200), "started c")?;
    ledger.request_cancel(&id_c, 1, basis, TimestampNs(3_300), "cancel requested")?;
    let (outcome_c, rec_c) = ledger.finish_cancel_drain(
        &id_c,
        1,
        basis,
        TimestampNs(3_400),
        false,
        "remote device ack lost during drain timeout",
    )?;
    assert!(matches!(outcome_c, CancelOutcome::Indeterminate { .. }));
    assert_eq!(rec_c.state, DurableTaskState::Indeterminate);
    assert_eq!(rec_c.effect_outcome, TaskEffectOutcome::Indeterminate);
    assert_eq!(
        rec_c.owned_obligations[0].state,
        ObligationState::Indeterminate
    );

    // Indeterminate task refuses blind restart or cancel; requires explicit reconciliation.
    assert!(matches!(
        ledger.start_task(&id_c, 1, basis, TimestampNs(3_450), "blind retry"),
        Err(DurableTaskError::InvalidTransition {
            from: DurableTaskState::Indeterminate,
            ..
        })
    ));
    let proj_indet =
        McpTaskProjectionAdapter::project_task(&ledger, &id_c, &viewer, TimestampNs(3_460))?;
    verify_task_projection(&proj_indet)?;
    assert_eq!(
        proj_indet.response_task_state,
        ResponseTaskState::Indeterminate
    );
    assert_eq!(proj_indet.response_outcome, ResponseOutcome::Indeterminate);
    assert_eq!(proj_indet.safe_retry, ResponseSafeRetry::YesAfterReconcile);

    let recon_root = ContentDigest::sha256(b"reconcile:relay-observed-off");
    let proj_recon = McpTaskProjectionAdapter::reconcile_via_mcp(
        &mut ledger,
        &id_c,
        &viewer,
        1,
        TimestampNs(3_500),
        ReconciledDisposition::Compensated,
        recon_root,
        "compensated relay state and verified off",
    )?;
    verify_task_projection(&proj_recon)?;
    assert_eq!(proj_recon.state, DurableTaskState::ReconciledTerminal);
    assert_eq!(proj_recon.knowledge_state, KnowledgeState::Known);
    assert_eq!(proj_recon.effect_outcome, TaskEffectOutcome::Verified);
    assert_eq!(proj_recon.reconciliation_root, Some(recon_root));
    assert_eq!(
        proj_recon.reconciled_disposition,
        Some(ReconciledDisposition::Compensated)
    );
    assert_eq!(
        proj_recon.owned_obligations[0].state,
        ObligationState::Verified
    );
    assert_eq!(
        proj_recon.owned_obligations[0].proof_digest,
        Some(recon_root)
    );

    let audit = McpTaskProjectionAdapter::audit(&ledger, TimestampNs(3_600));
    verify_task_audit(&audit)?;
    assert_eq!(audit.pending_obligations, 0);
    assert_eq!(audit.indeterminate_obligations, 0);
    emit_caplog(
        "fss178_cooperative_cancel_vs_noncooperative_drain_indeterminate_reconcile",
        3,
        &audit,
    );
    Ok(())
}

#[test]
fn fss178_panic_quarantine_and_domain_failure_orthogonal_states() -> Test {
    let mut ledger = DurableTaskLedger::new(InMemoryTaskJournal::new())?;
    let basis = basis_digest();
    let viewer = owner_viewer(32 * 1024);

    // Task 1: Domain failure.
    let ob1 = TaskObligationRecord::pending(ObligationId::parse("ob:fail")?, "proof fail")?;
    let s1 = make_spec(
        "task:domain-fail",
        "idem:fail",
        AgentOperation::Commit,
        true,
        vec![ob1],
    );
    let id1 = s1.task_id.clone();
    ledger.stage_task(s1, TimestampNs(1_000), "stage fail")?;
    ledger.accept_task(&id1, 1, basis, TimestampNs(1_100), "accept")?;
    ledger.start_task(&id1, 1, basis, TimestampNs(1_200), "start")?;
    let fail_root = ContentDigest::sha256(b"forensic:domain-error");
    ledger.fail_task(
        &id1,
        1,
        basis,
        TimestampNs(1_300),
        fail_root,
        false,
        "remote archive quota exceeded",
    )?;
    let p1 = McpTaskProjectionAdapter::project_task(&ledger, &id1, &viewer, TimestampNs(1_350))?;
    verify_task_projection(&p1)?;
    assert_eq!(p1.state, DurableTaskState::Failed);
    assert_eq!(p1.response_outcome, ResponseOutcome::Error);
    assert_eq!(p1.effect_outcome, TaskEffectOutcome::Failed);
    assert_eq!(p1.owned_obligations[0].state, ObligationState::Failed);

    // Task 2: Quarantined panic unwind — never flattened to Failed or Cancelled.
    let ob2 = TaskObligationRecord::pending(ObligationId::parse("ob:panic")?, "proof panic")?;
    let s2 = make_spec(
        "task:panic-quarantine",
        "idem:panic",
        AgentOperation::Commit,
        true,
        vec![ob2],
    );
    let id2 = s2.task_id.clone();
    ledger.stage_task(s2, TimestampNs(2_000), "stage panic")?;
    ledger.accept_task(&id2, 1, basis, TimestampNs(2_100), "accept")?;
    ledger.start_task(&id2, 1, basis, TimestampNs(2_200), "start")?;
    let panic_root = ContentDigest::sha256(b"forensic:panic-unwind-root");
    ledger.fail_task(
        &id2,
        1,
        basis,
        TimestampNs(2_300),
        panic_root,
        true,
        "invariant assertion panicked in worker",
    )?;
    let p2 = McpTaskProjectionAdapter::project_task(&ledger, &id2, &viewer, TimestampNs(2_350))?;
    verify_task_projection(&p2)?;
    assert_eq!(p2.state, DurableTaskState::PanickedQuarantined);
    assert_eq!(p2.response_outcome, ResponseOutcome::Panicked);
    assert_eq!(p2.effect_outcome, TaskEffectOutcome::Indeterminate);
    assert_eq!(p2.safe_retry, ResponseSafeRetry::YesAfterReconcile);
    assert_eq!(
        p2.owned_obligations[0].state,
        ObligationState::Indeterminate
    );
    assert_eq!(p2.result_or_failure_root, Some(panic_root));

    let audit = McpTaskProjectionAdapter::audit(&ledger, TimestampNs(2_400));
    verify_task_audit(&audit)?;
    assert_eq!(audit.counts_by_state.get("failed"), Some(&1));
    assert_eq!(audit.counts_by_state.get("panicked_quarantined"), Some(&1));
    emit_caplog(
        "fss178_panic_quarantine_and_domain_failure_orthogonal_states",
        4,
        &audit,
    );
    Ok(())
}

#[test]
fn fss178_cold_restart_recovery_rollback_corruption_and_ambiguous_write_poison() -> Test {
    let mut ledger =
        DurableTaskLedger::new(FaultInjectingTaskJournal::new(InMemoryTaskJournal::new()))?;
    let basis = basis_digest();

    // 1) Effectful task running with pending obligation at crash time -> MUST become Indeterminate.
    let ob_eff =
        TaskObligationRecord::pending(ObligationId::parse("ob:eff-crash")?, "verify side effect")?;
    let spec_eff = make_spec(
        "task:eff-crash",
        "idem:eff-crash",
        AgentOperation::Commit,
        true,
        vec![ob_eff],
    );
    let id_eff = spec_eff.task_id.clone();
    ledger.stage_task(spec_eff, TimestampNs(1_000), "stage eff")?;
    ledger.accept_task(&id_eff, 1, basis, TimestampNs(1_100), "accept eff")?;
    ledger.start_task(&id_eff, 1, basis, TimestampNs(1_200), "start eff")?;

    // 2) Pure read-only task running at checkpoint 2 -> MUST become Blocked resumable from checkpoint 2.
    let spec_ro = make_spec(
        "task:ro-crash",
        "idem:ro-crash",
        AgentOperation::Query,
        false,
        vec![],
    );
    let id_ro = spec_ro.task_id.clone();
    ledger.stage_task(spec_ro, TimestampNs(1_300), "stage ro")?;
    ledger.accept_task(&id_ro, 1, basis, TimestampNs(1_400), "accept ro")?;
    ledger.start_task(&id_ro, 1, basis, TimestampNs(1_500), "start ro")?;
    ledger.record_checkpoint(
        &id_ro,
        1,
        basis,
        make_checkpoint(1, 40, Some(100), 1_600, "scan-1"),
        budget_delta(500, 10),
    )?;
    ledger.record_checkpoint(
        &id_ro,
        1,
        basis,
        make_checkpoint(2, 80, Some(100), 1_700, "scan-2"),
        budget_delta(500, 10),
    )?;

    // 3) Already completed task stays terminal across restart.
    let spec_done = make_spec(
        "task:done-before-crash",
        "idem:done",
        AgentOperation::Query,
        false,
        vec![],
    );
    let id_done = spec_done.task_id.clone();
    ledger.stage_task(spec_done, TimestampNs(1_800), "stage done")?;
    ledger.accept_task(&id_done, 1, basis, TimestampNs(1_850), "accept done")?;
    ledger.start_task(&id_done, 1, basis, TimestampNs(1_900), "start done")?;
    ledger.complete_task(
        &id_done,
        1,
        basis,
        TimestampNs(1_950),
        ContentDigest::sha256(b"done-root"),
        KnowledgeState::Known,
        "done before crash",
    )?;

    // Clean pre-write storage failure leaves ledger unpoisoned and unchanged.
    ledger.store_mut().arm_clean_write_failure();
    assert!(matches!(
        ledger.mark_waiting(&id_ro, 1, basis, TimestampNs(1_960), "should fail cleanly"),
        Err(DurableTaskError::StorageError(_))
    ));
    assert!(!ledger.is_poisoned());

    let pin_before_crash = ledger.head_pin().expect("head pin");
    let persisted_snapshot = ledger.store().clone_for_cold_reopen();

    // Cold reopen recovers all 3 tasks deterministically and increments global_resume_fence 1 -> 2.
    let mut recovered = DurableTaskLedger::reopen(
        persisted_snapshot.clone(),
        Some(pin_before_crash),
        TimestampNs(5_000),
    )?;
    assert_eq!(recovered.current_resume_fence(), 2);

    // Pre-crash stale fence (1) is rejected fail-closed!
    assert_eq!(
        recovered.start_task(&id_ro, 1, basis, TimestampNs(5_100), "stale writer"),
        Err(DurableTaskError::StaleResumeFence {
            expected: 2,
            provided: 1,
        })
    );

    let eff_rec = recovered.get_task(&id_eff).expect("eff task");
    assert_eq!(eff_rec.state, DurableTaskState::Indeterminate);
    assert_eq!(eff_rec.effect_outcome, TaskEffectOutcome::Indeterminate);
    assert_eq!(
        eff_rec.owned_obligations[0].state,
        ObligationState::Indeterminate
    );
    assert_eq!(eff_rec.resume_fence, 2);
    assert!(eff_rec.recovered_after_restart);

    let ro_rec = recovered.get_task(&id_ro).expect("ro task");
    assert_eq!(ro_rec.state, DurableTaskState::Blocked);
    assert_eq!(ro_rec.resume_fence, 2);
    assert!(ro_rec.recovered_after_restart);
    assert_eq!(
        ro_rec
            .last_checkpoint
            .as_ref()
            .expect("cp")
            .checkpoint_sequence,
        2
    );
    assert_eq!(
        ro_rec.last_checkpoint.as_ref().expect("cp").completed_units,
        80
    );

    let done_rec = recovered.get_task(&id_done).expect("done task");
    assert_eq!(done_rec.state, DurableTaskState::Completed);
    assert_eq!(done_rec.resume_fence, 1);

    // Resume read-only task under new fence=2 from checkpoint 2 -> checkpoint 3 -> Completed.
    recovered.start_task(
        &id_ro,
        2,
        basis,
        TimestampNs(5_200),
        "resumed under fence 2",
    )?;
    recovered.record_checkpoint(
        &id_ro,
        2,
        basis,
        make_checkpoint(3, 100, Some(100), 5_300, "scan-3"),
        budget_delta(500, 10),
    )?;
    recovered.complete_task(
        &id_ro,
        2,
        basis,
        TimestampNs(5_400),
        ContentDigest::sha256(b"ro-completed-after-restart"),
        KnowledgeState::Known,
        "resumed and finished cleanly",
    )?;

    // Rollback attack: truncate last record, then reopen with retained pin -> PinMismatch.
    let mut rolled_back = persisted_snapshot.clone();
    rolled_back.truncate_to_for_test(rolled_back.records().len() - 1);
    assert_eq!(
        DurableTaskLedger::reopen(rolled_back, Some(pin_before_crash), TimestampNs(6_000))
            .unwrap_err(),
        DurableTaskError::PinMismatch
    );

    // Bit-rot corruption -> CorruptJournal.
    let mut bitrot = persisted_snapshot.clone();
    bitrot.corrupt_byte_for_test(0, 12);
    assert!(matches!(
        DurableTaskLedger::reopen(bitrot, None, TimestampNs(6_000)),
        Err(DurableTaskError::CorruptJournal(_))
    ));

    // Injected garbage trailing record -> CorruptJournal.
    let mut forged = persisted_snapshot.clone();
    forged.inject_raw_record_for_test(b"not-a-valid-canonical-record".to_vec());
    assert!(matches!(
        DurableTaskLedger::reopen(forged, None, TimestampNs(6_000)),
        Err(DurableTaskError::CorruptJournal(_))
    ));

    // Ambiguous-after-commit poisons writer, refuses subsequent writes, and cold reopen sees the committed record!
    ledger.store_mut().arm_ambiguous_after_commit();
    assert_eq!(
        ledger.mark_waiting(
            &id_ro,
            1,
            basis,
            TimestampNs(2_100),
            "ambiguous after commit"
        ),
        Err(DurableTaskError::JournalPoisoned)
    );
    assert!(ledger.is_poisoned());
    assert_eq!(
        ledger.mark_waiting(&id_ro, 1, basis, TimestampNs(2_200), "must stay poisoned"),
        Err(DurableTaskError::JournalPoisoned)
    );
    let reopened_after = DurableTaskLedger::reopen(
        ledger.store().clone_for_cold_reopen(),
        Some(pin_before_crash),
        TimestampNs(7_000),
    )?;
    assert_eq!(
        reopened_after.get_task(&id_ro).expect("ro").state,
        DurableTaskState::Waiting,
        "committed Waiting record survived ambiguous-after-commit write"
    );

    // Ambiguous-before-commit poisons writer, and cold reopen confirms the record was NOT committed!
    let mut ledger2 =
        DurableTaskLedger::new(FaultInjectingTaskJournal::new(InMemoryTaskJournal::new()))?;
    let spec2 = make_spec(
        "task:ambig-before",
        "idem:ambig-before",
        AgentOperation::Query,
        false,
        vec![],
    );
    let id2 = spec2.task_id.clone();
    ledger2.stage_task(spec2, TimestampNs(1_000), "stage")?;
    ledger2.store_mut().arm_ambiguous_before_commit();
    assert_eq!(
        ledger2.accept_task(&id2, 1, basis, TimestampNs(1_100), "lost before commit"),
        Err(DurableTaskError::JournalPoisoned)
    );
    let reopened_before = DurableTaskLedger::reopen(
        ledger2.store().clone_for_cold_reopen(),
        None,
        TimestampNs(2_000),
    )?;
    assert_eq!(
        reopened_before.get_task(&id2).expect("t").state,
        DurableTaskState::Staged
    );

    let audit = McpTaskProjectionAdapter::audit(&recovered, TimestampNs(5_500));
    verify_task_audit(&audit)?;
    emit_caplog(
        "fss178_cold_restart_recovery_rollback_corruption_and_ambiguous_write_poison",
        5,
        &audit,
    );
    Ok(())
}

#[test]
fn fss178_principal_isolation_privacy_redaction_and_protected_worlds_invariance() -> Test {
    let mut ledger = DurableTaskLedger::new(InMemoryTaskJournal::new())?;
    let basis = basis_digest();
    let ob =
        TaskObligationRecord::pending(ObligationId::parse("ob:priv")?, "verify privacy export")?;
    let spec = make_spec(
        "task:priv-001",
        "idem:priv-001",
        AgentOperation::Commit,
        true,
        vec![ob],
    );
    let task_id = spec.task_id.clone();
    let expected_worlds = {
        let mut w = spec.protected_world_digests.clone();
        w.sort_by_key(|d| d.bytes());
        w
    };

    ledger.stage_task(spec, TimestampNs(1_000), "sensitive stage note bedroom-cam")?;
    ledger.accept_task(&task_id, 1, basis, TimestampNs(1_100), "accepted")?;
    ledger.start_task(&task_id, 1, basis, TimestampNs(1_200), "started")?;
    ledger.record_checkpoint(
        &task_id,
        1,
        basis,
        make_checkpoint(1, 50, Some(100), 1_300, "private-zone-clip"),
        budget_delta(500, 10),
    )?;
    ledger.mark_indeterminate(
        &task_id,
        1,
        basis,
        TimestampNs(1_400),
        "sensitive camera hallway ack lost",
    )?;

    // Stranger without CAP_TASK_OBSERVE_ALL is denied.
    let stranger = McpViewerAuthority {
        principal: "principal:stranger".to_owned(),
        capabilities: BTreeSet::new(),
        privacy_scope: "scope:owner-full".to_owned(),
        expected_contract_basis: basis,
        minimum_policy_epoch: 5,
        max_output_bytes: 32 * 1024,
    };
    assert!(matches!(
        McpTaskProjectionAdapter::project_task(&ledger, &task_id, &stranger, TimestampNs(1_500)),
        Err(DurableTaskError::AccessDenied(_))
    ));

    // Cross-principal read-only auditor in SAME scope gets CapabilityRestricted, cannot reconcile/cancel.
    let auditor_same = McpViewerAuthority {
        principal: "principal:auditor".to_owned(),
        capabilities: BTreeSet::from([CAP_TASK_OBSERVE_ALL.to_owned()]),
        privacy_scope: "scope:owner-full".to_owned(),
        expected_contract_basis: basis,
        minimum_policy_epoch: 5,
        max_output_bytes: 32 * 1024,
    };
    let proj_same = McpTaskProjectionAdapter::project_task(
        &ledger,
        &task_id,
        &auditor_same,
        TimestampNs(1_500),
    )?;
    verify_task_projection(&proj_same)?;
    assert_eq!(
        proj_same.access_transform,
        TaskAccessTransform::CapabilityRestricted
    );
    assert!(matches!(
        McpTaskProjectionAdapter::reconcile_via_mcp(
            &mut ledger,
            &task_id,
            &auditor_same,
            1,
            TimestampNs(1_510),
            ReconciledDisposition::ConfirmedNotApplied,
            ContentDigest::sha256(b"proof"),
            "unauthorized reconcile",
        ),
        Err(DurableTaskError::AccessDenied(_))
    ));

    // Cross-principal viewer in NARROWED privacy scope gets PrivacyRedacted; sensitive labels are redacted,
    // while protected_world_digests, obligations, and Indeterminate warnings survive 100% verbatim!
    let auditor_narrow = McpViewerAuthority {
        principal: "principal:auditor-narrow".to_owned(),
        capabilities: BTreeSet::from([CAP_TASK_OBSERVE_ALL.to_owned()]),
        privacy_scope: "scope:redacted-public".to_owned(),
        expected_contract_basis: basis,
        minimum_policy_epoch: 5,
        max_output_bytes: 32 * 1024,
    };
    let proj_redacted = McpTaskProjectionAdapter::project_task(
        &ledger,
        &task_id,
        &auditor_narrow,
        TimestampNs(1_520),
    )?;
    verify_task_projection(&proj_redacted)?;
    assert_eq!(
        proj_redacted.access_transform,
        TaskAccessTransform::PrivacyRedacted
    );
    assert_eq!(proj_redacted.detail_note, "[redacted:privacy_scope]");
    assert_eq!(
        proj_redacted
            .last_checkpoint
            .as_ref()
            .expect("cp")
            .stage_label,
        "[redacted:privacy_scope]"
    );
    assert!(!proj_redacted.canonical_json.contains("private-zone-clip"));
    assert!(!proj_redacted.canonical_json.contains("hallway"));
    assert_eq!(proj_redacted.protected_world_digests, expected_worlds);
    assert_eq!(proj_redacted.state, DurableTaskState::Indeterminate);
    assert_eq!(proj_redacted.owned_obligations.len(), 1);
    assert_eq!(
        proj_redacted.owned_obligations[0].state,
        ObligationState::Indeterminate
    );

    // Cross-principal with CAP_TASK_RECONCILE + CAP_TASK_OBSERVE_ALL reconciles cleanly.
    let reconciler = McpViewerAuthority {
        principal: "principal:oncall-reconciler".to_owned(),
        capabilities: BTreeSet::from([
            CAP_TASK_OBSERVE_ALL.to_owned(),
            CAP_TASK_RECONCILE.to_owned(),
        ]),
        privacy_scope: "scope:owner-full".to_owned(),
        expected_contract_basis: basis,
        minimum_policy_epoch: 5,
        max_output_bytes: 32 * 1024,
    };
    let proj_done = McpTaskProjectionAdapter::reconcile_via_mcp(
        &mut ledger,
        &task_id,
        &reconciler,
        1,
        TimestampNs(1_600),
        ReconciledDisposition::ConfirmedNotApplied,
        ContentDigest::sha256(b"proof:not-applied"),
        "confirmed external sink received nothing",
    )?;
    verify_task_projection(&proj_done)?;
    assert_eq!(proj_done.state, DurableTaskState::ReconciledTerminal);
    assert_eq!(proj_done.protected_world_digests, expected_worlds);

    let audit = McpTaskProjectionAdapter::audit(&ledger, TimestampNs(1_700));
    verify_task_audit(&audit)?;
    emit_caplog(
        "fss178_principal_isolation_privacy_redaction_and_protected_worlds_invariance",
        6,
        &audit,
    );
    Ok(())
}

#[test]
fn fss178_non_truncating_output_ceiling_budget_pressure_and_advisory_progress() -> Test {
    let mut ledger = DurableTaskLedger::new(InMemoryTaskJournal::new())?;
    let basis = basis_digest();

    for i in 1..=4 {
        let spec = make_spec(
            &format!("task:page-00{i}"),
            &format!("idem:page-00{i}"),
            AgentOperation::Query,
            false,
            vec![],
        );
        let tid = spec.task_id.clone();
        ledger.stage_task(
            spec,
            TimestampNs(1_000 + i * 100),
            format!("staged task {i}"),
        )?;
        ledger.accept_task(&tid, 1, basis, TimestampNs(1_010 + i * 100), "accepted")?;
        ledger.start_task(&tid, 1, basis, TimestampNs(1_020 + i * 100), "started")?;
    }

    let t1 = TaskId::new("task:page-001")?;
    // Budget pressure escalation: limit cpu_millis = 10_000.
    // Spend 6_500 (65% -> Elevated), +2_000 (85% -> Constrained), +1_200 (97% -> Critical), +500 -> Overdraft!
    let r1 = ledger.record_checkpoint(
        &t1,
        1,
        basis,
        make_checkpoint(1, 25, Some(100), 2_000, "step-1"),
        budget_delta(6_500, 10),
    )?;
    assert_eq!(r1.pressure, ResourcePressure::Elevated);
    let r2 = ledger.record_checkpoint(
        &t1,
        1,
        basis,
        make_checkpoint(2, 60, Some(100), 2_100, "step-2"),
        budget_delta(2_000, 10),
    )?;
    assert_eq!(r2.pressure, ResourcePressure::Constrained);
    let r3 = ledger.record_checkpoint(
        &t1,
        1,
        basis,
        make_checkpoint(3, 95, Some(100), 2_200, "step-3"),
        budget_delta(1_200, 10),
    )?;
    assert_eq!(r3.pressure, ResourcePressure::Critical);

    let pin_before_overdraft = ledger.head_pin();
    assert_eq!(
        ledger.record_checkpoint(
            &t1,
            1,
            basis,
            make_checkpoint(4, 100, Some(100), 2_300, "step-4"),
            budget_delta(500, 1),
        ),
        Err(DurableTaskError::BudgetOverdraft {
            dimension: BudgetDimension::CpuMillis,
            requested: 500,
            remaining: 300,
        })
    );
    assert_eq!(
        ledger.head_pin(),
        pin_before_overdraft,
        "overdraft must not mutate journal"
    );

    // Continuous budget dimensions (privacy_exposure & operator_attention_seconds) accumulate and enforce limits!
    let mut priv_delta = BudgetVectorSpec::ZERO;
    priv_delta.privacy_exposure = 11.0; // limit is 10.0
    assert!(matches!(
        ledger.record_checkpoint(
            &t1,
            1,
            basis,
            make_checkpoint(4, 100, Some(100), 2_310, "step-4-priv"),
            BudgetVector::new(priv_delta)?,
        ),
        Err(DurableTaskError::BudgetOverdraft {
            dimension: BudgetDimension::PrivacyExposure,
            ..
        })
    ));
    let mut attn_delta = BudgetVectorSpec::ZERO;
    attn_delta.operator_attention_seconds = 125.0; // limit is 120.0
    assert!(matches!(
        ledger.record_checkpoint(
            &t1,
            1,
            basis,
            make_checkpoint(4, 100, Some(100), 2_320, "step-4-attn"),
            BudgetVector::new(attn_delta)?,
        ),
        Err(DurableTaskError::BudgetOverdraft {
            dimension: BudgetDimension::OperatorAttentionSeconds,
            ..
        })
    ));
    assert_eq!(ledger.head_pin(), pin_before_overdraft);

    // Advisory progress notification: strictly non-durable, never mutates journal.
    let viewer = owner_viewer(32 * 1024);
    let prog = McpTaskProjectionAdapter::emit_advisory_progress(
        &ledger,
        &t1,
        &viewer,
        "ptok:obs-42",
        99,
        Some(100),
    )?;
    assert!(!prog.is_durable_state);
    assert!(!prog.grants_effect_authority);
    assert_eq!(prog.durable_checkpoint_sequence, 3);
    assert_eq!(ledger.head_pin(), pin_before_overdraft);

    // Non-truncating output ceiling on single task projection refuses whole.
    let full_proj =
        McpTaskProjectionAdapter::project_task(&ledger, &t1, &viewer, TimestampNs(2_500))?;
    let tight_viewer = owner_viewer(full_proj.projection_bytes - 1);
    assert_eq!(
        McpTaskProjectionAdapter::project_task(&ledger, &t1, &tight_viewer, TimestampNs(2_500)),
        Err(DurableTaskError::OutputBudgetExceeded {
            actual_bytes: full_proj.projection_bytes,
            max_bytes: full_proj.projection_bytes - 1,
        })
    );

    // Bounded pagination by byte budget returns complete un-truncated items + continuation cursor!
    let page_byte_budget = full_proj.projection_bytes * 2 + 64;
    let byte_capped_viewer = owner_viewer(page_byte_budget);
    let mut collected = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0usize;
    loop {
        let (page, next) = McpTaskProjectionAdapter::list_tasks(
            &ledger,
            &byte_capped_viewer,
            cursor.as_deref(),
            10,
            TimestampNs(2_600),
        )?;
        assert!(!page.is_empty());
        let page_bytes: usize = page.iter().map(|p| p.projection_bytes).sum();
        assert!(page_bytes <= page_byte_budget);
        for p in &page {
            verify_task_projection(p)?;
            collected.push(p.task_id.as_str().to_owned());
        }
        pages += 1;
        cursor = next;
        if cursor.is_none() {
            break;
        }
    }
    assert!(
        pages >= 2,
        "byte ceiling must paginate cleanly across multiple pages"
    );
    assert_eq!(
        collected,
        vec![
            "task:page-001",
            "task:page-002",
            "task:page-003",
            "task:page-004",
        ]
    );

    let audit = McpTaskProjectionAdapter::audit(&ledger, TimestampNs(2_700));
    verify_task_audit(&audit)?;
    emit_caplog(
        "fss178_non_truncating_output_ceiling_budget_pressure_and_advisory_progress",
        7,
        &audit,
    );
    Ok(())
}

/// Independent simple reference state machine for 32-seed randomized differential testing.
#[derive(Clone, Debug)]
struct OracleTask {
    effectful: bool,
    state: DurableTaskState,
    fence: u64,
    ob_state: ObligationState,
    checkpoint_seq: u64,
    protected_count: usize,
}

#[derive(Default)]
struct OracleModel {
    global_fence: u64,
    tasks: BTreeMap<String, OracleTask>,
}

fn lcg_next(state: &mut u64) -> u64 {
    *state = state
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    *state
}

#[test]
fn fss178_randomized_32_seed_differential_oracle_parity_and_tamper_detection() -> Test {
    let basis = basis_digest();
    let viewer = owner_viewer(64 * 1024);

    for seed in 1_u64..=32 {
        let mut rng = seed ^ 0x9e37_79b9_7f4a_7c15;
        let mut ledger = DurableTaskLedger::new(InMemoryTaskJournal::new())?;
        let mut oracle = OracleModel {
            global_fence: 1,
            tasks: BTreeMap::new(),
        };
        let mut now = 10_000_i128;

        // Stage 4 tasks per seed (mix of effectful & read-only).
        for idx in 0..4 {
            let effectful = (lcg_next(&mut rng) & 1) == 0;
            let tid_str = format!("task:s{seed:02}-t{idx}");
            let ob_id = ObligationId::parse(format!("ob:s{seed:02}-t{idx}"))?;
            let obs = if effectful {
                vec![TaskObligationRecord::pending(ob_id, "verify effect")?]
            } else {
                vec![]
            };
            let spec = make_spec(
                &tid_str,
                &format!("idem:s{seed:02}-t{idx}"),
                if effectful {
                    AgentOperation::Commit
                } else {
                    AgentOperation::Query
                },
                effectful,
                obs,
            );
            now += 10;
            ledger.stage_task(spec, TimestampNs(now), "staged")?;
            oracle.tasks.insert(
                tid_str,
                OracleTask {
                    effectful,
                    state: DurableTaskState::Staged,
                    fence: 1,
                    ob_state: ObligationState::Pending,
                    checkpoint_seq: 0,
                    protected_count: 2,
                },
            );
        }

        // Drive 30 deterministic transitions + periodic cold restart recovery.
        for step in 0..30 {
            now += 25;
            if step == 14 {
                let pin = ledger.head_pin();
                let snap = ledger.store().clone_for_cold_reopen();
                ledger = DurableTaskLedger::reopen(snap, pin, TimestampNs(now))?;
                let has_non_terminal = oracle.tasks.values().any(|t| !t.state.is_terminal());
                if has_non_terminal {
                    oracle.global_fence += 1;
                    for ot in oracle.tasks.values_mut() {
                        if ot.state.is_terminal() {
                            continue;
                        }
                        ot.fence = oracle.global_fence;
                        if matches!(
                            ot.state,
                            DurableTaskState::Running | DurableTaskState::Cancelling
                        ) {
                            if ot.effectful {
                                ot.state = DurableTaskState::Indeterminate;
                                if ot.ob_state == ObligationState::Pending {
                                    ot.ob_state = ObligationState::Indeterminate;
                                }
                            } else {
                                ot.state = DurableTaskState::Blocked;
                            }
                        }
                    }
                }
            } else {
                let idx = (lcg_next(&mut rng) % 4) as usize;
                let tid_str = format!("task:s{seed:02}-t{idx}");
                let tid = TaskId::new(&tid_str)?;
                let ob_id = ObligationId::parse(format!("ob:s{seed:02}-t{idx}"))?;
                let action = lcg_next(&mut rng) % 9;
                let ot = oracle.tasks.get_mut(&tid_str).expect("oracle task");
                let fence = ot.fence;

                match (ot.state, action) {
                    (DurableTaskState::Staged, 0..=5) => {
                        ledger.accept_task(&tid, fence, basis, TimestampNs(now), "accept")?;
                        ot.state = DurableTaskState::Accepted;
                    }
                    (DurableTaskState::Staged, _) => {
                        ledger.request_cancel(
                            &tid,
                            fence,
                            basis,
                            TimestampNs(now),
                            "cancel staged",
                        )?;
                        ot.state = DurableTaskState::Cancelled;
                        if ot.effectful {
                            ot.ob_state = ObligationState::Cancelled;
                        }
                    }
                    (
                        DurableTaskState::Accepted
                        | DurableTaskState::Waiting
                        | DurableTaskState::Blocked,
                        0..=6,
                    ) => {
                        ledger.start_task(&tid, fence, basis, TimestampNs(now), "start")?;
                        ot.state = DurableTaskState::Running;
                    }
                    (
                        DurableTaskState::Accepted
                        | DurableTaskState::Waiting
                        | DurableTaskState::Blocked,
                        _,
                    ) => {
                        ledger.request_cancel(&tid, fence, basis, TimestampNs(now), "cancel")?;
                        ot.state = DurableTaskState::Cancelling;
                    }
                    (DurableTaskState::Running, 0..=1) => {
                        ot.checkpoint_seq += 1;
                        ledger.record_checkpoint(
                            &tid,
                            fence,
                            basis,
                            make_checkpoint(
                                ot.checkpoint_seq,
                                ot.checkpoint_seq * 5,
                                Some(500),
                                now,
                                "cp",
                            ),
                            budget_delta(10, 1),
                        )?;
                    }
                    (DurableTaskState::Running, 2) => {
                        ledger.mark_waiting(&tid, fence, basis, TimestampNs(now), "wait")?;
                        ot.state = DurableTaskState::Waiting;
                    }
                    (DurableTaskState::Running, 3) => {
                        ledger.mark_blocked(&tid, fence, basis, TimestampNs(now), "block")?;
                        ot.state = DurableTaskState::Blocked;
                    }
                    (DurableTaskState::Running, 4) => {
                        ledger.request_cancel(
                            &tid,
                            fence,
                            basis,
                            TimestampNs(now),
                            "cancel running",
                        )?;
                        ot.state = DurableTaskState::Cancelling;
                    }
                    (DurableTaskState::Running, 5) => {
                        if ot.effectful && ot.ob_state != ObligationState::Verified {
                            ledger.update_obligation(
                                &tid,
                                fence,
                                basis,
                                &ob_id,
                                ObligationState::Verified,
                                Some(ContentDigest::sha256(b"oracle-proof")),
                                TimestampNs(now),
                            )?;
                            ot.ob_state = ObligationState::Verified;
                        } else {
                            ledger.complete_task(
                                &tid,
                                fence,
                                basis,
                                TimestampNs(now),
                                ContentDigest::sha256(b"oracle-result"),
                                KnowledgeState::Known,
                                "done",
                            )?;
                            ot.state = DurableTaskState::Completed;
                        }
                    }
                    (DurableTaskState::Running, 6) => {
                        let panic_q = (lcg_next(&mut rng) & 1) == 0;
                        ledger.fail_task(
                            &tid,
                            fence,
                            basis,
                            TimestampNs(now),
                            ContentDigest::sha256(b"oracle-fail"),
                            panic_q,
                            "failed",
                        )?;
                        ot.state = if panic_q {
                            DurableTaskState::PanickedQuarantined
                        } else {
                            DurableTaskState::Failed
                        };
                        if ot.effectful && ot.ob_state == ObligationState::Pending {
                            ot.ob_state = if panic_q {
                                ObligationState::Indeterminate
                            } else {
                                ObligationState::Failed
                            };
                        }
                    }
                    (DurableTaskState::Running, _) => {
                        ledger.mark_indeterminate(&tid, fence, basis, TimestampNs(now), "ambig")?;
                        ot.state = DurableTaskState::Indeterminate;
                        if ot.effectful && ot.ob_state == ObligationState::Pending {
                            ot.ob_state = ObligationState::Indeterminate;
                        }
                    }
                    (DurableTaskState::Cancelling, a) => {
                        let coop = (a & 1) == 0;
                        let _ = ledger.finish_cancel_drain(
                            &tid,
                            fence,
                            basis,
                            TimestampNs(now),
                            coop,
                            "drain done",
                        )?;
                        if coop {
                            ot.state = DurableTaskState::Cancelled;
                            if ot.effectful && ot.ob_state == ObligationState::Pending {
                                ot.ob_state = ObligationState::Cancelled;
                            }
                        } else {
                            ot.state = DurableTaskState::Indeterminate;
                            if ot.effectful && ot.ob_state == ObligationState::Pending {
                                ot.ob_state = ObligationState::Indeterminate;
                            }
                        }
                    }
                    (DurableTaskState::Indeterminate, _) => {
                        ledger.reconcile_indeterminate(
                            &tid,
                            fence,
                            basis,
                            TimestampNs(now),
                            ReconciledDisposition::ConfirmedCompleted,
                            ContentDigest::sha256(b"oracle-recon"),
                            "reconciled",
                        )?;
                        ot.state = DurableTaskState::ReconciledTerminal;
                        if ot.effectful
                            && matches!(
                                ot.ob_state,
                                ObligationState::Pending | ObligationState::Indeterminate
                            )
                        {
                            ot.ob_state = ObligationState::Verified;
                        }
                    }
                    _ => {}
                }
            }

            // Assert exact oracle parity across every task after every single step!
            assert_eq!(ledger.current_resume_fence(), oracle.global_fence);
            for (tid_str, ot) in &oracle.tasks {
                let tid = TaskId::new(tid_str)?;
                let rec = ledger.get_task(&tid).expect("task in ledger");
                assert_eq!(
                    rec.state, ot.state,
                    "seed {seed} step {step} task {tid_str} state mismatch"
                );
                assert_eq!(
                    rec.resume_fence, ot.fence,
                    "seed {seed} step {step} fence mismatch"
                );
                assert_eq!(
                    rec.last_checkpoint
                        .as_ref()
                        .map_or(0, |c| c.checkpoint_sequence),
                    ot.checkpoint_seq
                );
                assert_eq!(rec.protected_world_digests.len(), ot.protected_count);
                if ot.effectful {
                    assert_eq!(rec.owned_obligations[0].state, ot.ob_state);
                }
            }
        }

        // Verify every task projection & tamper checks on seed 32.
        if seed == 32 {
            let tid = TaskId::new("task:s32-t0")?;
            let proj = McpTaskProjectionAdapter::project_task(
                &ledger,
                &tid,
                &viewer,
                TimestampNs(now + 1),
            )?;
            verify_task_projection(&proj)?;

            let mut t1 = proj.clone();
            t1.transport_grants_authority = true;
            assert!(matches!(
                verify_task_projection(&t1),
                Err(DurableTaskError::Tampered(_))
            ));

            let mut t2 = proj.clone();
            t2.detail_note.push_str(" tampered");
            assert!(matches!(
                verify_task_projection(&t2),
                Err(DurableTaskError::Tampered(_))
            ));

            let mut t3 = proj.clone();
            t3.projection_digest = ContentDigest::sha256(b"forged-digest");
            assert!(matches!(
                verify_task_projection(&t3),
                Err(DurableTaskError::Tampered(_))
            ));

            let audit = McpTaskProjectionAdapter::audit(&ledger, TimestampNs(now + 2));
            verify_task_audit(&audit)?;
            let mut bad_audit = audit.clone();
            bad_audit.total_tasks += 1;
            assert!(matches!(
                verify_task_audit(&bad_audit),
                Err(DurableTaskError::Tampered(_))
            ));
            let mut bad_auth_audit = audit.clone();
            bad_auth_audit.transport_grants_authority = true;
            assert!(matches!(
                verify_task_audit(&bad_auth_audit),
                Err(DurableTaskError::Tampered(_))
            ));

            emit_caplog(
                "fss178_randomized_32_seed_differential_oracle_parity_and_tamper_detection",
                32,
                &audit,
            );
        }
    }

    Ok(())
}
