#![forbid(unsafe_code)]
//! Executable conformance, negative-control counterexample replay, fault/crash, and
//! finite-bound gap verification for `FORMAL-001` (`fss-x4a.1.23.1`):
//! "Region closure leaves no live obligations."
//!
//! Machine-checked theorem partner: `proofs/lean4/Formal001RegionClosure.lean`
//! (16 unbounded Lean 4.32.0 theorems, zero `sorryAx`, only `[propext]`).

use std::time::Instant;

use fss_core::effect::{Obligation, ObligationState};
use fss_core::region::{
    ContextAuthority, MAX_OBLIGATIONS_PER_REGION, MAX_TASKS_PER_REGION, QuiescenceProof,
    RegionError, RegionId, RegionKind, RegionState, RegionTree, RootAuthoritySpec, TaskId,
    TaskOutcome,
};
use fss_core::{
    BudgetError, BudgetVector, BudgetVectorSpec, ContentDigest, ContractError, ObligationId,
    OperationId, TimestampNs,
};
use fss_runtime::authority::AuthorityCx;
use fss_runtime::obligation::{ObligationTerminal, new_obligation, tree_report};

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

fn root_spec(op: &str, budget: BudgetVector) -> Result<RootAuthoritySpec, ContractError> {
    Ok(RootAuthoritySpec {
        trace_id: "trace:formal001".to_owned(),
        operation_id: OperationId::parse(op)?,
        principal: "principal:formal-001".to_owned(),
        capabilities: vec!["CAP-AGENT-QUERY-001".to_owned()],
        deadline: Some(TimestampNs(10_000_000)),
        priority: 10,
        budgets: budget,
        privacy_scope: "privacy:formal001".to_owned(),
        retention_scope: "retention:formal001".to_owned(),
        anchor_universe: ContentDigest::sha256(b"formal-001-region-closure"),
        generation: 1,
    })
}

fn big_budget() -> Result<BudgetVector, BudgetError> {
    BudgetVector::new(BudgetVectorSpec {
        latency_ms: 100_000,
        tokens: 100_000,
        bytes: 10 * 1024 * 1024,
        model_calls: 100,
        cpu_millis: 100_000,
        energy_millijoules: 100_000,
        storage_operations: 10_000,
        ..BudgetVectorSpec::ZERO
    })
}

fn child_budget() -> Result<BudgetVector, BudgetError> {
    BudgetVector::new(BudgetVectorSpec {
        latency_ms: 10_000,
        tokens: 10_000,
        bytes: 1024 * 1024,
        model_calls: 10,
        cpu_millis: 10_000,
        energy_millijoules: 10_000,
        storage_operations: 1_000,
        ..BudgetVectorSpec::ZERO
    })
}

fn assert_formal_001_tree_invariant(tree: &RegionTree) -> Result<(), Box<dyn std::error::Error>> {
    for node in tree.iter() {
        if matches!(node.state, RegionState::Finalizing | RegionState::Closed) {
            assert!(
                node.active_tasks.is_empty(),
                "FORMAL-001 violation: closed/finalizing region {} has active tasks",
                node.id
            );
            for (oid, ob) in &node.obligations {
                assert_ne!(
                    ob.state,
                    ObligationState::Pending,
                    "FORMAL-001 violation: closed/finalizing region {} has pending obligation {}",
                    node.id,
                    oid
                );
                if ob.state == ObligationState::Indeterminate {
                    assert!(
                        node.reconciliation_obligations.contains_key(oid),
                        "INV-006 violation: closed/finalizing region {} has unreconciled indeterminate {}",
                        node.id,
                        oid
                    );
                }
            }
            for cid in &node.children {
                let child = tree.get(cid)?;
                assert_eq!(
                    child.state,
                    RegionState::Closed,
                    "bottom-up closure violation: parent {} closed while child {} is {:?}",
                    node.id,
                    cid,
                    child.state
                );
                assert!(child.quiescence_proof.is_some());
            }
        }
        if node.state == RegionState::Closed {
            let proof = node
                .quiescence_proof
                .as_ref()
                .ok_or_else(|| format!("closed region {} must carry QuiescenceProof", node.id))?;
            let recomputed = QuiescenceProof::compute_digest(
                &proof.region_id,
                proof.region_kind,
                proof.parent_id.as_ref(),
                proof.closed_at,
                proof.total_tasks,
                proof.total_obligations,
                proof.indeterminate_obligations,
            );
            assert_eq!(proof.proof_digest, recomputed);
        }
    }
    Ok(())
}

/// Replays the Lean 4 constructive liveness proof, 3-level subtree closure, obligation
/// monotonicity, closed-region absorption, and all four minimized negative controls against
/// real `fss_core::RegionTree` and `fss_runtime::AuthorityCx`.
#[test]
fn formal_001_lean_theorems_and_negative_controls_replay() -> Result<(), Box<dyn std::error::Error>>
{
    let start = Instant::now();
    let proc_id = RegionId::new("region:f001-proc").unwrap();
    let prop_id = RegionId::new("region:f001-prop").unwrap();
    let ops_id = RegionId::new("region:f001-ops").unwrap();
    let budget = big_budget()?;
    let ops_budget = child_budget()?;

    let (mut proc_cx, mut tree) = AuthorityCx::root(
        root_spec("op:f001-proc", budget)?,
        proc_id.clone(),
        RegionKind::Process,
        budget,
        TimestampNs(1),
    )
    .unwrap();
    let mut prop_cx = proc_cx
        .scope_down(
            &mut tree,
            prop_id.clone(),
            RegionKind::Property,
            budget,
            root_spec("op:f001-prop", budget)?,
            TimestampNs(2),
        )
        .unwrap();
    let mut ops_cx = prop_cx
        .scope_down(
            &mut tree,
            ops_id.clone(),
            RegionKind::Operations,
            ops_budget,
            root_spec("op:f001-ops", ops_budget)?,
            TimestampNs(3),
        )
        .unwrap();

    let t1 = TaskId::new("task:f001-1").unwrap();
    tree.register_task(&ops_id, t1.clone(), TimestampNs(4))
        .unwrap();

    let ob_verified = new_obligation(
        "ob:f001-verified",
        OperationId::parse("op:f001-1").unwrap(),
        "must verify before ops region closes",
    )
    .unwrap();
    let ob_indet = new_obligation(
        "ob:f001-indet",
        OperationId::parse("op:f001-2").unwrap(),
        "indeterminate effect must carry INV-006 note",
    )
    .unwrap();
    let ob_verified_id = ob_verified.obligation_id.clone();
    let ob_indet_id = ob_indet.obligation_id.clone();

    ops_cx.register_obligation(&mut tree, ob_verified).unwrap();
    ops_cx.register_obligation(&mut tree, ob_indet).unwrap();
    assert_eq!(
        tree_report(&tree)
            .iter()
            .map(|r| r.leaked.len())
            .sum::<usize>(),
        2
    );

    // Request drain propagates across entire live subtree (Process -> Property -> Operations).
    tree.request_drain(&proc_id, Some("formal-001 drain"), TimestampNs(10))
        .unwrap();
    // Idempotent duplicate request_drain leaves tree valid.
    tree.request_drain(&proc_id, Some("duplicate drain"), TimestampNs(11))
        .unwrap();

    // Orphan registration guard (Lean Theorem 7 / Counterexample 4 prevention):
    // Cannot spawn child, register task, or register obligation once DrainRequested.
    let late_ob = new_obligation(
        "ob:f001-orphan",
        OperationId::parse("op:f001-orphan").unwrap(),
        "orphan rejected",
    )
    .unwrap();
    assert!(matches!(
        tree.register_obligation(&ops_id, late_ob),
        Err(RegionError::OrphanWork { .. })
    ));
    assert!(matches!(
        tree.register_task(
            &ops_id,
            TaskId::new("task:orphan").unwrap(),
            TimestampNs(12)
        ),
        Err(RegionError::OrphanWork { .. })
    ));

    // Begin drain on all levels.
    tree.begin_drain(&ops_id, TimestampNs(15)).unwrap();
    tree.begin_drain(&prop_id, TimestampNs(15)).unwrap();
    tree.begin_drain(&proc_id, TimestampNs(15)).unwrap();

    // Negative Control #1: finalize refused while active task remains.
    assert!(matches!(
        tree.finalize(&ops_id, TimestampNs(20)),
        Err(RegionError::DescendantActive {
            active_count: 1,
            ..
        })
    ));
    tree.complete_task(&ops_id, &t1, TaskOutcome::Success, TimestampNs(21))
        .unwrap();

    // Negative Control #1b (Lean Counterexample 1): finalize refused while Pending obligations remain.
    assert!(matches!(
        tree.finalize(&ops_id, TimestampNs(22)),
        Err(RegionError::LiveObligationsRemaining {
            pending_count: 2,
            ..
        })
    ));

    // Negative Control #2 (Lean Counterexample 2): parent cannot close while child is open.
    assert!(matches!(
        tree.finalize(&prop_id, TimestampNs(23)),
        Err(RegionError::ChildNotDrained { .. })
    ));
    assert!(matches!(
        tree.finalize(&proc_id, TimestampNs(23)),
        Err(RegionError::ChildNotDrained { .. })
    ));

    // Negative Control #3 (Lean Counterexample 3): Indeterminate without INV-006 note is refused!
    assert!(matches!(
        tree.resolve_obligation(
            &ops_id,
            &ob_indet_id,
            ObligationState::Indeterminate,
            None,
            None,
        ),
        Err(RegionError::MissingReconciliationObligation(_))
    ));
    assert!(matches!(
        tree.resolve_obligation(
            &ops_id,
            &ob_indet_id,
            ObligationState::Indeterminate,
            None,
            Some("   "),
        ),
        Err(RegionError::MissingReconciliationObligation(_))
    ));

    // Resolve ob_verified -> Verified; verify monotonicity (cannot revert to Pending or mutate to Failed).
    let proof_dig = ContentDigest::sha256(b"formal-001:verified-proof");
    ops_cx
        .resolve_obligation(
            &mut tree,
            &ob_verified_id,
            ObligationTerminal::Completed,
            Some(proof_dig),
            None,
        )
        .unwrap();
    // Exact idempotent retry succeeds.
    tree.resolve_obligation(
        &ops_id,
        &ob_verified_id,
        ObligationState::Verified,
        Some(proof_dig),
        None,
    )
    .unwrap();
    // Reversion to Pending refused (Lean Theorem 9).
    assert!(matches!(
        tree.resolve_obligation(
            &ops_id,
            &ob_verified_id,
            ObligationState::Pending,
            None,
            None
        ),
        Err(RegionError::InvalidObligationTransition { .. })
    ));
    // Terminal mutation Verified -> Failed refused (Lean Theorem 10).
    assert!(matches!(
        tree.resolve_obligation(
            &ops_id,
            &ob_verified_id,
            ObligationState::Failed,
            None,
            None
        ),
        Err(RegionError::InvalidObligationTransition { .. })
    ));

    // Resolve ob_indet -> Indeterminate WITH durable reconciliation note (INV-006).
    ops_cx
        .resolve_obligation(
            &mut tree,
            &ob_indet_id,
            ObligationTerminal::Indeterminate,
            None,
            Some("reconcile via wait on op:f001-2"),
        )
        .unwrap();
    // Leak oracle sees 0 leaked obligations and 0 unreconciled indeterminates.
    let report = tree_report(&tree);
    assert_eq!(report.iter().map(|r| r.leaked.len()).sum::<usize>(), 0);
    assert_eq!(
        report
            .iter()
            .map(|r| r.indeterminate_without_note.len())
            .sum::<usize>(),
        0
    );
    assert_eq!(
        report
            .iter()
            .map(|r| r.indeterminate_with_note.len())
            .sum::<usize>(),
        1
    );

    // Bottom-up finalize: Operations -> Property -> Process (Lean Theorems 4, 6, 11, 12).
    tree.begin_finalize(&ops_id, TimestampNs(30)).unwrap();
    let ops_proof = tree.finalize(&ops_id, TimestampNs(31)).unwrap();
    assert_eq!(ops_proof.total_tasks, 1);
    assert_eq!(ops_proof.total_obligations, 2);
    assert_eq!(ops_proof.indeterminate_obligations, 1);
    prop_cx
        .release_scope_reservation(&tree, &mut ops_cx)
        .unwrap();

    // Negative Control #4 (Lean Counterexample 4 / Theorem 7): Closed region is absorbing!
    let post_close_ob = new_obligation(
        "ob:f001-post-close",
        OperationId::parse("op:f001-post").unwrap(),
        "post-close rejected",
    )
    .unwrap();
    assert!(matches!(
        tree.register_obligation(&ops_id, post_close_ob),
        Err(RegionError::OrphanWork {
            state: RegionState::Closed,
            ..
        })
    ));
    assert!(matches!(
        tree.resolve_obligation(
            &ops_id,
            &ob_indet_id,
            ObligationState::Verified,
            Some(proof_dig),
            None,
        ),
        Err(RegionError::RegionClosed { .. })
    ));

    let prop_proof = tree.finalize(&prop_id, TimestampNs(32)).unwrap();
    proc_cx
        .release_scope_reservation(&tree, &mut prop_cx)
        .unwrap();
    let proc_proof = tree.finalize(&proc_id, TimestampNs(33)).unwrap();
    assert_eq!(prop_proof.total_obligations, 2);
    assert_eq!(proc_proof.total_tasks, 1);
    assert_eq!(proc_proof.total_obligations, 2);
    assert_eq!(proc_proof.indeterminate_obligations, 1);

    assert_formal_001_tree_invariant(&tree)?;

    emit_caplog(
        "formal_001_lean_theorems_and_negative_controls_replay",
        start.elapsed().as_millis(),
        &format!(
            "{{\"formal_target\":\"FORMAL-001\",\"root_proof_digest\":\"{}\",\"total_obligations\":2,\"indeterminate_reconciled\":1,\"leaked_obligations\":0,\"negative_controls_refuted\":4}}",
            proc_proof.proof_digest
        ),
    );
    Ok(())
}

/// Closes the explicit abstraction gap between unbounded Lean 4 and production Rust:
/// verifies finite capacity bounds (`MAX_TASKS_PER_REGION`, `MAX_OBLIGATIONS_PER_REGION`),
/// invalid state-transition refusals, and deterministic seeded multi-step fuzz/schedule
/// exploration across 500 schedules with invariant checks after EVERY transition.
#[test]
fn formal_001_finite_bounds_and_500_seeded_schedule_exploration()
-> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();

    // 1. Finite capacity bounds (abstraction gap closure).
    let budget = big_budget()?;
    let ops_budget = child_budget()?;
    let auth = ContextAuthority::new_root(root_spec("op:f001-cap", budget)?)?;
    let cap_root = RegionId::new("region:f001-cap-root").unwrap();
    let mut cap_tree = RegionTree::new(cap_root.clone(), auth, TimestampNs(1)).unwrap();

    for i in 0..MAX_TASKS_PER_REGION {
        cap_tree
            .register_task(
                &cap_root,
                TaskId::new(format!("task:cap-{i}")).unwrap(),
                TimestampNs(2),
            )
            .unwrap();
    }
    assert!(matches!(
        cap_tree.register_task(
            &cap_root,
            TaskId::new("task:cap-overflow").unwrap(),
            TimestampNs(3),
        ),
        Err(RegionError::CapacityExceeded("tasks"))
    ));

    for i in 0..MAX_OBLIGATIONS_PER_REGION {
        let ob = Obligation {
            obligation_id: ObligationId::parse(format!("ob:cap-{i}")).unwrap(),
            operation_id: OperationId::parse(format!("op:cap-{i}")).unwrap(),
            terminal_predicate: "bounded capacity test".to_owned(),
            state: ObligationState::Pending,
            proof_digest: None,
        };
        cap_tree.register_obligation(&cap_root, ob).unwrap();
    }
    let overflow_ob = Obligation {
        obligation_id: ObligationId::parse("ob:cap-overflow").unwrap(),
        operation_id: OperationId::parse("op:cap-overflow").unwrap(),
        terminal_predicate: "overflow".to_owned(),
        state: ObligationState::Pending,
        proof_digest: None,
    };
    assert!(matches!(
        cap_tree.register_obligation(&cap_root, overflow_ob),
        Err(RegionError::CapacityExceeded("obligations"))
    ));

    // 2. Deterministic 500-schedule state-machine exploration (LCG seed 0xF001_0001).
    let mut rng: u64 = 0xF001_0001_u64;
    let next_u64 = |state: &mut u64| -> u64 {
        *state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        *state
    };

    let mut total_steps: u64 = 0;
    let mut total_closed_roots: u64 = 0;
    for sched in 0..500_u64 {
        let p_id = RegionId::new(format!("region:s{sched}-proc")).unwrap();
        let prop_id = RegionId::new(format!("region:s{sched}-prop")).unwrap();
        let leaf_id = RegionId::new(format!("region:s{sched}-ops")).unwrap();
        let root_auth = ContextAuthority::new_root(root_spec("op:s", budget)?)?;
        let prop_auth = ContextAuthority::new_root(root_spec("op:sp", budget)?)?;
        let leaf_auth = ContextAuthority::new_root(root_spec("op:sl", ops_budget)?)?;

        let mut tree = RegionTree::new(p_id.clone(), root_auth, TimestampNs(1)).unwrap();
        tree.attach_child(
            &p_id,
            prop_id.clone(),
            RegionKind::Property,
            prop_auth,
            TimestampNs(2),
        )
        .unwrap();
        tree.attach_child(
            &prop_id,
            leaf_id.clone(),
            RegionKind::Operations,
            leaf_auth,
            TimestampNs(3),
        )
        .unwrap();

        let n_obs = (next_u64(&mut rng) % 4) + 1;
        let mut ob_ids = Vec::new();
        for k in 0..n_obs {
            let ob = new_obligation(
                format!("ob:s{sched}-{k}"),
                OperationId::parse(format!("op:s{sched}-{k}")).unwrap(),
                "seeded schedule obligation",
            )
            .unwrap();
            ob_ids.push(ob.obligation_id.clone());
            tree.register_obligation(&leaf_id, ob).unwrap();
        }
        let n_tasks = next_u64(&mut rng) % 3;
        let mut task_ids = Vec::new();
        for k in 0..n_tasks {
            let tid = TaskId::new(format!("task:s{sched}-{k}")).unwrap();
            tree.register_task(&leaf_id, tid.clone(), TimestampNs(4))
                .unwrap();
            task_ids.push(tid);
        }

        // Perform 25 adversarial random transitions (reordered finalize, duplicate drain,
        // conflicting resolutions, crash-stutter clones, and valid progress steps).
        let regions = [&leaf_id, &prop_id, &p_id];
        for step_idx in 0..25_u64 {
            let pick = next_u64(&mut rng) % 10;
            let r = regions[(next_u64(&mut rng) % 3) as usize];
            let ts = TimestampNs(10 + i128::from(step_idx));
            match pick {
                0 => {
                    let _ = tree.request_drain(r, Some("sched-drain"), ts);
                }
                1 => {
                    let _ = tree.begin_drain(r, ts);
                }
                2 => {
                    let _ = tree.begin_finalize(r, ts);
                }
                3 => {
                    let _ = tree.finalize(r, ts);
                }
                4 => {
                    if let Some(tid) =
                        task_ids.get((next_u64(&mut rng) as usize) % task_ids.len().max(1))
                    {
                        let _ = tree.complete_task(&leaf_id, tid, TaskOutcome::Cancelled, ts);
                    }
                }
                5 | 6 => {
                    let oid = &ob_ids[(next_u64(&mut rng) as usize) % ob_ids.len()];
                    let mode = next_u64(&mut rng) % 5;
                    let (st, dig, note) = match mode {
                        0 => (
                            ObligationState::Verified,
                            Some(ContentDigest::sha256(b"v")),
                            None,
                        ),
                        1 => (ObligationState::Failed, None, None),
                        2 => (ObligationState::Cancelled, None, None),
                        3 => (ObligationState::Indeterminate, None, Some("durable-note")),
                        _ => (ObligationState::Indeterminate, None, None), // negative control
                    };
                    let _ = tree.resolve_obligation(&leaf_id, oid, st, dig, note);
                }
                7 => {
                    // Attempt illegal reversion to Pending.
                    let oid = &ob_ids[0];
                    let _ = tree.resolve_obligation(
                        &leaf_id,
                        oid,
                        ObligationState::Pending,
                        None,
                        None,
                    );
                }
                8 => {
                    // Attempt orphan obligation registration.
                    let ob = new_obligation(
                        format!("ob:late-{sched}-{step_idx}"),
                        OperationId::parse("op:late").unwrap(),
                        "late",
                    )
                    .unwrap();
                    let _ = tree.register_obligation(r, ob);
                }
                _ => {
                    // Simulate crash/restart preserving committed tree snapshot.
                    let cloned = tree.clone();
                    tree = cloned;
                }
            }
            assert_formal_001_tree_invariant(&tree)?;
            total_steps += 1;
        }

        // Complete deterministic bottom-up drain to confirm liveness from ANY post-fuzz state.
        let _ = tree.request_drain(&p_id, Some("final-drain"), TimestampNs(100));
        for r in [&leaf_id, &prop_id, &p_id] {
            let _ = tree.begin_drain(r, TimestampNs(101));
        }
        for tid in &task_ids {
            let _ = tree.complete_task(&leaf_id, tid, TaskOutcome::Success, TimestampNs(102));
        }
        for oid in &ob_ids {
            let _ = tree.resolve_obligation(&leaf_id, oid, ObligationState::Cancelled, None, None);
        }
        for r in [&leaf_id, &prop_id, &p_id] {
            if tree.get(r).unwrap().state != RegionState::Closed {
                tree.finalize(r, TimestampNs(110)).unwrap();
            }
        }
        assert_formal_001_tree_invariant(&tree)?;
        assert_eq!(tree.get(&p_id).unwrap().state, RegionState::Closed);
        assert_eq!(
            tree_report(&tree)
                .iter()
                .map(|r| r.leaked.len())
                .sum::<usize>(),
            0
        );
        total_closed_roots += 1;
    }

    emit_caplog(
        "formal_001_finite_bounds_and_500_seeded_schedule_exploration",
        start.elapsed().as_millis(),
        &format!(
            "{{\"max_tasks_bound\":{},\"max_obligations_bound\":{},\"schedules_explored\":500,\"transitions_checked\":{},\"roots_closed_zero_leaks\":{}}}",
            MAX_TASKS_PER_REGION, MAX_OBLIGATIONS_PER_REGION, total_steps, total_closed_roots
        ),
    );
    Ok(())
}
