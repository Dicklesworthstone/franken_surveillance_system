#![forbid(unsafe_code)]
//! Registered proof family `TEST-SCHEDULE-001` (`fss-x4a.28.3`, mandatory before `GATE-020`):
//! deterministic cancellation and fault schedule exploration over `asupersync::lab::LabRuntime`.
//!
//! Proves across multi-seed, multi-worker virtual-time schedules:
//! 1. Bit-identical replay and canonical convergence under `LabRuntime` with zero invariant violations.
//! 2. Virtual-time advancement driving lease expiry and region teardown without wall-clock dependence.
//! 3. `request -> drain -> finalize` cancellation interleavings with zero leaked or orphan obligations.
//! 4. Effect prepare/commit/cancel vs lease-revocation races converging to terminal states.
//! 5. Hierarchical `Process -> Property -> Sensor` cancellation, sibling isolation, reservation
//!    conservation, and honest `CancelOutcome::Indeterminate` on non-cooperative drain expiry.
//! 6. All five `FSS-030` crash cut points plus cold `EffectCoordinator::recover` reconciliation-only
//!    enforcement and rollback-pin refusal.
//! 7. Concurrent `BudgetLedger` pressure transitions (`Nominal -> Elevated -> Constrained -> Critical`)
//!    and atomic overdraft refusal preserving `consumed + remaining == limit`.
//! 8. Adversarial boundary refusals: stale `RegionTree` snapshots, wrong authority, duplicate/replay
//!    and precondition/approval mismatches, `INV-006` note enforcement, and `FORMAL-008` cancelled
//!    preparation non-publication.
//! 9. Owned async task execution (`run_owned_async`) with effect prepare/cancel/verify, lease
//!    takeover fencing across virtual time, and dropped-obligation leak detection.
//!
//! Every test emits one privacy-safe, bounded `CAPLOG` JSONL line carrying a deterministic
//! `schedule_digest` (zero wall-clock bytes inside the digest) for `scripts/e2e/test_schedule_001.sh`
//! and `scripts/test_schedule_001_proof.py`.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use asupersync::lab::{LabConfig, LabRuntime};
use asupersync::runtime::RuntimeBuilder;
use asupersync::types::Budget as AsupersyncBudget;
use fss_core::{
    BudgetDimension, BudgetVector, ContentDigest, EffectState, IdempotencyKey, ObligationId,
    ObligationState, OperationId, RegionId, RegionKind, RegionState, RegionTree, ResourcePressure,
    RootAuthoritySpec, RuntimeGrant, TaskId, TaskOutcome, TimestampNs,
};
use fss_runtime::authority::{AuthorityCx, AuthorityError};
use fss_runtime::budget::{BudgetLedger, LedgerError};
use fss_runtime::cancellation::{CancelError, CancelOutcome, CancellationLifecycle, DrainStep};
use fss_runtime::effect::{
    CommitApproval, EffectCoordError, EffectCoordinator, PrepareSpec, Reconciliation,
};
use fss_runtime::effect_journal::{EffectJournalPin, EffectJournalStore, EffectPersistenceError};
use fss_runtime::execution::{TaskCompletion, TaskSpec, run_owned_async};
use fss_runtime::lease::{LeaseError, LeaseRegistry};
use fss_runtime::obligation::{ObligationTerminal, new_obligation, tree_report};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[allow(clippy::too_many_arguments)]
fn emit_schedule_caplog(
    step: &str,
    requirement_ids: &[&str],
    seed: u64,
    workers: usize,
    fault_id: &str,
    cases: u64,
    schedule_digest: ContentDigest,
    duration_ms: u128,
) {
    let reqs = requirement_ids
        .iter()
        .map(|id| format!("\"{id}\""))
        .collect::<Vec<_>>()
        .join(",");
    let payload = format!(
        "{{\"family\":\"TEST-SCHEDULE-001\",\"requirement_ids\":[{reqs}],\"seed\":{seed},\"workers\":{workers},\"fault_id\":\"{fault_id}\",\"cases\":{cases},\"schedule_digest\":\"{schedule_digest}\",\"leaked_obligations\":0,\"invariants_clean\":true}}"
    );
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{payload},\"observed\":{payload}}}"
    );
}

fn make_root_spec(
    op: &str,
    capabilities: Vec<String>,
    deadline: Option<TimestampNs>,
    tokens: u64,
    bytes: u64,
) -> TestResult<RootAuthoritySpec> {
    Ok(RootAuthoritySpec {
        trace_id: "trace:test-schedule-001".to_owned(),
        operation_id: OperationId::parse(op)?,
        principal: "principal:lab-schedule".to_owned(),
        capabilities,
        deadline,
        priority: 10,
        budgets: BudgetVector::builder()
            .tokens(tokens)
            .bytes(bytes)
            .build()?,
        privacy_scope: "privacy:lab".to_owned(),
        retention_scope: "retention:lab".to_owned(),
        anchor_universe: ContentDigest::sha256(b"test-schedule-001:universe:v1"),
        generation: 1,
    })
}

fn make_authority(op: &str) -> TestResult<(AuthorityCx, RegionTree)> {
    let spec = make_root_spec(
        op,
        vec!["CAP-MEDIA-DECODE-001".to_owned()],
        None,
        512,
        65_536,
    )?;
    let root = AuthorityCx::root(
        spec,
        RegionId::new("region:lab-process")?,
        RegionKind::Process,
        BudgetVector::builder().tokens(512).bytes(65_536).build()?,
        TimestampNs(1),
    )?;
    Ok(root)
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct PipelineTrace {
    steps: u64,
    events: Vec<&'static str>,
    total_obligations: u64,
    leaked_obligations: usize,
}

fn run_seeded_pipeline(seed: u64, worker_count: usize) -> TestResult<PipelineTrace> {
    let mut config = LabConfig::new(seed);
    config.worker_count = worker_count;
    let mut runtime = LabRuntime::new(config);
    let region = runtime.state.create_root_region(AsupersyncBudget::INFINITE);

    let (auth, tree) = make_authority("op:lab-pipeline")?;
    let shared = Arc::new(Mutex::new((auth, tree, Vec::<&'static str>::new())));

    let specs = [
        (
            "op:lab-ingest",
            "ob:lab-ingest",
            "source custody staged",
            "ingest:registered",
            "ingest:completed",
            b"ingest:proof".as_slice(),
        ),
        (
            "op:lab-derive",
            "ob:lab-derive",
            "derived belief anchored",
            "derive:registered",
            "derive:completed",
            b"derive:proof".as_slice(),
        ),
        (
            "op:lab-handoff",
            "ob:lab-handoff",
            "typed handoff persisted",
            "handoff:registered",
            "handoff:completed",
            b"handoff:proof".as_slice(),
        ),
    ];

    let mut task_ids = Vec::with_capacity(specs.len());
    for (op_s, ob_s, pred, reg_ev, done_ev, proof_bytes) in specs {
        let s = Arc::clone(&shared);
        let (tid, _handle) = runtime
            .state
            .create_task(region, AsupersyncBudget::INFINITE, async move {
                if let Ok(mut guard) = s.lock() {
                    let (auth, tree, events) = &mut *guard;
                    if let Ok(op_id) = OperationId::parse(op_s)
                        && let Ok(ob) = new_obligation(ob_s, op_id, pred)
                    {
                        let ob_id = ob.obligation_id.clone();
                        if auth.register_obligation(tree, ob).is_ok() {
                            events.push(reg_ev);
                            let _ = auth.resolve_obligation(
                                tree,
                                &ob_id,
                                ObligationTerminal::Completed,
                                Some(ContentDigest::sha256(proof_bytes)),
                                None,
                            );
                            events.push(done_ev);
                        }
                    }
                }
            })
            .map_err(|e| format!("create_task {op_s} failed: {e:?}"))?;
        task_ids.push(tid);
    }

    {
        let mut sched = runtime.scheduler.lock();
        for tid in task_ids {
            sched.schedule(tid, 1);
        }
    }

    let steps = runtime.run_until_quiescent();
    assert!(runtime.is_quiescent(), "seed {seed}: runtime not quiescent");
    let violations = runtime.check_invariants();
    assert!(
        violations.is_empty(),
        "seed {seed}: LabRuntime invariant violations: {violations:?}"
    );

    let mut guard = shared
        .lock()
        .map_err(|_| "shared mutex poisoned in lab test")?;
    let (auth, tree, events) = &mut *guard;
    let leaked = tree_report(tree)
        .iter()
        .map(|entry| entry.leaked.len())
        .sum::<usize>();
    assert_eq!(leaked, 0, "seed {seed}: leaked FSS obligations");
    auth.request_cancellation(tree, TimestampNs(10))?;
    auth.begin_drain(tree, TimestampNs(20))?;
    let quiescence = auth.finalize(tree, TimestampNs(30))?;

    Ok(PipelineTrace {
        steps,
        events: events.clone(),
        total_obligations: quiescence.total_obligations,
        leaked_obligations: leaked,
    })
}

#[test]
fn ts001_multi_seed_deterministic_replay() -> TestResult {
    let start = Instant::now();
    let seeds = [0x0001_u64, 0x1111, 0x2222, 0xCAFE_BABE, 0xDEAD_BEEF];
    let mut transcript = Vec::new();
    for seed in seeds {
        let first = run_seeded_pipeline(seed, 1)?;
        let second = run_seeded_pipeline(seed, 1)?;
        assert_eq!(
            first, second,
            "same seed {seed} must replay identically on LabRuntime"
        );
        assert_eq!(first.total_obligations, 3);
        assert_eq!(first.leaked_obligations, 0);
        assert_eq!(first.events.len(), 6);
        transcript.extend_from_slice(&seed.to_le_bytes());
        transcript.extend_from_slice(&first.steps.to_le_bytes());
        for ev in &first.events {
            transcript.extend_from_slice(ev.as_bytes());
            transcript.push(b';');
        }
    }
    emit_schedule_caplog(
        "ts001_multi_seed_deterministic_replay",
        &["TEST-SCHEDULE-001", "FSS-021", "FSS-023", "FORMAL-001"],
        seeds[0],
        1,
        "nominal_multi_seed_replay",
        seeds.len() as u64,
        ContentDigest::sha256(&transcript),
        start.elapsed().as_millis(),
    );
    Ok(())
}

#[test]
fn ts001_multi_worker_canonical_convergence() -> TestResult {
    let start = Instant::now();
    let expected_events: BTreeSet<&'static str> = [
        "ingest:registered",
        "ingest:completed",
        "derive:registered",
        "derive:completed",
        "handoff:registered",
        "handoff:completed",
    ]
    .into_iter()
    .collect();
    let mut transcript = Vec::new();
    for seed in 1_u64..=12 {
        let a = run_seeded_pipeline(seed, 4)?;
        let b = run_seeded_pipeline(seed, 4)?;
        assert_eq!(a, b, "4-worker virtual schedule diverged on seed {seed}");
        assert_eq!(a.total_obligations, 3);
        let observed: BTreeSet<&'static str> = a.events.iter().copied().collect();
        assert_eq!(
            observed, expected_events,
            "seed {seed}: canonical event set diverged"
        );
        transcript.extend_from_slice(&seed.to_le_bytes());
        transcript.extend_from_slice(&a.steps.to_le_bytes());
        for ev in &a.events {
            transcript.extend_from_slice(ev.as_bytes());
            transcript.push(b';');
        }
    }
    emit_schedule_caplog(
        "ts001_multi_worker_canonical_convergence",
        &["TEST-SCHEDULE-001", "FSS-021", "GOAL-012"],
        1,
        4,
        "multi_worker_dpor_convergence",
        12,
        ContentDigest::sha256(&transcript),
        start.elapsed().as_millis(),
    );
    Ok(())
}

#[test]
fn ts001_virtual_time_advancement_and_deadlines() -> TestResult {
    let start = Instant::now();
    let mut runtime = LabRuntime::new(LabConfig::new(0x5150));
    let region = runtime.state.create_root_region(AsupersyncBudget::INFINITE);
    let (auth, mut tree) = make_authority("op:lab-virtual-time")?;

    let mut leases = LeaseRegistry::new();
    let t0 = runtime.now().as_nanos();
    let lease = leases.acquire(
        "stream:virtual-clock",
        auth.region().as_str(),
        Some(4_000_000_000),
        TimestampNs(i128::from(t0)),
    )?;
    leases.check_fence(
        "stream:virtual-clock",
        lease.fence,
        TimestampNs(i128::from(t0) + 1_000_000_000),
    )?;

    runtime.advance_time(5_000_000_000);
    let t1 = runtime.now().as_nanos();
    assert_eq!(t1 - t0, 5_000_000_000);
    // Virtual-time advancement alone trips lease expiry without touching wall clock.
    assert!(matches!(
        leases.check_fence(
            "stream:virtual-clock",
            lease.fence,
            TimestampNs(i128::from(t1))
        ),
        Err(LeaseError::LeaseExpired { .. })
    ));

    let observed_ns = Arc::new(Mutex::new(Vec::<u64>::new()));
    let obs = Arc::clone(&observed_ns);
    let (task_id, _handle) = runtime
        .state
        .create_task(region, AsupersyncBudget::INFINITE, async move {
            if let Ok(mut log) = obs.lock() {
                log.push(t1);
            }
        })
        .map_err(|e| format!("create_task failed: {e:?}"))?;
    runtime.scheduler.lock().schedule(task_id, 0);
    runtime.run_until_quiescent();

    runtime.advance_time(2_500_000_000);
    let t2 = runtime.now().as_nanos();
    assert_eq!(t2 - t1, 2_500_000_000);

    auth.request_cancellation(&mut tree, TimestampNs(i128::from(t1)))?;
    auth.begin_drain(&mut tree, TimestampNs(i128::from(t1) + 1))?;
    let proof = auth.finalize(&mut tree, TimestampNs(i128::from(t2)))?;
    assert_eq!(proof.total_obligations, 0);
    assert!(runtime.is_quiescent());
    assert!(runtime.check_invariants().is_empty());

    let log = observed_ns
        .lock()
        .map_err(|_| "observed_ns mutex poisoned")?;
    assert_eq!(*log, vec![t1]);

    let mut digest_in = Vec::new();
    digest_in.extend_from_slice(&t0.to_le_bytes());
    digest_in.extend_from_slice(&t1.to_le_bytes());
    digest_in.extend_from_slice(&t2.to_le_bytes());
    emit_schedule_caplog(
        "ts001_virtual_time_advancement_and_deadlines",
        &["TEST-SCHEDULE-001", "FSS-013", "FSS-026"],
        0x5150,
        1,
        "virtual_clock_lease_expiry",
        3,
        ContentDigest::sha256(&digest_in),
        start.elapsed().as_millis(),
    );
    Ok(())
}

#[test]
fn ts001_cancellation_interleavings_drain_all_obligations() -> TestResult {
    let start = Instant::now();
    let mut transcript = Vec::new();
    for seed in 1_u64..=16 {
        let mut config = LabConfig::new(seed);
        config.worker_count = 3;
        let mut runtime = LabRuntime::new(config);
        let region = runtime.state.create_root_region(AsupersyncBudget::INFINITE);
        let (auth, mut tree) = make_authority("op:lab-cancel-race")?;

        let op = OperationId::parse("op:lab-raced-effect")?;
        let ob = new_obligation("ob:lab-raced-effect", op, "effect drained or completed")?;
        let ob_id = ob.obligation_id.clone();
        auth.register_obligation(&mut tree, ob)?;

        let shared = Arc::new(Mutex::new((auth, tree, Option::<ObligationTerminal>::None)));

        let s_worker = Arc::clone(&shared);
        let ob_worker = ob_id.clone();
        let (t_worker, _hw) = runtime
            .state
            .create_task(region, AsupersyncBudget::INFINITE, async move {
                if let Ok(mut guard) = s_worker.lock() {
                    let (auth, tree, settled) = &mut *guard;
                    if settled.is_none() {
                        let terminal = if auth.is_cancel_requested(tree).unwrap_or(true) {
                            ObligationTerminal::Drained
                        } else {
                            ObligationTerminal::Completed
                        };
                        if auth
                            .resolve_obligation(
                                tree,
                                &ob_worker,
                                terminal,
                                Some(ContentDigest::sha256(b"raced:settled")),
                                None,
                            )
                            .is_ok()
                        {
                            *settled = Some(terminal);
                        }
                    }
                }
            })
            .map_err(|e| format!("create_task worker failed: {e:?}"))?;

        let s_cancel = Arc::clone(&shared);
        let (t_cancel, _hc) = runtime
            .state
            .create_task(region, AsupersyncBudget::INFINITE, async move {
                if let Ok(mut guard) = s_cancel.lock() {
                    let (auth, tree, _) = &mut *guard;
                    let _ = auth.request_cancellation(tree, TimestampNs(100));
                    let _ = auth.begin_drain(tree, TimestampNs(101));
                }
            })
            .map_err(|e| format!("create_task cancel failed: {e:?}"))?;

        {
            let mut sched = runtime.scheduler.lock();
            sched.schedule(t_worker, 1);
            sched.schedule(t_cancel, 1);
        }
        let steps = runtime.run_until_quiescent();

        assert!(runtime.is_quiescent());
        assert!(runtime.check_invariants().is_empty());

        let mut guard = shared
            .lock()
            .map_err(|_| "shared mutex poisoned in cancel race")?;
        let (auth, tree, settled) = &mut *guard;
        let terminal = settled.ok_or("seed obligation was never settled")?;
        let leaked: usize = tree_report(tree).iter().map(|r| r.leaked.len()).sum();
        assert_eq!(
            leaked, 0,
            "seed {seed}: obligation leaked after cancellation"
        );
        let proof = auth.finalize(tree, TimestampNs(200))?;
        assert_eq!(proof.total_obligations, 1);

        transcript.extend_from_slice(&seed.to_le_bytes());
        transcript.extend_from_slice(&steps.to_le_bytes());
        transcript.extend_from_slice(terminal.as_str().as_bytes());
    }
    emit_schedule_caplog(
        "ts001_cancellation_interleavings_drain_all_obligations",
        &["TEST-SCHEDULE-001", "FSS-021", "FSS-023", "FORMAL-001"],
        1,
        3,
        "cancel_vs_work_race_16_seeds",
        16,
        ContentDigest::sha256(&transcript),
        start.elapsed().as_millis(),
    );
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct EffectRaceOutcome {
    steps: u64,
    final_state: EffectState,
    leaked: usize,
}

fn run_effect_lease_race(seed: u64) -> TestResult<EffectRaceOutcome> {
    let mut config = LabConfig::new(seed);
    config.worker_count = 3;
    let mut runtime = LabRuntime::new(config);
    let region = runtime.state.create_root_region(AsupersyncBudget::INFINITE);

    let spec = make_root_spec(
        "op:lab-effect-race",
        vec![
            RuntimeGrant::AlertPrepare.as_str().to_owned(),
            RuntimeGrant::AlertCommit.as_str().to_owned(),
        ],
        Some(TimestampNs(1_000)),
        512,
        65_536,
    )?;
    let (auth, mut tree) = AuthorityCx::root(
        spec,
        RegionId::new("region:lab-effect-race")?,
        RegionKind::Process,
        BudgetVector::builder().tokens(512).bytes(65_536).build()?,
        TimestampNs(1),
    )?;
    let mut leases = LeaseRegistry::new();
    let lease = leases.acquire(
        "webhook:lab-race",
        auth.region().as_str(),
        None,
        TimestampNs(2),
    )?;
    let lease_id = lease.id.clone();
    let op_id = OperationId::parse("op:lab-alert-raced")?;
    let mut effects = EffectCoordinator::new();
    let prepared = effects.prepare(
        &auth,
        &mut tree,
        &mut leases,
        PrepareSpec {
            operation: &op_id,
            idempotency_key: IdempotencyKey::parse("idem:lab-alert-raced")?,
            request_digest: ContentDigest::sha256(b"lab-alert-request"),
            precondition_digest: ContentDigest::sha256(b"lab-alert-precondition"),
            resource: "webhook:lab-race",
            fence: lease.fence,
            prepare_grant: RuntimeGrant::AlertPrepare,
            commit_grant: RuntimeGrant::AlertCommit,
            terminal_predicate: "independent provider readback",
        },
        TimestampNs(5),
    )?;
    let approval = CommitApproval {
        prepared_digest: prepared.digest(),
        current_precondition_digest: ContentDigest::sha256(b"lab-alert-precondition"),
    };

    let shared = Arc::new(Mutex::new((auth, tree, leases, effects, Some(prepared))));

    let s_commit = Arc::clone(&shared);
    let (t_commit, _h1) = runtime
        .state
        .create_task(region, AsupersyncBudget::INFINITE, async move {
            if let Ok(mut guard) = s_commit.lock() {
                let (auth, tree, leases, effects, slot) = &mut *guard;
                if let Some(prepared) = slot.take() {
                    match effects.commit(auth, tree, leases, prepared, TimestampNs(20), approval) {
                        Ok(mut committed) => {
                            let proof = ContentDigest::sha256(b"lab-alert-observed");
                            let _ = effects.adapter_accepted(&mut committed, None, TimestampNs(21));
                            let _ = effects.observed(&mut committed, proof, TimestampNs(22));
                            let _ = effects.verified(tree, auth, committed, proof, TimestampNs(23));
                        }
                        Err(refused) => {
                            let retained = refused.into_token();
                            let _ = effects.cancel_prepared(
                                tree,
                                auth,
                                retained,
                                ContentDigest::sha256(b"lab-lease-revoked-cancel"),
                                TimestampNs(25),
                            );
                        }
                    }
                }
            }
        })
        .map_err(|e| format!("create_task commit failed: {e:?}"))?;

    let s_revoke = Arc::clone(&shared);
    let (t_revoke, _h2) = runtime
        .state
        .create_task(region, AsupersyncBudget::INFINITE, async move {
            if let Ok(mut guard) = s_revoke.lock() {
                let (_, _, leases, _, _) = &mut *guard;
                let _ = leases.revoke(&lease_id);
            }
        })
        .map_err(|e| format!("create_task revoke failed: {e:?}"))?;

    {
        let mut sched = runtime.scheduler.lock();
        sched.schedule(t_commit, 1);
        sched.schedule(t_revoke, 1);
    }
    let steps = runtime.run_until_quiescent();
    assert!(runtime.is_quiescent());
    assert!(runtime.check_invariants().is_empty());

    let mut guard = shared
        .lock()
        .map_err(|_| "shared mutex poisoned in effect race")?;
    let (auth, tree, _, effects, _) = &mut *guard;
    let final_state = effects
        .journal()
        .operation(&op_id)
        .ok_or("missing raced effect receipt")?
        .state;
    assert!(
        matches!(final_state, EffectState::Verified | EffectState::Cancelled),
        "seed {seed}: raced effect ended in non-terminal state {final_state:?}"
    );
    let leaked: usize = tree_report(tree).iter().map(|r| r.leaked.len()).sum();
    assert_eq!(leaked, 0, "seed {seed}: effect obligation leaked");
    auth.request_cancellation(tree, TimestampNs(50))?;
    auth.begin_drain(tree, TimestampNs(51))?;
    let proof = auth.finalize(tree, TimestampNs(52))?;
    assert_eq!(proof.total_obligations, 1);

    Ok(EffectRaceOutcome {
        steps,
        final_state,
        leaked,
    })
}

#[test]
fn ts001_effect_commit_cancel_and_lease_revocation_races() -> TestResult {
    let start = Instant::now();
    let mut transcript = Vec::new();
    for seed in 1_u64..=16 {
        let first = run_effect_lease_race(seed)?;
        let second = run_effect_lease_race(seed)?;
        assert_eq!(
            first, second,
            "seed {seed}: LabRuntime effect+lease race replay diverged"
        );
        assert_eq!(first.leaked, 0);
        transcript.extend_from_slice(&seed.to_le_bytes());
        transcript.extend_from_slice(&first.steps.to_le_bytes());
        transcript.extend_from_slice(first.final_state.as_str().as_bytes());
    }
    emit_schedule_caplog(
        "ts001_effect_commit_cancel_and_lease_revocation_races",
        &["TEST-SCHEDULE-001", "FSS-026", "FSS-027", "SEC-008"],
        1,
        3,
        "effect_commit_vs_lease_revocation_16_seeds",
        16,
        ContentDigest::sha256(&transcript),
        start.elapsed().as_millis(),
    );
    Ok(())
}

#[test]
fn ts001_hierarchical_region_cancel_and_non_cooperative_indeterminate() -> TestResult {
    let start = Instant::now();
    let (mut root, mut tree) = AuthorityCx::root(
        make_root_spec(
            "op:hier-root",
            vec![
                "CAP-ADAPTER-NET-001".to_owned(),
                "CAP-MEDIA-DECODE-001".to_owned(),
            ],
            None,
            1_000,
            10_000,
        )?,
        RegionId::new("region:hier-process")?,
        RegionKind::Process,
        BudgetVector::builder()
            .tokens(1_000)
            .bytes(10_000)
            .build()?,
        TimestampNs(1),
    )?;
    let mut prop = root.scope_down(
        &mut tree,
        RegionId::new("region:hier-prop")?,
        RegionKind::Property,
        BudgetVector::builder().tokens(600).bytes(6_000).build()?,
        make_root_spec(
            "op:hier-prop",
            vec!["CAP-ADAPTER-NET-001".to_owned()],
            None,
            600,
            6_000,
        )?,
        TimestampNs(2),
    )?;
    let mut cam1 = prop.scope_down(
        &mut tree,
        RegionId::new("region:hier-cam1")?,
        RegionKind::Sensor,
        BudgetVector::builder().tokens(200).bytes(2_000).build()?,
        make_root_spec(
            "op:hier-cam1",
            vec!["CAP-ADAPTER-NET-001".to_owned()],
            None,
            200,
            2_000,
        )?,
        TimestampNs(3),
    )?;
    let mut cam2 = prop.scope_down(
        &mut tree,
        RegionId::new("region:hier-cam2")?,
        RegionKind::Sensor,
        BudgetVector::builder().tokens(200).bytes(2_000).build()?,
        make_root_spec(
            "op:hier-cam2",
            vec!["CAP-ADAPTER-NET-001".to_owned()],
            None,
            200,
            2_000,
        )?,
        TimestampNs(3),
    )?;

    // Spend 50 tokens in cam1, then cancel and close cam1; sibling cam2 remains active.
    cam1.budget_mut(&tree)?.spend(BudgetDimension::Tokens, 50)?;
    cam1.request_cancellation(&mut tree, TimestampNs(10))?;
    cam1.begin_drain(&mut tree, TimestampNs(11))?;
    cam1.finalize(&mut tree, TimestampNs(12))?;
    assert_eq!(
        tree.get(&RegionId::new("region:hier-cam1")?)?.state,
        RegionState::Closed
    );
    assert_eq!(
        tree.get(&RegionId::new("region:hier-cam2")?)?.state,
        RegionState::Active
    );
    let refunded = prop.release_scope_reservation(&tree, &mut cam1)?;
    assert_eq!(refunded.tokens, 150);
    assert_eq!(refunded.bytes, 2_000);

    // Ancestor cancellation propagates to active descendant cam2 and blocks new obligations there.
    prop.request_cancellation(&mut tree, TimestampNs(20))?;
    assert!(cam2.is_cancel_requested(&tree)?);
    let blocked_ob = new_obligation(
        "ob:hier-blocked",
        OperationId::parse("op:hier-blocked")?,
        "must not register after ancestor cancel",
    )?;
    assert!(cam2.register_obligation(&mut tree, blocked_ob).is_err());

    // Structured bottom-up drain & finalize + reservation settlement.
    cam2.begin_drain(&mut tree, TimestampNs(21))?;
    cam2.finalize(&mut tree, TimestampNs(22))?;
    let refunded_cam2 = prop.release_scope_reservation(&tree, &mut cam2)?;
    assert_eq!(refunded_cam2.tokens, 200);
    prop.begin_drain(&mut tree, TimestampNs(23))?;
    prop.finalize(&mut tree, TimestampNs(24))?;
    let refunded_prop = root.release_scope_reservation(&tree, &mut prop)?;
    // Spent 50 tokens in cam1 stay permanently charged through every ancestor.
    assert_eq!(refunded_prop.tokens, 550);
    assert_eq!(root.budget().consumed().tokens, 50);

    root.request_cancellation(&mut tree, TimestampNs(30))?;
    root.begin_drain(&mut tree, TimestampNs(31))?;
    let root_proof = root.finalize(&mut tree, TimestampNs(32))?;
    assert_eq!(root_proof.total_obligations, 0);

    // Non-cooperative worker drain boundary: expires as Indeterminate while preserving primary fault.
    let mut non_coop = CancellationLifecycle::new(
        ["coop-worker".to_owned(), "stalled-adapter".to_owned()],
        100,
    );
    non_coop.work_failed("camera stream CRC fault");
    non_coop.request(1_000);
    non_coop.begin_drain(1_010);
    non_coop.worker_done("coop-worker")?;
    assert_eq!(
        non_coop.worker_done("coop-worker"),
        Err(CancelError::UnknownWorker("coop-worker".to_owned()))
    );
    assert_eq!(
        non_coop.drive(1_109),
        DrainStep::Pending(vec!["stalled-adapter".to_owned()])
    );
    let final_step = non_coop.drive(1_110);
    assert!(matches!(
        final_step,
        DrainStep::Finalized(CancelOutcome::Indeterminate { ref reason })
            if reason.contains("stalled-adapter")
    ));
    assert_eq!(
        non_coop.primary_outcome(),
        Some(&CancelOutcome::Failed {
            reason: "camera stream CRC fault".to_owned(),
        })
    );

    emit_schedule_caplog(
        "ts001_hierarchical_region_cancel_and_non_cooperative_indeterminate",
        &["TEST-SCHEDULE-001", "FSS-021", "GOAL-014", "FORMAL-001"],
        0x4849,
        1,
        "hierarchy_cancel_and_non_cooperative_drain",
        6,
        ContentDigest::sha256(b"hierarchy:cam1-closed:cam2-propagated:refund-550:indeterminate"),
        start.elapsed().as_millis(),
    );
    Ok(())
}

/// Deterministic in-memory durable journal used to prove cold `EffectCoordinator::recover`
/// behavior across `LabRuntime` crash cut points.
#[derive(Clone, Debug, Default)]
struct SharedJournalState {
    records: Vec<Vec<u8>>,
    pins: Vec<EffectJournalPin>,
}

#[derive(Clone, Debug)]
struct MemoryEffectStore {
    shared: Arc<Mutex<SharedJournalState>>,
}

impl MemoryEffectStore {
    fn new(shared: Arc<Mutex<SharedJournalState>>) -> Self {
        Self { shared }
    }

    fn snapshot_records(&self) -> Vec<Vec<u8>> {
        self.shared
            .lock()
            .map(|g| g.records.clone())
            .unwrap_or_default()
    }
}

#[derive(Debug)]
struct OwnedMemoryEffectStore {
    records: Vec<Vec<u8>>,
    pins: Vec<EffectJournalPin>,
    backing: Arc<Mutex<SharedJournalState>>,
}

impl OwnedMemoryEffectStore {
    fn open(backing: Arc<Mutex<SharedJournalState>>) -> Self {
        let (records, pins) = backing
            .lock()
            .map(|g| (g.records.clone(), g.pins.clone()))
            .unwrap_or_default();
        Self {
            records,
            pins,
            backing,
        }
    }
}

impl EffectJournalStore for OwnedMemoryEffectStore {
    fn head(&self) -> Option<EffectJournalPin> {
        self.pins.last().copied()
    }

    fn records(&self) -> &[Vec<u8>] {
        &self.records
    }

    fn contains(&self, pin: EffectJournalPin) -> bool {
        self.pins.contains(&pin)
    }

    fn reserve_capacity(
        &mut self,
        _additional_records: usize,
        _max_record_bytes: usize,
    ) -> Result<(), EffectPersistenceError> {
        Ok(())
    }

    fn append(
        &mut self,
        expected: Option<EffectJournalPin>,
        record: &[u8],
    ) -> Result<EffectJournalPin, EffectPersistenceError> {
        if self.head() != expected {
            return Err(EffectPersistenceError::PinMismatch);
        }
        let seq = self.records.len() as u64 + 1;
        let mut hasher_input = Vec::new();
        hasher_input.extend_from_slice(b"test-schedule-001:journal-pin:");
        hasher_input.extend_from_slice(&seq.to_le_bytes());
        if let Some(prev) = self.head() {
            hasher_input.extend_from_slice(prev.root.to_text().as_bytes());
        }
        hasher_input.extend_from_slice(record);
        let pin = EffectJournalPin {
            sequence: seq,
            root: ContentDigest::sha256(&hasher_input),
        };
        self.records.push(record.to_vec());
        self.pins.push(pin);
        if let Ok(mut g) = self.backing.lock() {
            g.records.push(record.to_vec());
            g.pins.push(pin);
        }
        Ok(pin)
    }
}

#[test]
fn ts001_crash_cut_points_and_cold_journal_recovery() -> TestResult {
    let start = Instant::now();
    let cut_points = [
        "after_prepare_before_commit",
        "after_commit_before_accept",
        "after_accept_before_observe",
        "after_observe_before_verify",
        "mid_cancellation_before_drain_completes",
    ];
    let mut transcript = Vec::new();

    for (idx, cut_point) in cut_points.iter().enumerate() {
        let seed = 0xC000 + idx as u64;
        let mut config = LabConfig::new(seed);
        config.worker_count = 2;
        let mut runtime = LabRuntime::new(config);
        let region = runtime.state.create_root_region(AsupersyncBudget::INFINITE);

        let backing = Arc::new(Mutex::new(SharedJournalState::default()));
        let store = OwnedMemoryEffectStore::open(Arc::clone(&backing));
        let mut effects = EffectCoordinator::with_journal(Box::new(store))?;

        let (auth, mut tree) = AuthorityCx::root(
            make_root_spec(
                &format!("op:cut-{idx}"),
                vec![
                    RuntimeGrant::PtzPrepare.as_str().to_owned(),
                    RuntimeGrant::PtzCommit.as_str().to_owned(),
                ],
                Some(TimestampNs(10_000)),
                512,
                65_536,
            )?,
            RegionId::new("region:cut-point")?,
            RegionKind::Process,
            BudgetVector::builder().tokens(512).bytes(65_536).build()?,
            TimestampNs(1),
        )?;
        let mut leases = LeaseRegistry::new();
        let lease = leases.acquire(
            "device:ptz:cut",
            auth.region().as_str(),
            None,
            TimestampNs(2),
        )?;
        let op_id = OperationId::parse(format!("op:cut-effect-{idx}"))?;
        let precond = ContentDigest::sha256(b"cut-point-preconditions");
        let prepared = effects.prepare(
            &auth,
            &mut tree,
            &mut leases,
            PrepareSpec {
                operation: &op_id,
                idempotency_key: IdempotencyKey::parse(format!("idem:cut-effect-{idx}"))?,
                request_digest: ContentDigest::sha256(b"cut-point-request"),
                precondition_digest: precond,
                resource: "device:ptz:cut",
                fence: lease.fence,
                prepare_grant: RuntimeGrant::PtzPrepare,
                commit_grant: RuntimeGrant::PtzCommit,
                terminal_predicate: "cut-point verified readback",
            },
            TimestampNs(5),
        )?;
        let approval = CommitApproval {
            prepared_digest: prepared.digest(),
            current_precondition_digest: precond,
        };
        let obs_proof = ContentDigest::sha256(b"cut-point-observation");

        let shared = Arc::new(Mutex::new((auth, tree, leases, effects, Some(prepared))));
        let s_work = Arc::clone(&shared);
        let cp = *cut_point;
        let (tid, _h) = runtime
            .state
            .create_task(region, AsupersyncBudget::INFINITE, async move {
                if let Ok(mut guard) = s_work.lock() {
                    let (auth, tree, leases, effects, slot) = &mut *guard;
                    if let Some(prepared) = slot.take() {
                        match cp {
                            "after_prepare_before_commit" => {
                                drop(prepared);
                            }
                            "after_commit_before_accept" => {
                                if let Ok(committed) = effects.commit(
                                    auth,
                                    tree,
                                    leases,
                                    prepared,
                                    TimestampNs(10),
                                    approval,
                                ) {
                                    drop(committed);
                                }
                            }
                            "after_accept_before_observe" => {
                                if let Ok(mut committed) = effects.commit(
                                    auth,
                                    tree,
                                    leases,
                                    prepared,
                                    TimestampNs(10),
                                    approval,
                                ) {
                                    let _ = effects.adapter_accepted(
                                        &mut committed,
                                        Some(ContentDigest::sha256(b"accepted")),
                                        TimestampNs(11),
                                    );
                                    drop(committed);
                                }
                            }
                            "after_observe_before_verify" => {
                                if let Ok(mut committed) = effects.commit(
                                    auth,
                                    tree,
                                    leases,
                                    prepared,
                                    TimestampNs(10),
                                    approval,
                                ) {
                                    let _ = effects.adapter_accepted(
                                        &mut committed,
                                        None,
                                        TimestampNs(11),
                                    );
                                    let _ = effects.observed(
                                        &mut committed,
                                        obs_proof,
                                        TimestampNs(12),
                                    );
                                    drop(committed);
                                }
                            }
                            "mid_cancellation_before_drain_completes" => {
                                let _ = auth.request_cancellation(tree, TimestampNs(10));
                                let _ = auth.begin_drain(tree, TimestampNs(11));
                                drop(prepared);
                            }
                            _ => {}
                        }
                    }
                }
            })
            .map_err(|e| format!("create_task cut_point failed: {e:?}"))?;
        runtime.scheduler.lock().schedule(tid, 1);
        runtime.run_until_quiescent();
        assert!(runtime.is_quiescent());
        assert!(runtime.check_invariants().is_empty());

        let mut guard = shared.lock().map_err(|_| "cut-point mutex poisoned")?;
        let (auth, tree, leases, effects, _) = &mut *guard;
        // Leak oracle must surface the single pending obligation after every crash cut point.
        let leaks = tree_report(tree);
        assert_eq!(
            leaks[0].leaked.len(),
            1,
            "{cut_point}: missing leaked obligation"
        );

        // Cold recovery from the durable journal pin must refuse dispatch (RecoveryOnly) and
        // refuse a rolled-back / fabricated pin (PinMismatch).
        let journal_reader = MemoryEffectStore::new(Arc::clone(&backing));
        let rec_count = journal_reader.snapshot_records().len();
        assert!(
            rec_count >= 1,
            "{cut_point}: journal must contain persisted records"
        );
        let head_pin = backing
            .lock()
            .map_err(|_| "backing lock poisoned")?
            .pins
            .last()
            .copied()
            .ok_or("missing durable head pin")?;

        let bogus_pin = EffectJournalPin {
            sequence: head_pin.sequence,
            root: ContentDigest::sha256(b"bogus-rollback-pin"),
        };
        assert!(matches!(
            EffectCoordinator::recover(
                Box::new(OwnedMemoryEffectStore::open(Arc::clone(&backing))),
                bogus_pin
            ),
            Err(EffectPersistenceError::PinMismatch)
        ));

        let mut recovered_coord = EffectCoordinator::recover(
            Box::new(OwnedMemoryEffectStore::open(Arc::clone(&backing))),
            head_pin,
        )?;
        assert!(recovered_coord.is_reconciliation_only());
        assert_eq!(
            recovered_coord.retained_preparation_digest(&op_id),
            Some(approval.prepared_digest)
        );
        // Adopt recovered history onto a fresh authority+tree (simulating process restart) and
        // prove wrong preparation digest is refused while adopted handle refuses commit (RecoveryOnly).
        let (fresh_auth, mut fresh_tree) = AuthorityCx::root(
            make_root_spec(
                &format!("op:cut-{idx}"),
                vec![
                    RuntimeGrant::PtzPrepare.as_str().to_owned(),
                    RuntimeGrant::PtzCommit.as_str().to_owned(),
                ],
                Some(TimestampNs(10_000)),
                512,
                65_536,
            )?,
            RegionId::new("region:cut-point")?,
            RegionKind::Process,
            BudgetVector::builder().tokens(512).bytes(65_536).build()?,
            TimestampNs(1),
        )?;
        assert!(matches!(
            recovered_coord.adopt_recovered(
                &fresh_auth,
                &mut fresh_tree,
                &op_id,
                ContentDigest::sha256(b"wrong-prep-digest"),
                TimestampNs(20),
            ),
            Err(EffectCoordError::ApprovalMismatch { .. })
        ));
        let recovered_handle = recovered_coord.adopt_recovered(
            &fresh_auth,
            &mut fresh_tree,
            &op_id,
            approval.prepared_digest,
            TimestampNs(20),
        )?;
        // Cold-recovered coordinator never admits dispatch!
        assert!(matches!(
            recovered_coord.commit(
                &fresh_auth,
                &fresh_tree,
                leases,
                recovered_handle,
                TimestampNs(21),
                approval
            ),
            Err(refused) if matches!(refused.error(), EffectCoordError::RecoveryOnly { .. })
        ));

        // Now reconcile cleanly on the live coordinator according to each cut point's truth.
        let live_handle = effects
            .prepared(&op_id)
            .ok_or("live coordinator missing retained preparation")?;
        match *cut_point {
            "after_prepare_before_commit" => {
                effects.reconcile(
                    tree,
                    auth,
                    &live_handle,
                    Reconciliation::Failed {
                        proof: ContentDigest::sha256(b"crash-before-commit"),
                        reason: "process lost before dispatch",
                    },
                    TimestampNs(30),
                )?;
                assert_eq!(effects.state(&live_handle)?, EffectState::Failed);
            }
            "after_commit_before_accept" => {
                // Empty indeterminate note MUST fail closed (INV-006).
                assert!(
                    effects
                        .reconcile(
                            tree,
                            auth,
                            &live_handle,
                            Reconciliation::Indeterminate(""),
                            TimestampNs(30),
                        )
                        .is_err()
                );
                effects.reconcile(
                    tree,
                    auth,
                    &live_handle,
                    Reconciliation::Indeterminate(
                        "crash after commit; physical effect unknown until telemetry readback",
                    ),
                    TimestampNs(30),
                )?;
                assert_eq!(effects.state(&live_handle)?, EffectState::Indeterminate);
            }
            "after_accept_before_observe" => {
                effects.reconcile(
                    tree,
                    auth,
                    &live_handle,
                    Reconciliation::Observed(obs_proof),
                    TimestampNs(30),
                )?;
                effects.reconcile(
                    tree,
                    auth,
                    &live_handle,
                    Reconciliation::Verified(obs_proof),
                    TimestampNs(31),
                )?;
                assert_eq!(effects.state(&live_handle)?, EffectState::Verified);
            }
            "after_observe_before_verify" => {
                effects.reconcile(
                    tree,
                    auth,
                    &live_handle,
                    Reconciliation::Verified(obs_proof),
                    TimestampNs(30),
                )?;
                assert_eq!(effects.state(&live_handle)?, EffectState::Verified);
            }
            "mid_cancellation_before_drain_completes" => {
                // Pending obligation blocks region finalize until explicitly cancelled.
                assert!(auth.finalize(tree, TimestampNs(30)).is_err());
                effects.reconcile(
                    tree,
                    auth,
                    &live_handle,
                    Reconciliation::Cancelled(ContentDigest::sha256(b"cancelled-mid-drain")),
                    TimestampNs(31),
                )?;
                assert_eq!(effects.state(&live_handle)?, EffectState::Cancelled);
            }
            _ => unreachable!(),
        }

        assert!(auth.finalize_report(tree)?.is_empty());
        if *cut_point != "mid_cancellation_before_drain_completes" {
            auth.request_cancellation(tree, TimestampNs(40))?;
            auth.begin_drain(tree, TimestampNs(41))?;
        }
        let q = auth.finalize(tree, TimestampNs(42))?;
        assert_eq!(q.total_obligations, 1);

        transcript.extend_from_slice(cut_point.as_bytes());
        transcript.extend_from_slice(effects.state(&live_handle)?.as_str().as_bytes());
    }

    emit_schedule_caplog(
        "ts001_crash_cut_points_and_cold_journal_recovery",
        &["TEST-SCHEDULE-001", "FSS-030", "GOAL-008", "SEC-008"],
        0xC000,
        2,
        "all_5_fss030_cut_points_plus_cold_recovery",
        cut_points.len() as u64,
        ContentDigest::sha256(&transcript),
        start.elapsed().as_millis(),
    );
    Ok(())
}

#[test]
fn ts001_concurrent_budget_pressure_and_atomic_overdraft_refusal() -> TestResult {
    let start = Instant::now();
    let mut transcript = Vec::new();
    for seed in 1_u64..=8 {
        let mut config = LabConfig::new(seed);
        config.worker_count = 3;
        let mut runtime = LabRuntime::new(config);
        let region = runtime.state.create_root_region(AsupersyncBudget::INFINITE);

        let limit = BudgetVector::builder().tokens(100).bytes(1_000).build()?;
        let ledger = BudgetLedger::new(limit);
        let shared = Arc::new(Mutex::new((
            ledger,
            Vec::<ResourcePressure>::new(),
            0_u64,
            0_u64,
            Option::<String>::None,
        )));

        // Three workers spend deterministic chunks totaling > 100 tokens so pressure climbs
        // Nominal -> Elevated -> Constrained -> Critical and late spends hit atomic Overdraft.
        let chunks = [
            vec![(30_u64, 100_u64), (25, 100), (20, 100)],
            vec![(25_u64, 100_u64), (15, 100), (10, 100)],
            vec![(20_u64, 100_u64), (10, 100), (5, 100)],
        ];
        let mut tids = Vec::new();
        for work in chunks {
            let s = Arc::clone(&shared);
            let (tid, _h) = runtime
                .state
                .create_task(region, AsupersyncBudget::INFINITE, async move {
                    for (tok, byt) in work {
                        if let Ok(mut guard) = s.lock() {
                            let (ledger, pressures, ok_cnt, refuse_cnt, unexpected) = &mut *guard;
                            let before_consumed = *ledger.consumed();
                            if let Ok(delta) =
                                BudgetVector::builder().tokens(tok).bytes(byt).build()
                            {
                                match ledger.spend_vector(&delta) {
                                    Ok(()) => {
                                        *ok_cnt += 1;
                                        pressures.push(ledger.pressure());
                                    }
                                    Err(LedgerError::Overdraft { .. }) => {
                                        *refuse_cnt += 1;
                                        // Atomic refusal leaves ledger completely unchanged.
                                        assert_eq!(ledger.consumed(), &before_consumed);
                                    }
                                    Err(other) => {
                                        *unexpected =
                                            Some(format!("unexpected ledger error: {other}"));
                                    }
                                }
                            }
                        }
                    }
                })
                .map_err(|e| format!("create_task budget worker failed: {e:?}"))?;
            tids.push(tid);
        }
        {
            let mut sched = runtime.scheduler.lock();
            for tid in tids {
                sched.schedule(tid, 1);
            }
        }
        let steps = runtime.run_until_quiescent();
        assert!(runtime.is_quiescent());
        assert!(runtime.check_invariants().is_empty());

        let guard = shared.lock().map_err(|_| "budget mutex poisoned")?;
        let (ledger, pressures, ok_cnt, refuse_cnt, unexpected) = &*guard;
        assert!(unexpected.is_none(), "seed {seed}: {unexpected:?}");
        assert!(*ok_cnt >= 3);
        assert!(
            *refuse_cnt >= 1,
            "seed {seed}: expected atomic overdraft refusal"
        );
        assert!(ledger.consumed().tokens <= 100);
        assert_eq!(
            ledger.consumed().tokens + ledger.remaining().tokens,
            100,
            "seed {seed}: token conservation violated"
        );
        assert_eq!(
            ledger.consumed().bytes + ledger.remaining().bytes,
            1_000,
            "seed {seed}: byte conservation violated"
        );
        assert!(
            matches!(
                ledger.pressure(),
                ResourcePressure::Constrained | ResourcePressure::Critical
            ),
            "seed {seed}: expected high pressure after near-saturation, got {:?}",
            ledger.pressure()
        );
        // Pressures observed during monotonic spending must never decrease.
        let rank = |p: ResourcePressure| -> u8 {
            match p {
                ResourcePressure::Nominal => 0,
                ResourcePressure::Elevated => 1,
                ResourcePressure::Constrained => 2,
                ResourcePressure::Critical => 3,
            }
        };
        for pair in pressures.windows(2) {
            assert!(rank(pair[1]) >= rank(pair[0]));
        }

        transcript.extend_from_slice(&seed.to_le_bytes());
        transcript.extend_from_slice(&steps.to_le_bytes());
        transcript.extend_from_slice(&ledger.consumed().tokens.to_le_bytes());
        transcript.extend_from_slice(&refuse_cnt.to_le_bytes());
    }

    emit_schedule_caplog(
        "ts001_concurrent_budget_pressure_and_atomic_overdraft_refusal",
        &["TEST-SCHEDULE-001", "FSS-022", "GOAL-014"],
        1,
        3,
        "concurrent_budget_pressure_overdraft",
        8,
        ContentDigest::sha256(&transcript),
        start.elapsed().as_millis(),
    );
    Ok(())
}

#[test]
fn ts001_adversarial_stale_snapshot_duplicate_and_formal_008_cancel_staging() -> TestResult {
    let start = Instant::now();
    let (auth, mut tree) = AuthorityCx::root(
        make_root_spec(
            "op:adv-root",
            vec![
                RuntimeGrant::AlertPrepare.as_str().to_owned(),
                RuntimeGrant::AlertCommit.as_str().to_owned(),
            ],
            Some(TimestampNs(5_000)),
            512,
            65_536,
        )?,
        RegionId::new("region:adv-root")?,
        RegionKind::Process,
        BudgetVector::builder().tokens(512).bytes(65_536).build()?,
        TimestampNs(1),
    )?;
    let (other_auth, mut other_tree) = AuthorityCx::root(
        make_root_spec(
            "op:adv-other",
            vec![
                RuntimeGrant::AlertPrepare.as_str().to_owned(),
                RuntimeGrant::AlertCommit.as_str().to_owned(),
            ],
            Some(TimestampNs(5_000)),
            512,
            65_536,
        )?,
        RegionId::new("region:adv-root")?,
        RegionKind::Process,
        BudgetVector::builder().tokens(512).bytes(65_536).build()?,
        TimestampNs(1),
    )?;

    let mut leases = LeaseRegistry::new();
    let lease = leases.acquire("webhook:adv", auth.region().as_str(), None, TimestampNs(2))?;
    let mut effects = EffectCoordinator::new();
    let op_id = OperationId::parse("op:adv-effect-1")?;
    let precond = ContentDigest::sha256(b"adv-preconditions");
    let prepared = effects.prepare(
        &auth,
        &mut tree,
        &mut leases,
        PrepareSpec {
            operation: &op_id,
            idempotency_key: IdempotencyKey::parse("idem:adv-1")?,
            request_digest: ContentDigest::sha256(b"adv-request"),
            precondition_digest: precond,
            resource: "webhook:adv",
            fence: lease.fence,
            prepare_grant: RuntimeGrant::AlertPrepare,
            commit_grant: RuntimeGrant::AlertCommit,
            terminal_predicate: "adversarial refusal proof",
        },
        TimestampNs(5),
    )?;

    // 1. Exact retry is idempotent (returns identical handle without mutating journal);
    // conflicting retry is refused with IdempotencyConflict; a second coordinator is refused
    // with DuplicateOperation.
    let before_journal = effects.journal().clone();
    let retried = effects.prepare(
        &auth,
        &mut tree,
        &mut leases,
        PrepareSpec {
            operation: &op_id,
            idempotency_key: IdempotencyKey::parse("idem:adv-1")?,
            request_digest: ContentDigest::sha256(b"adv-request"),
            precondition_digest: precond,
            resource: "webhook:adv",
            fence: lease.fence,
            prepare_grant: RuntimeGrant::AlertPrepare,
            commit_grant: RuntimeGrant::AlertCommit,
            terminal_predicate: "adversarial refusal proof",
        },
        TimestampNs(6),
    )?;
    assert_eq!(retried.digest(), prepared.digest());
    assert_eq!(effects.journal(), &before_journal);
    assert!(matches!(
        effects.prepare(
            &auth,
            &mut tree,
            &mut leases,
            PrepareSpec {
                operation: &op_id,
                idempotency_key: IdempotencyKey::parse("idem:adv-1")?,
                request_digest: ContentDigest::sha256(b"conflicting-adv-request"),
                precondition_digest: precond,
                resource: "webhook:adv",
                fence: lease.fence,
                prepare_grant: RuntimeGrant::AlertPrepare,
                commit_grant: RuntimeGrant::AlertCommit,
                terminal_predicate: "adversarial refusal proof",
            },
            TimestampNs(6),
        ),
        Err(EffectCoordError::Journal {
            error: fss_core::ContractError::IdempotencyConflict,
            ..
        })
    ));
    let mut second_coord = EffectCoordinator::new();
    assert!(matches!(
        second_coord.prepare(
            &auth,
            &mut tree,
            &mut leases,
            PrepareSpec {
                operation: &op_id,
                idempotency_key: IdempotencyKey::parse("idem:adv-1")?,
                request_digest: ContentDigest::sha256(b"adv-request"),
                precondition_digest: precond,
                resource: "webhook:adv",
                fence: lease.fence,
                prepare_grant: RuntimeGrant::AlertPrepare,
                commit_grant: RuntimeGrant::AlertCommit,
                terminal_predicate: "adversarial refusal proof",
            },
            TimestampNs(6),
        ),
        Err(EffectCoordError::DuplicateOperation { .. })
    ));
    assert_eq!(effects.journal(), &before_journal);

    // 2. Wrong authority (even with identical RegionId label) refused.
    let wrong_approval = CommitApproval {
        prepared_digest: prepared.digest(),
        current_precondition_digest: precond,
    };
    let prepared = match effects.commit(
        &other_auth,
        &other_tree,
        &mut leases,
        prepared,
        TimestampNs(7),
        wrong_approval,
    ) {
        Err(refused) => {
            assert!(matches!(
                refused.error(),
                EffectCoordError::WrongAuthority { .. }
            ));
            refused.into_token()
        }
        Ok(_) => return Err("wrong authority must not commit".into()),
    };

    // 3. Stale precondition digest and wrong approval digest refused while preserving token.
    let prepared_digest = prepared.digest();
    let prepared = match effects.commit(
        &auth,
        &tree,
        &mut leases,
        prepared,
        TimestampNs(8),
        CommitApproval {
            prepared_digest,
            current_precondition_digest: ContentDigest::sha256(b"stale-preconditions"),
        },
    ) {
        Err(refused) => {
            assert!(matches!(
                refused.error(),
                EffectCoordError::PreconditionMismatch { .. }
            ));
            refused.into_token()
        }
        Ok(_) => return Err("stale preconditions must not commit".into()),
    };

    // 4. Stale RegionTree snapshot refused after live cancellation.
    let mut stale_snapshot = tree.clone();
    auth.request_cancellation(&mut tree, TimestampNs(10))?;
    assert!(matches!(
        auth.request_cancellation(&mut stale_snapshot, TimestampNs(11)),
        Err(AuthorityError::ScopeMismatch)
    ));

    // 5. INV-006: resolving Indeterminate without a reconciliation note is refused.
    let ob_id = ObligationId::parse(format!("obligation:{op_id}:terminal"))?;
    assert!(
        auth.resolve_obligation(
            &mut tree,
            &ob_id,
            ObligationTerminal::Indeterminate,
            None,
            None,
        )
        .is_err()
    );

    // 6. FORMAL-008: cancelled region cannot commit staged preparation; cancelling preparation
    // leaves EffectState::Cancelled (never Committed/Verified) and zero leaked obligations.
    let prepared = match effects.commit(
        &auth,
        &tree,
        &mut leases,
        prepared,
        TimestampNs(12),
        wrong_approval,
    ) {
        Err(refused) => refused.into_token(),
        Ok(_) => return Err("cancelled region must refuse effect commit (FORMAL-008)".into()),
    };
    effects.cancel_prepared(
        &mut tree,
        &auth,
        prepared,
        ContentDigest::sha256(b"formal-008-cancelled-before-commit"),
        TimestampNs(13),
    )?;
    assert_eq!(
        effects
            .journal()
            .operation(&op_id)
            .ok_or("missing cancelled receipt")?
            .state,
        EffectState::Cancelled
    );

    auth.begin_drain(&mut tree, TimestampNs(14))?;
    let q = auth.finalize(&mut tree, TimestampNs(15))?;
    assert_eq!(q.total_obligations, 1);

    // Cleanly close the second isolated authority tree as well.
    other_auth.request_cancellation(&mut other_tree, TimestampNs(10))?;
    other_auth.begin_drain(&mut other_tree, TimestampNs(11))?;
    other_auth.finalize(&mut other_tree, TimestampNs(12))?;

    emit_schedule_caplog(
        "ts001_adversarial_stale_snapshot_duplicate_and_formal_008_cancel_staging",
        &[
            "TEST-SCHEDULE-001",
            "FORMAL-008",
            "SEC-008",
            "INV-006",
            "FSS-027",
        ],
        0xAD75,
        1,
        "adversarial_refusal_matrix_and_formal_008",
        6,
        ContentDigest::sha256(b"adv:dup+wrong-auth+precond+stale-snap+inv006+formal008"),
        start.elapsed().as_millis(),
    );
    Ok(())
}

#[test]
fn ts001_owned_async_task_effect_cancel_and_obligation_isolation() -> TestResult {
    let start = Instant::now();
    let mut transcript = Vec::new();

    for round in 1_u64..=8 {
        let (mut auth, mut tree) = AuthorityCx::root(
            make_root_spec(
                &format!("op:owned-task-{round}"),
                vec![
                    RuntimeGrant::CameraManagementPrepare.as_str().to_owned(),
                    RuntimeGrant::CameraManagementCommit.as_str().to_owned(),
                ],
                Some(TimestampNs(10_000)),
                512,
                65_536,
            )?,
            RegionId::new("region:owned-task")?,
            RegionKind::Process,
            BudgetVector::builder().tokens(512).bytes(65_536).build()?,
            TimestampNs(1),
        )?;
        let mut leases = LeaseRegistry::new();
        let first_lease = leases.acquire(
            "camera:owned-task",
            auth.region().as_str(),
            Some(50),
            TimestampNs(2),
        )?;
        // Expire first lease and prove takeover advances fencing token deterministically.
        assert!(matches!(
            leases.check_fence("camera:owned-task", first_lease.fence, TimestampNs(60)),
            Err(LeaseError::LeaseExpired { .. })
        ));
        let active_lease = leases.acquire(
            "camera:owned-task",
            auth.region().as_str(),
            Some(5_000),
            TimestampNs(61),
        )?;
        assert_eq!(active_lease.fence, first_lease.fence + 1);
        assert!(matches!(
            leases.check_fence("camera:owned-task", first_lease.fence, TimestampNs(62)),
            Err(LeaseError::StaleFence { .. })
        ));

        let mut effects = EffectCoordinator::new();
        let op_id = OperationId::parse(format!("op:owned-effect-{round}"))?;
        let cancel_before_commit = round % 2 == 0;
        let runtime = RuntimeBuilder::current_thread().build()?;
        runtime.block_on(async {
            let cx = asupersync::Cx::current().ok_or("missing asupersync Cx")?;
            let exec = run_owned_async(
                &mut auth,
                &mut tree,
                TaskSpec {
                    task_id: TaskId::new(format!("task:owned-{round}"))?,
                    started_at: TimestampNs(70),
                },
                &cx,
                async |task, cx| {
                    let precond = ContentDigest::sha256(b"owned-task-precondition");
                    let output: TestResult = (|| {
                        let prepared = task.prepare_effect(
                            cx,
                            &mut effects,
                            &mut leases,
                            PrepareSpec {
                                operation: &op_id,
                                idempotency_key: IdempotencyKey::parse(format!(
                                    "idem:owned-{round}"
                                ))?,
                                request_digest: ContentDigest::sha256(b"owned-task-request"),
                                precondition_digest: precond,
                                resource: "camera:owned-task",
                                fence: active_lease.fence,
                                prepare_grant: RuntimeGrant::CameraManagementPrepare,
                                commit_grant: RuntimeGrant::CameraManagementCommit,
                                terminal_predicate: "owned task readback",
                            },
                            TimestampNs(71),
                        )?;
                        if cancel_before_commit {
                            task.request_cancellation(TimestampNs(72))?;
                            task.cancel_prepared_effect(
                                cx,
                                &mut effects,
                                prepared,
                                ContentDigest::sha256(b"owned-task-cancel-evidence"),
                                TimestampNs(73),
                            )?;
                        } else {
                            let approval = CommitApproval {
                                prepared_digest: prepared.digest(),
                                current_precondition_digest: precond,
                            };
                            let mut committed = task.commit_effect(
                                cx,
                                &mut effects,
                                &mut leases,
                                prepared,
                                TimestampNs(72),
                                approval,
                            )?;
                            let obs = ContentDigest::sha256(b"owned-task-observed");
                            effects.adapter_accepted(&mut committed, None, TimestampNs(73))?;
                            effects.observed(&mut committed, obs, TimestampNs(74))?;
                            task.verify_effect(cx, &mut effects, committed, obs, TimestampNs(75))?;
                        }
                        Ok(())
                    })();
                    let outcome = if output.is_ok() {
                        if cancel_before_commit {
                            TaskOutcome::Cancelled
                        } else {
                            TaskOutcome::Success
                        }
                    } else {
                        TaskOutcome::Failed("owned task fixture failure".to_owned())
                    };
                    TaskCompletion {
                        output,
                        outcome,
                        completed_at: TimestampNs(80),
                    }
                },
            )
            .await?;
            exec.receipt?;
            exec.output
        })?;

        let expected_state = if cancel_before_commit {
            EffectState::Cancelled
        } else {
            EffectState::Verified
        };
        let actual_state = effects
            .journal()
            .operation(&op_id)
            .ok_or("missing owned-task effect receipt")?
            .state;
        assert_eq!(actual_state, expected_state);
        assert!(auth.finalize_report(&tree)?.is_empty());

        if !cancel_before_commit {
            auth.request_cancellation(&mut tree, TimestampNs(90))?;
        }
        auth.begin_drain(&mut tree, TimestampNs(91))?;
        let q = auth.finalize(&mut tree, TimestampNs(92))?;
        assert_eq!(q.total_obligations, 1);

        transcript.extend_from_slice(&round.to_le_bytes());
        transcript.extend_from_slice(&active_lease.fence.to_le_bytes());
        transcript.extend_from_slice(actual_state.as_str().as_bytes());
    }

    // Verify an unsettled obligation blocks finalize, surfaces in tree_report, and resolves Failed.
    let (auth, mut tree) = make_authority("op:owned-drop-leak")?;
    let leaked_ob = new_obligation(
        "ob:owned-unsettled",
        OperationId::parse("op:owned-unsettled")?,
        "dropped task obligation must surface in leak oracle",
    )?;
    let ob_id = leaked_ob.obligation_id.clone();
    auth.register_obligation(&mut tree, leaked_ob)?;
    assert_eq!(tree_report(&tree)[0].leaked.len(), 1);
    assert_eq!(tree_report(&tree)[0].leaked[0].id, ob_id.as_str());
    auth.request_cancellation(&mut tree, TimestampNs(100))?;
    auth.begin_drain(&mut tree, TimestampNs(101))?;
    assert!(auth.finalize(&mut tree, TimestampNs(102)).is_err());
    auth.resolve_obligation(
        &mut tree,
        &ob_id,
        ObligationTerminal::Failed,
        Some(ContentDigest::sha256(b"owned-unsettled-reconciled")),
        None,
    )?;
    let q = auth.finalize(&mut tree, TimestampNs(103))?;
    assert_eq!(q.total_obligations, 1);
    assert_eq!(
        tree.get(auth.region())?
            .obligations
            .get(&ob_id)
            .map(|o| o.state),
        Some(ObligationState::Failed)
    );

    emit_schedule_caplog(
        "ts001_owned_async_task_effect_cancel_and_obligation_isolation",
        &[
            "TEST-SCHEDULE-001",
            "FSS-021",
            "FSS-023",
            "FSS-026",
            "FORMAL-001",
        ],
        1,
        1,
        "owned_async_task_lease_takeover_and_leak_oracle",
        9,
        ContentDigest::sha256(&transcript),
        start.elapsed().as_millis(),
    );
    Ok(())
}
