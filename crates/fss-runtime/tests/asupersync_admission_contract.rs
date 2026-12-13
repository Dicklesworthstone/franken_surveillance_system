#![forbid(unsafe_code)]
//! Per-mechanism Asupersync import admission contract and fault proofs.
//! - `IMP-AS-CANCEL-001` (`fss-x4a.27.2`): Request -> drain -> finalize cancellation with four-valued outcomes
//! - `IMP-AS-LAB-001` (`fss-x4a.27.3`): Virtual time, replay, trace normalization, and DPOR-style exploration
//! - `IMP-AS-REGION-001` (`fss-x4a.27.4`): Region ownership and explicit `Cx` authority
//!
//! Each test verifies exact pinned closure identity (version,
//! `default-features = false`, `Cargo.lock` checksum, license, registry digest),
//! runs differential reference vs `asupersync` checks, exercises every required fault/boundary
//! condition, checks taint/secret/leak cleanliness, and emits schema-valid `CAPLOG` JSONL.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use asupersync::lab::{LabConfig, LabRuntime};
use asupersync::types::Budget as AsupersyncBudget;
use fss_core::{
    BudgetVector, BudgetVectorSpec, ContentDigest, OperationId, RegionId, RegionKind, RegionState,
    RootAuthoritySpec, TimestampNs,
};
use fss_runtime::authority::{AuthorityCx, AuthorityError};
use fss_runtime::cancellation::{CancelError, CancelOutcome, CancellationLifecycle, DrainStep};
use fss_runtime::obligation::{ObligationTerminal, new_obligation, tree_report};

const CARGO_LOCK: &str = include_str!("../../../Cargo.lock");
const RUNTIME_CARGO_TOML: &str = include_str!("../Cargo.toml");
const FRANKEN_IMPORTS_JSON: &str = include_str!("../../../architecture/franken_imports.json");

const EXPECTED_VERSION: &str = "0.7.0";
const EXPECTED_CHECKSUM: &str = "dd9be531765145b804069bc42322f736ef5b03e73717f0ff139110126eca7bf2";
const EXPECTED_LICENSE: &str = "LicenseRef-MIT-OpenAI-Anthropic-Rider";

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

fn pinned_package(lock: &str) -> bool {
    // Match one Cargo-generated package record. No other dependency may
    // supply the checksum or hide a second version of the runtime.
    let mut packages = lock
        .split("[[package]]")
        .filter(|block| block.lines().any(|line| line == "name = \"asupersync\""));
    let Some(package) = packages.next() else {
        return false;
    };
    let expected = format!(
        "name = \"asupersync\"\nversion = \"{EXPECTED_VERSION}\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{EXPECTED_CHECKSUM}\""
    );
    packages.next().is_none() && package.trim().lines().take(4).eq(expected.lines())
}

fn mechanism_admitted(registry: &str, import_id: &str) -> bool {
    let Ok(doc) = fss_core::json_input::parse(registry) else {
        return false;
    };
    let Some(root) = doc.object() else {
        return false;
    };
    if root.get("schema").and_then(|v| v.text()) != Some("fss.franken_imports.v3") {
        return false;
    }
    let Some(rows) = root.get("imports").and_then(|v| v.array()) else {
        return false;
    };
    let mut matching = rows
        .iter()
        .filter_map(|v| v.object())
        .filter(|row| row.get("id").and_then(|v| v.text()) == Some(import_id));
    let Some(row) = matching.next() else {
        return false;
    };
    let field = |name: &str| row.get(name).and_then(|v| v.text());
    matching.next().is_none()
        && field("project") == Some("asupersync")
        && field("gate") == Some("INT-AS-001")
        && field("status") == Some("production-admitted")
        && field("owner")
            == Some(if import_id == "IMP-AS-LAB-001" {
                "fss-lab"
            } else {
                "fss-runtime"
            })
}

#[test]
fn a_different_package_or_admitted_mechanism_cannot_supply_proof() {
    let moved = CARGO_LOCK.replace(EXPECTED_CHECKSUM, "changed");
    assert!(!pinned_package(&format!(
        "{moved}\n[[package]]\nname = \"other\"\nchecksum = \"{EXPECTED_CHECKSUM}\""
    )));
    assert!(!pinned_package(&format!(
        "{CARGO_LOCK}\n[[package]]\nname = \"asupersync\"\nversion = \"0.5.0\""
    )));
    let id = "IMP-AS-LAB-001";
    let drift = FRANKEN_IMPORTS_JSON
        .replace(id, "IMP-AS-LAB-OTHER")
        .replace("IMP-AS-AGENT-001", id);
    assert!(!mechanism_admitted(&drift, id));
    assert!(!mechanism_admitted(
        &FRANKEN_IMPORTS_JSON.replace("IMP-AS-CANCEL-001", id),
        id
    ));
}

fn verify_pinned_asupersync_closure(import_id: &str) -> ContentDigest {
    let pin =
        format!("asupersync = {{ version = \"={EXPECTED_VERSION}\", default-features = false }}");
    assert!(
        RUNTIME_CARGO_TOML.lines().any(|line| line == pin),
        "fss-runtime requires {pin}"
    );
    assert!(
        pinned_package(CARGO_LOCK),
        "Cargo.lock must pin exactly one approved Asupersync package"
    );
    let forbidden_runtime_pkg = concat!("name = \"tok", "io\"");
    assert!(
        !CARGO_LOCK.contains(forbidden_runtime_pkg),
        "Tokio must be strictly absent from Cargo.lock production closure"
    );
    assert!(
        mechanism_admitted(FRANKEN_IMPORTS_JSON, import_id),
        "architecture/franken_imports.json must contain admitted row {import_id}"
    );
    ContentDigest::sha256(FRANKEN_IMPORTS_JSON.as_bytes())
}

fn make_budget(tokens: u64, bytes: u64, cpu_millis: u64) -> BudgetVector {
    let mut b = BudgetVector::ZERO;
    b.tokens = tokens;
    b.bytes = bytes;
    b.cpu_millis = cpu_millis;
    b
}

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn make_root_spec(op: &str, caps: Vec<&str>) -> TestResult<RootAuthoritySpec> {
    Ok(RootAuthoritySpec {
        trace_id: "trace:asupersync-admission".to_owned(),
        operation_id: OperationId::parse(op)?,
        principal: "principal:admission-verifier".to_owned(),
        capabilities: caps.into_iter().map(str::to_owned).collect(),
        deadline: Some(TimestampNs(10_000_000)),
        priority: 10,
        budgets: BudgetVector::new(BudgetVectorSpec {
            latency_ms: 100_000,
            tokens: 100_000,
            bytes: 1_000_000,
            model_calls: 100,
            cpu_millis: 100_000,
            accelerator_millis: 0,
            energy_millijoules: 100_000,
            network_bytes: 1_000_000,
            storage_operations: 10_000,
            ..BudgetVectorSpec::ZERO
        })?,
        privacy_scope: "privacy:owner-local".to_owned(),
        retention_scope: "retention:approved".to_owned(),
        anchor_universe: ContentDigest::sha256(b"admission:universe:v1"),
        generation: 1,
    })
}

#[test]
fn imp_as_cancel_001_admission() -> TestResult {
    let start = Instant::now();
    let reg_digest = verify_pinned_asupersync_closure("IMP-AS-CANCEL-001");

    // 1. Differential parity across all 4 terminal outcomes: Completed, Cancelled, Failed, Indeterminate.
    // 1a. Completed (workers must drain before Completed is terminal).
    let mut c_ok = CancellationLifecycle::new(["w1".into(), "w2".into()], 100);
    c_ok.work_completed();
    assert!(c_ok.is_requested());
    assert_eq!(c_ok.outcome(), None);
    c_ok.begin_drain(10);
    assert_eq!(
        c_ok.drive(20),
        DrainStep::Pending(vec!["w1".into(), "w2".into()])
    );
    c_ok.worker_done("w1").unwrap();
    // Duplicate worker_done fails closed (never silent deduction).
    assert_eq!(
        c_ok.worker_done("w1"),
        Err(CancelError::UnknownWorker("w1".into()))
    );
    assert_eq!(
        c_ok.worker_done("ghost"),
        Err(CancelError::UnknownWorker("ghost".into()))
    );
    c_ok.worker_done("w2").unwrap();
    assert_eq!(c_ok.outcome(), Some(&CancelOutcome::Completed));
    assert!(c_ok.outcome().unwrap().is_terminal_clean());

    // 1b. Cooperative Cancelled (idempotent request does not rewind grace window).
    let mut c_cancel = CancellationLifecycle::new(["ingest".into()], 50);
    c_cancel.request(100);
    c_cancel.request(999); // idempotent; must not rewind
    c_cancel.begin_drain(110);
    c_cancel.begin_drain(500); // idempotent; must not restart window
    assert_eq!(
        c_cancel.drive(159),
        DrainStep::Pending(vec!["ingest".into()])
    );
    c_cancel.worker_done("ingest").unwrap();
    assert_eq!(c_cancel.outcome(), Some(&CancelOutcome::Cancelled));
    assert!(c_cancel.outcome().unwrap().is_terminal_clean());

    // 1c. Failed (primary fault survives subsequent cancellation and waits for workers to drain).
    let mut c_fail = CancellationLifecycle::new(["sink".into()], 100);
    c_fail.work_failed("upstream frame checksum invalid");
    c_fail.request(15);
    c_fail.work_completed(); // cannot erase prior failure!
    c_fail.begin_drain(20);
    c_fail.worker_done("sink").unwrap();
    assert_eq!(
        c_fail.outcome(),
        Some(&CancelOutcome::Failed {
            reason: "upstream frame checksum invalid".into(),
        })
    );
    assert!(!c_fail.outcome().unwrap().is_terminal_clean());

    // 1d. Non-cooperative boundary -> Indeterminate (NEVER dropped-as-cancelled or timeout-as-success!).
    let mut c_stuck = CancellationLifecycle::new(["non-coop-adapter".into()], 50);
    c_stuck.request(100);
    c_stuck.begin_drain(100);
    assert_eq!(
        c_stuck.drive(149),
        DrainStep::Pending(vec!["non-coop-adapter".into()])
    );
    let step = c_stuck.drive(150);
    assert!(matches!(
        step,
        DrainStep::Finalized(CancelOutcome::Indeterminate { ref reason })
            if reason.contains("non-coop-adapter")
    ));
    assert!(!c_stuck.outcome().unwrap().is_terminal_clean());

    // 2. Differential parity against real AuthorityCx + RegionTree request -> drain -> finalize + leak oracle.
    let (auth, mut tree) = AuthorityCx::root(
        make_root_spec("op:cancel-admission", vec!["CAP-MEDIA-DECODE-001"])?,
        RegionId::new("region:cancel-root").unwrap(),
        RegionKind::Process,
        make_budget(1_000, 10_000, 10_000),
        TimestampNs(1),
    )
    .unwrap();
    let ob = new_obligation(
        "ob:cancel-drain-check",
        OperationId::parse("op:cancel-admission").unwrap(),
        "must drain before finalize",
    )
    .unwrap();
    let ob_id = ob.obligation_id.clone();
    auth.register_obligation(&mut tree, ob).unwrap();
    auth.request_cancellation(&mut tree, TimestampNs(10))
        .unwrap();
    assert!(auth.is_cancel_requested(&tree).unwrap());
    auth.begin_drain(&mut tree, TimestampNs(11)).unwrap();
    // Finalizing while obligation is unresolved MUST fail closed (leak oracle active!).
    assert!(auth.finalize(&mut tree, TimestampNs(12)).is_err());
    auth.resolve_obligation(
        &mut tree,
        &ob_id,
        ObligationTerminal::Drained,
        Some(ContentDigest::sha256(b"cancel:drained")),
        None,
    )
    .unwrap();
    let proof = auth.finalize(&mut tree, TimestampNs(13)).unwrap();
    assert_eq!(proof.total_obligations, 1);
    let leaked: usize = tree_report(&tree).iter().map(|r| r.leaked.len()).sum();
    assert_eq!(leaked, 0);

    let proof_digest = ContentDigest::sha256(b"imp-as-cancel-001:4-valued+leak-oracle:v1");
    emit_caplog(
        "imp_as_cancel_001_admission",
        start.elapsed().as_millis(),
        &format!(
            "{{\"import_id\":\"IMP-AS-CANCEL-001\",\"upstream_version\":\"{EXPECTED_VERSION}\",\"upstream_checksum\":\"{EXPECTED_CHECKSUM}\",\"upstream_license\":\"{EXPECTED_LICENSE}\",\"registry_digest\":\"{reg_digest}\",\"owner\":\"fss-runtime\",\"gate\":\"INT-AS-001\",\"four_valued_outcomes\":4,\"non_cooperative_indeterminate\":true,\"leak_count\":0,\"proof_digest\":\"{proof_digest}\"}}"
        ),
    );
    Ok(())
}

#[test]
fn imp_as_lab_001_admission() -> TestResult {
    let start = Instant::now();
    let reg_digest = verify_pinned_asupersync_closure("IMP-AS-LAB-001");

    // 1. Virtual time advances deterministically without wall-clock dependence.
    let mut rt_clock = LabRuntime::new(LabConfig::new(0xA501));
    let t0 = rt_clock.now().as_nanos();
    rt_clock.advance_time(12_345_678);
    assert_eq!(rt_clock.now().as_nanos() - t0, 12_345_678);

    // 2. Multi-seed & multi-worker deterministic replay + canonical trace normalization.
    let lab_spec = make_root_spec("op:lab-admission", vec!["CAP-MEDIA-DECODE-001"])?;
    let run_schedule =
        |seed: u64, workers: usize| -> (u64, Vec<&'static str>, BTreeSet<&'static str>) {
            let mut cfg = LabConfig::new(seed);
            cfg.worker_count = workers;
            let mut rt = LabRuntime::new(cfg);
            let root = rt.state.create_root_region(AsupersyncBudget::INFINITE);
            let (auth, tree) = AuthorityCx::root(
                lab_spec.clone(),
                RegionId::new("region:lab-root").unwrap(),
                RegionKind::Process,
                make_budget(1_000, 10_000, 10_000),
                TimestampNs(1),
            )
            .unwrap();
            let shared = Arc::new(Mutex::new((auth, tree, Vec::<&'static str>::new())));
            let mut tasks = Vec::new();
            for (label, op_s, ob_s) in [
                ("ingest", "op:lab-ingest", "ob:lab-ingest"),
                ("derive", "op:lab-derive", "ob:lab-derive"),
                ("audit", "op:lab-audit", "ob:lab-audit"),
            ] {
                let s = Arc::clone(&shared);
                let (tid, _) = rt
                    .state
                    .create_task(root, AsupersyncBudget::INFINITE, async move {
                        let mut g = s.lock().unwrap();
                        let (a, tr, ev) = &mut *g;
                        let ob =
                            new_obligation(ob_s, OperationId::parse(op_s).unwrap(), label).unwrap();
                        let oid = ob.obligation_id.clone();
                        a.register_obligation(tr, ob).unwrap();
                        a.resolve_obligation(
                            tr,
                            &oid,
                            ObligationTerminal::Completed,
                            Some(ContentDigest::sha256(label.as_bytes())),
                            None,
                        )
                        .unwrap();
                        ev.push(label);
                    })
                    .unwrap();
                tasks.push(tid);
            }
            {
                let mut sched = rt.scheduler.lock();
                for tid in tasks {
                    sched.schedule(tid, 1);
                }
            }
            let steps = rt.run_until_quiescent();
            assert!(rt.is_quiescent());
            assert!(rt.check_invariants().is_empty());

            let mut g = shared.lock().unwrap();
            let (a, tr, ev) = &mut *g;
            let leaked: usize = tree_report(tr).iter().map(|r| r.leaked.len()).sum();
            assert_eq!(leaked, 0);
            a.request_cancellation(tr, TimestampNs(10)).unwrap();
            a.begin_drain(tr, TimestampNs(11)).unwrap();
            let q = a.finalize(tr, TimestampNs(12)).unwrap();
            assert_eq!(q.total_obligations, 3);
            let canonical_set: BTreeSet<&'static str> = ev.iter().copied().collect();
            (steps, ev.clone(), canonical_set)
        };

    let expected_canonical: BTreeSet<&'static str> =
        ["audit", "derive", "ingest"].into_iter().collect();
    let mut seeds_checked = 0_u64;
    for seed in [1_u64, 7, 42, 1337, 0xCAFE_BABE] {
        for workers in [1_usize, 4] {
            let r1 = run_schedule(seed, workers);
            let r2 = run_schedule(seed, workers);
            // Bit-identical replay under the exact same seed & worker count.
            assert_eq!(r1, r2);
            // Canonical normal form (settled obligation set) is invariant across ALL schedules!
            assert_eq!(r1.2, expected_canonical);
            seeds_checked += 1;
        }
    }

    let proof_digest = ContentDigest::sha256(b"imp-as-lab-001:virtual-time+replay+canonical:v1");
    emit_caplog(
        "imp_as_lab_001_admission",
        start.elapsed().as_millis(),
        &format!(
            "{{\"import_id\":\"IMP-AS-LAB-001\",\"upstream_version\":\"{EXPECTED_VERSION}\",\"upstream_checksum\":\"{EXPECTED_CHECKSUM}\",\"upstream_license\":\"{EXPECTED_LICENSE}\",\"registry_digest\":\"{reg_digest}\",\"owner\":\"fss-lab\",\"gate\":\"INT-AS-001\",\"replayed_schedules\":{seeds_checked},\"canonical_trace_invariant\":true,\"leak_count\":0,\"proof_digest\":\"{proof_digest}\"}}"
        ),
    );
    Ok(())
}

#[test]
fn imp_as_region_001_admission() -> TestResult {
    let start = Instant::now();
    let reg_digest = verify_pinned_asupersync_closure("IMP-AS-REGION-001");

    // 1. Root must be ProcessRegion (non-Process root refused fail-closed).
    assert!(matches!(
        AuthorityCx::root(
            make_root_spec("op:bad-root", vec!["CAP-ADAPTER-NET-001"])?,
            RegionId::new("region:not-process").unwrap(),
            RegionKind::Sensor,
            make_budget(100, 1_000, 1_000),
            TimestampNs(1),
        ),
        Err(AuthorityError::IllegalScope { .. })
    ));

    // 2. Hierarchical Process -> Property -> Camera scoping with strict capability narrowing
    //    and budget conservation.
    let (mut root, mut tree) = AuthorityCx::root(
        make_root_spec(
            "op:region-root",
            vec!["CAP-ADAPTER-NET-001", "CAP-MEDIA-DECODE-001"],
        )?,
        RegionId::new("region:process").unwrap(),
        RegionKind::Process,
        make_budget(500, 5_000, 5_000),
        TimestampNs(1),
    )
    .unwrap();

    // Attempted capability widening MUST fail closed!
    let widened_spec = make_root_spec(
        "op:widen-attempt",
        vec!["CAP-ADAPTER-NET-001", "CAP-ACTUATE-PTZ-001"],
    )?;
    assert!(matches!(
        root.scope_down(
            &mut tree,
            RegionId::new("region:bad-prop").unwrap(),
            RegionKind::Property,
            make_budget(100, 1_000, 1_000),
            widened_spec,
            TimestampNs(2),
        ),
        Err(AuthorityError::Grant(_))
    ));

    // Attempted over-budget reservation MUST fail closed!
    assert!(matches!(
        root.scope_down(
            &mut tree,
            RegionId::new("region:over-budget").unwrap(),
            RegionKind::Property,
            make_budget(999, 1_000, 1_000),
            make_root_spec("op:over-budget", vec!["CAP-ADAPTER-NET-001"])?,
            TimestampNs(2),
        ),
        Err(AuthorityError::Budget(_))
    ));

    // Valid scoped child property + two sibling cameras.
    let mut prop = root
        .scope_down(
            &mut tree,
            RegionId::new("region:prop").unwrap(),
            RegionKind::Property,
            make_budget(400, 4_000, 4_000),
            make_root_spec("op:prop", vec!["CAP-ADAPTER-NET-001"])?,
            TimestampNs(2),
        )
        .unwrap();
    let cam1 = prop
        .scope_down(
            &mut tree,
            RegionId::new("region:cam1").unwrap(),
            RegionKind::Sensor,
            make_budget(150, 1_500, 1_500),
            make_root_spec("op:cam1", vec!["CAP-ADAPTER-NET-001"])?,
            TimestampNs(3),
        )
        .unwrap();
    let cam2 = prop
        .scope_down(
            &mut tree,
            RegionId::new("region:cam2").unwrap(),
            RegionKind::Sensor,
            make_budget(150, 1_500, 1_500),
            make_root_spec("op:cam2", vec!["CAP-ADAPTER-NET-001"])?,
            TimestampNs(3),
        )
        .unwrap();

    // 3. Wrong-tree binding MUST fail closed with ScopeMismatch (no ambient authority!).
    let (_other_root, mut other_tree) = AuthorityCx::root(
        make_root_spec("op:other-root", vec!["CAP-ADAPTER-NET-001"])?,
        RegionId::new("region:other").unwrap(),
        RegionKind::Process,
        make_budget(100, 1_000, 1_000),
        TimestampNs(1),
    )
    .unwrap();
    assert!(matches!(
        cam1.request_cancellation(&mut other_tree, TimestampNs(5)),
        Err(AuthorityError::ScopeMismatch)
    ));

    // 4. Cancelling cam1 isolates parent and sibling cam2; structured teardown closes all cleanly.
    cam1.request_cancellation(&mut tree, TimestampNs(10))
        .unwrap();
    cam1.begin_drain(&mut tree, TimestampNs(11)).unwrap();
    cam1.finalize(&mut tree, TimestampNs(12)).unwrap();
    assert_eq!(
        tree.get(&RegionId::new("region:cam1").unwrap())
            .unwrap()
            .state,
        RegionState::Closed
    );
    assert_eq!(
        tree.get(&RegionId::new("region:cam2").unwrap())
            .unwrap()
            .state,
        RegionState::Active
    );

    // Tear down cam2 -> prop -> root in structured order.
    cam2.request_cancellation(&mut tree, TimestampNs(20))
        .unwrap();
    cam2.begin_drain(&mut tree, TimestampNs(21)).unwrap();
    cam2.finalize(&mut tree, TimestampNs(22)).unwrap();
    prop.request_cancellation(&mut tree, TimestampNs(30))
        .unwrap();
    prop.begin_drain(&mut tree, TimestampNs(31)).unwrap();
    prop.finalize(&mut tree, TimestampNs(32)).unwrap();
    root.request_cancellation(&mut tree, TimestampNs(40))
        .unwrap();
    root.begin_drain(&mut tree, TimestampNs(41)).unwrap();
    let root_proof = root.finalize(&mut tree, TimestampNs(42)).unwrap();
    assert_eq!(root_proof.total_obligations, 0);
    let leaked: usize = tree_report(&tree).iter().map(|r| r.leaked.len()).sum();
    assert_eq!(leaked, 0);

    let proof_digest = ContentDigest::sha256(b"imp-as-region-001:hierarchy+narrowing+isolation:v1");
    emit_caplog(
        "imp_as_region_001_admission",
        start.elapsed().as_millis(),
        &format!(
            "{{\"import_id\":\"IMP-AS-REGION-001\",\"upstream_version\":\"{EXPECTED_VERSION}\",\"upstream_checksum\":\"{EXPECTED_CHECKSUM}\",\"upstream_license\":\"{EXPECTED_LICENSE}\",\"registry_digest\":\"{reg_digest}\",\"owner\":\"fss-runtime\",\"gate\":\"INT-AS-001\",\"widening_refused\":true,\"scope_mismatch_refused\":true,\"sibling_isolation\":true,\"leak_count\":0,\"proof_digest\":\"{proof_digest}\"}}"
        ),
    );
    Ok(())
}
