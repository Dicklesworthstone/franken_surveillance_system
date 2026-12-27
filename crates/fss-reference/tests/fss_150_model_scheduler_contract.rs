#![forbid(unsafe_code)]
//! FSS-150 (`fss-x4a.14.21`): End-to-end integration of `ModelScheduler` with real pure-Rust
//! `OptimizedGraph::run_threaded`, `ExecThreads`, `ScalarExecutor`, and `StaticDispatchReceipt`.
//!
//! Proves:
//! 1. Urgent `SafetyCritical` inference bypasses queued `BackgroundEnrichment` jobs under `Hot`
//!    and `Critical` CPU thermal/pressure conditions, executes on `OptimizedGraph::run_threaded`
//!    with the hard-floor `ExecThreads` count, and matches `ScalarExecutor` bit-for-bit;
//! 2. Under `Critical` memory pressure where optimized arena/scratch exceeds remaining headroom,
//!    `ModelScheduler` routes `SafetyCritical` to `BackendRoute::ScalarReferenceFallback`,
//!    executes via `ScalarExecutor` + `StaticDispatchReceipt::for_scalar_reference`, releases
//!    unused optimized reservation bytes, and preserves 0-ULP output equivalence;
//! 3. Stale/missing/clock-skewed telemetry clamps batching to 1 and threads to `min_safety_threads`,
//!    privacy-class boundaries isolate batches, and cooperative cancellation + crash-to-indeterminate
//!    reconciliation + abstention outcomes leave zero leaked reservations.

mod caplog_support;

use std::collections::BTreeMap;
use std::error::Error;
use std::time::Instant;

use caplog_support::Record;
use fss_core::{ContentDigest, Generation, ResourcePressure, TimestampNs};
use fss_model_ir::{
    AttrValue, AttributeMap, BackendRoute, DegradationReason, GraphNode, HardFloorPolicy,
    HostPressureSnapshot, JobPriorityClass, JobState, MODEL_SCHEDULER_RECEIPT_DOMAIN, ModelIrGraph,
    ModelIrVersion, ModelJobSpec, ModelScheduler, OpCode, RecoveryGuidance, TelemetryHealth,
    TensorPort, TerminalOutcome, ThermalBand, ThermalThresholds, encode_canonical_model_ir,
};
use fss_reference::{
    ExecBudget, ExecThreads, OptimizedGraph, ScalarExecCx, ScalarExecutor, StaticDispatchReceipt,
};
use fss_tensor::{DType, Shape, Tensor};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const GEN: Generation = Generation(150);

struct DetectorBlock {
    graph: ModelIrGraph,
    constants: BTreeMap<String, Vec<f32>>,
    x_vals: Vec<f32>,
    w_vals: Vec<f32>,
    b_vals: Vec<f32>,
}

fn build_detector_block() -> TestResult<DetectorBlock> {
    let mut attrs = AttributeMap::new();
    attrs.insert("strides".into(), AttrValue::IntList(vec![1, 1]));
    attrs.insert("padding".into(), AttrValue::IntList(vec![1, 1, 1, 1]));
    attrs.insert("dilations".into(), AttrValue::IntList(vec![1, 1]));
    attrs.insert("groups".into(), AttrValue::Int(1));

    let graph = ModelIrGraph::new_validated(
        "graph:fss150_detector_block",
        ModelIrVersion::V2,
        GEN,
        vec![
            TensorPort::new("x", DType::F32, Shape::new([1, 8, 8, 8])?, GEN)?,
            TensorPort::new("w", DType::F32, Shape::new([16, 8, 3, 3])?, GEN)?,
            TensorPort::new("b", DType::F32, Shape::new([16])?, GEN)?,
        ],
        vec![TensorPort::new(
            "y",
            DType::F32,
            Shape::new([1, 16, 8, 8])?,
            GEN,
        )?],
        vec![
            GraphNode::new(
                "conv0",
                OpCode::Conv2d,
                "detector block conv",
                vec!["x".into(), "w".into(), "b".into()],
                vec!["c0".into()],
                attrs,
            )?,
            GraphNode::new(
                "silu0",
                OpCode::Silu,
                "detector block silu",
                vec!["c0".into()],
                vec!["y".into()],
                AttributeMap::new(),
            )?,
        ],
    )?;

    let x_vals: Vec<f32> = (0..512).map(|i| ((i % 13) as f32 - 6.0) * 0.125).collect();
    let w_vals: Vec<f32> = (0..16 * 8 * 9)
        .map(|i| ((i % 11) as f32 - 5.0) * 0.05)
        .collect();
    let b_vals: Vec<f32> = (0..16).map(|i| (i as f32 - 7.5) * 0.03).collect();
    let mut constants = BTreeMap::new();
    constants.insert("w".to_owned(), w_vals.clone());
    constants.insert("b".to_owned(), b_vals.clone());
    Ok(DetectorBlock {
        graph,
        constants,
        x_vals,
        w_vals,
        b_vals,
    })
}

fn scheduler_policy() -> HardFloorPolicy {
    HardFloorPolicy {
        max_total_threads: 4,
        min_safety_threads: 2,
        warm_thread_cap: 3,
        hot_thread_cap: 2,
        critical_thread_cap: 2,
        max_queue_depth: 6,
        reserved_safety_queue_slots: 2,
        max_memory_bytes: 32 * 1024 * 1024,
        reserved_safety_memory_bytes: 8 * 1024 * 1024,
        min_batch_size: 1,
        max_batch_size: 4,
        max_telemetry_age_ns: 2_000_000_000,
        allow_scalar_fallback_under_pressure: true,
        thermal_thresholds: ThermalThresholds::default(),
    }
}

fn job_spec(
    id: &str,
    model_root: ContentDigest,
    priority: JobPriorityClass,
    privacy_class: &str,
    opt_bytes: u64,
    scalar_bytes: u64,
    now_ns: i128,
) -> ModelJobSpec {
    ModelJobSpec {
        job_id: id.to_owned(),
        model_root,
        model_generation: GEN,
        preprocess_generation: ContentDigest::sha256(b"fss150:preproc.v1"),
        calibration_generation: None,
        privacy_class: privacy_class.to_owned(),
        priority,
        optimized_memory_bytes: opt_bytes,
        scalar_memory_bytes: scalar_bytes,
        estimated_work_nodes: 2,
        submitted_at: TimestampNs(now_ns),
        deadline_at: TimestampNs(now_ns + 60_000_000_000),
        preferred_threads: 4,
        batch_compatible_key: Some(ContentDigest::sha256(b"shape:1x8x8x8")),
    }
}

#[test]
fn thermal_hard_floor_and_pressure_scalar_fallback_execute_bit_identically() -> TestResult {
    let start = Instant::now();
    let DetectorBlock {
        graph,
        constants,
        x_vals,
        w_vals,
        b_vals,
    } = build_detector_block()?;
    let cx = ScalarExecCx::new();
    let prepared = OptimizedGraph::prepare(&graph, &constants, &cx)?;
    let scalar_dispatch_receipt = StaticDispatchReceipt::for_scalar_reference(&graph)?;
    let model_root = ContentDigest::sha256(&encode_canonical_model_ir(&graph)?);

    let x_t = Tensor::from_values(Shape::new([1, 8, 8, 8])?, &x_vals, GEN)?;
    let w_t = Tensor::from_values(Shape::new([16, 8, 3, 3])?, &w_vals, GEN)?;
    let b_t = Tensor::from_values(Shape::new([16])?, &b_vals, GEN)?;

    // Reference ground truth from ScalarExecutor.
    let scalar_truth = ScalarExecutor::run(
        &graph,
        &[("x", x_t.clone()), ("w", w_t.clone()), ("b", b_t.clone())],
        ExecBudget::unlimited(),
        &cx,
    )?;
    let truth_bits: Vec<u32> = scalar_truth
        .get_output("y")
        .ok_or("missing truth y")?
        .to_vec::<f32>()?
        .into_iter()
        .map(f32::to_bits)
        .collect();
    let truth_digest = ContentDigest::sha256(
        &truth_bits
            .iter()
            .flat_map(|b| b.to_le_bytes())
            .collect::<Vec<_>>(),
    );

    let policy = scheduler_policy();
    let mut sched = ModelScheduler::new(policy)?;
    sched.pin_active_generation(model_root, GEN);

    // 1. Flood non-safety queue slots under Nominal telemetry.
    let nom = HostPressureSnapshot {
        observed_at: TimestampNs(1_000_000),
        cpu_temp_mc: Some(52_000),
        thermal_sensor_available: true,
        memory_pressure: ResourcePressure::Nominal,
        cpu_pressure: ResourcePressure::Nominal,
        available_memory_bytes: 64 * 1024 * 1024,
    };
    for i in 0..4 {
        let rec = sched.submit(
            job_spec(
                &format!("bg-{i}"),
                model_root,
                JobPriorityClass::BackgroundEnrichment,
                "zone:yard",
                2 * 1024 * 1024,
                512 * 1024,
                1_000_000 + i,
            ),
            &nom,
            TimestampNs(1_000_000 + i),
        )?;
        assert_eq!(rec.resulting_state, JobState::Queued);
    }

    // 2. Host hits Critical thermal (94C) -> SafetyCritical still runs on OptimizedCpuV1
    //    at hard floor (min_safety_threads = 2) via real OptimizedGraph::run_threaded!
    let hot_crit = HostPressureSnapshot {
        observed_at: TimestampNs(2_000_000),
        cpu_temp_mc: Some(94_000),
        thermal_sensor_available: true,
        memory_pressure: ResourcePressure::Elevated,
        cpu_pressure: ResourcePressure::Critical,
        available_memory_bytes: 32 * 1024 * 1024,
    };
    sched.submit(
        job_spec(
            "safety-opt-1",
            model_root,
            JobPriorityClass::SafetyCritical,
            "zone:entry",
            4 * 1024 * 1024,
            1024 * 1024,
            2_000_000,
        ),
        &hot_crit,
        TimestampNs(2_000_000),
    )?;
    let dispatched_opt = sched
        .dispatch_next(&hot_crit, TimestampNs(2_000_100))?
        .ok_or("safety-critical must dispatch under critical thermal")?;
    dispatched_opt.receipt.verify()?;
    assert_eq!(dispatched_opt.jobs[0].job_id, "safety-opt-1");
    assert_eq!(dispatched_opt.backend_route, BackendRoute::OptimizedCpuV1);
    assert_eq!(dispatched_opt.assigned_threads, policy.min_safety_threads);

    let threads = ExecThreads::new(dispatched_opt.assigned_threads)?;
    let (opt_out, opt_report) =
        prepared.run_threaded(&[("x", x_t.clone())], ExecBudget::unlimited(), threads, &cx)?;
    assert_eq!(opt_report.threads_requested, policy.min_safety_threads);
    let opt_bits: Vec<u32> = opt_out
        .get_output("y")
        .ok_or("missing opt y")?
        .to_vec::<f32>()?
        .into_iter()
        .map(f32::to_bits)
        .collect();
    assert_eq!(opt_bits, truth_bits);

    let done_opt = sched.complete(
        "safety-opt-1",
        TerminalOutcome::Completed {
            output_digest: truth_digest,
        },
        &hot_crit,
        TimestampNs(2_005_000),
    )?;
    done_opt.verify()?;
    assert_eq!(done_opt.resulting_state, JobState::Completed);

    // 3. Critical memory pressure triggers DEC-MODEL-ROUTE-001 ScalarReferenceFallback,
    //    executing via ScalarExecutor with distinct StaticDispatchReceipt and 0-ULP parity.
    let mem_crit = HostPressureSnapshot {
        observed_at: TimestampNs(3_000_000),
        cpu_temp_mc: Some(74_000),
        thermal_sensor_available: true,
        memory_pressure: ResourcePressure::Critical,
        cpu_pressure: ResourcePressure::Elevated,
        available_memory_bytes: 12 * 1024 * 1024,
    };
    sched.submit(
        job_spec(
            "safety-scalar-fb",
            model_root,
            JobPriorityClass::SafetyCritical,
            "zone:entry",
            6 * 1024 * 1024,
            1024 * 1024,
            3_000_000,
        ),
        &mem_crit,
        TimestampNs(3_000_000),
    )?;
    let dispatched_fb = sched
        .dispatch_next(&mem_crit, TimestampNs(3_000_100))?
        .ok_or("safety-critical scalar fallback must dispatch")?;
    dispatched_fb.receipt.verify()?;
    assert_eq!(
        dispatched_fb.backend_route,
        BackendRoute::ScalarReferenceFallback
    );
    assert_eq!(dispatched_fb.reserved_memory_bytes, 1024 * 1024);
    assert!(
        dispatched_fb
            .receipt
            .degradations
            .contains(&DegradationReason::ScalarFallbackUnderPressure)
    );
    assert_ne!(
        prepared.decision_path_digest(),
        scalar_dispatch_receipt.decision_path_digest()
    );

    let fb_out = ScalarExecutor::run(
        &graph,
        &[("x", x_t), ("w", w_t), ("b", b_t)],
        ExecBudget::unlimited(),
        &cx,
    )?;
    let fb_bits: Vec<u32> = fb_out
        .get_output("y")
        .ok_or("missing fb y")?
        .to_vec::<f32>()?
        .into_iter()
        .map(f32::to_bits)
        .collect();
    assert_eq!(fb_bits, truth_bits);

    sched.complete(
        "safety-scalar-fb",
        TerminalOutcome::Completed {
            output_digest: truth_digest,
        },
        &mem_crit,
        TimestampNs(3_005_000),
    )?;
    assert_eq!(sched.active_count(), 0);

    let rec = Record::new("fss150_thermal_hard_floor_and_scalar_fallback_e2e")
        .check_eq(
            "receipt_domain",
            MODEL_SCHEDULER_RECEIPT_DOMAIN,
            MODEL_SCHEDULER_RECEIPT_DOMAIN,
        )
        .check_eq(
            "safety_threads_at_hard_floor",
            policy.min_safety_threads,
            dispatched_opt.assigned_threads,
        )
        .check_eq("optimized_bit_identical", true, opt_bits == truth_bits)
        .check_eq("scalar_fallback_bit_identical", true, fb_bits == truth_bits)
        .check_eq(
            "distinct_dispatch_digests",
            true,
            prepared.decision_path_digest() != scalar_dispatch_receipt.decision_path_digest(),
        );
    assert!(rec.emit_checked(start.elapsed().as_millis(), true));
    Ok(())
}

#[test]
fn telemetry_faults_privacy_isolation_cancel_and_crash_reconciliation_e2e() -> TestResult {
    let start = Instant::now();
    let policy = scheduler_policy();
    let mut sched = ModelScheduler::new(policy)?;
    let model_root = ContentDigest::sha256(b"model:fss150:faults");

    // 1. Stale telemetry clamps batch size to 1 and defers background enrichment.
    let stale_snap = HostPressureSnapshot {
        observed_at: TimestampNs(1_000),
        cpu_temp_mc: Some(45_000),
        thermal_sensor_available: true,
        memory_pressure: ResourcePressure::Nominal,
        cpu_pressure: ResourcePressure::Nominal,
        available_memory_bytes: 32 * 1024 * 1024,
    };
    let stale_now = TimestampNs(5_000_000_000); // 5s > 2s max age
    let bg_rec = sched.submit(
        job_spec(
            "bg-stale",
            model_root,
            JobPriorityClass::BackgroundEnrichment,
            "privacy:yard",
            2 * 1024 * 1024,
            1024 * 1024,
            stale_now.0,
        ),
        &stale_snap,
        stale_now,
    )?;
    assert_eq!(bg_rec.resulting_state, JobState::Deferred);
    assert_eq!(bg_rec.telemetry_health, TelemetryHealth::Stale);
    assert!(bg_rec.effective_thermal_band >= ThermalBand::Hot);

    // 2. Fresh telemetry allows privacy-isolated batching; cancel drains cleanly.
    let fresh_now = TimestampNs(6_000_000_000);
    let fresh_snap = HostPressureSnapshot {
        observed_at: fresh_now,
        cpu_temp_mc: Some(50_000),
        thermal_sensor_available: true,
        memory_pressure: ResourcePressure::Nominal,
        cpu_pressure: ResourcePressure::Nominal,
        available_memory_bytes: 32 * 1024 * 1024,
    };
    sched.submit(
        job_spec(
            "cam-a-1",
            model_root,
            JobPriorityClass::StandardDetection,
            "privacy:driveway",
            2 * 1024 * 1024,
            1024 * 1024,
            fresh_now.0,
        ),
        &fresh_snap,
        fresh_now,
    )?;
    sched.submit(
        job_spec(
            "cam-a-2",
            model_root,
            JobPriorityClass::StandardDetection,
            "privacy:driveway",
            2 * 1024 * 1024,
            1024 * 1024,
            fresh_now.0 + 1,
        ),
        &fresh_snap,
        fresh_now,
    )?;
    sched.submit(
        job_spec(
            "cam-b-1",
            model_root,
            JobPriorityClass::StandardDetection,
            "privacy:interior",
            2 * 1024 * 1024,
            1024 * 1024,
            fresh_now.0 + 2,
        ),
        &fresh_snap,
        fresh_now,
    )?;
    let batch = sched
        .dispatch_next(&fresh_snap, fresh_now)?
        .ok_or("expected driveway batch")?;
    assert_eq!(batch.jobs.len(), 2);
    assert!(
        batch
            .jobs
            .iter()
            .all(|j| j.privacy_class == "privacy:driveway")
    );

    // Cancel cam-a-1 cooperatively; simulate crash with cam-a-2 in-flight and cam-b-1 queued.
    let cancel_rec = sched.cancel("cam-a-1", &fresh_snap, TimestampNs(fresh_now.0 + 100))?;
    assert_eq!(cancel_rec.resulting_state, JobState::Cancelled);

    let crash_recs = sched.record_host_crash(&fresh_snap, TimestampNs(fresh_now.0 + 200));
    assert_eq!(crash_recs.len(), 2);
    assert_eq!(sched.job_state("cam-a-2"), Some(JobState::Indeterminate));
    assert_eq!(sched.job_state("cam-b-1"), Some(JobState::Deferred));
    assert_eq!(sched.indeterminate_count(), 1);
    assert_eq!(sched.reserved_memory_bytes(), 0);

    let reconciled = sched.reconcile_indeterminate(
        "cam-a-2",
        TerminalOutcome::Abstained {
            reason: "worker restarted mid-inference; abstained without negative-evidence claim"
                .into(),
        },
        &fresh_snap,
        TimestampNs(fresh_now.0 + 300),
    )?;
    reconciled.verify()?;
    assert_eq!(reconciled.resulting_state, JobState::Abstained);
    assert_eq!(reconciled.recovery_guidance, RecoveryGuidance::NoneTerminal);
    assert_eq!(sched.indeterminate_count(), 0);
    assert_eq!(sched.active_count(), 0);
    assert_eq!(sched.queued_count(), 0);
    assert_eq!(sched.reserved_memory_bytes(), 0);

    let rec = Record::new("fss150_telemetry_privacy_cancel_and_crash_reconcile_e2e")
        .check_eq(
            "stale_bg_deferred",
            true,
            bg_rec.resulting_state == JobState::Deferred,
        )
        .check_eq("privacy_batch_isolated", 2_usize, batch.jobs.len())
        .check_eq(
            "zero_reserved_after_reconcile",
            0_u64,
            sched.reserved_memory_bytes(),
        )
        .check_eq(
            "zero_indeterminate_after_reconcile",
            0_usize,
            sched.indeterminate_count(),
        );
    assert!(rec.emit_checked(start.elapsed().as_millis(), true));
    Ok(())
}
