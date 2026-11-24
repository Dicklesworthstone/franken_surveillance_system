#![forbid(unsafe_code)]
//! FSS-150 (`fss-x4a.14.21`): Deterministic reference, property, fault-matrix, and real-kernel
//! E2E contract suite for `fss_model_ir::scheduler::ModelScheduler`.
//!
//! Couples `ModelScheduler` directly to the real production `ScalarExecutor`, `OptimizedGraph`,
//! `ExecThreads`, `StaticDispatchReceipt`, and `ArenaSlotPlan` under `#![forbid(unsafe_code)]`.

use std::collections::BTreeMap;
use std::time::Instant;

use fss_core::{ContentDigest, Generation, ResourcePressure, TimestampNs};
use fss_model_ir::{
    ArenaPlanConfig, ArenaSlotPlan, AttrValue, AttributeMap, BackendRoute, DegradationReason,
    GraphNode, HardFloorPolicy, HostPressureSnapshot, JobPriorityClass, JobState,
    MODEL_SCHEDULER_RECEIPT_DOMAIN, MemoryPlan, MemoryPlanLimits, ModelIrGraph, ModelIrVersion,
    ModelJobSpec, ModelScheduler, OpCode, RecoveryGuidance, SchedulerDecisionReceipt,
    SchedulerError, TelemetryHealth, TensorPort, TerminalOutcome, ThermalBand, ThermalThresholds,
    encode_canonical_model_ir,
};
use fss_tensor::{DType, Shape, Tensor};

#[path = "../../fss-reference/src/scalar_executor.rs"]
pub mod scalar_executor;
pub use scalar_executor::{
    ExecBudget, ExecError, ExecOutcome, ScalarExecCx, ScalarExecutor, deterministic_sigmoid_f32,
};
#[path = "../../fss-reference/src/optimized_executor.rs"]
pub mod optimized_executor;
use optimized_executor::{ExecThreads, OptimizedGraph, StaticDispatchReceipt};

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

fn default_policy() -> HardFloorPolicy {
    HardFloorPolicy {
        max_total_threads: 8,
        min_safety_threads: 2,
        warm_thread_cap: 6,
        hot_thread_cap: 4,
        critical_thread_cap: 2,
        max_queue_depth: 6,
        reserved_safety_queue_slots: 2,
        max_memory_bytes: 64 * 1024 * 1024,
        reserved_safety_memory_bytes: 16 * 1024 * 1024,
        min_batch_size: 1,
        max_batch_size: 4,
        max_telemetry_age_ns: 5_000_000_000,
        allow_scalar_fallback_under_pressure: true,
        thermal_thresholds: ThermalThresholds::default(),
    }
}

fn nominal_snapshot(ts: i128) -> HostPressureSnapshot {
    HostPressureSnapshot {
        observed_at: TimestampNs(ts),
        cpu_temp_mc: Some(55_000),
        thermal_sensor_available: true,
        memory_pressure: ResourcePressure::Nominal,
        cpu_pressure: ResourcePressure::Nominal,
        available_memory_bytes: 128 * 1024 * 1024,
    }
}

#[allow(clippy::too_many_arguments)]
fn make_job(
    id: &str,
    priority: JobPriorityClass,
    privacy_class: &str,
    submitted_ns: i128,
    deadline_ns: i128,
    opt_mem: u64,
    scalar_mem: u64,
    batch_key: Option<&[u8]>,
) -> ModelJobSpec {
    ModelJobSpec {
        job_id: id.to_owned(),
        model_root: ContentDigest::sha256(b"model:yolox-nano"),
        model_generation: Generation(5),
        preprocess_generation: ContentDigest::sha256(b"preproc:v1"),
        calibration_generation: Some(ContentDigest::sha256(b"cal:v1")),
        privacy_class: privacy_class.to_owned(),
        priority,
        optimized_memory_bytes: opt_mem,
        scalar_memory_bytes: scalar_mem,
        estimated_work_nodes: 210,
        submitted_at: TimestampNs(submitted_ns),
        deadline_at: TimestampNs(deadline_ns),
        preferred_threads: 8,
        batch_compatible_key: batch_key.map(ContentDigest::sha256),
    }
}

#[test]
fn invalid_policies_and_specs_fail_closed() {
    let start = Instant::now();
    let mut bad_caps = default_policy();
    bad_caps.hot_thread_cap = 7;
    assert!(matches!(
        ModelScheduler::new(bad_caps),
        Err(SchedulerError::InvalidPolicy(_))
    ));

    let mut bad_floor = default_policy();
    bad_floor.critical_thread_cap = 1;
    assert!(matches!(
        ModelScheduler::new(bad_floor),
        Err(SchedulerError::InvalidPolicy(_))
    ));

    let mut bad_thermal = default_policy();
    bad_thermal.thermal_thresholds = ThermalThresholds {
        warm_mc: 85_000,
        hot_mc: 80_000,
        critical_mc: 95_000,
    };
    assert!(matches!(
        ModelScheduler::new(bad_thermal),
        Err(SchedulerError::InvalidPolicy(_))
    ));

    let mut bad_mem = default_policy();
    bad_mem.reserved_safety_memory_bytes = bad_mem.max_memory_bytes + 1;
    assert!(matches!(
        ModelScheduler::new(bad_mem),
        Err(SchedulerError::InvalidPolicy(_))
    ));

    let mut sched = ModelScheduler::new(default_policy()).expect("valid policy");
    let snap = nominal_snapshot(1_000);
    let mut bad_job = make_job(
        "",
        JobPriorityClass::StandardDetection,
        "zone:front",
        1_000,
        10_000,
        1024,
        512,
        None,
    );
    assert!(matches!(
        sched.submit(bad_job.clone(), &snap, TimestampNs(1_000)),
        Err(SchedulerError::InvalidJobSpec(_))
    ));
    bad_job.job_id = "ok".into();
    bad_job.deadline_at = TimestampNs(500);
    assert!(matches!(
        sched.submit(bad_job, &snap, TimestampNs(1_000)),
        Err(SchedulerError::InvalidJobSpec(_))
    ));

    emit_caplog(
        "fss150_invalid_policies_and_specs_fail_closed",
        start.elapsed().as_millis(),
        "{\"invalid_policies_refused\":4,\"invalid_specs_refused\":2}",
    );
}

#[test]
fn hard_floors_protect_safety_critical_under_background_flood_and_critical_thermal() {
    let start = Instant::now();
    let policy = default_policy();
    let mut sched = ModelScheduler::new(policy).expect("valid policy");
    let nom = nominal_snapshot(10_000);

    for i in 0..4 {
        let job = make_job(
            &format!("bg-{i}"),
            JobPriorityClass::BackgroundEnrichment,
            "zone:yard",
            10_000 + i,
            50_000_000_000,
            4 * 1024 * 1024,
            2 * 1024 * 1024,
            Some(b"shape:416"),
        );
        let rec = sched
            .submit(job, &nom, TimestampNs(10_000 + i))
            .expect("submit bg");
        rec.verify().expect("receipt valid");
        assert_eq!(rec.resulting_state, JobState::Queued);
    }

    let bg_overflow = make_job(
        "bg-overflow",
        JobPriorityClass::BackgroundEnrichment,
        "zone:yard",
        10_010,
        50_000_000_000,
        4 * 1024 * 1024,
        2 * 1024 * 1024,
        Some(b"shape:416"),
    );
    let overflow_rec = sched
        .submit(bg_overflow, &nom, TimestampNs(10_010))
        .expect("submit overflow");
    overflow_rec.verify().expect("receipt valid");
    assert_eq!(overflow_rec.resulting_state, JobState::Deferred);
    assert_eq!(
        overflow_rec.recovery_guidance,
        RecoveryGuidance::RetryAfterBackoff
    );

    let crit = HostPressureSnapshot {
        observed_at: TimestampNs(20_000),
        cpu_temp_mc: Some(95_000),
        thermal_sensor_available: true,
        memory_pressure: ResourcePressure::Constrained,
        cpu_pressure: ResourcePressure::Critical,
        available_memory_bytes: 64 * 1024 * 1024,
    };

    assert!(
        sched
            .dispatch_next(&crit, TimestampNs(20_500))
            .expect("dispatch under crit")
            .is_none()
    );

    let urgent = make_job(
        "urgent-perimeter-1",
        JobPriorityClass::SafetyCritical,
        "zone:perimeter",
        20_600,
        50_000_000_000,
        8 * 1024 * 1024,
        4 * 1024 * 1024,
        None,
    );
    let admit_rec = sched
        .submit(urgent, &crit, TimestampNs(20_600))
        .expect("admit urgent");
    admit_rec.verify().expect("receipt valid");
    assert_eq!(admit_rec.resulting_state, JobState::Queued);

    let batch = sched
        .dispatch_next(&crit, TimestampNs(20_700))
        .expect("dispatch urgent")
        .expect("safety-critical must dispatch under critical thermal");
    batch.receipt.verify().expect("dispatch receipt valid");
    assert_eq!(batch.jobs.len(), 1);
    assert_eq!(batch.jobs[0].job_id, "urgent-perimeter-1");
    assert_eq!(batch.assigned_threads, policy.min_safety_threads);
    assert_eq!(batch.receipt.effective_thermal_band, ThermalBand::Critical);
    assert!(
        batch
            .receipt
            .degradations
            .contains(&DegradationReason::ThermalCritical)
    );
    assert!(
        batch
            .receipt
            .degradations
            .contains(&DegradationReason::CpuPressureCritical)
    );

    let done = sched
        .complete(
            "urgent-perimeter-1",
            TerminalOutcome::Completed {
                output_digest: ContentDigest::sha256(b"det:urgent"),
            },
            &crit,
            TimestampNs(21_000),
        )
        .expect("complete urgent");
    done.verify().expect("done receipt valid");
    assert_eq!(done.resulting_state, JobState::Completed);
    assert_eq!(sched.active_count(), 0);
    assert_eq!(sched.queued_count(), 4);
    assert_eq!(sched.reserved_memory_bytes(), 4 * 4 * 1024 * 1024);

    emit_caplog(
        "fss150_hard_floors_protect_safety_critical_under_critical_thermal",
        start.elapsed().as_millis(),
        &format!(
            "{{\"safety_threads\":{},\"bg_deferred\":true,\"receipt_digest\":\"{}\"}}",
            batch.assigned_threads, batch.receipt.receipt_digest
        ),
    );
}

#[test]
fn stale_missing_and_clock_skewed_telemetry_clamp_to_safe_baseline() {
    let start = Instant::now();
    let policy = default_policy();
    let mut sched = ModelScheduler::new(policy).expect("policy");

    let cases = [
        (
            "stale",
            HostPressureSnapshot {
                observed_at: TimestampNs(1_000),
                cpu_temp_mc: Some(40_000),
                thermal_sensor_available: true,
                memory_pressure: ResourcePressure::Nominal,
                cpu_pressure: ResourcePressure::Nominal,
                available_memory_bytes: 128 * 1024 * 1024,
            },
            TimestampNs(10_000_001_000),
            TelemetryHealth::Stale,
            DegradationReason::StaleTelemetry,
        ),
        (
            "missing",
            HostPressureSnapshot {
                observed_at: TimestampNs(20_000_000_000),
                cpu_temp_mc: None,
                thermal_sensor_available: false,
                memory_pressure: ResourcePressure::Nominal,
                cpu_pressure: ResourcePressure::Nominal,
                available_memory_bytes: 128 * 1024 * 1024,
            },
            TimestampNs(20_000_000_100),
            TelemetryHealth::MissingSensor,
            DegradationReason::MissingThermalSensor,
        ),
        (
            "skew",
            HostPressureSnapshot {
                observed_at: TimestampNs(35_000_000_000),
                cpu_temp_mc: Some(42_000),
                thermal_sensor_available: true,
                memory_pressure: ResourcePressure::Nominal,
                cpu_pressure: ResourcePressure::Nominal,
                available_memory_bytes: 128 * 1024 * 1024,
            },
            TimestampNs(30_000_000_000),
            TelemetryHealth::ClockSkewed,
            DegradationReason::ClockSkewedTelemetry,
        ),
    ];

    for (tag, snap, now, expected_health, expected_deg) in cases {
        let bg = make_job(
            &format!("bg-{tag}"),
            JobPriorityClass::BackgroundEnrichment,
            "zone:yard",
            now.0,
            now.0 + 10_000_000,
            2 * 1024 * 1024,
            1024 * 1024,
            Some(b"shape:416"),
        );
        let bg_rec = sched.submit(bg, &snap, now).expect("submit bg");
        assert_eq!(bg_rec.resulting_state, JobState::Deferred);
        assert_eq!(bg_rec.telemetry_health, expected_health);
        assert!(bg_rec.degradations.contains(&expected_deg));

        for idx in 0..2 {
            let std_job = make_job(
                &format!("std-{tag}-{idx}"),
                JobPriorityClass::StandardDetection,
                "zone:driveway",
                now.0,
                now.0 + 10_000_000,
                2 * 1024 * 1024,
                1024 * 1024,
                Some(b"shape:416"),
            );
            let r = sched.submit(std_job, &snap, now).expect("submit std");
            assert_eq!(r.resulting_state, JobState::Queued);
        }
        let batch = sched
            .dispatch_next(&snap, now)
            .expect("dispatch")
            .expect("must dispatch single clamped job");
        assert_eq!(batch.jobs.len(), 1, "{tag}: must clamp batch to 1");
        assert_eq!(batch.assigned_threads, policy.min_safety_threads);
        assert_eq!(batch.receipt.telemetry_health, expected_health);
        assert!(batch.receipt.effective_thermal_band >= ThermalBand::Hot);
        assert!(batch.receipt.degradations.contains(&expected_deg));
        assert!(
            batch
                .receipt
                .degradations
                .contains(&DegradationReason::BatchClampedToSingle)
        );
        sched
            .cancel(&batch.jobs[0].job_id, &snap, now)
            .expect("cancel active");
        let second = sched
            .dispatch_next(&snap, now)
            .expect("dispatch 2")
            .expect("second job");
        sched
            .cancel(&second.jobs[0].job_id, &snap, now)
            .expect("cancel second");
    }
    assert_eq!(sched.reserved_memory_bytes(), 0);
    assert_eq!(sched.queued_count(), 0);
    assert_eq!(sched.active_count(), 0);

    emit_caplog(
        "fss150_telemetry_anomalies_clamp_to_safe_baseline",
        start.elapsed().as_millis(),
        "{\"anomalies_verified\":3,\"batch_clamped\":1,\"zero_leak\":true}",
    );
}

#[test]
fn privacy_isolated_batching_scalar_fallback_idempotency_crash_and_tamper() {
    let start = Instant::now();
    let policy = default_policy();
    let mut sched = ModelScheduler::new(policy).expect("policy");
    let model_root = ContentDigest::sha256(b"model:yolox-nano");
    sched.pin_active_generation(model_root, Generation(5));

    let nom = nominal_snapshot(1_000);

    let mut stale_job = make_job(
        "stale-gen",
        JobPriorityClass::StandardDetection,
        "privacy:public",
        1_000,
        10_000_000,
        2 * 1024 * 1024,
        1024 * 1024,
        Some(b"k1"),
    );
    stale_job.model_generation = Generation(4);
    let stale_rec = sched
        .submit(stale_job, &nom, TimestampNs(1_000))
        .expect("stale submit");
    assert_eq!(stale_rec.resulting_state, JobState::Rejected);
    assert_eq!(
        stale_rec.recovery_guidance,
        RecoveryGuidance::RebaseGeneration
    );

    let pub1 = make_job(
        "pub-1",
        JobPriorityClass::StandardDetection,
        "privacy:public",
        1_000,
        10_000_000,
        2 * 1024 * 1024,
        1024 * 1024,
        Some(b"k1"),
    );
    let pub2 = make_job(
        "pub-2",
        JobPriorityClass::StandardDetection,
        "privacy:public",
        1_001,
        10_000_000,
        2 * 1024 * 1024,
        1024 * 1024,
        Some(b"k1"),
    );
    let priv1 = make_job(
        "priv-1",
        JobPriorityClass::StandardDetection,
        "privacy:bedroom",
        1_002,
        10_000_000,
        2 * 1024 * 1024,
        1024 * 1024,
        Some(b"k1"),
    );
    let r1 = sched
        .submit(pub1.clone(), &nom, TimestampNs(1_000))
        .expect("pub1");
    let r1_dup = sched.submit(pub1, &nom, TimestampNs(1_000)).expect("dup");
    assert_eq!(r1.receipt_digest, r1_dup.receipt_digest);
    let mut conflicting = pub2.clone();
    conflicting.job_id = "pub-1".into();
    assert!(matches!(
        sched.submit(conflicting, &nom, TimestampNs(1_001)),
        Err(SchedulerError::DuplicateJobConflict { .. })
    ));

    sched.submit(pub2, &nom, TimestampNs(1_001)).expect("pub2");
    sched
        .submit(priv1, &nom, TimestampNs(1_002))
        .expect("priv1");

    let batch_pub = sched
        .dispatch_next(&nom, TimestampNs(1_100))
        .expect("dispatch pub")
        .expect("pub batch");
    assert_eq!(batch_pub.jobs.len(), 2);
    assert!(
        batch_pub
            .jobs
            .iter()
            .all(|j| j.privacy_class == "privacy:public")
    );
    assert_eq!(batch_pub.backend_route, BackendRoute::OptimizedCpuV1);

    let crash_receipts = sched.record_host_crash(&nom, TimestampNs(1_500));
    assert_eq!(crash_receipts.len(), 3);
    assert_eq!(sched.job_state("pub-1"), Some(JobState::Indeterminate));
    assert_eq!(sched.job_state("pub-2"), Some(JobState::Indeterminate));
    assert_eq!(sched.job_state("priv-1"), Some(JobState::Deferred));
    assert_eq!(sched.indeterminate_count(), 2);
    assert_eq!(sched.reserved_memory_bytes(), 0);

    let abs_rec = sched
        .reconcile_indeterminate(
            "pub-1",
            TerminalOutcome::Abstained {
                reason: "low contrast; abstained without claiming absence".into(),
            },
            &nom,
            TimestampNs(1_600),
        )
        .expect("reconcile abstained");
    assert_eq!(abs_rec.resulting_state, JobState::Abstained);
    let quar_rec = sched
        .reconcile_indeterminate(
            "pub-2",
            TerminalOutcome::Quarantined {
                reason: "non-finite box coordinate".into(),
            },
            &nom,
            TimestampNs(1_601),
        )
        .expect("reconcile quarantined");
    assert_eq!(quar_rec.resulting_state, JobState::Quarantined);
    assert_eq!(
        quar_rec.recovery_guidance,
        RecoveryGuidance::EscalateOperator
    );
    assert_eq!(sched.indeterminate_count(), 0);

    let priv1_retry = make_job(
        "priv-1",
        JobPriorityClass::StandardDetection,
        "privacy:bedroom",
        1_002,
        10_000_000,
        2 * 1024 * 1024,
        1024 * 1024,
        Some(b"k1"),
    );
    let retry_rec = sched
        .submit(priv1_retry, &nom, TimestampNs(1_700))
        .expect("retry deferred");
    assert_eq!(retry_rec.resulting_state, JobState::Queued);

    let crit_mem = HostPressureSnapshot {
        observed_at: TimestampNs(2_000),
        cpu_temp_mc: Some(72_000),
        thermal_sensor_available: true,
        memory_pressure: ResourcePressure::Critical,
        cpu_pressure: ResourcePressure::Elevated,
        available_memory_bytes: 12 * 1024 * 1024,
    };
    let urgent_fb = make_job(
        "urgent-scalar-fb",
        JobPriorityClass::SafetyCritical,
        "privacy:perimeter",
        2_000,
        10_000_000,
        10 * 1024 * 1024,
        3 * 1024 * 1024,
        None,
    );
    sched
        .submit(urgent_fb, &crit_mem, TimestampNs(2_000))
        .expect("submit urgent fb");
    let fb_batch = sched
        .dispatch_next(&crit_mem, TimestampNs(2_100))
        .expect("dispatch fb")
        .expect("scalar fallback batch");
    assert_eq!(
        fb_batch.backend_route,
        BackendRoute::ScalarReferenceFallback
    );
    assert_eq!(fb_batch.reserved_memory_bytes, 3 * 1024 * 1024);
    assert!(
        fb_batch
            .receipt
            .degradations
            .contains(&DegradationReason::ScalarFallbackUnderPressure)
    );

    let mut tampered = fb_batch.receipt.clone();
    assert_eq!(
        MODEL_SCHEDULER_RECEIPT_DOMAIN,
        "fss.model_scheduler_receipt.v1"
    );
    tampered.assigned_threads += 1;
    assert_eq!(tampered.verify(), Err(SchedulerError::ReceiptTampered));

    emit_caplog(
        "fss150_privacy_isolation_crash_reconcile_and_tamper_detection",
        start.elapsed().as_millis(),
        &format!(
            "{{\"domain\":\"{MODEL_SCHEDULER_RECEIPT_DOMAIN}\",\"privacy_batch\":2,\"indeterminate_reconciled\":2,\"tamper_detected\":true}}"
        ),
    );
}

#[test]
fn scheduled_thermal_hard_floor_and_scalar_fallback_execute_real_kernels_bit_identically() {
    let start = Instant::now();
    let model_gen = Generation(150);
    let mut attrs = AttributeMap::new();
    attrs.insert("strides".into(), AttrValue::IntList(vec![1, 1]));
    attrs.insert("padding".into(), AttrValue::IntList(vec![1, 1, 1, 1]));
    attrs.insert("dilations".into(), AttrValue::IntList(vec![1, 1]));
    attrs.insert("groups".into(), AttrValue::Int(1));

    let graph = ModelIrGraph::new_validated(
        "graph:fss150_real_detector_block",
        ModelIrVersion::V2,
        model_gen,
        vec![
            TensorPort::new(
                "x",
                DType::F32,
                Shape::new(&[1, 8, 8, 8]).unwrap(),
                model_gen,
            )
            .unwrap(),
            TensorPort::new(
                "w",
                DType::F32,
                Shape::new(&[16, 8, 3, 3]).unwrap(),
                model_gen,
            )
            .unwrap(),
            TensorPort::new("b", DType::F32, Shape::new(&[16]).unwrap(), model_gen).unwrap(),
        ],
        vec![
            TensorPort::new(
                "y",
                DType::F32,
                Shape::new(&[1, 16, 8, 8]).unwrap(),
                model_gen,
            )
            .unwrap(),
        ],
        vec![
            GraphNode::new(
                "conv0",
                OpCode::Conv2d,
                "detector block conv",
                vec!["x".into(), "w".into(), "b".into()],
                vec!["c0".into()],
                attrs,
            )
            .unwrap(),
            GraphNode::new(
                "silu0",
                OpCode::Silu,
                "detector block silu",
                vec!["c0".into()],
                vec!["y".into()],
                AttributeMap::new(),
            )
            .unwrap(),
        ],
    )
    .expect("valid graph");

    // Derive real memory footprint from MemoryPlan + ArenaSlotPlan!
    let mem_plan = MemoryPlan::compile(&graph, MemoryPlanLimits::default()).expect("mem plan");
    let scratch = vec![0_usize; mem_plan.steps().len()];
    let arena =
        ArenaSlotPlan::compile(&mem_plan, &scratch, ArenaPlanConfig::default()).expect("arena");
    let scalar_mem_bytes = (arena.breakdown().total_reserved_bytes as u64).max(4096);
    let optimized_mem_bytes = scalar_mem_bytes.saturating_mul(4);

    let x_vals: Vec<f32> = (0..512).map(|i| ((i % 13) as f32 - 6.0) * 0.125).collect();
    let w_vals: Vec<f32> = (0..16 * 8 * 9)
        .map(|i| ((i % 11) as f32 - 5.0) * 0.05)
        .collect();
    let b_vals: Vec<f32> = (0..16).map(|i| (i as f32 - 7.5) * 0.03).collect();
    let mut constants = BTreeMap::new();
    constants.insert("w".to_owned(), w_vals.clone());
    constants.insert("b".to_owned(), b_vals.clone());

    let cx = ScalarExecCx::new();
    let prepared = OptimizedGraph::prepare(&graph, &constants, &cx).expect("prepare opt");
    let scalar_dispatch =
        StaticDispatchReceipt::for_scalar_reference(&graph).expect("scalar dispatch");
    assert_ne!(
        prepared.decision_path_digest(),
        scalar_dispatch.decision_path_digest()
    );

    let x_t = Tensor::from_values(Shape::new(&[1, 8, 8, 8]).unwrap(), &x_vals, model_gen).unwrap();
    let w_t = Tensor::from_values(Shape::new(&[16, 8, 3, 3]).unwrap(), &w_vals, model_gen).unwrap();
    let b_t = Tensor::from_values(Shape::new(&[16]).unwrap(), &b_vals, model_gen).unwrap();

    let scalar_truth = ScalarExecutor::run(
        &graph,
        &[("x", x_t.clone()), ("w", w_t.clone()), ("b", b_t.clone())],
        ExecBudget::unlimited(),
        &cx,
    )
    .expect("scalar truth");
    let truth_bits: Vec<u32> = scalar_truth
        .get_output("y")
        .unwrap()
        .to_vec::<f32>()
        .unwrap()
        .into_iter()
        .map(f32::to_bits)
        .collect();
    let truth_digest = ContentDigest::sha256(
        &truth_bits
            .iter()
            .flat_map(|b| b.to_le_bytes())
            .collect::<Vec<_>>(),
    );

    let model_root =
        ContentDigest::sha256(&encode_canonical_model_ir(&graph).expect("canonical ir"));
    let policy = HardFloorPolicy {
        max_total_threads: 4,
        min_safety_threads: 2,
        warm_thread_cap: 3,
        hot_thread_cap: 2,
        critical_thread_cap: 2,
        max_queue_depth: 6,
        reserved_safety_queue_slots: 2,
        max_memory_bytes: optimized_mem_bytes * 16,
        reserved_safety_memory_bytes: optimized_mem_bytes * 2,
        min_batch_size: 1,
        max_batch_size: 4,
        max_telemetry_age_ns: 2_000_000_000,
        allow_scalar_fallback_under_pressure: true,
        thermal_thresholds: ThermalThresholds::default(),
    };
    let mut sched = ModelScheduler::new(policy).expect("policy");
    sched.pin_active_generation(model_root, model_gen);

    // 1. Critical thermal -> SafetyCritical dispatches at hard floor (2 threads) on OptimizedCpuV1.
    let crit_thermal = HostPressureSnapshot {
        observed_at: TimestampNs(10_000),
        cpu_temp_mc: Some(95_000),
        thermal_sensor_available: true,
        memory_pressure: ResourcePressure::Elevated,
        cpu_pressure: ResourcePressure::Critical,
        available_memory_bytes: optimized_mem_bytes * 8,
    };
    let safety_opt = ModelJobSpec {
        job_id: "real-safety-opt".into(),
        model_root,
        model_generation: model_gen,
        preprocess_generation: ContentDigest::sha256(b"preproc:v1"),
        calibration_generation: None,
        privacy_class: "zone:perimeter".into(),
        priority: JobPriorityClass::SafetyCritical,
        optimized_memory_bytes: optimized_mem_bytes,
        scalar_memory_bytes: scalar_mem_bytes,
        estimated_work_nodes: graph.node_count() as u64,
        submitted_at: TimestampNs(10_000),
        deadline_at: TimestampNs(60_000_000_000),
        preferred_threads: 4,
        batch_compatible_key: None,
    };
    sched
        .submit(safety_opt, &crit_thermal, TimestampNs(10_000))
        .expect("submit opt");
    let d_opt = sched
        .dispatch_next(&crit_thermal, TimestampNs(10_100))
        .expect("dispatch opt")
        .expect("must dispatch");
    assert_eq!(d_opt.backend_route, BackendRoute::OptimizedCpuV1);
    assert_eq!(d_opt.assigned_threads, policy.min_safety_threads);

    let (opt_out, opt_report) = prepared
        .run_threaded(
            &[("x", x_t.clone())],
            ExecBudget::unlimited(),
            ExecThreads::new(d_opt.assigned_threads).expect("threads"),
            &cx,
        )
        .expect("run threaded");
    assert_eq!(opt_report.threads_requested, policy.min_safety_threads);
    let opt_bits: Vec<u32> = opt_out
        .get_output("y")
        .unwrap()
        .to_vec::<f32>()
        .unwrap()
        .into_iter()
        .map(f32::to_bits)
        .collect();
    assert_eq!(opt_bits, truth_bits);
    sched
        .complete(
            "real-safety-opt",
            TerminalOutcome::Completed {
                output_digest: truth_digest,
            },
            &crit_thermal,
            TimestampNs(10_200),
        )
        .expect("complete opt");

    // 2. Critical memory pressure -> routes to ScalarReferenceFallback, runs real ScalarExecutor.
    let crit_mem = HostPressureSnapshot {
        observed_at: TimestampNs(20_000),
        cpu_temp_mc: Some(74_000),
        thermal_sensor_available: true,
        memory_pressure: ResourcePressure::Critical,
        cpu_pressure: ResourcePressure::Elevated,
        available_memory_bytes: optimized_mem_bytes * 4,
    };
    let safety_fb = ModelJobSpec {
        job_id: "real-safety-fb".into(),
        model_root,
        model_generation: model_gen,
        preprocess_generation: ContentDigest::sha256(b"preproc:v1"),
        calibration_generation: None,
        privacy_class: "zone:perimeter".into(),
        priority: JobPriorityClass::SafetyCritical,
        optimized_memory_bytes: optimized_mem_bytes,
        scalar_memory_bytes: scalar_mem_bytes,
        estimated_work_nodes: graph.node_count() as u64,
        submitted_at: TimestampNs(20_000),
        deadline_at: TimestampNs(60_000_000_000),
        preferred_threads: 4,
        batch_compatible_key: None,
    };
    sched
        .submit(safety_fb, &crit_mem, TimestampNs(20_000))
        .expect("submit fb");
    let d_fb = sched
        .dispatch_next(&crit_mem, TimestampNs(20_100))
        .expect("dispatch fb")
        .expect("must dispatch fb");
    assert_eq!(d_fb.backend_route, BackendRoute::ScalarReferenceFallback);
    assert_eq!(d_fb.reserved_memory_bytes, scalar_mem_bytes);

    let fb_out = ScalarExecutor::run(
        &graph,
        &[("x", x_t), ("w", w_t), ("b", b_t)],
        ExecBudget::unlimited(),
        &cx,
    )
    .expect("scalar fb");
    let fb_bits: Vec<u32> = fb_out
        .get_output("y")
        .unwrap()
        .to_vec::<f32>()
        .unwrap()
        .into_iter()
        .map(f32::to_bits)
        .collect();
    assert_eq!(fb_bits, truth_bits);
    sched
        .complete(
            "real-safety-fb",
            TerminalOutcome::Completed {
                output_digest: truth_digest,
            },
            &crit_mem,
            TimestampNs(20_200),
        )
        .expect("complete fb");
    assert_eq!(sched.reserved_memory_bytes(), 0);

    emit_caplog(
        "fss150_real_kernels_hard_floor_and_scalar_fallback_bit_identical",
        start.elapsed().as_millis(),
        &format!(
            "{{\"opt_threads\":{},\"scalar_fallback_bytes\":{},\"bit_identical\":true,\"zero_leak\":true}}",
            d_opt.assigned_threads, d_fb.reserved_memory_bytes
        ),
    );
}

#[test]
fn property_random_workload_conserves_memory_slots_and_safety_floor() {
    let start = Instant::now();
    let policy = default_policy();
    let mut sched = ModelScheduler::new(policy).expect("policy");
    let mut state: u64 = 0xF551_5001;
    let mut next = || -> u64 {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };

    let mut receipts_verified = 0_usize;
    let mut active_ids: Vec<String> = Vec::new();
    let mut indet_ids: Vec<String> = Vec::new();
    let mut now_ns: i128 = 1_000_000;

    for step in 0..200_u64 {
        now_ns += 500_000;
        let temp_mc = match next() % 5 {
            0 => Some(50_000),
            1 => Some(74_000),
            2 => Some(86_000),
            3 => Some(96_000),
            _ => None,
        };
        let obs_offset = match next() % 6 {
            0 => 9_000_000_000_i128, // stale
            1 => -10_000_i128,       // clock skew
            _ => 10_000_i128,        // fresh
        };
        let snap = HostPressureSnapshot {
            observed_at: TimestampNs(now_ns - obs_offset),
            cpu_temp_mc: temp_mc,
            thermal_sensor_available: temp_mc.is_some(),
            memory_pressure: match next() % 4 {
                0 => ResourcePressure::Nominal,
                1 => ResourcePressure::Elevated,
                2 => ResourcePressure::Constrained,
                _ => ResourcePressure::Critical,
            },
            cpu_pressure: match next() % 4 {
                0 => ResourcePressure::Nominal,
                1 => ResourcePressure::Elevated,
                2 => ResourcePressure::Constrained,
                _ => ResourcePressure::Critical,
            },
            available_memory_bytes: 64 * 1024 * 1024,
        };

        let mut verify_receipt = |r: &SchedulerDecisionReceipt| {
            r.verify().expect("every receipt must verify");
            receipts_verified += 1;
        };

        match next() % 5 {
            0 | 1 => {
                let prio = match next() % 4 {
                    0 => JobPriorityClass::SafetyCritical,
                    1 => JobPriorityClass::InteractiveAlert,
                    2 => JobPriorityClass::StandardDetection,
                    _ => JobPriorityClass::BackgroundEnrichment,
                };
                let priv_cls = if next() % 2 == 0 {
                    "privacy:public"
                } else {
                    "privacy:private"
                };
                let job = make_job(
                    &format!("prop-job-{step}"),
                    prio,
                    priv_cls,
                    now_ns,
                    now_ns + 50_000_000,
                    4 * 1024 * 1024,
                    2 * 1024 * 1024,
                    Some(b"k"),
                );
                let r = sched
                    .submit(job, &snap, TimestampNs(now_ns))
                    .expect("submit");
                verify_receipt(&r);
            }
            2 => {
                if let Some(batch) = sched
                    .dispatch_next(&snap, TimestampNs(now_ns))
                    .expect("dispatch")
                {
                    verify_receipt(&batch.receipt);
                    if batch.jobs[0].priority == JobPriorityClass::SafetyCritical {
                        assert!(batch.assigned_threads >= policy.min_safety_threads);
                    }
                    for j in batch.jobs {
                        active_ids.push(j.job_id);
                    }
                }
            }
            3 => {
                if let Some(id) = active_ids.pop() {
                    let r = if next() % 3 == 0 {
                        sched
                            .cancel(&id, &snap, TimestampNs(now_ns))
                            .expect("cancel")
                    } else {
                        sched
                            .complete(
                                &id,
                                TerminalOutcome::Completed {
                                    output_digest: ContentDigest::sha256(id.as_bytes()),
                                },
                                &snap,
                                TimestampNs(now_ns),
                            )
                            .expect("complete")
                    };
                    verify_receipt(&r);
                }
            }
            _ => {
                if !active_ids.is_empty() && next() % 4 == 0 {
                    let recs = sched.record_host_crash(&snap, TimestampNs(now_ns));
                    for r in &recs {
                        verify_receipt(r);
                        if r.resulting_state == JobState::Indeterminate {
                            indet_ids.extend(r.job_ids.iter().cloned());
                        }
                    }
                    active_ids.clear();
                } else if let Some(id) = indet_ids.pop() {
                    let r = sched
                        .reconcile_indeterminate(
                            &id,
                            TerminalOutcome::Abstained {
                                reason: "reconciled after crash".into(),
                            },
                            &snap,
                            TimestampNs(now_ns),
                        )
                        .expect("reconcile");
                    verify_receipt(&r);
                }
            }
        }

        // Global conservation invariants at EVERY step!
        assert!(sched.reserved_memory_bytes() <= policy.max_memory_bytes);
        assert!(sched.queued_count() <= policy.max_queue_depth);
    }

    // Final drain and reconciliation must restore all counters and reservations to exact zero.
    let final_snap = nominal_snapshot(now_ns + 1_000);
    let final_now = TimestampNs(now_ns + 1_000);
    for id in active_ids.drain(..) {
        sched
            .cancel(&id, &final_snap, final_now)
            .expect("drain active");
    }
    for r in sched.record_host_crash(&final_snap, final_now) {
        if r.resulting_state == JobState::Indeterminate {
            indet_ids.extend(r.job_ids);
        }
    }
    for id in indet_ids.drain(..) {
        sched
            .reconcile_indeterminate(
                &id,
                TerminalOutcome::Failed {
                    reason: "final drain".into(),
                },
                &final_snap,
                final_now,
            )
            .expect("reconcile final");
    }
    assert_eq!(sched.reserved_memory_bytes(), 0);
    assert_eq!(sched.queued_count(), 0);
    assert_eq!(sched.active_count(), 0);
    assert_eq!(sched.indeterminate_count(), 0);

    emit_caplog(
        "fss150_property_200_step_conservation_and_hard_floors",
        start.elapsed().as_millis(),
        &format!("{{\"steps\":200,\"receipts_verified\":{receipts_verified},\"zero_leak\":true}}"),
    );
}
