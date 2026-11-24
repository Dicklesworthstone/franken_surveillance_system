#![forbid(unsafe_code)]
//! Machine model-runtime contract verification & adversarial proof suite
//! (`architecture/model_runtime_registry.json`):
//! - `MODEL-OPERATOR-001` (`fss-x4a.14.23.1`, `INT-FT-001`)
//! - `MODEL-PLAN-001` (`fss-x4a.14.23.2`, `INT-FT-002`)
//! - `MODEL-CPU-001` (`fss-x4a.14.23.3`, `INT-FT-003`)
//! - `MODEL-QUANT-001` (`fss-x4a.14.23.4`, `INT-FT-004`)
//! - `MODEL-ORACLE-001` (`fss-x4a.14.23.6`, `QL-MODEL-001`)

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use fss_core::effect::EffectAuthority;
use fss_core::{
    ContentDigest, Generation, ModelGeneration, OperationId, ResourcePressure, TimestampNs,
};
use fss_model_ir::canonical::compute_model_ir_digest;
use fss_model_ir::lifecycle::{
    LifecyclePolicy, ModelGenerationDescriptor, ModelGenerationStage, ModelLifecycleManager,
    QualificationReport, TransitionRequest, VerificationEvidence,
};
use fss_model_ir::memory::ArenaPlanError;
use fss_model_ir::{
    AccumulatorDType, ArenaFallbackReason, ArenaPlanConfig, ArenaSlotPlan, AttrValue, AttributeMap,
    CampaignVerdict, CaseOutcome, ClassificationSubReason, CpuKernelClass,
    DifferentialCampaignReceipt, DifferentialCaseSpec, DifferentialError, GraphNode,
    HardFloorPolicy, HostPressureSnapshot, JobPriorityClass, MemoryPlan, MemoryPlanError,
    MemoryPlanLimits, ModelIrError, ModelIrGraph, ModelIrVersion, ModelJobSpec, ModelScheduler,
    NumericTolerance, OPERATOR_SEMANTICS_V2, OPERATOR_SPECS, OPERATOR_SPECS_V2,
    OPERATOR_TABLE_FREEZE_DIGEST, OPERATOR_TABLE_FREEZE_DIGEST_V2, OpCode, OperatorAliasPolicy,
    OperatorDTypeRule, OracleClassification, OracleEngineKind, OracleTupleIdentity,
    QuantActivationDecision, QuantError, QuantQualityGate, QuantQualityMetrics,
    QuantizationCalibrationReceipt, QuantizedModelGeneration, QuantizedWeightTensor,
    SizeBinningPolicy, TAINTED_LABORATORY_OUTPUT_MARKER, TaintedLaboratoryOutput, TensorPort,
    ThermalThresholds, assert_same_score_space, classify_differential_case,
    compute_operator_table_digest_for_version, encode_canonical_model_ir, operator_semantics,
    parse_operator_oracle_fixture, quantized_matmul_f32_weight_only,
    verify_cpu_kernel_interchangeability, verify_operator_baseline,
    verify_operator_semantics_completeness, verify_operator_table_frozen,
    verify_operator_table_frozen_for_version,
};
use fss_tensor::{DType, Shape, Tensor};

#[path = "../../fss-reference/src/scalar_executor.rs"]
pub mod scalar_executor;
pub use scalar_executor::{
    ExecBudget, ExecError, ExecOutcome, ScalarExecCx, ScalarExecutor, deterministic_sigmoid_f32,
};
#[path = "../../fss-reference/src/optimized_executor.rs"]
pub mod optimized_executor;
use optimized_executor::{
    DispatchClass, ExecThreads, KernelBackend, OptimizedGraph, optimized_kernel_generation,
    scalar_kernel_generation,
};

const SEALED_OPERATOR_FIXTURE: &str =
    include_str!("fixtures/model_differential/operator_oracle_v1.txt");
const MODEL_RUNTIME_REGISTRY_JSON: &str =
    include_str!("../../../architecture/model_runtime_registry.json");

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

fn build_conv_silu_softmax_graph(
    model_gen: Generation,
) -> (ModelIrGraph, BTreeMap<String, Vec<f32>>) {
    let mut conv_attrs = AttributeMap::new();
    conv_attrs.insert("strides".into(), AttrValue::IntList(vec![1, 1]));
    conv_attrs.insert("padding".into(), AttrValue::IntList(vec![1, 1, 1, 1]));
    conv_attrs.insert("dilations".into(), AttrValue::IntList(vec![1, 1]));
    conv_attrs.insert("groups".into(), AttrValue::Int(1));

    let mut sm_attrs = AttributeMap::new();
    sm_attrs.insert("axis".into(), AttrValue::Int(1));

    let g = ModelIrGraph::new_validated(
        "graph:model_contract_conv_silu_sm",
        ModelIrVersion::V2,
        model_gen,
        vec![
            TensorPort::new(
                "x",
                DType::F32,
                Shape::new(vec![1, 4, 4, 4]).unwrap(),
                model_gen,
            )
            .unwrap(),
            TensorPort::new(
                "w",
                DType::F32,
                Shape::new(vec![6, 4, 3, 3]).unwrap(),
                model_gen,
            )
            .unwrap(),
            TensorPort::new("b", DType::F32, Shape::new(vec![6]).unwrap(), model_gen).unwrap(),
        ],
        vec![
            TensorPort::new(
                "y",
                DType::F32,
                Shape::new(vec![1, 6, 4, 4]).unwrap(),
                model_gen,
            )
            .unwrap(),
        ],
        vec![
            GraphNode::new(
                "conv0",
                OpCode::Conv2d,
                "conv2d",
                vec!["x".into(), "w".into(), "b".into()],
                vec!["c0".into()],
                conv_attrs,
            )
            .unwrap(),
            GraphNode::new(
                "silu0",
                OpCode::Silu,
                "silu",
                vec!["c0".into()],
                vec!["s0".into()],
                AttributeMap::new(),
            )
            .unwrap(),
            GraphNode::new(
                "sm0",
                OpCode::Softmax,
                "softmax",
                vec!["s0".into()],
                vec!["y".into()],
                sm_attrs,
            )
            .unwrap(),
        ],
    )
    .expect("valid conv-silu-softmax graph");

    let w_vals: Vec<f32> = (0..6 * 4 * 9)
        .map(|i| ((i % 7) as f32 - 3.0) * 0.04)
        .collect();
    let b_vals: Vec<f32> = (0..6).map(|i| (i as f32 - 2.5) * 0.03).collect();
    let mut consts = BTreeMap::new();
    consts.insert("w".into(), w_vals);
    consts.insert("b".into(), b_vals);
    (g, consts)
}

#[test]
fn model_operator_001_closed_typed_semantics_and_resource_formulas() {
    let start = Instant::now();

    // 1. Frozen v1 (22 ops) and v2 (24 ops) operator tables match registry pins exactly.
    verify_operator_baseline().expect("baseline operator IDs valid");
    verify_operator_table_frozen().expect("v1 freeze digest intact");
    verify_operator_table_frozen_for_version(ModelIrVersion::V2).expect("v2 freeze digest intact");
    verify_operator_semantics_completeness().expect("24/24 operator semantics complete");
    assert_eq!(OPERATOR_SPECS.len(), 22);
    assert_eq!(OPERATOR_SPECS_V2.len(), 24);
    assert_eq!(OPERATOR_SEMANTICS_V2.len(), 24);

    let d1 = compute_operator_table_digest_for_version(ModelIrVersion::V1).unwrap();
    let d2 = compute_operator_table_digest_for_version(ModelIrVersion::V2).unwrap();
    assert_eq!(d1.to_text(), OPERATOR_TABLE_FREEZE_DIGEST);
    assert_eq!(d2.to_text(), OPERATOR_TABLE_FREEZE_DIGEST_V2);
    assert!(MODEL_RUNTIME_REGISTRY_JSON.contains(OPERATOR_TABLE_FREEZE_DIGEST));
    assert!(MODEL_RUNTIME_REGISTRY_JSON.contains(OPERATOR_TABLE_FREEZE_DIGEST_V2));

    // 2. Every frozen operator has typed dtype, layout, no-input-alias, numeric, and checked resource semantics.
    for spec in OPERATOR_SPECS_V2 {
        let sem = operator_semantics(spec.opcode);
        assert_eq!(sem.opcode, spec.opcode);
        assert_eq!(sem.stable_id, spec.stable_id);
        assert_eq!(
            sem.alias_policy,
            OperatorAliasPolicy::MaterializedNoInputAlias
        );
        assert!(!sem.numeric.summary.is_empty());
        assert!(!sem.reference_owner.is_empty());
        let est = sem
            .resource_formula
            .estimate(128, 16)
            .expect("checked resource estimate");
        assert!(est.work_units > 0);
        assert!(est.output_bytes >= 128 * 4);
        assert_eq!(est.cancel_poll_stride, 64);
    }

    // 3. Exact registry formula alignment for V2 extensions OP-SQRT-001 and OP-ERF-001.
    let sqrt_sem = operator_semantics(OpCode::Sqrt);
    assert_eq!(sqrt_sem.dtype_rule, OperatorDTypeRule::F32Only);
    assert_eq!(sqrt_sem.minimum_ir_version, ModelIrVersion::V2);
    let sqrt_est = sqrt_sem.resource_formula.estimate(100, 0).unwrap();
    assert_eq!(sqrt_est.work_units, 800);
    assert_eq!(sqrt_est.temp_bytes, 800);
    assert_eq!(sqrt_est.output_bytes, 400);

    let erf_sem = operator_semantics(OpCode::Erf);
    assert_eq!(erf_sem.numeric.max_ulp_envelope, Some(2));
    let erf_est = erf_sem.resource_formula.estimate(100, 0).unwrap();
    assert_eq!(erf_est.work_units, 89_600);
    assert_eq!(erf_est.temp_bytes, 800);
    assert_eq!(erf_est.output_bytes, 400);

    // 4. Scalar oracle executes V2 Sqrt & Erf with exact IEEE/edge semantics.
    let model_gen = Generation(101);
    let v2_sqrt = ModelIrGraph::new_validated(
        "graph:op001_sqrt",
        ModelIrVersion::V2,
        model_gen,
        vec![TensorPort::new("x", DType::F32, Shape::new(vec![5]).unwrap(), model_gen).unwrap()],
        vec![TensorPort::new("y", DType::F32, Shape::new(vec![5]).unwrap(), model_gen).unwrap()],
        vec![
            GraphNode::new(
                "s0",
                OpCode::Sqrt,
                "sqrt",
                vec!["x".into()],
                vec!["y".into()],
                AttributeMap::new(),
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let cx = ScalarExecCx::new();
    let sqrt_in = Tensor::from_values(
        Shape::new(vec![5]).unwrap(),
        &[-0.0_f32, 0.0, 4.0, f32::INFINITY, -1.0],
        model_gen,
    )
    .unwrap();
    let sqrt_out = ScalarExecutor::run(&v2_sqrt, &[("x", sqrt_in)], ExecBudget::unlimited(), &cx)
        .unwrap()
        .get_output("y")
        .unwrap()
        .to_vec::<f32>()
        .unwrap();
    assert_eq!(sqrt_out[0].to_bits(), (-0.0_f32).to_bits());
    assert_eq!(sqrt_out[1].to_bits(), 0.0_f32.to_bits());
    assert_eq!(sqrt_out[2], 2.0);
    assert!(sqrt_out[3].is_infinite() && sqrt_out[3].is_sign_positive());
    assert!(sqrt_out[4].is_nan());

    // 5. Adversarial refusals: checked overflow, V2 op in V1 graph, unknown op ID, bad attribute.
    assert!(matches!(
        erf_sem.resource_formula.estimate(u64::MAX, 1),
        Err(ModelIrError::ArithmeticOverflow { .. })
    ));
    let v1_rejects_sqrt = ModelIrGraph::new_validated(
        "graph:op001_v1_rejects_v2",
        ModelIrVersion::V1,
        model_gen,
        vec![TensorPort::new("x", DType::F32, Shape::new(vec![4]).unwrap(), model_gen).unwrap()],
        vec![TensorPort::new("y", DType::F32, Shape::new(vec![4]).unwrap(), model_gen).unwrap()],
        vec![
            GraphNode::new(
                "s0",
                OpCode::Sqrt,
                "sqrt_in_v1",
                vec!["x".into()],
                vec!["y".into()],
                AttributeMap::new(),
            )
            .unwrap(),
        ],
    );
    assert!(v1_rejects_sqrt.is_err());
    assert!(matches!(
        OpCode::from_stable_id("OP-UNADMITTED-999"),
        Err(ModelIrError::UnknownOperator { .. })
    ));
    let mut bad_attrs = AttributeMap::new();
    bad_attrs.insert("rogue_attr".into(), AttrValue::Int(7));
    assert!(
        ModelIrGraph::new_validated(
            "graph:op001_bad_attr",
            ModelIrVersion::V1,
            model_gen,
            vec![
                TensorPort::new("x", DType::F32, Shape::new(vec![4]).unwrap(), model_gen).unwrap()
            ],
            vec![
                TensorPort::new("y", DType::F32, Shape::new(vec![4]).unwrap(), model_gen).unwrap()
            ],
            vec![
                GraphNode::new(
                    "r0",
                    OpCode::Relu,
                    "relu_bad_attr",
                    vec!["x".into()],
                    vec!["y".into()],
                    bad_attrs,
                )
                .unwrap(),
            ],
        )
        .is_err()
    );

    emit_caplog(
        "model_operator_001_closed_typed_semantics_and_resource_formulas",
        start.elapsed().as_millis(),
        &format!(
            "{{\"contract\":\"MODEL-OPERATOR-001\",\"v1_ops\":22,\"v2_ops\":24,\"freeze_v1\":\"{}\",\"freeze_v2\":\"{}\",\"refusals_verified\":4}}",
            d1, d2
        ),
    );
}

#[test]
fn model_plan_001_shape_specialized_graph_memory_plan_and_bounds() {
    let start = Instant::now();
    let model_gen = Generation(102);
    let (graph, consts) = build_conv_silu_softmax_graph(model_gen);

    // 1. Deterministic shape-specialized MemoryPlan + ArenaSlotPlan + StaticDispatchReceipt.
    let plan_a = MemoryPlan::compile(&graph, MemoryPlanLimits::default()).expect("compile plan a");
    let plan_b = MemoryPlan::compile(&graph, MemoryPlanLimits::default()).expect("compile plan b");
    assert_eq!(plan_a.digest(), plan_b.digest());
    assert_eq!(plan_a.steps().len(), 3);
    assert!(plan_a.peak_live_bytes() > 0);

    let arena = ArenaSlotPlan::compile(&plan_a, &vec![256; 3], ArenaPlanConfig::default())
        .expect("compile arena plan");
    assert!(arena.verify_anti_aliasing(&plan_a).is_ok());

    let cx = ScalarExecCx::new();
    let opt = OptimizedGraph::prepare(&graph, &consts, &cx).expect("prepare specialized graph");
    let receipt = opt.dispatch_receipt();
    assert_eq!(receipt.decisions().len(), 3);
    assert!(
        receipt
            .decisions()
            .iter()
            .any(|d| d.dispatch_class == DispatchClass::FusedIntoProducer),
        "Conv2d+Silu must specialize via deterministic static fusion receipt"
    );

    // 2. Explicit arena budget ceiling triggers typed deterministic fallback (never silent OOM).
    let exact_bytes = arena.breakdown().activation_arena_bytes;
    let padded_cfg = ArenaPlanConfig {
        alignment_bytes: 64,
        binning: SizeBinningPolicy::PowerOfTwo {
            min_bucket_bytes: 512,
        },
        max_arena_bytes: Some(exact_bytes),
        ..ArenaPlanConfig::default()
    };
    let resolution =
        ArenaSlotPlan::compile_with_fallback(&plan_a, &vec![256; 3], padded_cfg, || false)
            .expect("fallback resolution");
    assert!(resolution.used_fallback());
    assert!(matches!(
        resolution.fallback_reason(),
        Some(ArenaFallbackReason::ArenaBytesExceeded { .. })
    ));
    let impossible_cfg = ArenaPlanConfig {
        max_arena_bytes: Some(1),
        ..ArenaPlanConfig::default()
    };
    assert!(matches!(
        ArenaSlotPlan::compile(&plan_a, &vec![256; 3], impossible_cfg),
        Err(ArenaPlanError::ArenaBytesExceeded { .. })
    ));

    // 3. Hard MemoryPlanLimits + cooperative cancellation at plan boundary.
    let tight_limits = MemoryPlanLimits {
        max_nodes: 2,
        ..MemoryPlanLimits::default()
    };
    assert!(matches!(
        MemoryPlan::compile(&graph, tight_limits),
        Err(MemoryPlanError::Limit("nodes"))
    ));
    assert!(matches!(
        MemoryPlan::compile_cancellable(&graph, MemoryPlanLimits::default(), || true),
        Err(MemoryPlanError::Cancelled)
    ));

    // 4. Hard execution budget, cooperative cancellation drain, and shape/generation specialization refusals.
    let x_vals: Vec<f32> = (0..64).map(|i| ((i % 9) as f32 - 4.0) * 0.1).collect();
    let x_good =
        Tensor::from_values(Shape::new(vec![1, 4, 4, 4]).unwrap(), &x_vals, model_gen).unwrap();
    let x_bad_shape = Tensor::from_values(
        Shape::new(vec![1, 4, 2, 2]).unwrap(),
        &x_vals[..16],
        model_gen,
    )
    .unwrap();
    let x_bad_gen = Tensor::from_values(
        Shape::new(vec![1, 4, 4, 4]).unwrap(),
        &x_vals,
        Generation(999),
    )
    .unwrap();

    assert!(
        opt.run(&[("x", x_bad_shape)], ExecBudget::unlimited(), &cx)
            .is_err()
    );
    assert!(
        opt.run(&[("x", x_bad_gen)], ExecBudget::unlimited(), &cx)
            .is_err()
    );

    let tiny_budget = ExecBudget::new(1, 16);
    assert!(opt.run(&[("x", x_good.clone())], tiny_budget, &cx).is_err());

    let cancel_cx = ScalarExecCx::new();
    cancel_cx.request_cancellation();
    assert!(matches!(
        opt.run(&[("x", x_good)], ExecBudget::unlimited(), &cancel_cx),
        Err(ExecError::CancellationRequested { .. })
    ));
    assert!(cancel_cx.is_drain_completed());

    // 5. Resource scheduler enforces hard safety floor under critical pressure.
    let mut sched = ModelScheduler::new(HardFloorPolicy {
        max_total_threads: 4,
        min_safety_threads: 1,
        warm_thread_cap: 4,
        hot_thread_cap: 2,
        critical_thread_cap: 1,
        max_queue_depth: 16,
        reserved_safety_queue_slots: 4,
        max_memory_bytes: 2 * 1024 * 1024,
        reserved_safety_memory_bytes: 512 * 1024,
        min_batch_size: 1,
        max_batch_size: 4,
        max_telemetry_age_ns: 5_000_000_000,
        allow_scalar_fallback_under_pressure: true,
        thermal_thresholds: ThermalThresholds::default(),
    })
    .expect("scheduler");
    let snap = HostPressureSnapshot {
        observed_at: TimestampNs(10),
        cpu_temp_mc: Some(92_000),
        thermal_sensor_available: true,
        memory_pressure: ResourcePressure::Critical,
        cpu_pressure: ResourcePressure::Critical,
        available_memory_bytes: 1_048_576,
    };
    let safety_job = ModelJobSpec {
        job_id: "plan001-safety".into(),
        model_root: compute_model_ir_digest(&graph).unwrap(),
        model_generation: model_gen,
        preprocess_generation: ContentDigest::sha256(b"preproc:plan001"),
        calibration_generation: None,
        privacy_class: "owner-local".into(),
        priority: JobPriorityClass::SafetyCritical,
        optimized_memory_bytes: 4096,
        scalar_memory_bytes: 1024,
        estimated_work_nodes: 3,
        submitted_at: TimestampNs(10),
        deadline_at: TimestampNs(1_000_000),
        preferred_threads: 4,
        batch_compatible_key: None,
    };
    let sub_receipt = sched.submit(safety_job, &snap, TimestampNs(10)).unwrap();
    assert!(sub_receipt.verify().is_ok());
    let batch = sched
        .dispatch_next(&snap, TimestampNs(10))
        .unwrap()
        .expect("safety critical job must dispatch under hard floor");
    assert_eq!(batch.receipt.job_ids, vec!["plan001-safety"]);
    assert!(batch.receipt.verify().is_ok());

    emit_caplog(
        "model_plan_001_shape_specialized_graph_memory_plan_and_bounds",
        start.elapsed().as_millis(),
        &format!(
            "{{\"contract\":\"MODEL-PLAN-001\",\"plan_digest\":\"{}\",\"arena_digest\":\"{}\",\"dispatch_digest\":\"{}\",\"refusals_verified\":6}}",
            plan_a.digest(),
            arena.digest(),
            receipt.decision_path_digest()
        ),
    );
}

#[test]
fn model_cpu_001_kernel_interchangeability_within_numeric_envelope() {
    let start = Instant::now();
    let model_gen = Generation(103);
    let (conv_graph, consts) = build_conv_silu_softmax_graph(model_gen);

    let x_vals: Vec<f32> = (0..64).map(|i| ((i % 9) as f32 - 4.0) * 0.12).collect();
    let x_t =
        Tensor::from_values(Shape::new(vec![1, 4, 4, 4]).unwrap(), &x_vals, model_gen).unwrap();
    let w_t = Tensor::from_values(
        Shape::new(vec![6, 4, 3, 3]).unwrap(),
        &consts["w"],
        model_gen,
    )
    .unwrap();
    let b_t = Tensor::from_values(Shape::new(vec![6]).unwrap(), &consts["b"], model_gen).unwrap();

    let cx = ScalarExecCx::new();
    let scalar_conv = ScalarExecutor::run(
        &conv_graph,
        &[("x", x_t.clone()), ("w", w_t), ("b", b_t)],
        ExecBudget::unlimited(),
        &cx,
    )
    .unwrap();
    let scalar_conv_bits: Vec<u32> = scalar_conv
        .get_output("y")
        .unwrap()
        .to_vec::<f32>()
        .unwrap()
        .into_iter()
        .map(f32::to_bits)
        .collect();
    let scalar_outcome = CaseOutcome::Values {
        shape: vec![1, 6, 4, 4],
        values_f32_bits: scalar_conv_bits.clone(),
    };

    let opt = OptimizedGraph::prepare(&conv_graph, &consts, &cx).unwrap();
    assert_ne!(scalar_kernel_generation(), optimized_kernel_generation());

    let scalar_anchor = OracleTupleIdentity {
        engine: OracleEngineKind::ScalarRustReference,
        engine_version: "scalar-reference.v1".into(),
        provider: "pure-rust-cpu".into(),
        threads: 1,
        platform: "portable-rust-2024".into(),
    };
    let conv_digest = compute_model_ir_digest(&conv_graph).unwrap();
    let input_digest = x_t.content_digest().unwrap();

    // 1. Packed/SIMD + Fused + Parallel (1, 2, 4 threads) all certify 0-ULP bit-identical interchangeability.
    let mut verified_cases = Vec::new();
    for (label, class, threads) in [
        ("simd_packed_fused_t1", CpuKernelClass::Fused, 1_usize),
        ("simd_packed_t1", CpuKernelClass::SimdPacked, 1_usize),
        (
            "parallel_t2",
            CpuKernelClass::Parallel { threads: 2 },
            2_usize,
        ),
        (
            "parallel_t4",
            CpuKernelClass::Parallel { threads: 4 },
            4_usize,
        ),
    ] {
        let (out, _) = opt
            .run_threaded(
                &[("x", x_t.clone())],
                ExecBudget::unlimited(),
                ExecThreads::new(threads).unwrap(),
                &cx,
            )
            .unwrap();
        let bits: Vec<u32> = out
            .get_output("y")
            .unwrap()
            .to_vec::<f32>()
            .unwrap()
            .into_iter()
            .map(f32::to_bits)
            .collect();
        let spec = DifferentialCaseSpec {
            case_id: format!("cpu001_{label}"),
            op: Some(OpCode::Conv2d),
            operator_label: label.into(),
            tensor_name: "y".into(),
            model_id: "model_cpu_001".into(),
            graph_digest: conv_digest,
            input_digest,
            oracle_tuple: scalar_anchor.clone(),
            candidate_backend: KernelBackend::OptimizedCpuV1.stable_id().into(),
            kernel_generation: opt.dispatch_receipt().kernel_generation(),
            tolerance: NumericTolerance::bit_identical(),
            claim_scope: "MODEL-CPU-001 0-ULP exact CPU interchangeability".into(),
            excluded_dimensions: vec!["accelerator".into()],
            repro_command: "model_cpu_001".into(),
        };
        let res = verify_cpu_kernel_interchangeability(
            &spec,
            class,
            &scalar_outcome,
            &CaseOutcome::Values {
                shape: vec![1, 6, 4, 4],
                values_f32_bits: bits,
            },
        )
        .expect("0-ULP CPU kernel interchangeability must certify");
        assert_eq!(res.sub_reason, ClassificationSubReason::ExactBitIdentical);
        verified_cases.push(res);
    }

    // 2. Tiled MatMul + Quantized MatMul (within declared quant envelope).
    let (m, k, n) = (4_usize, 32_usize, 8_usize);
    let lhs_vals: Vec<f32> = (0..m * k)
        .map(|i| (((i * 7 + 1) % 19) as f32 - 9.0) * 0.05)
        .collect();
    let rhs_vals: Vec<f32> = (0..k * n)
        .map(|i| (((i * 11 + 3) % 23) as f32 - 11.0) * 0.04)
        .collect();
    let mm_graph = ModelIrGraph::new_validated(
        "graph:cpu001_matmul",
        ModelIrVersion::V1,
        model_gen,
        vec![
            TensorPort::new("a", DType::F32, Shape::new(vec![m, k]).unwrap(), model_gen).unwrap(),
            TensorPort::new("b", DType::F32, Shape::new(vec![k, n]).unwrap(), model_gen).unwrap(),
        ],
        vec![TensorPort::new("y", DType::F32, Shape::new(vec![m, n]).unwrap(), model_gen).unwrap()],
        vec![
            GraphNode::new(
                "mm0",
                OpCode::MatMul,
                "matmul",
                vec!["a".into(), "b".into()],
                vec!["y".into()],
                AttributeMap::new(),
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let a_t = Tensor::from_values(Shape::new(vec![m, k]).unwrap(), &lhs_vals, model_gen).unwrap();
    let b_t = Tensor::from_values(Shape::new(vec![k, n]).unwrap(), &rhs_vals, model_gen).unwrap();
    let mm_scalar_bits: Vec<u32> = ScalarExecutor::run(
        &mm_graph,
        &[("a", a_t.clone()), ("b", b_t)],
        ExecBudget::unlimited(),
        &cx,
    )
    .unwrap()
    .get_output("y")
    .unwrap()
    .to_vec::<f32>()
    .unwrap()
    .into_iter()
    .map(f32::to_bits)
    .collect();
    let mm_scalar_outcome = CaseOutcome::Values {
        shape: vec![m, n],
        values_f32_bits: mm_scalar_bits.clone(),
    };

    let mut mm_consts = BTreeMap::new();
    mm_consts.insert("b".into(), rhs_vals.clone());
    let mm_opt = OptimizedGraph::prepare(&mm_graph, &mm_consts, &cx).unwrap();
    let mm_tiled_out = mm_opt
        .run(&[("a", a_t)], ExecBudget::unlimited(), &cx)
        .unwrap();
    let mm_tiled_bits: Vec<u32> = mm_tiled_out
        .get_output("y")
        .unwrap()
        .to_vec::<f32>()
        .unwrap()
        .into_iter()
        .map(f32::to_bits)
        .collect();
    let mm_digest = compute_model_ir_digest(&mm_graph).unwrap();

    let tiled_spec = DifferentialCaseSpec {
        case_id: "cpu001_tiled_matmul".into(),
        op: Some(OpCode::MatMul),
        operator_label: "tiled_matmul".into(),
        tensor_name: "y".into(),
        model_id: "model_cpu_001".into(),
        graph_digest: mm_digest,
        input_digest,
        oracle_tuple: scalar_anchor.clone(),
        candidate_backend: "optimized-tiled-matmul.v1".into(),
        kernel_generation: mm_opt.dispatch_receipt().kernel_generation(),
        tolerance: NumericTolerance::bit_identical(),
        claim_scope: "MODEL-CPU-001 tiled MatMul 0-ULP parity".into(),
        excluded_dimensions: vec![],
        repro_command: "model_cpu_001".into(),
    };
    let tiled_res = verify_cpu_kernel_interchangeability(
        &tiled_spec,
        CpuKernelClass::Tiled,
        &mm_scalar_outcome,
        &CaseOutcome::Values {
            shape: vec![m, n],
            values_f32_bits: mm_tiled_bits,
        },
    )
    .expect("tiled matmul 0-ULP parity");
    verified_cases.push(tiled_res);

    // Quantized MatMul certified within declared quantized envelope (NOT bit-identical!).
    let q_i8 =
        QuantizedWeightTensor::calibrate_symmetric_i8_per_channel("b", vec![k, n], 1, &rhs_vals)
            .unwrap();
    let q_out_bits: Vec<u32> =
        quantized_matmul_f32_weight_only(&lhs_vals, m, k, &q_i8, n, AccumulatorDType::F32)
            .unwrap()
            .into_iter()
            .map(f32::to_bits)
            .collect();
    let quant_envelope = NumericTolerance {
        max_abs_error: 0.05,
        max_rel_error: 0.05,
        max_ulp: None,
        allow_signed_zero_equivalence: true,
        nan_must_match_positions: true,
    };
    let quant_spec = DifferentialCaseSpec {
        case_id: "cpu001_quantized_matmul".into(),
        op: Some(OpCode::MatMul),
        operator_label: "quant_i8_matmul".into(),
        tensor_name: "y".into(),
        model_id: "model_cpu_001".into(),
        graph_digest: mm_digest,
        input_digest,
        oracle_tuple: scalar_anchor.clone(),
        candidate_backend: "quant-i8-per-channel.v1".into(),
        kernel_generation: q_i8.packed_digest,
        tolerance: quant_envelope,
        claim_scope: "MODEL-CPU-001 quantized MatMul within declared 0.05 envelope".into(),
        excluded_dimensions: vec!["event_recall".into()],
        repro_command: "model_cpu_001".into(),
    };
    let quant_res = verify_cpu_kernel_interchangeability(
        &quant_spec,
        CpuKernelClass::Quantized,
        &mm_scalar_outcome,
        &CaseOutcome::Values {
            shape: vec![m, n],
            values_f32_bits: q_out_bits.clone(),
        },
    )
    .expect("quantized matmul within declared numeric envelope");
    verified_cases.push(quant_res);

    let campaign =
        DifferentialCampaignReceipt::seal("model_cpu_001_campaign", verified_cases).unwrap();
    assert_eq!(campaign.verdict, CampaignVerdict::QualifiedAgree);
    assert_eq!(campaign.agree_count, 6);
    assert!(campaign.verify().is_ok());

    // 3. Adversarial refusals: quantized output fails closed under 0-ULP envelope, injected drift
    //    fails closed, and unexercised candidate fails closed.
    let mut strict_quant_spec = quant_spec.clone();
    strict_quant_spec.tolerance = NumericTolerance::bit_identical();
    assert!(matches!(
        verify_cpu_kernel_interchangeability(
            &strict_quant_spec,
            CpuKernelClass::Quantized,
            &mm_scalar_outcome,
            &CaseOutcome::Values {
                shape: vec![m, n],
                values_f32_bits: q_out_bits,
            },
        ),
        Err(DifferentialError::KernelInterchangeabilityRefused(_))
    ));

    let mut drifted_bits = scalar_conv_bits;
    drifted_bits[0] = drifted_bits[0].wrapping_add(1);
    let drift_spec = DifferentialCaseSpec {
        case_id: "cpu001_injected_1ulp_drift".into(),
        op: Some(OpCode::Conv2d),
        operator_label: "conv_drift".into(),
        tensor_name: "y".into(),
        model_id: "model_cpu_001".into(),
        graph_digest: conv_digest,
        input_digest,
        oracle_tuple: scalar_anchor,
        candidate_backend: "mutated-opt.v1".into(),
        kernel_generation: opt.dispatch_receipt().kernel_generation(),
        tolerance: NumericTolerance::bit_identical(),
        claim_scope: "adversarial drift".into(),
        excluded_dimensions: vec![],
        repro_command: "model_cpu_001".into(),
    };
    assert!(matches!(
        verify_cpu_kernel_interchangeability(
            &drift_spec,
            CpuKernelClass::Tiled,
            &scalar_outcome,
            &CaseOutcome::Values {
                shape: vec![1, 6, 4, 4],
                values_f32_bits: drifted_bits,
            },
        ),
        Err(DifferentialError::KernelInterchangeabilityRefused(_))
    ));
    assert!(matches!(
        verify_cpu_kernel_interchangeability(
            &drift_spec,
            CpuKernelClass::Parallel { threads: 0 },
            &scalar_outcome,
            &scalar_outcome,
        ),
        Err(DifferentialError::KernelInterchangeabilityRefused(_))
    ));

    emit_caplog(
        "model_cpu_001_kernel_interchangeability_within_numeric_envelope",
        start.elapsed().as_millis(),
        &format!(
            "{{\"contract\":\"MODEL-CPU-001\",\"certified_classes\":6,\"campaign_digest\":\"{}\",\"refusals_verified\":3}}",
            campaign.harness_receipt_digest
        ),
    );
}

#[test]
fn model_quant_001_package_generation_and_tensor_plus_event_evidence() {
    let start = Instant::now();
    let base_gen = Generation(200);
    let quant_gen = Generation(201);
    let base_root = ContentDigest::sha256(b"pkg:base:f32:v200");

    // 1. Calibrate weight tensor & seal immutable quantized package generation with rollback root
    //    and protected higher-precision ops.
    let weights: Vec<f32> = (0..128)
        .map(|i| (((i * 19 + 5) % 31) as f32 - 15.0) * 0.05)
        .collect();
    let q_w =
        QuantizedWeightTensor::calibrate_groupwise_i4("head.weight", vec![16, 8], 32, &weights)
            .expect("calibrate groupwise i4");
    let q_pkg = QuantizedModelGeneration::seal(
        base_root,
        base_gen,
        quant_gen,
        vec![q_w.clone()],
        BTreeSet::from([OpCode::LayerNorm, OpCode::RMSNorm, OpCode::Softmax]),
        vec!["quant-i4-g32.v1".into()],
    )
    .expect("seal quantized package generation");
    assert!(q_pkg.verify().is_ok());
    assert_ne!(q_pkg.quantized_model_root, base_root);
    assert_ne!(q_pkg.quantized_generation, base_gen);

    // 2. Tensor-level differential evidence + held-out event-level quality evidence -> AdmittedForShadow ONLY.
    let lhs: Vec<f32> = (0..64)
        .map(|i| (((i * 7 + 3) % 17) as f32 - 8.0) * 0.04)
        .collect();
    let mut fp32_y = vec![0.0_f32; 32];
    for r in 0..4 {
        for c in 0..8 {
            let mut acc = 0.0_f32;
            for kk in 0..16 {
                acc += lhs[r * 16 + kk] * weights[kk * 8 + c];
            }
            fp32_y[r * 8 + c] = acc;
        }
    }
    let q_y = quantized_matmul_f32_weight_only(&lhs, 4, 16, &q_w, 8, AccumulatorDType::F32)
        .expect("quantized matmul");
    let diff_spec = DifferentialCaseSpec {
        case_id: "quant001_tensor_evidence".into(),
        op: Some(OpCode::MatMul),
        operator_label: "head.weight_i4".into(),
        tensor_name: "y".into(),
        model_id: "model_quant_001".into(),
        graph_digest: q_pkg.quantized_model_root,
        input_digest: ContentDigest::sha256(b"quant001_lhs"),
        oracle_tuple: OracleTupleIdentity {
            engine: OracleEngineKind::ScalarRustReference,
            engine_version: "scalar-reference.v1".into(),
            provider: "f32".into(),
            threads: 1,
            platform: "portable-rust-2024".into(),
        },
        candidate_backend: "quant-i4-g32.v1".into(),
        kernel_generation: q_w.packed_digest,
        tolerance: NumericTolerance {
            max_abs_error: 0.15,
            max_rel_error: 0.15,
            max_ulp: None,
            allow_signed_zero_equivalence: true,
            nan_must_match_positions: true,
        },
        claim_scope: "MODEL-QUANT-001 tensor-level evidence".into(),
        excluded_dimensions: vec![],
        repro_command: "model_quant_001".into(),
    };
    let tensor_case = classify_differential_case(
        &diff_spec,
        &CaseOutcome::Values {
            shape: vec![4, 8],
            values_f32_bits: fp32_y.into_iter().map(f32::to_bits).collect(),
        },
        &CaseOutcome::Values {
            shape: vec![4, 8],
            values_f32_bits: q_y.into_iter().map(f32::to_bits).collect(),
        },
    )
    .unwrap();
    let diff_camp = DifferentialCampaignReceipt::seal("quant001_diff", vec![tensor_case]).unwrap();
    assert_eq!(diff_camp.verdict, CampaignVerdict::QualifiedAgree);

    let cal_receipt = QuantizationCalibrationReceipt::evaluate_and_seal(
        &q_pkg,
        ContentDigest::sha256(b"corpus:calibration:v1"),
        ContentDigest::sha256(b"corpus:heldout_eval:v1"),
        diff_camp.harness_receipt_digest,
        diff_camp.verdict,
        QuantQualityMetrics {
            calibration_sample_count: 1024,
            baseline_auprc_ppm: 910_000,
            quantized_auprc_ppm: 906_000,
            baseline_rare_recall_ppm: 940_000,
            quantized_rare_recall_ppm: 938_000,
            calibration_ece_ppm: 12_000,
            hard_negative_fpr_ppm: 7_000,
            throughput_gain_bps: 7_500,
        },
        QuantQualityGate::default(),
    )
    .expect("seal calibration receipt");
    assert_eq!(
        cal_receipt.decision,
        QuantActivationDecision::AdmittedForShadow
    );
    assert!(cal_receipt.verify().is_ok());

    // 3. Lifecycle binds quantized package generation under explicit authority (never auto-active).
    let mut mgr = ModelLifecycleManager::new(LifecyclePolicy::default()).unwrap();
    let q_ir = ModelIrGraph::new_validated(
        "graph:quant001_shadow",
        ModelIrVersion::V1,
        quant_gen,
        vec![TensorPort::new("x", DType::F32, Shape::new(vec![4]).unwrap(), quant_gen).unwrap()],
        vec![TensorPort::new("y", DType::F32, Shape::new(vec![4]).unwrap(), quant_gen).unwrap()],
        vec![
            GraphNode::new(
                "r0",
                OpCode::Relu,
                "relu",
                vec!["x".into()],
                vec!["y".into()],
                AttributeMap::new(),
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let mg = ModelGeneration::parse("detector-quant-i4-gen201").unwrap();
    let desc = ModelGenerationDescriptor {
        generation: mg.clone(),
        sequence_order: 1,
        model_root: q_pkg.quantized_model_root,
        ir_digest: compute_model_ir_digest(&q_ir).unwrap(),
        ir_generation: q_ir.generation(),
        preprocess_generation: Generation(1),
        calibration_generation: Some(quant_gen),
        license_policy_digest: ContentDigest::sha256(b"Apache-2.0"),
        use_profile: "owner-perimeter-detect".into(),
        device_generation: "cpu-portable-v1".into(),
        kernel_generation: "quant-i4-g32.v1".into(),
        numeric_contract: "group-i4-weight-only".into(),
    };
    mgr.stage_generation(desc, TimestampNs(10)).unwrap();
    mgr.verify_generation(
        &mg,
        &q_ir,
        VerificationEvidence {
            package_verification_digest: cal_receipt.receipt_digest,
            license_approved: true,
            profile_approved: true,
            offline_only_verified: true,
        },
        TimestampNs(20),
    )
    .unwrap();
    let qual = mgr
        .qualify_generation(
            &mg,
            QualificationReport {
                suite_digest: cal_receipt.receipt_digest,
                contract_basis_digest: ContentDigest::sha256(b"basis:quant001"),
                passed_cases: 64,
                failed_cases: 0,
                abstained_cases: 0,
                quarantined_cases: 0,
                max_observed_pressure: ResourcePressure::Nominal,
            },
            TimestampNs(30),
        )
        .unwrap();
    assert!(!qual.grants_activation_authority);
    assert_eq!(
        mgr.record(&mg).map(|r| r.stage),
        Some(ModelGenerationStage::Qualified)
    );
    // Still NOT active until explicitly promoted by effect authority.
    assert!(mgr.reader_snapshot().is_none());
    mgr.start_shadow(&mg, TimestampNs(40)).unwrap();
    assert_eq!(
        mgr.record(&mg).map(|r| r.stage),
        Some(ModelGenerationStage::Shadowing)
    );
    assert!(mgr.reader_snapshot().is_none());
    // Unauthorized cognitive capability refuses activation of the quantized generation.
    let bad_auth = EffectAuthority::new("agent:quant", "CAP-AGENT-QUERY-001", Some(1)).unwrap();
    assert!(
        mgr.prepare_activation(
            TransitionRequest {
                operation_id: OperationId::parse("op:activate-quant-201").unwrap(),
                target_generation: mg.clone(),
                contract_basis_digest: ContentDigest::sha256(b"basis:quant001"),
                authority: bad_auth,
            },
            ResourcePressure::Nominal,
            false,
            TimestampNs(45),
        )
        .is_err()
    );

    // 4. Adversarial refusals: same generation, mixed score space (MODEL-INV-006), corpus leakage,
    //    unqualified tensor differential, and throughput-only waiver of event recall regression.
    assert!(matches!(
        QuantizedModelGeneration::seal(
            base_root,
            base_gen,
            base_gen,
            vec![q_w],
            BTreeSet::from([OpCode::Softmax]),
            vec!["quant-i4-g32.v1".into()],
        ),
        Err(QuantError::GenerationNotSeparated(_))
    ));
    assert!(matches!(
        assert_same_score_space(
            base_root,
            base_gen,
            q_pkg.quantized_model_root,
            q_pkg.quantized_generation
        ),
        Err(QuantError::MixedScoreSpace { .. })
    ));
    let leaked_corpus = ContentDigest::sha256(b"corpus:same");
    assert!(matches!(
        QuantizationCalibrationReceipt::evaluate_and_seal(
            &q_pkg,
            leaked_corpus,
            leaked_corpus,
            diff_camp.harness_receipt_digest,
            CampaignVerdict::QualifiedAgree,
            cal_receipt.metrics,
            QuantQualityGate::default(),
        ),
        Err(QuantError::CalibrationEvalLeakage)
    ));
    let missing_tensor_evidence = QuantizationCalibrationReceipt::evaluate_and_seal(
        &q_pkg,
        ContentDigest::sha256(b"cal2"),
        ContentDigest::sha256(b"eval2"),
        diff_camp.harness_receipt_digest,
        CampaignVerdict::IncompleteUnexercised,
        cal_receipt.metrics,
        QuantQualityGate::default(),
    )
    .unwrap();
    assert!(matches!(
        missing_tensor_evidence.decision,
        QuantActivationDecision::RejectedNumericDivergence
    ));
    let regressed_event_evidence = QuantizationCalibrationReceipt::evaluate_and_seal(
        &q_pkg,
        ContentDigest::sha256(b"cal3"),
        ContentDigest::sha256(b"eval3"),
        diff_camp.harness_receipt_digest,
        CampaignVerdict::QualifiedAgree,
        QuantQualityMetrics {
            quantized_rare_recall_ppm: 880_000,
            throughput_gain_bps: 12_000,
            ..cal_receipt.metrics
        },
        QuantQualityGate::default(),
    )
    .unwrap();
    assert!(matches!(
        regressed_event_evidence.decision,
        QuantActivationDecision::RejectedQualityRegression { .. }
    ));

    emit_caplog(
        "model_quant_001_package_generation_and_tensor_plus_event_evidence",
        start.elapsed().as_millis(),
        &format!(
            "{{\"contract\":\"MODEL-QUANT-001\",\"quantized_root\":\"{}\",\"calibration_receipt\":\"{}\",\"refusals_verified\":5}}",
            q_pkg.quantized_model_root, cal_receipt.receipt_digest
        ),
    );
}

#[test]
fn model_oracle_001_tainted_laboratory_output_and_production_isolation() {
    let start = Instant::now();

    // 1. Parse committed sealed NumPy laboratory oracle fixture and verify foreign-vs-first-party boundary.
    let fixture = parse_operator_oracle_fixture(SEALED_OPERATOR_FIXTURE)
        .expect("parse committed 23-operator sealed lab fixture");
    assert_eq!(fixture.cases.len(), 23);

    for foreign in [
        OracleEngineKind::OnnxRuntimeCpu,
        OracleEngineKind::PyTorchCpu,
        OracleEngineKind::NumPyReference,
    ] {
        assert!(foreign.is_foreign_laboratory_oracle());
        assert!(!foreign.may_enter_production_closure());
        assert!(!foreign.may_trigger_effect_path());
    }
    assert!(!OracleEngineKind::ScalarRustReference.is_foreign_laboratory_oracle());
    assert!(OracleEngineKind::ScalarRustReference.may_enter_production_closure());
    assert!(!OracleEngineKind::ScalarRustReference.may_trigger_effect_path());

    // 2. Run a real pure-Rust ScalarExecutor case against the fixture Relu entry
    //    and seal a verified differential campaign anchored to the pinned NumPy lab oracle.
    let relu_case = fixture
        .cases
        .values()
        .find(|c| c.op_name.eq_ignore_ascii_case("relu"))
        .expect("relu fixture case");
    let model_gen = Generation(106);
    let relu_in_vals: Vec<f32> = vec![-3.5, -1.0, -0.25, -0.0, 0.0, 0.25, 1.0, 3.5];
    let relu_graph = ModelIrGraph::new_validated(
        "graph:oracle001_relu",
        ModelIrVersion::V1,
        model_gen,
        vec![TensorPort::new("x", DType::F32, Shape::new(vec![8]).unwrap(), model_gen).unwrap()],
        vec![TensorPort::new("y", DType::F32, Shape::new(vec![8]).unwrap(), model_gen).unwrap()],
        vec![
            GraphNode::new(
                "r0",
                OpCode::Relu,
                "relu",
                vec!["x".into()],
                vec!["y".into()],
                AttributeMap::new(),
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let cx = ScalarExecCx::new();
    let x_t = Tensor::from_values(Shape::new(vec![8]).unwrap(), &relu_in_vals, model_gen).unwrap();
    let cand_bits: Vec<u32> = ScalarExecutor::run(
        &relu_graph,
        &[("x", x_t.clone())],
        ExecBudget::unlimited(),
        &cx,
    )
    .unwrap()
    .get_output("y")
    .unwrap()
    .to_vec::<f32>()
    .unwrap()
    .into_iter()
    .map(f32::to_bits)
    .collect();

    let pinned_lab_tuple = OracleTupleIdentity {
        engine: OracleEngineKind::NumPyReference,
        engine_version: fixture.oracle_header.clone(),
        provider: "f64_then_f32_lab".into(),
        threads: 1,
        platform: "offline-lab-sealed-fixture".into(),
    };
    let spec = DifferentialCaseSpec {
        case_id: relu_case.case_id.clone(),
        op: Some(OpCode::Relu),
        operator_label: "relu".into(),
        tensor_name: "y".into(),
        model_id: "operator_oracle_v1".into(),
        graph_digest: ContentDigest::sha256(&encode_canonical_model_ir(&relu_graph).unwrap()),
        input_digest: relu_case.input_sha256,
        oracle_tuple: pinned_lab_tuple.clone(),
        candidate_backend: KernelBackend::ScalarReference.stable_id().into(),
        kernel_generation: scalar_kernel_generation(),
        tolerance: NumericTolerance::operator_default(),
        claim_scope: "MODEL-ORACLE-001 pinned foreign lab differential".into(),
        excluded_dimensions: vec!["production_evidence".into(), "effect_authority".into()],
        repro_command: "python3 scripts/model_differential_oracle.py --verify".into(),
    };
    let classified = classify_differential_case(
        &spec,
        &CaseOutcome::Values {
            shape: relu_case.output_shape.clone(),
            values_f32_bits: relu_case.output_f32_bits.clone(),
        },
        &CaseOutcome::Values {
            shape: vec![8],
            values_f32_bits: cand_bits,
        },
    )
    .unwrap();
    assert_eq!(classified.classification, OracleClassification::Agree);
    let camp = DifferentialCampaignReceipt::seal("oracle001_camp", vec![classified]).unwrap();
    assert_eq!(camp.verdict, CampaignVerdict::QualifiedAgree);

    // 3. Bind as TaintedLaboratoryOutput — production evidence & effect admission MUST fail closed.
    let tainted = TaintedLaboratoryOutput::bind_foreign_oracle(pinned_lab_tuple, &camp)
        .expect("bind pinned foreign oracle as tainted lab output");
    assert_eq!(tainted.taint_marker, TAINTED_LABORATORY_OUTPUT_MARKER);
    assert!(matches!(
        tainted.admit_to_production_evidence(),
        Err(DifferentialError::TaintedLaboratoryOutputRefused(_))
    ));
    assert!(matches!(
        tainted.admit_to_effect_path(),
        Err(DifferentialError::TaintedLaboratoryOutputRefused(_))
    ));

    // 4. Adversarial refusals: floating "latest" oracle version, unpinned empty version,
    //    first-party engine masquerading as foreign oracle, and tampered campaign receipt.
    let floating_latest = OracleTupleIdentity {
        engine: OracleEngineKind::OnnxRuntimeCpu,
        engine_version: "latest".into(),
        provider: "CPUExecutionProvider".into(),
        threads: 1,
        platform: "x86_64-linux".into(),
    };
    assert!(matches!(
        TaintedLaboratoryOutput::bind_foreign_oracle(floating_latest, &camp),
        Err(DifferentialError::UnpinnedOracleIdentity(_))
    ));
    let zero_threads = OracleTupleIdentity {
        engine: OracleEngineKind::PyTorchCpu,
        engine_version: "2.5.3".into(),
        provider: "cpu".into(),
        threads: 0,
        platform: "x86_64-linux".into(),
    };
    assert!(matches!(
        TaintedLaboratoryOutput::bind_foreign_oracle(zero_threads, &camp),
        Err(DifferentialError::UnpinnedOracleIdentity(_))
    ));
    let rust_not_foreign = OracleTupleIdentity {
        engine: OracleEngineKind::ScalarRustReference,
        engine_version: "scalar-reference.v1".into(),
        provider: "cpu".into(),
        threads: 1,
        platform: "x86_64-linux".into(),
    };
    assert!(matches!(
        TaintedLaboratoryOutput::bind_foreign_oracle(rust_not_foreign, &camp),
        Err(DifferentialError::UnpinnedOracleIdentity(_))
    ));
    let mut tampered = camp.clone();
    tampered.agree_count = 999;
    let valid_ort = OracleTupleIdentity {
        engine: OracleEngineKind::OnnxRuntimeCpu,
        engine_version: "1.30.0".into(),
        provider: "CPUExecutionProvider".into(),
        threads: 1,
        platform: "x86_64-linux".into(),
    };
    assert!(matches!(
        TaintedLaboratoryOutput::bind_foreign_oracle(valid_ort, &tampered),
        Err(DifferentialError::ReceiptVerificationFailed(_))
    ));

    emit_caplog(
        "model_oracle_001_tainted_laboratory_output_and_production_isolation",
        start.elapsed().as_millis(),
        &format!(
            "{{\"contract\":\"MODEL-ORACLE-001\",\"fixture_cases\":{},\"taint_marker\":\"{}\",\"campaign_digest\":\"{}\",\"refusals_verified\":6}}",
            fixture.cases.len(),
            tainted.taint_marker,
            camp.harness_receipt_digest
        ),
    );
}
