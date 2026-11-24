#![forbid(unsafe_code)]
//! Normative model-runtime invariant contract & adversarial violation proof suite:
//! - `MODEL-INV-002` (`fss-x4a.14.23.8`): one preprocessing program
//! - `MODEL-INV-003` (`fss-x4a.14.23.9`): typed tensor semantics
//! - `MODEL-INV-004` (`fss-x4a.14.23.10`): deterministic reference execution
//! - `MODEL-INV-005` (`fss-x4a.14.23.11`): outputs are derived evidence
//! - `MODEL-INV-007` (`fss-x4a.14.23.13`): no runtime download or code execution
//! - `MODEL-INV-009` (`fss-x4a.14.23.15`): optimization is semantics-preserving
//!
//! Each test verifies the positive contract AND injects its highest-loss adversarial violation,
//! emitting schema-valid `CAPLOG` JSONL records for `scripts/e2e/run.sh`.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use fss_core::effect::EffectAuthority;
use fss_core::{
    ContentDigest, Generation, KnowledgeState, ModelGeneration, OperationId, ProvenanceClass,
    ResourcePressure, TimestampNs,
};
use fss_model_ir::canonical::compute_model_ir_digest;
use fss_model_ir::invocation::{
    InputBinding, InvocationOutcome, ModelInvocationSpec, execute, prepare,
};
use fss_model_ir::lifecycle::{
    LifecycleError, LifecyclePolicy, ModelGenerationDescriptor, ModelGenerationStage,
    ModelLifecycleManager, QualificationReport, TransitionRequest, VerificationEvidence,
};
use fss_model_ir::{
    AccumulatorDType, ArenaPlanConfig, ArenaSlotPlan, AttrValue, AttributeMap, CampaignVerdict,
    CaseOutcome, DifferentialCampaignReceipt, DifferentialCaseSpec, GraphNode, MemoryPlan,
    MemoryPlanLimits, ModelIrError, ModelIrGraph, ModelIrVersion, NumericTolerance,
    OnnxChannelOrder, OnnxError, OnnxImageTransform, OnnxLimits, OpCode, OracleClassification,
    OracleEngineKind, OracleTupleIdentity, QuantActivationDecision, QuantQualityGate,
    QuantQualityMetrics, QuantizationCalibrationReceipt, QuantizedModelGeneration,
    QuantizedWeightTensor, TensorPort, UnsupportedVersion, classify_differential_case,
    encode_canonical_model_ir, import_onnx, quantized_matmul_f32_weight_only, transform_onnx_image,
};
use fss_tensor::canonical::{
    CanonicalTensorError, decode_canonical_tensor, tensor_canonical_bytes, tensor_canonical_digest,
};
use fss_tensor::{DType, Shape, Strides, Tensor, TensorError};

#[path = "../../fss-reference/src/preprocess.rs"]
pub mod preprocess;
#[path = "../../fss-reference/src/scalar_executor.rs"]
pub mod scalar_executor;
pub use scalar_executor::{
    ChannelTransform, ExecBudget, ExecError, ExecOutcome, PreprocessProgram, ScalarExecCx,
    ScalarExecutor, deterministic_sigmoid_f32,
};
#[path = "../../fss-reference/src/optimized_executor.rs"]
pub mod optimized_executor;
use optimized_executor::{
    ExecThreads, KernelBackend, OptimizedGraph, StaticDispatchReceipt, scalar_kernel_generation,
};
use preprocess::{ImageBytes, ResizeAspect, ResizeFilter, ResizeOptions};

const ONNX_NORM_FIXTURE: &[u8] =
    include_bytes!("../../fss-reference/tests/fixtures/onnx_package/normalization_detector.onnx");

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

#[test]
fn model_inv_002_one_preprocessing_program() {
    let start = Instant::now();
    let cx = ScalarExecCx::new();
    let pixels: [u8; 12] = [10, 50, 90, 20, 100, 180, 30, 150, 210, 40, 200, 240];
    let img = ImageBytes {
        bytes: &pixels,
        height: 2,
        width: 2,
        channels: 3,
        generation: Generation(2),
    };

    // 1. Versioned pure-Rust PreprocessProgram: distinct options produce distinct outputs & digests.
    let p_rgb_raw = PreprocessProgram::new(4, 4, ChannelTransform::Rgb, false);
    let p_rgb_unit = PreprocessProgram::new(4, 4, ChannelTransform::Rgb, true);
    let p_luma = PreprocessProgram::new(4, 4, ChannelTransform::LumaOnly, false);

    let opts_lb = ResizeOptions {
        filter: ResizeFilter::Bilinear,
        aspect: ResizeAspect::Letterbox(114),
        budget: ExecBudget::unlimited(),
    };
    let opts_st = ResizeOptions {
        filter: ResizeFilter::Nearest,
        aspect: ResizeAspect::Stretch,
        budget: ExecBudget::unlimited(),
    };

    let out_raw = p_rgb_raw.execute_resized_bytes(img, opts_lb, &cx).unwrap();
    let out_raw_repeat = p_rgb_raw.execute_resized_bytes(img, opts_lb, &cx).unwrap();
    let out_unit = p_rgb_unit.execute_resized_bytes(img, opts_lb, &cx).unwrap();
    let out_luma = p_luma.execute_resized_bytes(img, opts_lb, &cx).unwrap();
    let out_stretch = p_rgb_raw.execute_resized_bytes(img, opts_st, &cx).unwrap();

    let d_raw = out_raw.tensor.content_digest().unwrap();
    assert_eq!(d_raw, out_raw_repeat.tensor.content_digest().unwrap());
    assert_ne!(d_raw, out_unit.tensor.content_digest().unwrap());
    assert_ne!(d_raw, out_luma.tensor.content_digest().unwrap());
    assert_ne!(d_raw, out_stretch.tensor.content_digest().unwrap());

    // 2. Graph-embedded normalization/channel-order via transform_onnx_image (no Python side channel).
    let imported_rgb = import_onnx(
        ONNX_NORM_FIXTURE,
        ContentDigest::sha256(ONNX_NORM_FIXTURE),
        Generation(2),
        OnnxLimits::default(),
        &|| false,
    )
    .expect("import onnx fixture");
    let imported_bgr = import_onnx(
        ONNX_NORM_FIXTURE,
        ContentDigest::sha256(ONNX_NORM_FIXTURE),
        Generation(2),
        OnnxLimits::default(),
        &|| false,
    )
    .expect("import onnx fixture");
    let t_rgb = OnnxImageTransform {
        channel_order: OnnxChannelOrder::Rgb,
        mean: [0.1, 0.2, 0.3],
        standard_deviation: [0.25, 0.5, 0.75],
    };
    let t_bgr = OnnxImageTransform {
        channel_order: OnnxChannelOrder::Bgr,
        mean: [0.1, 0.2, 0.3],
        standard_deviation: [0.25, 0.5, 0.75],
    };
    t_rgb.validate_rgb_range(true).expect("valid rgb transform");
    let g_rgb = transform_onnx_image(imported_rgb, "image", t_rgb, OnnxLimits::default(), &|| {
        false
    })
    .expect("transform rgb");
    let g_bgr = transform_onnx_image(imported_bgr, "image", t_bgr, OnnxLimits::default(), &|| {
        false
    })
    .expect("transform bgr");
    assert_ne!(
        compute_model_ir_digest(g_rgb.graph()).unwrap(),
        compute_model_ir_digest(g_bgr.graph()).unwrap(),
        "RGB vs BGR preprocessing MUST produce distinct canonical model IR digests"
    );

    // 3. Highest-loss adversarial violations fail closed: non-finite mean, zero std, cancellation.
    let bad_nan = OnnxImageTransform {
        channel_order: OnnxChannelOrder::Rgb,
        mean: [f32::NAN, 0.0, 0.0],
        standard_deviation: [1.0, 1.0, 1.0],
    };
    assert_eq!(bad_nan.validate(), Err(OnnxError::NonFinite));
    let bad_zero_std = OnnxImageTransform {
        channel_order: OnnxChannelOrder::Rgb,
        mean: [0.0, 0.0, 0.0],
        standard_deviation: [1.0, 0.0, 1.0],
    };
    assert_eq!(bad_zero_std.validate(), Err(OnnxError::Unsupported));

    let cancel_cx = ScalarExecCx::new();
    cancel_cx.request_cancellation();
    assert!(matches!(
        p_rgb_raw.execute_resized_bytes(img, opts_lb, &cancel_cx),
        Err(ExecError::CancellationRequested { .. })
    ));
    assert!(cancel_cx.is_drain_completed());

    emit_caplog(
        "model_inv_002_one_preprocessing_program",
        start.elapsed().as_millis(),
        &format!(
            "{{\"invariant\":\"MODEL-INV-002\",\"distinct_preprocess_digests\":true,\"graph_embedded_transform\":true,\"refusals_verified\":3,\"preprocess_digest\":\"{}\"}}",
            d_raw
        ),
    );
}

#[test]
fn model_inv_003_typed_tensor_semantics() {
    let start = Instant::now();
    let g1 = Generation(1);
    let g2 = Generation(2);

    // Identical raw IEEE-754 bytes interpreted under different Shape, DType, Generation, Strides,
    // and QuantScheme MUST NEVER collide!
    let f32_vals: Vec<f32> = (1..=12).map(|i| i as f32 * 0.25).collect();
    let i32_same_bits: Vec<i32> = f32_vals.iter().map(|v| v.to_bits() as i32).collect();

    let t_2x6_f32_g1 = Tensor::from_values(Shape::new(vec![2, 6]).unwrap(), &f32_vals, g1).unwrap();
    let t_3x4_f32_g1 = Tensor::from_values(Shape::new(vec![3, 4]).unwrap(), &f32_vals, g1).unwrap();
    let t_2x6_i32_g1 =
        Tensor::from_values(Shape::new(vec![2, 6]).unwrap(), &i32_same_bits, g1).unwrap();
    let t_2x6_f32_g2 = Tensor::from_values(Shape::new(vec![2, 6]).unwrap(), &f32_vals, g2).unwrap();

    // Transposed logical view (distinct strides over identical underlying storage) refuses
    // non-contiguous reshape fail-closed and materializes to a distinct canonical digest.
    let transposed_view = t_2x6_f32_g1.view().transpose(0, 1).expect("transpose view");
    assert_eq!(transposed_view.shape().dims(), &[6, 2]);
    assert!(!transposed_view.is_c_contiguous());
    assert!(matches!(
        transposed_view.reshape(Shape::new(vec![12]).unwrap()),
        Err(TensorError::NonContiguousReshape)
    ));
    assert_ne!(
        transposed_view.strides().as_slice(),
        Strides::from_shape_row_major(transposed_view.shape())
            .unwrap()
            .as_slice()
    );
    let mut transposed_vals = Vec::with_capacity(12);
    for r in 0..6 {
        for c in 0..2 {
            transposed_vals.push(transposed_view.read_element::<f32>(&[r, c]).unwrap());
        }
    }
    let t_transposed =
        Tensor::from_values(Shape::new(vec![6, 2]).unwrap(), &transposed_vals, g1).unwrap();

    let digests = [
        tensor_canonical_digest(&t_2x6_f32_g1).unwrap(),
        tensor_canonical_digest(&t_3x4_f32_g1).unwrap(),
        tensor_canonical_digest(&t_2x6_i32_g1).unwrap(),
        tensor_canonical_digest(&t_2x6_f32_g2).unwrap(),
        tensor_canonical_digest(&t_transposed).unwrap(),
    ];
    let unique: BTreeSet<ContentDigest> = digests.iter().copied().collect();
    assert_eq!(
        unique.len(),
        digests.len(),
        "identical raw bytes with different shape/dtype/generation/layout must have distinct canonical digests"
    );

    // Quantization scheme/scale also distinguishes identical source bytes.
    let q_tensor =
        QuantizedWeightTensor::calibrate_symmetric_i8_per_tensor("w", vec![2, 6], &f32_vals)
            .unwrap();
    let q_chan =
        QuantizedWeightTensor::calibrate_symmetric_i8_per_channel("w", vec![2, 6], 0, &f32_vals)
            .unwrap();
    assert_ne!(q_tensor.packed_digest, q_chan.packed_digest);

    // Canonical binary framing round-trips and fails closed on every corruption class.
    let bytes = tensor_canonical_bytes(&t_2x6_f32_g1).unwrap();
    let decoded = decode_canonical_tensor(&bytes).expect("decode canonical");
    assert_eq!(decoded.dtype, DType::F32);
    assert_eq!(decoded.shape.dims(), &[2, 6]);
    assert_eq!(decoded.generation, g1);

    let mut bad_magic = bytes.clone();
    bad_magic[0] ^= 0xFF;
    assert_eq!(
        decode_canonical_tensor(&bad_magic),
        Err(CanonicalTensorError::BadMagic)
    );
    let mut bad_ver = bytes.clone();
    bad_ver[7] = 99;
    assert_eq!(
        decode_canonical_tensor(&bad_ver),
        Err(CanonicalTensorError::UnknownVersion(99))
    );
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(
        decode_canonical_tensor(&trailing),
        Err(CanonicalTensorError::Trailing)
    );
    assert_eq!(
        decode_canonical_tensor(&bytes[..bytes.len() - 1]),
        Err(CanonicalTensorError::Truncated)
    );
    assert!(matches!(
        t_2x6_f32_g1.view().slice(0, 0, 99, 1),
        Err(TensorError::InvalidSlice { .. })
    ));

    emit_caplog(
        "model_inv_003_typed_tensor_semantics",
        start.elapsed().as_millis(),
        &format!(
            "{{\"invariant\":\"MODEL-INV-003\",\"distinct_typed_digests\":{},\"corruption_refusals\":5}}",
            unique.len()
        ),
    );
}

#[test]
fn model_inv_004_deterministic_reference_execution() {
    let start = Instant::now();
    let model_gen = Generation(4);
    let mut conv_attrs = AttributeMap::new();
    conv_attrs.insert("strides".into(), AttrValue::IntList(vec![1, 1]));
    conv_attrs.insert("padding".into(), AttrValue::IntList(vec![1, 1, 1, 1]));
    conv_attrs.insert("dilations".into(), AttrValue::IntList(vec![1, 1]));
    conv_attrs.insert("groups".into(), AttrValue::Int(1));

    let make_graph = |reverse: bool| {
        let mut nodes = vec![
            GraphNode::new(
                "conv0",
                OpCode::Conv2d,
                "conv",
                vec!["x".into(), "w".into(), "b".into()],
                vec!["c0".into()],
                conv_attrs.clone(),
            )
            .unwrap(),
            GraphNode::new(
                "silu0",
                OpCode::Silu,
                "silu",
                vec!["c0".into()],
                vec!["y".into()],
                AttributeMap::new(),
            )
            .unwrap(),
        ];
        if reverse {
            nodes.reverse();
        }
        ModelIrGraph::new_validated(
            "graph:model_inv_004",
            ModelIrVersion::V2,
            model_gen,
            vec![
                TensorPort::new(
                    "x",
                    DType::F32,
                    Shape::new(vec![1, 4, 6, 6]).unwrap(),
                    model_gen,
                )
                .unwrap(),
                TensorPort::new(
                    "w",
                    DType::F32,
                    Shape::new(vec![8, 4, 3, 3]).unwrap(),
                    model_gen,
                )
                .unwrap(),
                TensorPort::new("b", DType::F32, Shape::new(vec![8]).unwrap(), model_gen).unwrap(),
            ],
            vec![
                TensorPort::new(
                    "y",
                    DType::F32,
                    Shape::new(vec![1, 8, 6, 6]).unwrap(),
                    model_gen,
                )
                .unwrap(),
            ],
            nodes,
        )
        .unwrap()
    };

    let g_fwd = make_graph(false);
    let g_rev = make_graph(true);
    assert_eq!(
        encode_canonical_model_ir(&g_fwd).unwrap(),
        encode_canonical_model_ir(&g_rev).unwrap()
    );

    let x_vals: Vec<f32> = (0..144).map(|i| ((i % 11) as f32 - 5.0) * 0.125).collect();
    let w_vals: Vec<f32> = (0..8 * 4 * 9)
        .map(|i| ((i % 7) as f32 - 3.0) * 0.05)
        .collect();
    let b_vals: Vec<f32> = (0..8).map(|i| (i as f32 - 3.5) * 0.02).collect();
    let mut consts = BTreeMap::new();
    consts.insert("w".into(), w_vals.clone());
    consts.insert("b".into(), b_vals.clone());

    let x_t =
        Tensor::from_values(Shape::new(vec![1, 4, 6, 6]).unwrap(), &x_vals, model_gen).unwrap();
    let w_t =
        Tensor::from_values(Shape::new(vec![8, 4, 3, 3]).unwrap(), &w_vals, model_gen).unwrap();
    let b_t = Tensor::from_values(Shape::new(vec![8]).unwrap(), &b_vals, model_gen).unwrap();

    let cx = ScalarExecCx::new();
    let s1 = ScalarExecutor::run(
        &g_fwd,
        &[("x", x_t.clone()), ("w", w_t.clone()), ("b", b_t.clone())],
        ExecBudget::unlimited(),
        &cx,
    )
    .unwrap();
    let s2 = ScalarExecutor::run(
        &g_rev,
        &[("x", x_t.clone()), ("w", w_t), ("b", b_t)],
        ExecBudget::unlimited(),
        &cx,
    )
    .unwrap();
    let s1_bits: Vec<u32> = s1
        .get_output("y")
        .unwrap()
        .to_vec::<f32>()
        .unwrap()
        .into_iter()
        .map(f32::to_bits)
        .collect();
    let s2_bits: Vec<u32> = s2
        .get_output("y")
        .unwrap()
        .to_vec::<f32>()
        .unwrap()
        .into_iter()
        .map(f32::to_bits)
        .collect();
    assert_eq!(s1_bits, s2_bits);

    // ArenaSlotPlan + StaticDispatchReceipt + OptimizedGraph (1, 2, 4 threads) are deterministic.
    let mp1 = MemoryPlan::compile(&g_fwd, MemoryPlanLimits::default()).unwrap();
    let mp2 = MemoryPlan::compile(&g_rev, MemoryPlanLimits::default()).unwrap();
    let scratch = vec![0_usize; mp1.steps().len()];
    let a1 = ArenaSlotPlan::compile(&mp1, &scratch, ArenaPlanConfig::default()).unwrap();
    let a2 = ArenaSlotPlan::compile(&mp2, &scratch, ArenaPlanConfig::default()).unwrap();
    assert_eq!(a1.digest(), a2.digest());

    let p1 = OptimizedGraph::prepare(&g_fwd, &consts, &cx).unwrap();
    let p2 = OptimizedGraph::prepare(&g_rev, &consts, &cx).unwrap();
    assert_eq!(p1.decision_path_digest(), p2.decision_path_digest());
    assert_ne!(
        p1.decision_path_digest(),
        StaticDispatchReceipt::for_scalar_reference(&g_fwd)
            .unwrap()
            .decision_path_digest()
    );
    for t in [1_usize, 2, 4] {
        let (out, _) = p1
            .run_threaded(
                &[("x", x_t.clone())],
                ExecBudget::unlimited(),
                ExecThreads::new(t).unwrap(),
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
        assert_eq!(bits, s1_bits);
    }

    // Highest-loss violation: unavailable/nondeterministic foreign oracle CANNOT certify QualifiedAgree!
    let spec = DifferentialCaseSpec {
        case_id: "inv004_unavail_oracle".into(),
        op: Some(OpCode::Conv2d),
        operator_label: "conv0".into(),
        tensor_name: "y".into(),
        model_id: "model_inv_004".into(),
        graph_digest: compute_model_ir_digest(&g_fwd).unwrap(),
        input_digest: x_t.content_digest().unwrap(),
        oracle_tuple: OracleTupleIdentity {
            engine: OracleEngineKind::PyTorchCpu,
            engine_version: "unavailable".into(),
            provider: "cpu".into(),
            threads: 1,
            platform: "x86_64-linux".into(),
        },
        candidate_backend: KernelBackend::ScalarReference.stable_id().into(),
        kernel_generation: scalar_kernel_generation(),
        tolerance: NumericTolerance::bit_identical(),
        claim_scope: "oracle quarantine anti-laundering".into(),
        excluded_dimensions: vec!["nondeterministic_gpu".into()],
        repro_command: "model_inv_004".into(),
    };
    let unex = classify_differential_case(
        &spec,
        &CaseOutcome::Unexercised {
            reason: "oracle unavailable".into(),
        },
        &CaseOutcome::Values {
            shape: vec![1, 8, 6, 6],
            values_f32_bits: s1_bits,
        },
    )
    .unwrap();
    assert_eq!(unex.classification, OracleClassification::Unexercised);
    let camp = DifferentialCampaignReceipt::seal("inv004_unavail", vec![unex]).unwrap();
    assert_eq!(camp.verdict, CampaignVerdict::IncompleteUnexercised);

    emit_caplog(
        "model_inv_004_deterministic_reference_execution",
        start.elapsed().as_millis(),
        &format!(
            "{{\"invariant\":\"MODEL-INV-004\",\"order_invariant\":true,\"threads_1_2_4_bit_identical\":true,\"unexercised_oracle_blocked\":true,\"dispatch_digest\":\"{}\"}}",
            p1.decision_path_digest()
        ),
    );
}

#[test]
fn model_inv_005_outputs_are_derived_evidence() {
    let start = Instant::now();
    // 1. Epistemic provenance classes distinguish Observed source evidence from Derived/Predicted cognition.
    assert_ne!(ProvenanceClass::Observed, ProvenanceClass::Derived);
    assert_ne!(ProvenanceClass::Observed, ProvenanceClass::Predicted);
    assert_ne!(KnowledgeState::Known, KnowledgeState::Estimated);
    assert_ne!(KnowledgeState::Estimated, KnowledgeState::Unknown);

    // 2. Model qualification and shadow outputs NEVER grant activation/effect authority!
    let mut mgr = ModelLifecycleManager::new(LifecyclePolicy::default()).unwrap();
    let g = ModelIrGraph::builder("graph:inv005", Generation::from_u64(1))
        .add_input(
            TensorPort::new("x", DType::F32, Shape::new(vec![4]).unwrap(), Generation(1)).unwrap(),
        )
        .add_output(
            TensorPort::new("y", DType::F32, Shape::new(vec![4]).unwrap(), Generation(1)).unwrap(),
        )
        .add_node(
            GraphNode::new(
                "r0",
                OpCode::Relu,
                "relu",
                vec!["x".into()],
                vec!["y".into()],
                AttributeMap::new(),
            )
            .unwrap(),
        )
        .build_and_validate()
        .unwrap();
    let desc = ModelGenerationDescriptor {
        generation: ModelGeneration::parse("model:inv005:v1").unwrap(),
        sequence_order: 1,
        model_root: ContentDigest::sha256(b"pkg:inv005:v1"),
        ir_digest: compute_model_ir_digest(&g).unwrap(),
        ir_generation: g.generation(),
        preprocess_generation: Generation(1),
        calibration_generation: Some(Generation(1)),
        license_policy_digest: ContentDigest::sha256(b"license:apache2"),
        use_profile: "owner_private_site".into(),
        device_generation: "device:cpu-x86_64".into(),
        kernel_generation: "kernel:scalar-ref".into(),
        numeric_contract: "numeric:f32-bit-exact".into(),
    };

    mgr.stage_generation(desc.clone(), TimestampNs(10)).unwrap();
    mgr.verify_generation(
        &desc.generation,
        &g,
        VerificationEvidence {
            package_verification_digest: ContentDigest::sha256(b"ver:inv005"),
            license_approved: true,
            profile_approved: true,
            offline_only_verified: true,
        },
        TimestampNs(11),
    )
    .unwrap();
    let qual = mgr
        .qualify_generation(
            &desc.generation,
            QualificationReport {
                suite_digest: ContentDigest::sha256(b"suite:inv005"),
                contract_basis_digest: ContentDigest::sha256(b"basis:v1"),
                passed_cases: 10,
                failed_cases: 0,
                abstained_cases: 0,
                quarantined_cases: 0,
                max_observed_pressure: ResourcePressure::Nominal,
            },
            TimestampNs(12),
        )
        .unwrap();
    assert!(!qual.grants_activation_authority);
    assert!(mgr.reader_snapshot().is_none());

    // Highest-loss violation: trying to activate with wrong/missing effect capability fails closed!
    mgr.start_shadow(&desc.generation, TimestampNs(13)).unwrap();
    let inv_spec = ModelInvocationSpec {
        model_root: desc.model_root,
        preprocess_generation: desc.preprocess_generation,
        calibration_generation: desc.calibration_generation,
        inputs: vec![InputBinding {
            name: "x".into(),
            digest: ContentDigest::sha256(b"frame:1"),
            generation: desc.ir_generation,
            declared_bytes: Some(16),
        }],
        max_nodes: 8,
    };
    let receipt = execute(&g, &prepare(&g, &inv_spec).unwrap()).unwrap();
    assert!(matches!(
        receipt.outcome,
        InvocationOutcome::Completed { .. }
    ));
    mgr.record_shadow_run(&desc.generation, &receipt, None, TimestampNs(14))
        .unwrap();
    // Shadow run does NOT auto-activate!
    assert_eq!(
        mgr.record(&desc.generation).map(|r| r.stage),
        Some(ModelGenerationStage::Shadowing)
    );
    assert!(mgr.reader_snapshot().is_none());

    // Unauthorized capability (read-only / cognitive capability) MUST fail closed on prepare_activation.
    let bad_auth = EffectAuthority::new("agent:vlm", "CAP-AGENT-QUERY-001", Some(1)).unwrap();
    assert!(matches!(
        mgr.prepare_activation(
            TransitionRequest {
                operation_id: OperationId::parse("op:bad-activate").unwrap(),
                target_generation: desc.generation.clone(),
                contract_basis_digest: ContentDigest::sha256(b"basis:v1"),
                authority: bad_auth,
            },
            ResourcePressure::Nominal,
            false,
            TimestampNs(15),
        ),
        Err(LifecycleError::AuthorityRefused { .. })
    ));

    // Quantization calibration receipt only admits for shadow (never production activation!).
    let w_q = QuantizedWeightTensor::calibrate_symmetric_i8_per_tensor(
        "w",
        vec![4],
        &[1.0, -1.0, 0.5, -0.5],
    )
    .unwrap();
    let q_gen = QuantizedModelGeneration::seal(
        desc.model_root,
        Generation(1),
        Generation(2),
        vec![w_q],
        BTreeSet::from([OpCode::Softmax]),
        vec!["quant-i8.v1".into()],
    )
    .unwrap();
    let cal_rec = QuantizationCalibrationReceipt::evaluate_and_seal(
        &q_gen,
        ContentDigest::sha256(b"cal"),
        ContentDigest::sha256(b"eval"),
        ContentDigest::sha256(b"diff"),
        CampaignVerdict::QualifiedAgree,
        QuantQualityMetrics {
            calibration_sample_count: 256,
            baseline_auprc_ppm: 850_000,
            quantized_auprc_ppm: 848_000,
            baseline_rare_recall_ppm: 900_000,
            quantized_rare_recall_ppm: 899_000,
            calibration_ece_ppm: 15_000,
            hard_negative_fpr_ppm: 10_000,
            throughput_gain_bps: 2_000,
        },
        QuantQualityGate::default(),
    )
    .unwrap();
    assert_eq!(cal_rec.decision, QuantActivationDecision::AdmittedForShadow);

    emit_caplog(
        "model_inv_005_outputs_are_derived_evidence",
        start.elapsed().as_millis(),
        "{\"invariant\":\"MODEL-INV-005\",\"qual_grants_authority\":false,\"shadow_auto_activate\":false,\"unauthorized_activate_refused\":true}",
    );
}

#[test]
fn model_inv_007_no_runtime_download_or_code_execution() {
    let start = Instant::now();
    // 1. ModelLifecycleManager refuses floating mutable "latest" aliases unconditionally,
    //    refuses verification unless offline_only_verified, license_approved, and profile_approved
    //    are ALL true, and refuses tampered IR digests!
    let mut mgr = ModelLifecycleManager::new(LifecyclePolicy::default()).unwrap();
    let g = ModelIrGraph::builder("graph:inv007", Generation::from_u64(7))
        .add_input(
            TensorPort::new("x", DType::F32, Shape::new(vec![4]).unwrap(), Generation(7)).unwrap(),
        )
        .add_output(
            TensorPort::new("y", DType::F32, Shape::new(vec![4]).unwrap(), Generation(7)).unwrap(),
        )
        .add_node(
            GraphNode::new(
                "s0",
                OpCode::Sigmoid,
                "sig",
                vec!["x".into()],
                vec!["y".into()],
                AttributeMap::new(),
            )
            .unwrap(),
        )
        .build_and_validate()
        .unwrap();
    let desc = ModelGenerationDescriptor {
        generation: ModelGeneration::parse("model:inv007:v1").unwrap(),
        sequence_order: 1,
        model_root: ContentDigest::sha256(b"pkg:inv007:v1"),
        ir_digest: compute_model_ir_digest(&g).unwrap(),
        ir_generation: g.generation(),
        preprocess_generation: Generation(7),
        calibration_generation: None,
        license_policy_digest: ContentDigest::sha256(b"license:apache2"),
        use_profile: "owner_private_site".into(),
        device_generation: "device:cpu".into(),
        kernel_generation: "kernel:scalar".into(),
        numeric_contract: "numeric:f32".into(),
    };
    assert!(
        ModelGeneration::parse("latest").is_err(),
        "bare 'latest' alias must be refused at ModelGeneration::parse"
    );
    for bad_alias in ["model:detector:latest", "model:detector-latest"] {
        match ModelGeneration::parse(bad_alias) {
            Err(_) => {}
            Ok(parsed) => {
                let mut bad_desc = desc.clone();
                bad_desc.generation = parsed;
                assert!(matches!(
                    mgr.stage_generation(bad_desc, TimestampNs(9)),
                    Err(LifecycleError::ForbiddenLatestAlias { .. })
                ));
            }
        }
    }
    mgr.stage_generation(desc.clone(), TimestampNs(10)).unwrap();

    // Highest-loss violation: offline_only_verified == false MUST fail closed!
    assert!(matches!(
        mgr.verify_generation(
            &desc.generation,
            &g,
            VerificationEvidence {
                package_verification_digest: ContentDigest::sha256(b"v"),
                license_approved: true,
                profile_approved: true,
                offline_only_verified: false,
            },
            TimestampNs(11),
        ),
        Err(LifecycleError::VerificationFailed { .. })
    ));
    // Unapproved license refused!
    assert!(matches!(
        mgr.verify_generation(
            &desc.generation,
            &g,
            VerificationEvidence {
                package_verification_digest: ContentDigest::sha256(b"v"),
                license_approved: false,
                profile_approved: true,
                offline_only_verified: true,
            },
            TimestampNs(12),
        ),
        Err(LifecycleError::VerificationFailed { .. })
    ));

    // 3. Unsupported future IR version / arbitrary unverified code path refused fail-closed.
    let bad_ver_graph = ModelIrGraph::new(
        "graph:inv007_v99",
        ModelIrVersion::Unsupported(UnsupportedVersion::new(99).unwrap()),
        Generation(7),
        vec![
            TensorPort::new("x", DType::F32, Shape::new(vec![4]).unwrap(), Generation(7)).unwrap(),
        ],
        vec![
            TensorPort::new("y", DType::F32, Shape::new(vec![4]).unwrap(), Generation(7)).unwrap(),
        ],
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
    let x_t =
        Tensor::from_values(Shape::new(vec![4]).unwrap(), &[1.0_f32; 4], Generation(7)).unwrap();
    assert!(matches!(
        ScalarExecutor::run(&bad_ver_graph, &[("x", x_t)], ExecBudget::unlimited(), &cx),
        Err(ExecError::UnsupportedVersion { actual: 99, .. })
            | Err(ExecError::Ir(ModelIrError::VersionMismatch {
                actual: 99,
                ..
            }))
    ));

    emit_caplog(
        "model_inv_007_no_runtime_download_or_code_execution",
        start.elapsed().as_millis(),
        "{\"invariant\":\"MODEL-INV-007\",\"latest_alias_refused\":true,\"non_offline_refused\":true,\"unapproved_license_refused\":true,\"unsupported_ir_refused\":true}",
    );
}

#[test]
fn model_inv_009_optimization_is_semantics_preserving() {
    let start = Instant::now();
    let model_gen = Generation(9);
    // 1. Packed/tiled + threaded OptimizedGraph matches ScalarExecutor bit-for-bit (0 ULP).
    let mut conv_attrs = AttributeMap::new();
    conv_attrs.insert("strides".into(), AttrValue::IntList(vec![1, 1]));
    conv_attrs.insert("padding".into(), AttrValue::IntList(vec![1, 1, 1, 1]));
    conv_attrs.insert("dilations".into(), AttrValue::IntList(vec![1, 1]));
    conv_attrs.insert("groups".into(), AttrValue::Int(1));
    let mut sm_attrs = AttributeMap::new();
    sm_attrs.insert("axis".into(), AttrValue::Int(1));

    let g = ModelIrGraph::new_validated(
        "graph:model_inv_009",
        ModelIrVersion::V2,
        model_gen,
        vec![
            TensorPort::new(
                "x",
                DType::F32,
                Shape::new(vec![1, 4, 5, 5]).unwrap(),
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
                Shape::new(vec![1, 6, 5, 5]).unwrap(),
                model_gen,
            )
            .unwrap(),
        ],
        vec![
            GraphNode::new(
                "conv0",
                OpCode::Conv2d,
                "conv",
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
    .unwrap();

    let x_vals: Vec<f32> = (0..100).map(|i| ((i % 9) as f32 - 4.0) * 0.15).collect();
    let w_vals: Vec<f32> = (0..6 * 4 * 9)
        .map(|i| ((i % 7) as f32 - 3.0) * 0.04)
        .collect();
    let b_vals: Vec<f32> = (0..6).map(|i| (i as f32 - 2.5) * 0.03).collect();
    let mut consts = BTreeMap::new();
    consts.insert("w".into(), w_vals.clone());
    consts.insert("b".into(), b_vals.clone());

    let x_t =
        Tensor::from_values(Shape::new(vec![1, 4, 5, 5]).unwrap(), &x_vals, model_gen).unwrap();
    let w_t =
        Tensor::from_values(Shape::new(vec![6, 4, 3, 3]).unwrap(), &w_vals, model_gen).unwrap();
    let b_t = Tensor::from_values(Shape::new(vec![6]).unwrap(), &b_vals, model_gen).unwrap();

    let cx = ScalarExecCx::new();
    let scalar_out = ScalarExecutor::run(
        &g,
        &[("x", x_t.clone()), ("w", w_t), ("b", b_t)],
        ExecBudget::unlimited(),
        &cx,
    )
    .unwrap();
    let scalar_bits: Vec<u32> = scalar_out
        .get_output("y")
        .unwrap()
        .to_vec::<f32>()
        .unwrap()
        .into_iter()
        .map(f32::to_bits)
        .collect();

    let opt = OptimizedGraph::prepare(&g, &consts, &cx).unwrap();
    for threads in [1_usize, 2, 4] {
        let (opt_out, _) = opt
            .run_threaded(
                &[("x", x_t.clone())],
                ExecBudget::unlimited(),
                ExecThreads::new(threads).unwrap(),
                &cx,
            )
            .unwrap();
        let opt_bits: Vec<u32> = opt_out
            .get_output("y")
            .unwrap()
            .to_vec::<f32>()
            .unwrap()
            .into_iter()
            .map(f32::to_bits)
            .collect();
        assert_eq!(opt_bits, scalar_bits);
    }

    // 2. Quantized weight-only matmul matches FP32 reference within declared numeric tolerance.
    let a: Vec<f32> = (0..16).map(|i| (i as f32 - 7.5) * 0.1).collect(); // [4, 4]
    let b: Vec<f32> = (0..16).map(|i| ((i % 5) as f32 - 2.0) * 0.25).collect(); // [4, 4]
    let mut fp32_ref = vec![0.0_f32; 16];
    for r in 0..4 {
        for c in 0..4 {
            let mut acc = 0.0_f32;
            for k in 0..4 {
                acc += a[r * 4 + k] * b[k * 4 + c];
            }
            fp32_ref[r * 4 + c] = acc;
        }
    }
    let q_b = QuantizedWeightTensor::calibrate_symmetric_i8_per_tensor("b", vec![4, 4], &b)
        .expect("quantize b");
    let q_out = quantized_matmul_f32_weight_only(&a, 4, 4, &q_b, 4, AccumulatorDType::F32)
        .expect("quantized matmul");
    let max_abs_err = fp32_ref
        .iter()
        .zip(&q_out)
        .map(|(x, y)| (x - y).abs())
        .fold(0.0_f32, f32::max);
    assert!(
        max_abs_err < 0.02,
        "quantized matmul drifted beyond declared tolerance: max_abs_err={max_abs_err}"
    );

    // 3. Highest-loss violation #1: massive throughput gain (2x = +10_000 bps) CANNOT excuse
    //    rare-event recall or AUPRC regression!
    let q_gen = QuantizedModelGeneration::seal(
        ContentDigest::sha256(b"base:inv009"),
        Generation(1),
        Generation(2),
        vec![q_b],
        BTreeSet::from([OpCode::Softmax]),
        vec!["quant-i8.v1".into()],
    )
    .unwrap();
    let refused = QuantizationCalibrationReceipt::evaluate_and_seal(
        &q_gen,
        ContentDigest::sha256(b"cal:inv009"),
        ContentDigest::sha256(b"eval:inv009"),
        ContentDigest::sha256(b"diff:inv009"),
        CampaignVerdict::QualifiedAgree,
        QuantQualityMetrics {
            calibration_sample_count: 512,
            baseline_auprc_ppm: 900_000,
            quantized_auprc_ppm: 860_000, // 40_000 ppm drop (> 10_000 gate!)
            baseline_rare_recall_ppm: 950_000,
            quantized_rare_recall_ppm: 910_000, // 40_000 ppm drop (> 5_000 gate!)
            calibration_ece_ppm: 12_000,
            hard_negative_fpr_ppm: 8_000,
            throughput_gain_bps: 10_000, // +100% throughput CANNOT excuse regression!
        },
        QuantQualityGate::default(),
    )
    .unwrap();
    assert!(matches!(
        refused.decision,
        QuantActivationDecision::RejectedQualityRegression { ref failed_gates }
            if failed_gates.len() >= 2
    ));

    // 4. Highest-loss violation #2: any injected numeric divergence fails differential gate!
    let mut bad_bits = scalar_bits.clone();
    bad_bits[0] = (f32::from_bits(bad_bits[0]) + 0.05).to_bits();
    let spec = DifferentialCaseSpec {
        case_id: "inv009_injected_opt_drift".into(),
        op: Some(OpCode::Conv2d),
        operator_label: "conv0+silu0+sm0".into(),
        tensor_name: "y".into(),
        model_id: "model_inv_009".into(),
        graph_digest: compute_model_ir_digest(&g).unwrap(),
        input_digest: x_t.content_digest().unwrap(),
        oracle_tuple: OracleTupleIdentity {
            engine: OracleEngineKind::ScalarRustReference,
            engine_version: "scalar-ref.v1".into(),
            provider: "cpu".into(),
            threads: 1,
            platform: "x86_64-linux".into(),
        },
        candidate_backend: KernelBackend::OptimizedCpuV1.stable_id().into(),
        kernel_generation: opt.dispatch_receipt().kernel_generation(),
        tolerance: NumericTolerance::bit_identical(),
        claim_scope: "MODEL-INV-009 semantics-preserving optimization".into(),
        excluded_dimensions: vec![],
        repro_command: "model_inv_009".into(),
    };
    let div = classify_differential_case(
        &spec,
        &CaseOutcome::Values {
            shape: vec![1, 6, 5, 5],
            values_f32_bits: scalar_bits,
        },
        &CaseOutcome::Values {
            shape: vec![1, 6, 5, 5],
            values_f32_bits: bad_bits,
        },
    )
    .unwrap();
    assert_eq!(div.classification, OracleClassification::Diverge);
    let camp = DifferentialCampaignReceipt::seal("inv009_drift", vec![div]).unwrap();
    assert_eq!(camp.verdict, CampaignVerdict::Diverged);

    emit_caplog(
        "model_inv_009_optimization_is_semantics_preserving",
        start.elapsed().as_millis(),
        &format!(
            "{{\"invariant\":\"MODEL-INV-009\",\"opt_threads_bit_identical\":true,\"quant_max_abs_err\":{max_abs_err:.6},\"throughput_regression_refused\":true,\"injected_drift_caught\":true}}"
        ),
    );
}
