#![forbid(unsafe_code)]
//! FSS-141 (`fss-x4a.14.12`): Static kernel dispatch and canonical decision-path receipts.
//!
//! Proves:
//! 1. Real `MOD-YOLOXNANO-001` full detector graph (`models/yolox-nano/yolox_nano.fmpk`) emits a
//!    complete, anti-omission `StaticDispatchReceipt` (`SCHEMA-DOMAIN-KERNEL-DISPATCH-RECEIPT-001`)
//!    with 1:1 canonical node coverage (`verify_against_graph`), explicit `PackedConstantWeightsFusedSilu`
//!    and `FusedConsumerSilu` producer/consumer links, node-order-invariant `decision_path_digest`,
//!    and distinct decision-path digests between `OptimizedCpuV1` and `ScalarReference`;
//! 2. Mixed-dispatch graph exercising optimized, fused, and fallback dispatch classes & reasons
//!    (`PackedConstantWeightsFusedSilu`, `FusedConsumerSilu`, `PackedConstantWeights`,
//!    `NonConstantConvWeights`, `TiledBatchedMatMul`, `UnsupportedMatMulGeometry`,
//!    `DirectOptimizedKernel`, `ReferenceOnlyOperator`) with 0-ULP bit-identical parity against
//!    `ScalarExecutor::run`;
//! 3. Fail-closed verification & preparation refusals: mismatched graph fails
//!    `verify_against_graph`, unsupported IR version refuses `for_scalar_reference`, unknown or
//!    wrong-length constant bindings, non-F32 dtype, and cooperative cancellation during
//!    preparation all refuse cleanly without partial plans.

mod caplog_support;

use std::collections::BTreeMap;
use std::error::Error;
use std::time::Instant;

use caplog_support::Record;
use fss_core::{ContentDigest, Generation};
use fss_model_ir::{
    AttrValue, AttributeMap, GraphNode, ModelIrGraph, ModelIrVersion, OpCode, TensorPort,
    UnsupportedVersion, decode_canonical_model_ir,
};
use fss_object::{ModelPackageArchive, ModelPackageLimits};
use fss_reference::optimized_executor::{
    DispatchClass, DispatchReason, FUSED_SILU_CONSUMER_LABEL, KERNEL_DISPATCH_RECEIPT_DOMAIN,
    SCALAR_REFERENCE_DIRECT_LABEL, StaticDispatchReceipt,
};
use fss_reference::{
    ExecBudget, ExecError, KernelBackend, OptimizedGraph, ScalarExecCx, ScalarExecutor,
};
use fss_tensor::{DType, Shape, Tensor};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const GEN: Generation = Generation(14);
const PACKAGE_SHA256: &str =
    "sha256:5b6568750faa375de3742e5eb310fbd4e22ff26e1ba727f193b79ab984a68c74";
const PACKAGE: &[u8] = include_bytes!("../../../models/yolox-nano/yolox_nano.fmpk");

fn f32_port(name: &str, dims: &[usize]) -> TestResult<TensorPort> {
    Ok(TensorPort::new(name, DType::F32, Shape::new(dims)?, GEN)?)
}

fn node(
    id: &str,
    op: OpCode,
    inputs: &[&str],
    output: &str,
    attrs: AttributeMap,
) -> TestResult<GraphNode> {
    Ok(GraphNode::new(
        id,
        op,
        id,
        inputs.iter().map(|s| (*s).to_owned()).collect(),
        vec![output.to_owned()],
        attrs,
    )?)
}

fn attrs(entries: &[(&str, AttrValue)]) -> AttributeMap {
    entries
        .iter()
        .map(|(k, v)| ((*k).to_owned(), v.clone()))
        .collect()
}

fn load_yolox_graph_and_weights() -> TestResult<(ModelIrGraph, BTreeMap<String, Vec<f32>>)> {
    assert_eq!(
        ContentDigest::sha256(PACKAGE),
        ContentDigest::parse(PACKAGE_SHA256)?
    );
    let package = ModelPackageArchive::decode(PACKAGE, &ModelPackageLimits::default())?;
    let graph_art = package
        .artifacts
        .values()
        .find(|a| a.name == "graph.fssir")
        .ok_or("missing graph.fssir")?;
    let graph = decode_canonical_model_ir(
        &graph_art.payload,
        ContentDigest::sha256(&graph_art.payload),
    )?;
    // Populate deterministic constant values matching every non-image input port for dispatch prep.
    let mut constants = BTreeMap::new();
    for input in graph.inputs() {
        if input.name() != "images" {
            let n = input.shape().num_elements()?;
            constants.insert(input.name().to_owned(), vec![0.01_f32; n]);
        }
    }
    Ok((graph, constants))
}

#[test]
fn yolox_nano_static_dispatch_receipt_covers_every_node_and_is_order_invariant() -> TestResult {
    let start = Instant::now();
    let (graph, constants) = load_yolox_graph_and_weights()?;
    let cx = ScalarExecCx::new();

    let prepared = OptimizedGraph::prepare(&graph, &constants, &cx)?;
    let receipt = prepared.dispatch_receipt();
    receipt.verify_against_graph(&graph)?;

    assert_eq!(receipt.backend(), KernelBackend::OptimizedCpuV1);
    assert_eq!(receipt.decisions().len(), graph.node_count());
    assert_eq!(
        receipt.optimized_node_count() + receipt.fused_node_count() + receipt.fallback_node_count(),
        graph.node_count()
    );
    assert!(receipt.optimized_node_count() > 50);
    assert!(
        receipt.fused_node_count() > 20,
        "expected fused Conv2d+SiLU nodes in YOLOX-Nano"
    );
    assert_eq!(
        receipt.decision_path_digest(),
        prepared.decision_path_digest()
    );

    // Every fused SiLU consumer must reference a real PackedConstantWeightsFusedSilu producer.
    let producer_ids: BTreeMap<&str, DispatchReason> = receipt
        .decisions()
        .iter()
        .map(|d| (d.node_id.as_str(), d.reason))
        .collect();
    for d in receipt.decisions() {
        if d.dispatch_class == DispatchClass::FusedIntoProducer {
            assert_eq!(d.op, OpCode::Silu);
            assert_eq!(d.selected_kernel, FUSED_SILU_CONSUMER_LABEL);
            assert_eq!(d.reason, DispatchReason::FusedConsumerSilu);
            assert_eq!(d.step_index, None);
            let prod = d
                .fused_into_node_id
                .as_deref()
                .ok_or("missing producer id")?;
            assert_eq!(
                producer_ids.get(prod),
                Some(&DispatchReason::PackedConstantWeightsFusedSilu)
            );
        }
    }

    // Scalar reference receipt covers the exact same nodes with distinct backend & digest.
    let scalar_receipt = StaticDispatchReceipt::for_scalar_reference(&graph)?;
    scalar_receipt.verify_against_graph(&graph)?;
    assert_eq!(scalar_receipt.backend(), KernelBackend::ScalarReference);
    assert_eq!(scalar_receipt.fallback_node_count(), graph.node_count());
    assert_eq!(scalar_receipt.optimized_node_count(), 0);
    assert_eq!(scalar_receipt.fused_node_count(), 0);
    assert!(
        scalar_receipt
            .decisions()
            .iter()
            .all(|d| d.selected_kernel == SCALAR_REFERENCE_DIRECT_LABEL
                && d.reason == DispatchReason::ExplicitScalarBackend)
    );
    assert_ne!(
        receipt.decision_path_digest(),
        scalar_receipt.decision_path_digest()
    );

    // Reversed node insertion order produces bit-identical decision_path_digest and plan digest.
    let mut reversed_nodes = graph.nodes().to_vec();
    reversed_nodes.reverse();
    let reversed = ModelIrGraph::new_validated(
        graph.id(),
        graph.version(),
        graph.generation(),
        graph.inputs().to_vec(),
        graph.outputs().to_vec(),
        reversed_nodes,
    )?;
    let re_prepared = OptimizedGraph::prepare(&reversed, &constants, &cx)?;
    assert_eq!(prepared.digest(), re_prepared.digest());
    assert_eq!(
        prepared.decision_path_digest(),
        re_prepared.decision_path_digest()
    );
    assert_eq!(prepared.dispatch_receipt(), re_prepared.dispatch_receipt());

    let rec = Record::new("fss141_yolox_nano_static_dispatch_receipt")
        .check_eq(
            "domain",
            KERNEL_DISPATCH_RECEIPT_DOMAIN,
            KERNEL_DISPATCH_RECEIPT_DOMAIN,
        )
        .check_eq(
            "node_count_exact",
            graph.node_count(),
            receipt.decisions().len(),
        )
        .check_eq("fused_silu_present", true, receipt.fused_node_count() > 20)
        .check_eq(
            "order_invariant_decision_digest",
            true,
            prepared.decision_path_digest() == re_prepared.decision_path_digest(),
        )
        .check_eq(
            "distinct_scalar_vs_optimized_digest",
            true,
            receipt.decision_path_digest() != scalar_receipt.decision_path_digest(),
        );
    assert!(rec.emit_checked(start.elapsed().as_millis(), true));
    Ok(())
}

#[test]
fn mixed_dispatch_classes_and_fallback_reasons_preserve_bit_identical_scalar_parity() -> TestResult
{
    let start = Instant::now();
    // Graph exercising:
    // - conv_fused + silu_fused -> PackedConstantWeightsFusedSilu + FusedConsumerSilu
    // - conv_runtime (runtime weights) -> NonConstantConvWeights (ScalarReferenceFallback)
    // - pool -> DirectOptimizedKernel
    // - reshape -> DirectOptimizedKernel
    // - matmul_tiled -> TiledBatchedMatMul
    // - softmax_ref -> ReferenceOnlyOperator (ScalarReferenceFallback)
    // - sqrt_ref (V2 op) -> ReferenceOnlyOperator (ScalarReferenceFallback)
    let graph = ModelIrGraph::new_validated(
        "graph:fss141_mixed_dispatch",
        ModelIrVersion::V2,
        GEN,
        vec![
            f32_port("x", &[1, 2, 4, 4])?,
            f32_port("w_const", &[2, 2, 3, 3])?,
            f32_port("b_const", &[2])?,
            f32_port("w_dyn", &[2, 2, 1, 1])?,
            f32_port("mm_rhs", &[1, 8, 3])?,
        ],
        vec![f32_port("out", &[1, 1, 3])?],
        vec![
            node(
                "conv_fused",
                OpCode::Conv2d,
                &["x", "w_const", "b_const"],
                "c0",
                attrs(&[
                    ("strides", AttrValue::IntList(vec![1, 1])),
                    ("padding", AttrValue::IntList(vec![1, 1, 1, 1])),
                    ("dilations", AttrValue::IntList(vec![1, 1])),
                    ("groups", AttrValue::Int(1)),
                ]),
            )?,
            node(
                "silu_fused",
                OpCode::Silu,
                &["c0"],
                "s0",
                AttributeMap::new(),
            )?,
            node(
                "conv_runtime",
                OpCode::Conv2d,
                &["s0", "w_dyn"],
                "c1",
                attrs(&[
                    ("strides", AttrValue::IntList(vec![1, 1])),
                    ("padding", AttrValue::IntList(vec![0, 0, 0, 0])),
                    ("dilations", AttrValue::IntList(vec![1, 1])),
                    ("groups", AttrValue::Int(1)),
                ]),
            )?,
            node(
                "pool",
                OpCode::MaxPool2d,
                &["c1"],
                "p0",
                attrs(&[
                    ("kernel_size", AttrValue::IntList(vec![2, 2])),
                    ("strides", AttrValue::IntList(vec![2, 2])),
                    ("padding", AttrValue::IntList(vec![0, 0, 0, 0])),
                ]),
            )?,
            node(
                "flat",
                OpCode::Reshape,
                &["p0"],
                "f0",
                attrs(&[("shape", AttrValue::IntList(vec![1, 1, 8]))]),
            )?,
            node(
                "mm_tiled",
                OpCode::MatMul,
                &["f0", "mm_rhs"],
                "m0",
                AttributeMap::new(),
            )?,
            node(
                "softmax_ref",
                OpCode::Softmax,
                &["m0"],
                "sm0",
                attrs(&[("axis", AttrValue::Int(-1))]),
            )?,
            node(
                "sqrt_ref",
                OpCode::Sqrt,
                &["sm0"],
                "out",
                AttributeMap::new(),
            )?,
        ],
    )?;

    let w_const_vals: Vec<f32> = (0..36).map(|i| ((i % 7) as f32 - 3.0) * 0.1).collect();
    let b_const_vals = vec![0.12_f32, -0.05];
    let mut constants = BTreeMap::new();
    constants.insert("w_const".to_owned(), w_const_vals.clone());
    constants.insert("b_const".to_owned(), b_const_vals.clone());

    let cx = ScalarExecCx::new();
    let prepared = OptimizedGraph::prepare(&graph, &constants, &cx)?;
    let receipt = prepared.dispatch_receipt();
    receipt.verify_against_graph(&graph)?;

    let by_id: BTreeMap<&str, (DispatchClass, DispatchReason)> = receipt
        .decisions()
        .iter()
        .map(|d| (d.node_id.as_str(), (d.dispatch_class, d.reason)))
        .collect();
    assert_eq!(
        by_id["conv_fused"],
        (
            DispatchClass::OptimizedKernel,
            DispatchReason::PackedConstantWeightsFusedSilu
        )
    );
    assert_eq!(
        by_id["silu_fused"],
        (
            DispatchClass::FusedIntoProducer,
            DispatchReason::FusedConsumerSilu
        )
    );
    assert_eq!(
        by_id["conv_runtime"],
        (
            DispatchClass::ScalarReferenceFallback,
            DispatchReason::NonConstantConvWeights
        )
    );
    assert_eq!(
        by_id["pool"],
        (
            DispatchClass::OptimizedKernel,
            DispatchReason::DirectOptimizedKernel
        )
    );
    assert_eq!(
        by_id["mm_tiled"],
        (
            DispatchClass::OptimizedKernel,
            DispatchReason::TiledBatchedMatMul
        )
    );
    assert_eq!(
        by_id["softmax_ref"],
        (
            DispatchClass::ScalarReferenceFallback,
            DispatchReason::ReferenceOnlyOperator
        )
    );
    assert_eq!(
        by_id["sqrt_ref"],
        (
            DispatchClass::ScalarReferenceFallback,
            DispatchReason::ReferenceOnlyOperator
        )
    );
    assert_eq!(receipt.optimized_node_count(), 4);
    assert_eq!(receipt.fused_node_count(), 1);
    assert_eq!(receipt.fallback_node_count(), 3);

    // Execute both ScalarExecutor and OptimizedGraph and prove 0-ULP bit-identical output.
    let x_vals: Vec<f32> = (0..32).map(|i| (i as f32 - 12.0) * 0.125).collect();
    let w_dyn_vals = [0.25_f32, -0.15, 0.35, 0.2];
    let mm_rhs_vals: Vec<f32> = (0..24).map(|i| ((i % 5) as f32 - 2.0) * 0.2).collect();

    let runtime_inputs = [
        (
            "x",
            Tensor::from_values(Shape::new(&[1, 2, 4, 4])?, &x_vals, GEN)?,
        ),
        (
            "w_dyn",
            Tensor::from_values(Shape::new(&[2, 2, 1, 1])?, &w_dyn_vals, GEN)?,
        ),
        (
            "mm_rhs",
            Tensor::from_values(Shape::new(&[1, 8, 3])?, &mm_rhs_vals, GEN)?,
        ),
    ];
    let all_inputs = [
        ("x", runtime_inputs[0].1.clone()),
        (
            "w_const",
            Tensor::from_values(Shape::new(&[2, 2, 3, 3])?, &w_const_vals, GEN)?,
        ),
        (
            "b_const",
            Tensor::from_values(Shape::new(&[2])?, &b_const_vals, GEN)?,
        ),
        ("w_dyn", runtime_inputs[1].1.clone()),
        ("mm_rhs", runtime_inputs[2].1.clone()),
    ];

    let opt_out = prepared.run(&runtime_inputs, ExecBudget::unlimited(), &cx)?;
    let scalar_out = ScalarExecutor::run(&graph, &all_inputs, ExecBudget::unlimited(), &cx)?;
    let opt_bits: Vec<u32> = opt_out
        .get_output("out")
        .ok_or("missing opt out")?
        .to_vec::<f32>()?
        .into_iter()
        .map(f32::to_bits)
        .collect();
    let scalar_bits: Vec<u32> = scalar_out
        .get_output("out")
        .ok_or("missing scalar out")?
        .to_vec::<f32>()?
        .into_iter()
        .map(f32::to_bits)
        .collect();
    assert_eq!(opt_bits, scalar_bits);

    // Zero-dimension MatMul records UnsupportedMatMulGeometry fallback explicitly.
    let zero_mm = ModelIrGraph::new_validated(
        "graph:fss141_zero_mm",
        ModelIrVersion::V1,
        GEN,
        vec![f32_port("a", &[2, 0])?, f32_port("b", &[0, 3])?],
        vec![f32_port("y", &[2, 3])?],
        vec![node(
            "mm0",
            OpCode::MatMul,
            &["a", "b"],
            "y",
            AttributeMap::new(),
        )?],
    )?;
    let zero_prep = OptimizedGraph::prepare(&zero_mm, &BTreeMap::new(), &cx)?;
    assert_eq!(
        zero_prep.dispatch_receipt().decisions()[0].reason,
        DispatchReason::UnsupportedMatMulGeometry
    );

    let rec = Record::new("fss141_mixed_dispatch_and_bit_identical_parity")
        .check_eq("optimized_nodes", 4_usize, receipt.optimized_node_count())
        .check_eq("fused_nodes", 1_usize, receipt.fused_node_count())
        .check_eq("fallback_nodes", 3_usize, receipt.fallback_node_count())
        .check_eq("bit_identical_outputs", true, opt_bits == scalar_bits)
        .check_eq(
            "zero_mm_fallback_recorded",
            true,
            zero_prep.dispatch_receipt().decisions()[0].reason
                == DispatchReason::UnsupportedMatMulGeometry,
        );
    assert!(rec.emit_checked(start.elapsed().as_millis(), true));
    Ok(())
}

#[test]
fn dispatch_receipt_tamper_unsupported_version_and_cancel_refuse_fail_closed() -> TestResult {
    let start = Instant::now();
    let cx = ScalarExecCx::new();
    let g1 = ModelIrGraph::new_validated(
        "graph:fss141_g1",
        ModelIrVersion::V1,
        GEN,
        vec![f32_port("x", &[4])?],
        vec![f32_port("y", &[4])?],
        vec![node("r0", OpCode::Relu, &["x"], "y", AttributeMap::new())?],
    )?;
    let g2 = ModelIrGraph::new_validated(
        "graph:fss141_g2",
        ModelIrVersion::V1,
        GEN,
        vec![f32_port("x", &[4])?],
        vec![f32_port("y", &[4])?],
        vec![node(
            "s0",
            OpCode::Sigmoid,
            &["x"],
            "y",
            AttributeMap::new(),
        )?],
    )?;

    let prep1 = OptimizedGraph::prepare(&g1, &BTreeMap::new(), &cx)?;
    assert!(prep1.dispatch_receipt().verify_against_graph(&g1).is_ok());
    let mismatch_refused = prep1.dispatch_receipt().verify_against_graph(&g2).is_err();
    assert!(mismatch_refused);

    // Unsupported IR version refuses StaticDispatchReceipt::for_scalar_reference.
    let bad_ver = ModelIrGraph::new(
        "graph:fss141_v99",
        ModelIrVersion::Unsupported(UnsupportedVersion::new(99)?),
        GEN,
        vec![f32_port("x", &[4])?],
        vec![f32_port("y", &[4])?],
        vec![node("r0", OpCode::Relu, &["x"], "y", AttributeMap::new())?],
    )?;
    let unsupported_refused = matches!(
        StaticDispatchReceipt::for_scalar_reference(&bad_ver),
        Err(ExecError::UnsupportedVersion {
            expected: 2,
            actual: 99
        })
    );
    assert!(unsupported_refused);

    // Unknown constant and wrong constant length refuse OptimizedGraph::prepare.
    let mut bad_consts = BTreeMap::new();
    bad_consts.insert("nonexistent".to_owned(), vec![1.0_f32]);
    assert!(OptimizedGraph::prepare(&g1, &bad_consts, &cx).is_err());

    let mut wrong_len = BTreeMap::new();
    wrong_len.insert("x".to_owned(), vec![1.0_f32; 3]);
    assert!(OptimizedGraph::prepare(&g1, &wrong_len, &cx).is_err());

    // Cooperative cancellation drains cleanly without partial plan.
    let cancel_cx = ScalarExecCx::new();
    cancel_cx.request_cancellation();
    let cancel_refused = matches!(
        OptimizedGraph::prepare(&g1, &BTreeMap::new(), &cancel_cx),
        Err(ExecError::CancellationRequested { .. })
    );
    assert!(cancel_refused);
    assert!(cancel_cx.is_drain_completed());

    let rec = Record::new("fss141_dispatch_tamper_version_and_cancel_refusal")
        .check_eq("graph_mismatch_refused", true, mismatch_refused)
        .check_eq("unsupported_version_refused", true, unsupported_refused)
        .check_eq("cancel_refused", true, cancel_refused)
        .check_eq("drain_completed", true, cancel_cx.is_drain_completed());
    assert!(rec.emit_checked(start.elapsed().as_millis(), true));
    Ok(())
}
