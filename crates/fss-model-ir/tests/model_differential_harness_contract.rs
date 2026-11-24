#![forbid(unsafe_code)]
//! FSS-144 (`fss-x4a.14.15`) & FSS-145 (`fss-x4a.14.16`): Sealed laboratory operator/model
//! differential harness and canonical 4-class oracle classification contract suite.
//!
//! Runs ALL 23 frozen Model IR v1/v2 F32 operators against the committed lab oracle fixture
//! (`fixtures/model_differential/operator_oracle_v1.txt`) through BOTH production `ScalarExecutor`
//! and production `OptimizedGraph`, certifies 0-ULP scalar-vs-optimized parity, validates the
//! committed `MOD-YOLOXNANO-001` ONNX Runtime oracle fixture integrity, and proves every FSS-145
//! classification (`Agree`, `Diverge`, `ErrorOnly`, `Unexercised`), sub-reason, forensic
//! divergence witness, anti-laundering rollup law, and receipt tamper refusal.

use std::collections::BTreeMap;
use std::time::Instant;

use fss_core::{ContentDigest, Generation};
use fss_model_ir::{
    AttrValue, AttributeMap, CampaignVerdict, CaseOutcome, ClassificationSubReason,
    DifferentialCampaignReceipt, DifferentialCaseResult, DifferentialCaseSpec, DifferentialError,
    GraphNode, MODEL_DIFF_HARNESS_DOMAIN, MODEL_ORACLE_CLASSIFICATION_DOMAIN, ModelIrGraph,
    ModelIrVersion, NumericTolerance, OpCode, OracleClassification, OracleEngineKind,
    OracleTupleIdentity, TensorPort, classify_differential_case, encode_canonical_model_ir,
    f32_ulp_distance, parse_operator_oracle_fixture,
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
    KernelBackend, OptimizedGraph, optimized_kernel_generation, scalar_kernel_generation,
};

const SEALED_OPERATOR_FIXTURE: &str =
    include_str!("fixtures/model_differential/operator_oracle_v1.txt");
const YOLOX_CONFORMANCE_FIXTURE: &str =
    include_str!("../../fss-reference/tests/fixtures/yolox_nano/conformance.txt");

const MODEL_GEN: Generation = Generation(144);

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

fn sha256_f32_slices(slices: &[&[f32]]) -> ContentDigest {
    let mut raw = Vec::new();
    for s in slices {
        for &v in *s {
            raw.extend_from_slice(&v.to_le_bytes());
        }
    }
    ContentDigest::sha256(&raw)
}

fn port(name: &str, dims: &[usize]) -> TensorPort {
    TensorPort::new(name, DType::F32, Shape::new(dims).unwrap(), MODEL_GEN).unwrap()
}

fn attrs(pairs: &[(&str, AttrValue)]) -> AttributeMap {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), v.clone()))
        .collect()
}

struct OpCase {
    case_id: &'static str,
    op: OpCode,
    graph: ModelIrGraph,
    inputs: Vec<(&'static str, Vec<usize>, Vec<f32>)>,
    const_inputs: Vec<&'static str>,
}

fn build_all_23_operator_cases() -> Vec<OpCase> {
    let x_c: Vec<f32> = (0..32).map(|i| ((i % 7) as f32 - 3.0) * 0.25).collect();
    let w_c: Vec<f32> = (0..54).map(|i| ((i % 5) as f32 - 2.0) * 0.125).collect();
    let b_c: Vec<f32> = vec![0.1, -0.2, 0.05];

    let a_m: Vec<f32> = (0..24)
        .map(|i| (((i % 9) as f64 - 4.0) * 0.2) as f32)
        .collect();
    let b_m: Vec<f32> = (0..20)
        .map(|i| (((i % 7) as f64 - 3.0) * 0.15) as f32)
        .collect();

    let u: Vec<f32> = vec![-3.5, -1.0, -0.25, -0.0, 0.0, 0.25, 1.0, 3.5];
    let u_pos: Vec<f32> = vec![0.0, 0.0625, 0.25, 1.0, 2.0, 4.0, 9.0, 16.0];

    let lhs: Vec<f32> = vec![1.5, -2.0, 3.25, 0.5, 4.0, -1.25];
    let rhs: Vec<f32> = vec![0.5, 2.0, -0.25];

    let sm_in: Vec<f32> = vec![1.0, 2.0, 3.0, -1.0, -2.0, 0.0, 0.5, 1.5];
    let ln_g: Vec<f32> = vec![1.2, 0.8, 1.0, 1.5];
    let ln_b: Vec<f32> = vec![0.1, -0.1, 0.05, 0.0];

    let t_in: Vec<f32> = (1..=12).map(|i| i as f32).collect();
    let t_neg: Vec<f32> = t_in.iter().map(|v| -v).collect();
    let sq_in: Vec<f32> = (1..=6).map(|i| i as f32).collect();

    let single = |id: &'static str,
                  ver: ModelIrVersion,
                  op: OpCode,
                  in_ports: Vec<TensorPort>,
                  out_port: TensorPort,
                  in_names: &[&str],
                  a: AttributeMap| {
        ModelIrGraph::new_validated(
            format!("graph:diff:{id}"),
            ver,
            MODEL_GEN,
            in_ports,
            vec![out_port],
            vec![
                GraphNode::new(
                    "n0",
                    op,
                    id,
                    in_names.iter().map(|s| (*s).to_owned()).collect(),
                    vec!["y".to_owned()],
                    a,
                )
                .unwrap(),
            ],
        )
        .unwrap()
    };

    vec![
        OpCase {
            case_id: "op_conv2d_3x3_pad1",
            op: OpCode::Conv2d,
            graph: single(
                "op_conv2d_3x3_pad1",
                ModelIrVersion::V1,
                OpCode::Conv2d,
                vec![
                    port("x", &[1, 2, 4, 4]),
                    port("w", &[3, 2, 3, 3]),
                    port("b", &[3]),
                ],
                port("y", &[1, 3, 4, 4]),
                &["x", "w", "b"],
                attrs(&[
                    ("strides", AttrValue::IntList(vec![1, 1])),
                    ("padding", AttrValue::IntList(vec![1, 1, 1, 1])),
                    ("dilations", AttrValue::IntList(vec![1, 1])),
                    ("groups", AttrValue::Int(1)),
                ]),
            ),
            inputs: vec![
                ("x", vec![1, 2, 4, 4], x_c.clone()),
                ("w", vec![3, 2, 3, 3], w_c),
                ("b", vec![3], b_c),
            ],
            const_inputs: vec!["w", "b"],
        },
        OpCase {
            case_id: "op_matmul_broadcast_3d",
            op: OpCode::MatMul,
            graph: single(
                "op_matmul_broadcast_3d",
                ModelIrVersion::V1,
                OpCode::MatMul,
                vec![port("a", &[2, 3, 4]), port("b", &[1, 4, 5])],
                port("y", &[2, 3, 5]),
                &["a", "b"],
                AttributeMap::new(),
            ),
            inputs: vec![("a", vec![2, 3, 4], a_m), ("b", vec![1, 4, 5], b_m)],
            const_inputs: vec!["b"],
        },
        OpCase {
            case_id: "op_maxpool2d_2x2",
            op: OpCode::MaxPool2d,
            graph: single(
                "op_maxpool2d_2x2",
                ModelIrVersion::V1,
                OpCode::MaxPool2d,
                vec![port("x", &[1, 2, 4, 4])],
                port("y", &[1, 2, 2, 2]),
                &["x"],
                attrs(&[
                    ("kernel_size", AttrValue::IntList(vec![2, 2])),
                    ("strides", AttrValue::IntList(vec![2, 2])),
                    ("padding", AttrValue::IntList(vec![0, 0, 0, 0])),
                ]),
            ),
            inputs: vec![("x", vec![1, 2, 4, 4], x_c)],
            const_inputs: vec![],
        },
        OpCase {
            case_id: "op_silu_8",
            op: OpCode::Silu,
            graph: single(
                "op_silu_8",
                ModelIrVersion::V1,
                OpCode::Silu,
                vec![port("x", &[8])],
                port("y", &[8]),
                &["x"],
                AttributeMap::new(),
            ),
            inputs: vec![("x", vec![8], u.clone())],
            const_inputs: vec![],
        },
        OpCase {
            case_id: "op_sigmoid_8",
            op: OpCode::Sigmoid,
            graph: single(
                "op_sigmoid_8",
                ModelIrVersion::V1,
                OpCode::Sigmoid,
                vec![port("x", &[8])],
                port("y", &[8]),
                &["x"],
                AttributeMap::new(),
            ),
            inputs: vec![("x", vec![8], u.clone())],
            const_inputs: vec![],
        },
        OpCase {
            case_id: "op_relu_8",
            op: OpCode::Relu,
            graph: single(
                "op_relu_8",
                ModelIrVersion::V1,
                OpCode::Relu,
                vec![port("x", &[8])],
                port("y", &[8]),
                &["x"],
                AttributeMap::new(),
            ),
            inputs: vec![("x", vec![8], u.clone())],
            const_inputs: vec![],
        },
        OpCase {
            case_id: "op_gelu_8",
            op: OpCode::Gelu,
            graph: single(
                "op_gelu_8",
                ModelIrVersion::V1,
                OpCode::Gelu,
                vec![port("x", &[8])],
                port("y", &[8]),
                &["x"],
                AttributeMap::new(),
            ),
            inputs: vec![("x", vec![8], u.clone())],
            const_inputs: vec![],
        },
        OpCase {
            case_id: "op_tanh_8",
            op: OpCode::Tanh,
            graph: single(
                "op_tanh_8",
                ModelIrVersion::V1,
                OpCode::Tanh,
                vec![port("x", &[8])],
                port("y", &[8]),
                &["x"],
                AttributeMap::new(),
            ),
            inputs: vec![("x", vec![8], u.clone())],
            const_inputs: vec![],
        },
        OpCase {
            case_id: "op_sqrt_v2_8",
            op: OpCode::Sqrt,
            graph: single(
                "op_sqrt_v2_8",
                ModelIrVersion::V2,
                OpCode::Sqrt,
                vec![port("x", &[8])],
                port("y", &[8]),
                &["x"],
                AttributeMap::new(),
            ),
            inputs: vec![("x", vec![8], u_pos)],
            const_inputs: vec![],
        },
        OpCase {
            case_id: "op_erf_v2_8",
            op: OpCode::Erf,
            graph: single(
                "op_erf_v2_8",
                ModelIrVersion::V2,
                OpCode::Erf,
                vec![port("x", &[8])],
                port("y", &[8]),
                &["x"],
                AttributeMap::new(),
            ),
            inputs: vec![("x", vec![8], u)],
            const_inputs: vec![],
        },
        OpCase {
            case_id: "op_add_broadcast",
            op: OpCode::Add,
            graph: single(
                "op_add_broadcast",
                ModelIrVersion::V1,
                OpCode::Add,
                vec![port("a", &[2, 3]), port("b", &[1, 3])],
                port("y", &[2, 3]),
                &["a", "b"],
                AttributeMap::new(),
            ),
            inputs: vec![
                ("a", vec![2, 3], lhs.clone()),
                ("b", vec![1, 3], rhs.clone()),
            ],
            const_inputs: vec![],
        },
        OpCase {
            case_id: "op_sub_broadcast",
            op: OpCode::Sub,
            graph: single(
                "op_sub_broadcast",
                ModelIrVersion::V1,
                OpCode::Sub,
                vec![port("a", &[2, 3]), port("b", &[1, 3])],
                port("y", &[2, 3]),
                &["a", "b"],
                AttributeMap::new(),
            ),
            inputs: vec![
                ("a", vec![2, 3], lhs.clone()),
                ("b", vec![1, 3], rhs.clone()),
            ],
            const_inputs: vec![],
        },
        OpCase {
            case_id: "op_mul_broadcast",
            op: OpCode::Mul,
            graph: single(
                "op_mul_broadcast",
                ModelIrVersion::V1,
                OpCode::Mul,
                vec![port("a", &[2, 3]), port("b", &[1, 3])],
                port("y", &[2, 3]),
                &["a", "b"],
                AttributeMap::new(),
            ),
            inputs: vec![
                ("a", vec![2, 3], lhs.clone()),
                ("b", vec![1, 3], rhs.clone()),
            ],
            const_inputs: vec![],
        },
        OpCase {
            case_id: "op_div_broadcast",
            op: OpCode::Div,
            graph: single(
                "op_div_broadcast",
                ModelIrVersion::V1,
                OpCode::Div,
                vec![port("a", &[2, 3]), port("b", &[1, 3])],
                port("y", &[2, 3]),
                &["a", "b"],
                AttributeMap::new(),
            ),
            inputs: vec![("a", vec![2, 3], lhs), ("b", vec![1, 3], rhs)],
            const_inputs: vec![],
        },
        OpCase {
            case_id: "op_softmax_axis_neg1",
            op: OpCode::Softmax,
            graph: single(
                "op_softmax_axis_neg1",
                ModelIrVersion::V1,
                OpCode::Softmax,
                vec![port("x", &[2, 4])],
                port("y", &[2, 4]),
                &["x"],
                attrs(&[("axis", AttrValue::Int(-1))]),
            ),
            inputs: vec![("x", vec![2, 4], sm_in.clone())],
            const_inputs: vec![],
        },
        OpCase {
            case_id: "op_layernorm_axis_neg1",
            op: OpCode::LayerNorm,
            graph: single(
                "op_layernorm_axis_neg1",
                ModelIrVersion::V1,
                OpCode::LayerNorm,
                vec![port("x", &[2, 4]), port("g", &[4]), port("b", &[4])],
                port("y", &[2, 4]),
                &["x", "g", "b"],
                attrs(&[("epsilon", AttrValue::Float(1e-5))]),
            ),
            inputs: vec![
                ("x", vec![2, 4], sm_in.clone()),
                ("g", vec![4], ln_g.clone()),
                ("b", vec![4], ln_b),
            ],
            const_inputs: vec![],
        },
        OpCase {
            case_id: "op_rmsnorm_axis_neg1",
            op: OpCode::RMSNorm,
            graph: single(
                "op_rmsnorm_axis_neg1",
                ModelIrVersion::V1,
                OpCode::RMSNorm,
                vec![port("x", &[2, 4]), port("g", &[4])],
                port("y", &[2, 4]),
                &["x", "g"],
                attrs(&[("epsilon", AttrValue::Float(1e-5))]),
            ),
            inputs: vec![("x", vec![2, 4], sm_in), ("g", vec![4], ln_g)],
            const_inputs: vec![],
        },
        OpCase {
            case_id: "op_reshape_2x6",
            op: OpCode::Reshape,
            graph: single(
                "op_reshape_2x6",
                ModelIrVersion::V1,
                OpCode::Reshape,
                vec![port("x", &[2, 2, 3])],
                port("y", &[2, 6]),
                &["x"],
                attrs(&[("shape", AttrValue::IntList(vec![2, 6]))]),
            ),
            inputs: vec![("x", vec![2, 2, 3], t_in.clone())],
            const_inputs: vec![],
        },
        OpCase {
            case_id: "op_transpose_021",
            op: OpCode::Transpose,
            graph: single(
                "op_transpose_021",
                ModelIrVersion::V1,
                OpCode::Transpose,
                vec![port("x", &[2, 2, 3])],
                port("y", &[2, 3, 2]),
                &["x"],
                attrs(&[("permutation", AttrValue::IntList(vec![0, 2, 1]))]),
            ),
            inputs: vec![("x", vec![2, 2, 3], t_in.clone())],
            const_inputs: vec![],
        },
        OpCase {
            case_id: "op_slice_step2",
            op: OpCode::Slice,
            graph: single(
                "op_slice_step2",
                ModelIrVersion::V1,
                OpCode::Slice,
                vec![port("x", &[2, 2, 3])],
                port("y", &[2, 2, 2]),
                &["x"],
                attrs(&[
                    ("axes", AttrValue::IntList(vec![2])),
                    ("starts", AttrValue::IntList(vec![0])),
                    ("ends", AttrValue::IntList(vec![3])),
                    ("steps", AttrValue::IntList(vec![2])),
                ]),
            ),
            inputs: vec![("x", vec![2, 2, 3], t_in.clone())],
            const_inputs: vec![],
        },
        OpCase {
            case_id: "op_concat_axis1",
            op: OpCode::Concat,
            graph: single(
                "op_concat_axis1",
                ModelIrVersion::V1,
                OpCode::Concat,
                vec![port("a", &[2, 2, 3]), port("b", &[2, 2, 3])],
                port("y", &[2, 4, 3]),
                &["a", "b"],
                attrs(&[("axis", AttrValue::Int(1))]),
            ),
            inputs: vec![("a", vec![2, 2, 3], t_in), ("b", vec![2, 2, 3], t_neg)],
            const_inputs: vec![],
        },
        OpCase {
            case_id: "op_squeeze_axis1",
            op: OpCode::Squeeze,
            graph: single(
                "op_squeeze_axis1",
                ModelIrVersion::V1,
                OpCode::Squeeze,
                vec![port("x", &[2, 1, 3])],
                port("y", &[2, 3]),
                &["x"],
                attrs(&[("axes", AttrValue::IntList(vec![1]))]),
            ),
            inputs: vec![("x", vec![2, 1, 3], sq_in.clone())],
            const_inputs: vec![],
        },
        OpCase {
            case_id: "op_unsqueeze_axis1",
            op: OpCode::Unsqueeze,
            graph: single(
                "op_unsqueeze_axis1",
                ModelIrVersion::V1,
                OpCode::Unsqueeze,
                vec![port("x", &[2, 3])],
                port("y", &[2, 1, 3]),
                &["x"],
                attrs(&[("axes", AttrValue::IntList(vec![1]))]),
            ),
            inputs: vec![("x", vec![2, 3], sq_in)],
            const_inputs: vec![],
        },
    ]
}

#[test]
fn all_23_frozen_operators_agree_with_sealed_oracle_and_optimized_is_bit_identical() {
    let start = Instant::now();
    let fixture =
        parse_operator_oracle_fixture(SEALED_OPERATOR_FIXTURE).expect("valid sealed fixture");
    assert_eq!(fixture.cases.len(), 23);

    let cx = ScalarExecCx::new();
    let oracle_tuple = OracleTupleIdentity {
        engine: OracleEngineKind::NumPyReference,
        engine_version: fixture.oracle_header.clone(),
        provider: "f64_then_f32_lab".into(),
        threads: 1,
        platform: "x86_64-linux".into(),
    };
    let scalar_oracle_tuple = OracleTupleIdentity {
        engine: OracleEngineKind::ScalarRustReference,
        engine_version: scalar_kernel_generation().to_text(),
        provider: KernelBackend::ScalarReference.stable_id().into(),
        threads: 1,
        platform: "portable-pure-rust".into(),
    };

    let mut oracle_vs_scalar: Vec<DifferentialCaseResult> = Vec::new();
    let mut scalar_vs_opt: Vec<DifferentialCaseResult> = Vec::new();

    for case in build_all_23_operator_cases() {
        let expected = fixture
            .cases
            .get(case.case_id)
            .unwrap_or_else(|| panic!("missing fixture for {}", case.case_id));
        let slices: Vec<&[f32]> = case.inputs.iter().map(|(_, _, v)| v.as_slice()).collect();
        let actual_input_sha = sha256_f32_slices(&slices);
        assert_eq!(
            actual_input_sha, expected.input_sha256,
            "input digest mismatch for {}",
            case.case_id
        );

        let all_tensors: Vec<(&str, Tensor)> = case
            .inputs
            .iter()
            .map(|(n, dims, vals)| {
                (
                    *n,
                    Tensor::from_values(Shape::new(dims.as_slice()).unwrap(), vals, MODEL_GEN)
                        .unwrap(),
                )
            })
            .collect();
        let scalar_out =
            ScalarExecutor::run(&case.graph, &all_tensors, ExecBudget::unlimited(), &cx)
                .unwrap_or_else(|e| panic!("scalar exec failed for {}: {e}", case.case_id));
        let scalar_y = scalar_out.get_output("y").unwrap();
        let scalar_bits: Vec<u32> = scalar_y
            .to_vec::<f32>()
            .unwrap()
            .into_iter()
            .map(f32::to_bits)
            .collect();

        let mut consts = BTreeMap::new();
        let mut runtime_tensors = Vec::new();
        for (n, dims, vals) in &case.inputs {
            if case.const_inputs.contains(n) {
                consts.insert((*n).to_owned(), vals.clone());
            } else {
                runtime_tensors.push((
                    *n,
                    Tensor::from_values(Shape::new(dims.as_slice()).unwrap(), vals, MODEL_GEN)
                        .unwrap(),
                ));
            }
        }
        let prepared = OptimizedGraph::prepare(&case.graph, &consts, &cx)
            .unwrap_or_else(|e| panic!("opt prepare failed for {}: {e}", case.case_id));
        let opt_out = prepared
            .run(&runtime_tensors, ExecBudget::unlimited(), &cx)
            .unwrap_or_else(|e| panic!("opt exec failed for {}: {e}", case.case_id));
        let opt_y = opt_out.get_output("y").unwrap();
        let opt_bits: Vec<u32> = opt_y
            .to_vec::<f32>()
            .unwrap()
            .into_iter()
            .map(f32::to_bits)
            .collect();

        let graph_digest = ContentDigest::sha256(&encode_canonical_model_ir(&case.graph).unwrap());

        // 1. Sealed Lab Oracle vs ScalarExecutor
        let spec_os = DifferentialCaseSpec {
            case_id: case.case_id.into(),
            op: Some(case.op),
            operator_label: expected.op_name.clone(),
            tensor_name: "y".into(),
            model_id: "fss-model-ir-operator-corpus.v1".into(),
            graph_digest,
            input_digest: actual_input_sha,
            oracle_tuple: oracle_tuple.clone(),
            candidate_backend: KernelBackend::ScalarReference.stable_id().into(),
            kernel_generation: scalar_kernel_generation(),
            tolerance: NumericTolerance::operator_default(),
            claim_scope: "single-operator numeric conformance vs offline NumPy oracle".into(),
            excluded_dimensions: vec![
                "deployment_detection_recall".into(),
                "accelerator_gpu_execution".into(),
            ],
            repro_command: format!(
                "cargo test -p fss-model-ir --test model_differential_harness_contract -- {}",
                case.case_id
            ),
        };
        let res_os = classify_differential_case(
            &spec_os,
            &CaseOutcome::Values {
                shape: expected.output_shape.clone(),
                values_f32_bits: expected.output_f32_bits.clone(),
            },
            &CaseOutcome::Values {
                shape: scalar_y.shape().dims().to_vec(),
                values_f32_bits: scalar_bits.clone(),
            },
        )
        .expect("classify oracle vs scalar");
        assert_eq!(
            res_os.classification,
            OracleClassification::Agree,
            "{} diverged from sealed lab oracle: {:?}",
            case.case_id,
            res_os.forensic
        );
        oracle_vs_scalar.push(res_os);

        // 2. ScalarExecutor vs OptimizedGraph (0-ULP ExactBitIdentical!)
        let spec_so = DifferentialCaseSpec {
            case_id: format!("{}_opt_parity", case.case_id),
            op: Some(case.op),
            operator_label: expected.op_name.clone(),
            tensor_name: "y".into(),
            model_id: "fss-model-ir-operator-corpus.v1".into(),
            graph_digest,
            input_digest: actual_input_sha,
            oracle_tuple: scalar_oracle_tuple.clone(),
            candidate_backend: KernelBackend::OptimizedCpuV1.stable_id().into(),
            kernel_generation: optimized_kernel_generation(),
            tolerance: NumericTolerance::bit_identical(),
            claim_scope: "0-ULP bit-identical parity between ScalarReference and OptimizedCpuV1"
                .into(),
            excluded_dimensions: vec!["accelerator_gpu_execution".into()],
            repro_command: format!(
                "cargo test -p fss-model-ir --test model_differential_harness_contract -- {}",
                case.case_id
            ),
        };
        let res_so = classify_differential_case(
            &spec_so,
            &CaseOutcome::Values {
                shape: scalar_y.shape().dims().to_vec(),
                values_f32_bits: scalar_bits,
            },
            &CaseOutcome::Values {
                shape: opt_y.shape().dims().to_vec(),
                values_f32_bits: opt_bits,
            },
        )
        .expect("classify scalar vs opt");
        assert_eq!(res_so.classification, OracleClassification::Agree);
        assert_eq!(
            res_so.sub_reason,
            ClassificationSubReason::ExactBitIdentical,
            "{} optimized output was not 0-ULP bit-identical to scalar",
            case.case_id
        );
        scalar_vs_opt.push(res_so);
    }

    let receipt_os =
        DifferentialCampaignReceipt::seal("fss144_operator_oracle_vs_scalar", oracle_vs_scalar)
            .expect("seal oracle vs scalar");
    receipt_os.verify().expect("verify oracle vs scalar");
    assert_eq!(receipt_os.agree_count, 23);
    assert_eq!(receipt_os.verdict, CampaignVerdict::QualifiedAgree);

    let receipt_so =
        DifferentialCampaignReceipt::seal("fss144_scalar_vs_optimized_0ulp", scalar_vs_opt)
            .expect("seal scalar vs opt");
    receipt_so.verify().expect("verify scalar vs opt");
    assert_eq!(receipt_so.agree_count, 23);
    assert_eq!(receipt_so.verdict, CampaignVerdict::QualifiedAgree);
    assert_ne!(
        receipt_os.harness_receipt_digest,
        receipt_os.classification_ledger_digest
    );

    // Also confirm the committed ONNX Runtime YOLOX-Nano lab fixture is intact and pinned.
    assert!(YOLOX_CONFORMANCE_FIXTURE.starts_with("# fss.yolox_nano_conformance.v1"));
    assert!(YOLOX_CONFORMANCE_FIXTURE.contains("providers=CPUExecutionProvider threads=1"));
    assert!(YOLOX_CONFORMANCE_FIXTURE.trim_end().ends_with("end"));

    emit_caplog(
        "fss144_all_23_frozen_operators_differential_agree",
        start.elapsed().as_millis(),
        &format!(
            "{{\"operators_verified\":23,\"oracle_vs_scalar_agree\":{},\"scalar_vs_opt_0ulp\":{},\"harness_digest\":\"{}\"}}",
            receipt_os.agree_count, receipt_so.agree_count, receipt_os.harness_receipt_digest
        ),
    );
}

#[test]
fn fss145_four_class_oracle_taxonomy_forensics_anti_laundering_and_tamper() {
    let start = Instant::now();
    assert_eq!(
        MODEL_DIFF_HARNESS_DOMAIN,
        "fss.model_differential_harness.v1"
    );
    assert_eq!(
        MODEL_ORACLE_CLASSIFICATION_DOMAIN,
        "fss.model_oracle_classification.v1"
    );

    // Exact IEEE-754 ULP distance checks.
    assert_eq!(
        f32_ulp_distance(
            1.0_f32.to_bits(),
            f32::from_bits(1.0_f32.to_bits() + 3).to_bits()
        ),
        Some(3)
    );
    assert_eq!(
        f32_ulp_distance((-0.0_f32).to_bits(), 0.0_f32.to_bits()),
        Some(0)
    );
    assert_eq!(
        f32_ulp_distance(f32::NAN.to_bits(), 0.0_f32.to_bits()),
        None
    );
    assert_eq!(
        f32_ulp_distance(f32::INFINITY.to_bits(), f32::INFINITY.to_bits()),
        None
    );

    let make_spec = |id: &str, tol: NumericTolerance| DifferentialCaseSpec {
        case_id: id.into(),
        op: Some(OpCode::Conv2d),
        operator_label: "conv_test".into(),
        tensor_name: "y".into(),
        model_id: "fss145-taxonomy-suite".into(),
        graph_digest: ContentDigest::sha256(b"graph:taxonomy"),
        input_digest: ContentDigest::sha256(id.as_bytes()),
        oracle_tuple: OracleTupleIdentity {
            engine: OracleEngineKind::OnnxRuntimeCpu,
            engine_version: "1.30.0".into(),
            provider: "CPUExecutionProvider".into(),
            threads: 1,
            platform: "x86_64-linux".into(),
        },
        candidate_backend: "scalar-reference.v1".into(),
        kernel_generation: scalar_kernel_generation(),
        tolerance: tol,
        claim_scope: "4-class taxonomy verification".into(),
        excluded_dimensions: vec!["live_deployment_recall".into()],
        repro_command: format!("repro --case {id}"),
    };

    // 1. Agree (ExactBitIdentical & WithinNumericTolerance)
    let c_exact = classify_differential_case(
        &make_spec("agree_exact", NumericTolerance::bit_identical()),
        &CaseOutcome::Values {
            shape: vec![2],
            values_f32_bits: vec![1.0_f32.to_bits(), (-0.0_f32).to_bits()],
        },
        &CaseOutcome::Values {
            shape: vec![2],
            values_f32_bits: vec![1.0_f32.to_bits(), (-0.0_f32).to_bits()],
        },
    )
    .unwrap();
    assert_eq!(c_exact.classification, OracleClassification::Agree);
    assert_eq!(
        c_exact.sub_reason,
        ClassificationSubReason::ExactBitIdentical
    );
    assert!(c_exact.forensic.is_none());

    let strict_ulp_tol = NumericTolerance {
        max_abs_error: 1e-5,
        max_rel_error: 1e-5,
        max_ulp: Some(4),
        allow_signed_zero_equivalence: true,
        nan_must_match_positions: true,
    };
    let c_tol = classify_differential_case(
        &make_spec("agree_tol", strict_ulp_tol),
        &CaseOutcome::Values {
            shape: vec![1],
            values_f32_bits: vec![1.0_f32.to_bits()],
        },
        &CaseOutcome::Values {
            shape: vec![1],
            values_f32_bits: vec![1.0_f32.to_bits() + 2],
        },
    )
    .unwrap();
    assert_eq!(c_tol.classification, OracleClassification::Agree);
    assert_eq!(
        c_tol.sub_reason,
        ClassificationSubReason::WithinNumericTolerance
    );
    assert_eq!(c_tol.max_ulp_distance, 2);
    // 5 ULP exceeds strict_ulp_tol (max_ulp = Some(4)) even though abs_err < 1e-5!
    let d_ulp = classify_differential_case(
        &make_spec("div_ulp_cap", strict_ulp_tol),
        &CaseOutcome::Values {
            shape: vec![1],
            values_f32_bits: vec![1.0_f32.to_bits()],
        },
        &CaseOutcome::Values {
            shape: vec![1],
            values_f32_bits: vec![1.0_f32.to_bits() + 5],
        },
    )
    .unwrap();
    assert_eq!(d_ulp.classification, OracleClassification::Diverge);
    assert_eq!(
        d_ulp.sub_reason,
        ClassificationSubReason::NumericToleranceExceeded
    );
    assert_eq!(d_ulp.forensic.as_ref().unwrap().ulp_distance, Some(5));

    // 2. Diverge: NumericToleranceExceeded, ShapeMismatch, NonFiniteMismatch, SignedZeroMismatch,
    //    RustOnlyRefusal, OracleOnlyRefusal — every one must carry ForensicDivergence!
    let d_num = classify_differential_case(
        &make_spec("div_numeric", NumericTolerance::operator_default()),
        &CaseOutcome::Values {
            shape: vec![3],
            values_f32_bits: vec![1.0_f32.to_bits(), 2.0_f32.to_bits(), 3.0_f32.to_bits()],
        },
        &CaseOutcome::Values {
            shape: vec![3],
            values_f32_bits: vec![1.0_f32.to_bits(), 2.5_f32.to_bits(), 3.0_f32.to_bits()],
        },
    )
    .unwrap();
    assert_eq!(d_num.classification, OracleClassification::Diverge);
    assert_eq!(
        d_num.sub_reason,
        ClassificationSubReason::NumericToleranceExceeded
    );
    assert_eq!(
        d_num.forensic.as_ref().unwrap().first_differing_flat_index,
        Some(1)
    );

    let d_shape = classify_differential_case(
        &make_spec("div_shape", NumericTolerance::operator_default()),
        &CaseOutcome::Values {
            shape: vec![2, 2],
            values_f32_bits: vec![0; 4],
        },
        &CaseOutcome::Values {
            shape: vec![4],
            values_f32_bits: vec![0; 4],
        },
    )
    .unwrap();
    assert_eq!(d_shape.classification, OracleClassification::Diverge);
    assert_eq!(d_shape.sub_reason, ClassificationSubReason::ShapeMismatch);

    let d_nan = classify_differential_case(
        &make_spec("div_nan", NumericTolerance::operator_default()),
        &CaseOutcome::Values {
            shape: vec![1],
            values_f32_bits: vec![f32::NAN.to_bits()],
        },
        &CaseOutcome::Values {
            shape: vec![1],
            values_f32_bits: vec![0.0_f32.to_bits()],
        },
    )
    .unwrap();
    assert_eq!(d_nan.classification, OracleClassification::Diverge);
    assert_eq!(d_nan.sub_reason, ClassificationSubReason::NonFiniteMismatch);

    let d_sz = classify_differential_case(
        &make_spec("div_signed_zero", NumericTolerance::bit_identical()),
        &CaseOutcome::Values {
            shape: vec![1],
            values_f32_bits: vec![(-0.0_f32).to_bits()],
        },
        &CaseOutcome::Values {
            shape: vec![1],
            values_f32_bits: vec![0.0_f32.to_bits()],
        },
    )
    .unwrap();
    assert_eq!(d_sz.classification, OracleClassification::Diverge);
    assert_eq!(d_sz.sub_reason, ClassificationSubReason::SignedZeroMismatch);

    let d_rust_ref = classify_differential_case(
        &make_spec("div_rust_only_err", NumericTolerance::operator_default()),
        &CaseOutcome::Values {
            shape: vec![1],
            values_f32_bits: vec![1.0_f32.to_bits()],
        },
        &CaseOutcome::Refused {
            error_category: "unsupported_op".into(),
            message: "op unsupported".into(),
        },
    )
    .unwrap();
    assert_eq!(d_rust_ref.classification, OracleClassification::Diverge);
    assert_eq!(
        d_rust_ref.sub_reason,
        ClassificationSubReason::RustOnlyRefusal
    );

    let d_oracle_ref = classify_differential_case(
        &make_spec("div_oracle_only_err", NumericTolerance::operator_default()),
        &CaseOutcome::Refused {
            error_category: "invalid_shape".into(),
            message: "bad shape".into(),
        },
        &CaseOutcome::Values {
            shape: vec![1],
            values_f32_bits: vec![1.0_f32.to_bits()],
        },
    )
    .unwrap();
    assert_eq!(d_oracle_ref.classification, OracleClassification::Diverge);
    assert_eq!(
        d_oracle_ref.sub_reason,
        ClassificationSubReason::OracleOnlyRefusal
    );

    // 3. ErrorOnly (compatible & distinct categories — NEVER becomes Agree!)
    let e_compat = classify_differential_case(
        &make_spec("err_both_compat", NumericTolerance::operator_default()),
        &CaseOutcome::Refused {
            error_category: "shape_mismatch".into(),
            message: "rank mismatch".into(),
        },
        &CaseOutcome::Refused {
            error_category: "shape_mismatch".into(),
            message: "rank mismatch".into(),
        },
    )
    .unwrap();
    assert_eq!(e_compat.classification, OracleClassification::ErrorOnly);
    assert_eq!(
        e_compat.sub_reason,
        ClassificationSubReason::BothRefusedCompatible
    );

    let e_distinct = classify_differential_case(
        &make_spec("err_both_distinct", NumericTolerance::operator_default()),
        &CaseOutcome::Refused {
            error_category: "shape_mismatch".into(),
            message: "rank".into(),
        },
        &CaseOutcome::Refused {
            error_category: "budget_exceeded".into(),
            message: "budget".into(),
        },
    )
    .unwrap();
    assert_eq!(e_distinct.classification, OracleClassification::ErrorOnly);
    assert_eq!(
        e_distinct.sub_reason,
        ClassificationSubReason::BothRefusedDistinctCategory
    );

    // 4. Unexercised (OracleUnavailable for missing PyTorch/ONNX, CancelledOrBudgetSkipped)
    let u_unavail = classify_differential_case(
        &make_spec("unex_pytorch_absent", NumericTolerance::operator_default()),
        &CaseOutcome::Unexercised {
            reason: "oracle unavailable: torch not installed".into(),
        },
        &CaseOutcome::Values {
            shape: vec![1],
            values_f32_bits: vec![1.0_f32.to_bits()],
        },
    )
    .unwrap();
    assert_eq!(u_unavail.classification, OracleClassification::Unexercised);
    assert_eq!(
        u_unavail.sub_reason,
        ClassificationSubReason::OracleUnavailable
    );

    let u_cancel = classify_differential_case(
        &make_spec("unex_cancelled", NumericTolerance::operator_default()),
        &CaseOutcome::Values {
            shape: vec![1],
            values_f32_bits: vec![1.0_f32.to_bits()],
        },
        &CaseOutcome::Unexercised {
            reason: "cancelled under cooperative drain".into(),
        },
    )
    .unwrap();
    assert_eq!(u_cancel.classification, OracleClassification::Unexercised);
    assert_eq!(
        u_cancel.sub_reason,
        ClassificationSubReason::CancelledOrBudgetSkipped
    );

    // Anti-laundering rollup law proofs:
    // (a) ErrorOnly-only campaign -> IncompleteUnexercised (NEVER QualifiedAgree!)
    let err_only_campaign =
        DifferentialCampaignReceipt::seal("error_only_corpus", vec![e_compat.clone()]).unwrap();
    err_only_campaign.verify().unwrap();
    assert_eq!(
        err_only_campaign.verdict,
        CampaignVerdict::IncompleteUnexercised
    );

    // (b) Agree + Unexercised -> IncompleteUnexercised (NEVER launders Unexercised!)
    let partial_campaign = DifferentialCampaignReceipt::seal(
        "partial_unexercised",
        vec![c_exact.clone(), u_unavail.clone()],
    )
    .unwrap();
    partial_campaign.verify().unwrap();
    assert_eq!(
        partial_campaign.verdict,
        CampaignVerdict::IncompleteUnexercised
    );

    // (c) Agree + ErrorOnly (no unexercised, no diverge) -> QualifiedAgree!
    let agree_plus_err = DifferentialCampaignReceipt::seal(
        "agree_plus_negative_controls",
        vec![c_exact.clone(), c_tol.clone(), e_compat.clone()],
    )
    .unwrap();
    agree_plus_err.verify().unwrap();
    assert_eq!(agree_plus_err.verdict, CampaignVerdict::QualifiedAgree);
    assert_eq!(agree_plus_err.agree_count, 2);
    assert_eq!(agree_plus_err.error_only_count, 1);

    // (d) Full mixed 4-class campaign -> Diverged!
    let mixed = DifferentialCampaignReceipt::seal(
        "full_4_class_campaign",
        vec![
            c_exact,
            c_tol,
            d_num,
            d_shape,
            d_nan,
            d_sz,
            d_rust_ref,
            d_oracle_ref,
            e_compat,
            e_distinct,
            u_unavail,
            u_cancel,
        ],
    )
    .unwrap();
    mixed.verify().unwrap();
    assert_eq!(mixed.agree_count, 2);
    assert_eq!(mixed.diverge_count, 6);
    assert_eq!(mixed.error_only_count, 2);
    assert_eq!(mixed.unexercised_count, 2);
    assert_eq!(mixed.verdict, CampaignVerdict::Diverged);

    // (e) Tampering / verdict laundering refused fail-closed by verify()!
    let mut laundered = partial_campaign.clone();
    laundered.verdict = CampaignVerdict::QualifiedAgree;
    assert!(matches!(
        laundered.verify(),
        Err(DifferentialError::ReceiptVerificationFailed(_))
    ));

    let mut stripped_forensic = mixed.clone();
    stripped_forensic.cases[2].forensic = None;
    assert!(matches!(
        stripped_forensic.verify(),
        Err(DifferentialError::ReceiptVerificationFailed(_))
    ));

    emit_caplog(
        "fss145_four_class_taxonomy_forensics_and_anti_laundering",
        start.elapsed().as_millis(),
        &format!(
            "{{\"agree\":{},\"diverge\":{},\"error_only\":{},\"unexercised\":{},\"ledger_digest\":\"{}\"}}",
            mixed.agree_count,
            mixed.diverge_count,
            mixed.error_only_count,
            mixed.unexercised_count,
            mixed.classification_ledger_digest
        ),
    );
}

#[test]
fn malformed_fixtures_invalid_tolerance_and_duplicate_cases_fail_closed() {
    let start = Instant::now();
    // Invalid tolerances fail closed.
    assert_eq!(
        NumericTolerance {
            max_abs_error: f64::NAN,
            max_rel_error: 0.0,
            max_ulp: None,
            allow_signed_zero_equivalence: true,
            nan_must_match_positions: true,
        }
        .validate(),
        Err(DifferentialError::InvalidTolerance)
    );
    assert_eq!(
        NumericTolerance {
            max_abs_error: -1.0,
            max_rel_error: 0.0,
            max_ulp: None,
            allow_signed_zero_equivalence: true,
            nan_must_match_positions: true,
        }
        .validate(),
        Err(DifferentialError::InvalidTolerance)
    );

    // Truncated fixture (missing 'end') refused.
    let truncated = SEALED_OPERATOR_FIXTURE
        .strip_suffix("end\n")
        .expect("fixture ends with end");
    assert!(matches!(
        parse_operator_oracle_fixture(truncated),
        Err(DifferentialError::MalformedFixture(_))
    ));

    // Wrong header refused.
    assert!(matches!(
        parse_operator_oracle_fixture("# wrong.header\nend\n"),
        Err(DifferentialError::MalformedFixture(_))
    ));

    // Shape/value mismatch refused.
    let bad_len = format!(
        "# fss.model_operator_oracle.v1\noracle test\ncase c0 Relu {} 2x2 3f800000\nend\n",
        ContentDigest::sha256(b"x").to_text()
    );
    assert!(matches!(
        parse_operator_oracle_fixture(&bad_len),
        Err(DifferentialError::MalformedFixture(_))
    ));

    // Duplicate case ID refused.
    let dup_case = format!(
        "# fss.model_operator_oracle.v1\noracle test\ncase c0 Relu {} 1 3f800000\ncase c0 Relu {} 1 3f800000\nend\n",
        ContentDigest::sha256(b"x").to_text(),
        ContentDigest::sha256(b"x").to_text()
    );
    assert!(matches!(
        parse_operator_oracle_fixture(&dup_case),
        Err(DifferentialError::DuplicateCaseId(_))
    ));

    emit_caplog(
        "fss144_malformed_fixtures_and_invalid_tolerances_refused",
        start.elapsed().as_millis(),
        "{\"invalid_tolerances_refused\":2,\"malformed_fixtures_refused\":4}",
    );
}
