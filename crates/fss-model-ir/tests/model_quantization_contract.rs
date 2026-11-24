#![forbid(unsafe_code)]
//! FSS-146 (`fss-x4a.14.17`): Quantized model generations, pure-Rust weight packing/MatMul
//! differential verification, MODEL-INV-006 score-space separation, and held-out calibration
//! receipts contract suite.

use std::collections::BTreeSet;
use std::time::Instant;

use fss_core::{ContentDigest, Generation};
use fss_model_ir::{
    AccumulatorDType, AttributeMap, CampaignVerdict, CaseOutcome, DifferentialCampaignReceipt,
    DifferentialCaseSpec, GraphNode, MODEL_QUANT_CALIBRATION_DOMAIN, MODEL_QUANT_GENERATION_DOMAIN,
    ModelIrGraph, ModelIrVersion, NumericTolerance, OpCode, OracleClassification, OracleEngineKind,
    OracleTupleIdentity, QuantActivationDecision, QuantError, QuantQualityGate,
    QuantQualityMetrics, QuantScheme, QuantizationCalibrationReceipt, QuantizedModelGeneration,
    QuantizedWeightTensor, TensorPort, assert_same_score_space, classify_differential_case,
    encode_canonical_model_ir, quantized_matmul_f32_weight_only,
};
use fss_tensor::{DType, Shape, Tensor};

#[path = "../../fss-reference/src/scalar_executor.rs"]
pub mod scalar_executor;
pub use scalar_executor::{
    ExecBudget, ExecError, ExecOutcome, ScalarExecCx, ScalarExecutor, deterministic_sigmoid_f32,
};

const BASE_GEN: Generation = Generation(10);
const QUANT_GEN: Generation = Generation(11);

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

#[test]
fn all_four_quantization_schemes_dequantize_and_matmul_within_bounds_vs_scalar_executor() {
    let start = Instant::now();
    // [4, 64] x [64, 8] MatMul so group_size=32 exercises 2 groups cleanly per column slice.
    let m = 4_usize;
    let k = 64_usize;
    let n = 8_usize;
    let lhs_vals: Vec<f32> = (0..m * k)
        .map(|i| (((i * 17 + 3) % 29) as f32 - 14.0) * 0.05)
        .collect();
    let rhs_vals: Vec<f32> = (0..k * n)
        .map(|i| (((i * 13 + 7) % 23) as f32 - 11.0) * 0.06)
        .collect();

    // Exact F32 ground truth from real production ScalarExecutor!
    let graph = ModelIrGraph::new_validated(
        "graph:fss146_matmul_ref",
        ModelIrVersion::V1,
        BASE_GEN,
        vec![
            TensorPort::new("a", DType::F32, Shape::new(&[m, k]).unwrap(), BASE_GEN).unwrap(),
            TensorPort::new("b", DType::F32, Shape::new(&[k, n]).unwrap(), BASE_GEN).unwrap(),
        ],
        vec![TensorPort::new("y", DType::F32, Shape::new(&[m, n]).unwrap(), BASE_GEN).unwrap()],
        vec![
            GraphNode::new(
                "mm0",
                OpCode::MatMul,
                "f32 ref matmul",
                vec!["a".into(), "b".into()],
                vec!["y".into()],
                AttributeMap::new(),
            )
            .unwrap(),
        ],
    )
    .expect("valid graph");
    let cx = ScalarExecCx::new();
    let scalar_out = ScalarExecutor::run(
        &graph,
        &[
            (
                "a",
                Tensor::from_values(Shape::new(&[m, k]).unwrap(), &lhs_vals, BASE_GEN).unwrap(),
            ),
            (
                "b",
                Tensor::from_values(Shape::new(&[k, n]).unwrap(), &rhs_vals, BASE_GEN).unwrap(),
            ),
        ],
        ExecBudget::unlimited(),
        &cx,
    )
    .expect("scalar matmul");
    let ref_y = scalar_out.get_output("y").unwrap().to_vec::<f32>().unwrap();
    let ref_bits: Vec<u32> = ref_y.iter().map(|v| v.to_bits()).collect();

    let q_i8_tensor = QuantizedWeightTensor::calibrate_symmetric_i8_per_tensor(
        "w_i8_tensor",
        vec![k, n],
        &rhs_vals,
    )
    .expect("i8 per-tensor");
    let q_i8_chan = QuantizedWeightTensor::calibrate_symmetric_i8_per_channel(
        "w_i8_chan",
        vec![k, n],
        1,
        &rhs_vals,
    )
    .expect("i8 per-channel");
    let q_u8 =
        QuantizedWeightTensor::calibrate_asymmetric_u8_per_tensor("w_u8", vec![k, n], &rhs_vals)
            .expect("u8 per-tensor");
    let q_i4 = QuantizedWeightTensor::calibrate_groupwise_i4("w_i4_g32", vec![k, n], 32, &rhs_vals)
        .expect("i4 groupwise");
    assert_eq!(q_i4.packed_bytes.len(), (k * n) / 2);

    let graph_digest = ContentDigest::sha256(&encode_canonical_model_ir(&graph).unwrap());
    let oracle_tuple = OracleTupleIdentity {
        engine: OracleEngineKind::ScalarRustReference,
        engine_version: "scalar-reference.v1".into(),
        provider: "f32".into(),
        threads: 1,
        platform: "portable-pure-rust".into(),
    };

    let mut diff_cases = Vec::new();
    for (label, qt, tol_abs) in [
        ("sym_i8_per_tensor", &q_i8_tensor, 0.05_f64),
        ("sym_i8_per_channel", &q_i8_chan, 0.05_f64),
        ("asym_u8_per_tensor", &q_u8, 0.05_f64),
        ("group_i4_g32", &q_i4, 0.45_f64),
    ] {
        qt.verify_integrity().expect("integrity");
        let q_out = quantized_matmul_f32_weight_only(&lhs_vals, m, k, qt, n, AccumulatorDType::F64)
            .expect("quantized matmul");
        let q_bits: Vec<u32> = q_out.iter().map(|v| v.to_bits()).collect();
        let spec = DifferentialCaseSpec {
            case_id: format!("fss146_{label}"),
            op: Some(OpCode::MatMul),
            operator_label: format!("quant_matmul:{label}"),
            tensor_name: "y".into(),
            model_id: "fss146-quant-matmul".into(),
            graph_digest,
            input_digest: qt.packed_digest,
            oracle_tuple: oracle_tuple.clone(),
            candidate_backend: format!("quantized-cpu:{}", qt.scheme.stable_id()),
            kernel_generation: ContentDigest::sha256(label.as_bytes()),
            tolerance: NumericTolerance {
                max_abs_error: tol_abs,
                max_rel_error: tol_abs,
                max_ulp: None,
                allow_signed_zero_equivalence: true,
                nan_must_match_positions: true,
            },
            claim_scope: "weight-only quantized matmul numeric envelope vs F32 scalar reference"
                .into(),
            excluded_dimensions: vec!["held_out_detection_recall".into()],
            repro_command: format!(
                "cargo test -p fss-model-ir --test model_quantization_contract {label}"
            ),
        };
        let res = classify_differential_case(
            &spec,
            &CaseOutcome::Values {
                shape: vec![m, n],
                values_f32_bits: ref_bits.clone(),
            },
            &CaseOutcome::Values {
                shape: vec![m, n],
                values_f32_bits: q_bits,
            },
        )
        .expect("classify quant matmul");
        assert_eq!(
            res.classification,
            OracleClassification::Agree,
            "{label} exceeded quantized envelope: {:?}",
            res.forensic
        );
        diff_cases.push(res);
    }

    let campaign =
        DifferentialCampaignReceipt::seal("fss146_quant_matmul_envelope", diff_cases).unwrap();
    campaign.verify().unwrap();
    assert_eq!(campaign.verdict, CampaignVerdict::QualifiedAgree);
    assert_eq!(campaign.agree_count, 4);

    // Confirm quantized generation seals cleanly with distinct root & protected F32 ops.
    let protected = BTreeSet::from([OpCode::LayerNorm, OpCode::RMSNorm, OpCode::Softmax]);
    let q_model = QuantizedModelGeneration::seal(
        graph_digest,
        BASE_GEN,
        QUANT_GEN,
        vec![q_i8_tensor, q_i8_chan, q_u8, q_i4],
        protected,
        vec!["quant-matmul-weight-only.v1".into()],
    )
    .expect("seal quantized generation");
    q_model.verify().expect("verify quantized generation");
    assert_ne!(q_model.quantized_model_root, q_model.base_model_root);
    assert_eq!(
        MODEL_QUANT_GENERATION_DOMAIN,
        "fss.model_quantized_generation.v1"
    );

    // MODEL-INV-006: mixing F32 base and quantized score/embedding spaces MUST fail closed!
    assert!(matches!(
        assert_same_score_space(
            q_model.base_model_root,
            q_model.base_generation,
            q_model.quantized_model_root,
            q_model.quantized_generation
        ),
        Err(QuantError::MixedScoreSpace { .. })
    ));
    assert_same_score_space(
        q_model.quantized_model_root,
        q_model.quantized_generation,
        q_model.quantized_model_root,
        q_model.quantized_generation,
    )
    .expect("same score space allowed");

    emit_caplog(
        "fss146_four_schemes_quant_matmul_and_generation_separation",
        start.elapsed().as_millis(),
        &format!(
            "{{\"schemes_verified\":4,\"campaign_agree\":{},\"quant_root\":\"{}\"}}",
            campaign.agree_count, q_model.quantized_model_root
        ),
    );
}

#[test]
fn calibration_receipts_refuse_throughput_only_leakage_divergence_and_tamper() {
    let start = Instant::now();
    assert_eq!(
        MODEL_QUANT_CALIBRATION_DOMAIN,
        "fss.model_quant_calibration_receipt.v1"
    );

    let base_root = ContentDigest::sha256(b"model:yolox-nano:f32:base");
    let w_vals: Vec<f32> = (0..64).map(|i| (i as f32 - 31.5) * 0.04).collect();
    let w_q =
        QuantizedWeightTensor::calibrate_symmetric_i8_per_tensor("conv0.w", vec![8, 8], &w_vals)
            .expect("quantize");
    let q_gen = QuantizedModelGeneration::seal(
        base_root,
        BASE_GEN,
        QUANT_GEN,
        vec![w_q],
        BTreeSet::from([OpCode::Softmax, OpCode::LayerNorm]),
        vec!["quant-int8.v1".into()],
    )
    .expect("seal q_gen");

    let cal_corpus = ContentDigest::sha256(b"corpus:calibration:v1");
    let eval_corpus = ContentDigest::sha256(b"corpus:held-out-eval:v1");
    let diff_digest = ContentDigest::sha256(b"diff:fss144:campaign");
    let gate = QuantQualityGate::default();

    // 1. Clean candidate passes all gates -> AdmittedForShadow with rollback_root == base_root.
    let good_metrics = QuantQualityMetrics {
        calibration_sample_count: 512,
        baseline_auprc_ppm: 850_000,
        quantized_auprc_ppm: 846_000, // 4,000 ppm drop <= 10,000
        baseline_rare_recall_ppm: 920_000,
        quantized_rare_recall_ppm: 918_000, // 2,000 ppm drop <= 5,000
        calibration_ece_ppm: 18_000,        // <= 30,000
        hard_negative_fpr_ppm: 12_000,      // <= 20,000
        throughput_gain_bps: 3_500,
    };
    let good_rec = QuantizationCalibrationReceipt::evaluate_and_seal(
        &q_gen,
        cal_corpus,
        eval_corpus,
        diff_digest,
        CampaignVerdict::QualifiedAgree,
        good_metrics,
        gate,
    )
    .expect("seal good receipt");
    good_rec.verify().expect("verify good receipt");
    assert_eq!(
        good_rec.decision,
        QuantActivationDecision::AdmittedForShadow
    );
    assert_eq!(good_rec.rollback_root, base_root);

    // 2. Anti-leakage guard: same corpus for calibration & held-out eval refuses fail-closed!
    assert_eq!(
        QuantizationCalibrationReceipt::evaluate_and_seal(
            &q_gen,
            cal_corpus,
            cal_corpus,
            diff_digest,
            CampaignVerdict::QualifiedAgree,
            good_metrics,
            gate,
        ),
        Err(QuantError::CalibrationEvalLeakage)
    );

    // 3. Throughput-only activation forbidden: +80% speedup (+8000 bps) CANNOT waive rare-class
    //    recall regression or ECE regression!
    let fast_but_bad = QuantQualityMetrics {
        calibration_sample_count: 512,
        baseline_auprc_ppm: 850_000,
        quantized_auprc_ppm: 846_000,
        baseline_rare_recall_ppm: 920_000,
        quantized_rare_recall_ppm: 890_000, // 30,000 ppm drop > 5,000 limit!
        calibration_ece_ppm: 45_000,        // > 30,000 limit!
        hard_negative_fpr_ppm: 12_000,
        throughput_gain_bps: 8_000, // huge speedup still rejected!
    };
    let reg_rec = QuantizationCalibrationReceipt::evaluate_and_seal(
        &q_gen,
        cal_corpus,
        eval_corpus,
        diff_digest,
        CampaignVerdict::QualifiedAgree,
        fast_but_bad,
        gate,
    )
    .expect("seal regression receipt");
    reg_rec.verify().expect("verify regression receipt");
    match &reg_rec.decision {
        QuantActivationDecision::RejectedQualityRegression { failed_gates } => {
            assert_eq!(failed_gates.len(), 2);
        }
        other => panic!("expected RejectedQualityRegression, got {other:?}"),
    }

    // 4. Diverged or Unexercised differential campaign refuses activation!
    for bad_verdict in [
        CampaignVerdict::Diverged,
        CampaignVerdict::IncompleteUnexercised,
    ] {
        let div_rec = QuantizationCalibrationReceipt::evaluate_and_seal(
            &q_gen,
            cal_corpus,
            eval_corpus,
            diff_digest,
            bad_verdict,
            good_metrics,
            gate,
        )
        .expect("seal div rec");
        assert_eq!(
            div_rec.decision,
            QuantActivationDecision::RejectedNumericDivergence
        );
    }

    // 5. Insufficient calibration samples refused!
    let low_samples = QuantQualityMetrics {
        calibration_sample_count: 16,
        ..good_metrics
    };
    let ins_rec = QuantizationCalibrationReceipt::evaluate_and_seal(
        &q_gen,
        cal_corpus,
        eval_corpus,
        diff_digest,
        CampaignVerdict::QualifiedAgree,
        low_samples,
        gate,
    )
    .expect("seal ins rec");
    assert_eq!(
        ins_rec.decision,
        QuantActivationDecision::RejectedCalibrationInsufficient
    );

    // 6. Tampering a rejected receipt into AdmittedForShadow or tampering rollback_root fails closed!
    let mut forged = reg_rec.clone();
    forged.decision = QuantActivationDecision::AdmittedForShadow;
    assert!(matches!(
        forged.verify(),
        Err(QuantError::ReceiptVerificationFailed(_))
    ));
    let mut bad_rb = good_rec.clone();
    bad_rb.rollback_root = ContentDigest::sha256(b"wrong:rollback");
    assert!(matches!(
        bad_rb.verify(),
        Err(QuantError::ReceiptVerificationFailed(_))
    ));

    emit_caplog(
        "fss146_calibration_receipts_quality_gates_and_anti_leakage",
        start.elapsed().as_millis(),
        &format!(
            "{{\"admitted_for_shadow\":true,\"leakage_refused\":true,\"throughput_only_rejected\":true,\"receipt_digest\":\"{}\"}}",
            good_rec.receipt_digest
        ),
    );
}

#[test]
fn non_finite_inputs_bad_params_same_generation_and_packed_tamper_fail_closed() {
    let start = Instant::now();
    // Non-finite weights refused at calibration.
    assert!(matches!(
        QuantizedWeightTensor::calibrate_symmetric_i8_per_tensor("bad", vec![2], &[1.0, f32::NAN]),
        Err(QuantError::NonFiniteInput { index: 1, .. })
    ));
    assert!(matches!(
        QuantizedWeightTensor::calibrate_groupwise_i4("bad", vec![2], 16, &[1.0, 2.0]),
        Err(QuantError::InvalidSchemeParam(_))
    ));

    // Tampered packed bytes and zero scale refused by verify_integrity & dequantize_to_f32.
    let mut q = QuantizedWeightTensor::calibrate_symmetric_i8_per_tensor(
        "w",
        vec![4],
        &[0.5, -0.5, 1.0, -1.0],
    )
    .unwrap();
    assert_eq!(q.scheme, QuantScheme::SymmetricInt8PerTensor);
    let mut bad_bytes = q.clone();
    bad_bytes.packed_bytes[0] ^= 0x55;
    assert!(matches!(
        bad_bytes.dequantize_to_f32(),
        Err(QuantError::IntegrityFailed(_))
    ));
    q.scales_f32_bits[0] = 0.0_f32.to_bits();
    assert!(matches!(
        q.verify_integrity(),
        Err(QuantError::InvalidQuantParams(_))
    ));

    // Same generation as parent base_generation refused fail-closed!
    let valid_q = QuantizedWeightTensor::calibrate_symmetric_i8_per_tensor(
        "w",
        vec![4],
        &[0.5, -0.5, 1.0, -1.0],
    )
    .unwrap();
    assert!(matches!(
        QuantizedModelGeneration::seal(
            ContentDigest::sha256(b"base"),
            BASE_GEN,
            BASE_GEN, // not separated!
            vec![valid_q],
            BTreeSet::new(),
            vec!["quant.v1".into()],
        ),
        Err(QuantError::GenerationNotSeparated(_))
    ));

    emit_caplog(
        "fss146_fail_closed_quantization_fault_matrix",
        start.elapsed().as_millis(),
        "{\"non_finite_refused\":true,\"bad_group_refused\":true,\"tamper_refused\":true,\"same_gen_refused\":true}",
    );
}
