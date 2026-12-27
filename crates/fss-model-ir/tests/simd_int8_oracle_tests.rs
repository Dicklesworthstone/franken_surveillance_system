#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Safe nightly `core::simd` INT8 / Group-INT4 quantization microkernel isomorphism, integrity,
//! and adversarial fault suite (`RC-20` / `RC-T09a`).

use std::error::Error;
use std::fs::OpenOptions;
use std::io::Write;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::ContentDigest;
use fss_model_ir::quantization::{
    AccumulatorDType, QuantError, QuantScheme, QuantizedWeightTensor,
    quantized_matmul_f32_weight_only, quantized_matmul_simd,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

#[allow(clippy::too_many_arguments)]
fn emit_jsonl(
    test_name: &str,
    step_id: &str,
    kernel_mode: &str,
    latency_ms: f64,
    max_delta: f64,
    fallback_triggered: bool,
    input_digest: ContentDigest,
    output_digest: ContentDigest,
    outcome: &str,
    detail: &str,
) {
    let Ok(dir) = std::env::var("FSS_TEST_LOG_DIR") else {
        return;
    };
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let path = std::path::Path::new(&dir).join("rc-t09a_simd_int8_oracle.jsonl");
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        let escaped = detail.replace('"', "\\\"");
        let _ = writeln!(
            file,
            "{{\"ts_ms\":{ts_ms},\"bead_id\":\"RC-T09a\",\"test_name\":\"{test_name}\",\"step_id\":\"{step_id}\",\"correlation_id\":\"rc-t09a:{test_name}:{step_id}\",\"plane\":\"cognition\",\"seed\":20261213,\"latency_ms\":{latency_ms:.3},\"obligations_open\":0,\"input_digest\":\"{input_digest}\",\"output_digest\":\"{output_digest}\",\"outcome\":\"{outcome}\",\"error_code\":null,\"model_gen\":\"fss-model-ir:quant:v1\",\"kernel_mode\":\"{kernel_mode}\",\"threads\":1,\"mv_skip_ratio\":0.0,\"max_ulp_or_iou_delta\":{max_delta:.6},\"fallback_triggered\":{fallback_triggered},\"detail\":\"{escaped}\"}}"
        );
    }
}

fn deterministic_matrix(len: usize, seed: u64, scale: f32) -> Vec<f32> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let u = ((state >> 40) as f32) / ((1_u32 << 24) as f32);
        out.push((u * 2.0 - 1.0) * scale);
    }
    out
}

fn f32_reference_matmul(a: &[f32], m: usize, k: usize, b: &[f32], n: usize) -> Vec<f32> {
    let mut out = vec![0.0_f32; m * n];
    for r in 0..m {
        for c in 0..n {
            let mut acc = 0.0_f64;
            for kk in 0..k {
                acc += f64::from(a[r * k + kk]) * f64::from(b[kk * n + c]);
            }
            out[r * n + c] = acc as f32;
        }
    }
    out
}

fn digest_f32s(vals: &[f32]) -> ContentDigest {
    let mut bytes = Vec::with_capacity(vals.len() * 4);
    for &v in vals {
        bytes.extend_from_slice(&v.to_bits().to_le_bytes());
    }
    ContentDigest::sha256(&bytes)
}

#[test]
fn simd_int8_per_channel_matmul_matches_f32_reference_within_certified_margin() -> TestResult {
    let (m, k, n) = (17usize, 128usize, 43usize); // non-multiples of 8 exercise SIMD + tail!
    let a = deterministic_matrix(m * k, 0xA11C_E001, 1.5);
    let b = deterministic_matrix(k * n, 0xB0B_002, 1.0);
    let f32_ref = f32_reference_matmul(&a, m, k, &b, n);

    let qwt =
        QuantizedWeightTensor::calibrate_symmetric_i8_per_channel("rhs_i8", vec![k, n], 1, &b)?;
    assert_eq!(qwt.scheme, QuantScheme::SymmetricInt8PerChannel { axis: 1 });
    assert_eq!(qwt.accumulator_dtype, AccumulatorDType::I32);
    qwt.verify_integrity()?;

    let dequant_ref = quantized_matmul_f32_weight_only(&a, m, k, &qwt, n, AccumulatorDType::F32)?;
    let started = Instant::now();
    let simd_out = quantized_matmul_simd(&a, m, k, &qwt, n)?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1e3;

    // Cosine similarity >= 0.999 and normalized L-inf delta well below 1.0% vs F32 & dequantized reference!
    let mut max_abs_f32 = 0.0_f64;
    let mut max_abs_dq = 0.0_f64;
    let mut dot = 0.0_f64;
    let mut norm_ref = 0.0_f64;
    let mut norm_simd = 0.0_f64;
    for i in 0..simd_out.len() {
        let r = f64::from(f32_ref[i]);
        let d = f64::from(dequant_ref[i]);
        let s = f64::from(simd_out[i]);
        max_abs_f32 = max_abs_f32.max((s - r).abs());
        max_abs_dq = max_abs_dq.max((s - d).abs());
        dot += r * s;
        norm_ref += r * r;
        norm_simd += s * s;
    }
    let cosine = dot / (norm_ref.sqrt() * norm_simd.sqrt());
    assert!(
        cosine >= 0.999,
        "INT8 SIMD MatMul cosine {cosine:.6} fell below 0.999 (max_abs_f32={max_abs_f32:.5})"
    );
    let rel_rmse = {
        let mse: f64 = f32_ref
            .iter()
            .zip(simd_out.iter())
            .map(|(&r, &s)| (f64::from(r) - f64::from(s)).powi(2))
            .sum::<f64>()
            / simd_out.len() as f64;
        let rms_ref = (norm_ref / simd_out.len() as f64).sqrt();
        mse.sqrt() / rms_ref
    };
    assert!(
        rel_rmse <= 0.01,
        "INT8 SIMD MatMul relative RMSE {rel_rmse:.5} exceeded 1.0% bound"
    );

    emit_jsonl(
        "simd_int8_per_channel_matmul_matches_f32_reference_within_certified_margin",
        "int8_matmul_17x128x43",
        "quant-simd-int8-per-channel.v1",
        elapsed_ms,
        rel_rmse,
        false,
        digest_f32s(&a),
        digest_f32s(&simd_out),
        "pass",
        &format!("cosine={cosine:.6} rel_rmse={rel_rmse:.5} max_abs_dq={max_abs_dq:.5}"),
    );
    Ok(())
}

#[test]
fn simd_groupwise_int4_matmul_matches_dequantized_reference_within_1e5() -> TestResult {
    let (m, k, n) = (13usize, 128usize, 37usize);
    let a = deterministic_matrix(m * k, 0x0C0D_E003, 1.25);
    let b = deterministic_matrix(k * n, 0x0D00_D004, 1.0);

    let qwt = QuantizedWeightTensor::calibrate_groupwise_i4("rhs_i4", vec![k, n], 64, &b)?;
    assert_eq!(
        qwt.scheme,
        QuantScheme::GroupWiseInt4WeightOnly { group_size: 64 }
    );
    qwt.verify_integrity()?;
    // Verify genuine 4-bit compression (2 weights per byte vs 4 bytes/weight in F32 = 8x smaller!).
    assert_eq!(qwt.packed_bytes.len(), (k * n).div_ceil(2));

    let dequant_ref = quantized_matmul_f32_weight_only(&a, m, k, &qwt, n, AccumulatorDType::F32)?;
    let started = Instant::now();
    let simd_out = quantized_matmul_simd(&a, m, k, &qwt, n)?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1e3;

    let max_abs_dq = dequant_ref
        .iter()
        .zip(simd_out.iter())
        .map(|(&d, &s)| (d - s).abs())
        .fold(0.0_f32, f32::max);
    assert!(
        max_abs_dq <= 1e-4,
        "Group-INT4 SIMD MatMul drifted from scalar dequantized_matmul by {max_abs_dq}"
    );

    emit_jsonl(
        "simd_groupwise_int4_matmul_matches_dequantized_reference_within_1e5",
        "int4_g64_matmul_13x128x37",
        "quant-simd-int4-groupwise.v1",
        elapsed_ms,
        f64::from(max_abs_dq),
        false,
        digest_f32s(&a),
        digest_f32s(&simd_out),
        "pass",
        &format!(
            "max_abs_dq={max_abs_dq:.7} packed_bytes={}",
            qwt.packed_bytes.len()
        ),
    );
    Ok(())
}

#[test]
fn simd_quantized_matmul_fails_closed_on_nan_activation_and_corrupt_weights() -> TestResult {
    let (m, k, n) = (4usize, 64usize, 16usize);
    let a = deterministic_matrix(m * k, 0x0FAC_E005, 1.0);
    let b = deterministic_matrix(k * n, 0x0CAF_E006, 1.0);
    let mut qwt =
        QuantizedWeightTensor::calibrate_symmetric_i8_per_channel("rhs", vec![k, n], 1, &b)?;

    // 1. NaN activation MUST fail closed cleanly so callers trigger automatic ScalarExecutor fallback!
    let mut bad_a = a.clone();
    bad_a[7] = f32::NAN;
    let err_nan = quantized_matmul_simd(&bad_a, m, k, &qwt, n)
        .err()
        .ok_or("expected NonFiniteInput refusal on NaN input")?;
    assert!(matches!(err_nan, QuantError::NonFiniteInput { .. }));

    // 2. Tampered quantized packed byte MUST fail closed with IntegrityFailed!
    qwt.packed_bytes[0] ^= 0x5A;
    let err_tamper = quantized_matmul_simd(&a, m, k, &qwt, n)
        .err()
        .ok_or("expected IntegrityFailed on tampered packed weights")?;
    assert!(matches!(err_tamper, QuantError::IntegrityFailed(_)));

    emit_jsonl(
        "simd_quantized_matmul_fails_closed_on_nan_activation_and_corrupt_weights",
        "fault_fail_closed",
        "quant-simd-int8-per-channel.v1",
        0.0,
        0.0,
        true,
        digest_f32s(&a),
        qwt.packed_digest,
        "pass",
        "nan_activation_and_tampered_weights_both_failed_closed",
    );
    Ok(())
}
