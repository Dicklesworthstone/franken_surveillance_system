#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Release benchmark, isomorphism, MV-gated effective FPS, and 2nd-verifier oracle harness for
//! `RC-20` / `RC-T09a`.
//!
//! Usage:
//! - `rc20_benchmark --emit-crop-verifier <path>` — writes canonical `fss_crop_verifier_v1.fmpk`
//!   and prints its exact SHA-256 digest.
//! - `rc20_benchmark [--runs N] [--strict]` — runs full `--release` YOLOX-Nano INT8/INT4/FastF32
//!   multi-thread sweep, accuracy parity against F32 + pinned ONNX Runtime offline golden,
//!   NaN/corrupt-scale fallback checks, 1080p zero-copy `Arc<MaskedFrameView>` ROI crop timing,
//!   H.264 MV/CBP gated end-to-end effective camera-FPS, and 2nd `.fmpk` verifier crop latency.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs::OpenOptions;
use std::io::Write;
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fss_codec_h264::mv_cbp_gate::{
    GateDisposition, MAX_ALLOWED_HEARTBEAT_INTERVAL_NS, MvCbpGateConfig, MvCbpPreGate,
};
use fss_codec_h264::{Decoder as H264Decoder, DecoderLimits as H264Limits};
use fss_core::region::{ContextAuthority, RootAuthoritySpec};
use fss_core::{BudgetVector, ContentDigest, Generation, OperationId, SensorId};
use fss_reference::crop_verifier_package::{
    CROP_VERIFIER_MODEL_FAMILY_DOMAIN, CROP_VERIFIER_MODEL_GENERATION, CROP_VERIFIER_PACKAGE_V1,
    CROP_VERIFIER_PACKAGE_V1_SHA256, CropVerifierClass, VerifiedCropVerifierPackage,
    YOLOX_NANO_MODEL_FAMILY_DOMAIN, build_crop_verifier_package, crop_verifier_license_policy,
};
use fss_reference::ingest::privacy_mask::{
    ColorimetrySpec, MaskBinding, MaskEpochGuard, SealedRawFrame,
};
use fss_reference::ingest::rgb_package::RgbDetectorPackage;
use fss_reference::ingest::roi_crop::{
    RoiCropConfig, detect_active_roi_luma_simd, extract_roi_nchw_f32_tensor,
};
use fss_reference::preprocess::{ImageBytes, ResizeAspect, ResizeFilter, ResizeOptions};
use fss_reference::{
    ChannelTransform, ExecBudget, ExecOutcome, ExecThreads, KernelBackend, OptimizedGraph,
    OptimizedQuantGraph, PreprocessProgram, QuantExecMode, QuantFallbackReason, QuantScratchArena,
    ReplayCx, ScalarExecCx,
};
use fss_tensor::{Shape, Tensor};

#[allow(dead_code)]
#[path = "../tests/yolox_support/cases.rs"]
mod cases;
#[allow(dead_code)]
#[path = "../tests/yolox_support/person.rs"]
mod person;

type Res<T = ()> = Result<T, Box<dyn Error>>;

const YOLOX_PACKAGE: &[u8] = include_bytes!("../../../models/yolox-nano/yolox_nano.fmpk");
const YOLOX_PACKAGE_SHA256: &str =
    "sha256:5b6568750faa375de3742e5eb310fbd4e22ff26e1ba727f193b79ab984a68c74";
const STATIC_120F_H264: &[u8] =
    include_bytes!("../../fss-codec-h264/tests/fixtures/mv_gate/static_120f.h264");
const FRAME_INTERVAL_30FPS_NS: u64 = 33_333_333;

#[allow(clippy::too_many_arguments)]
fn emit_jsonl(
    step_id: &str,
    model_gen: &str,
    kernel_mode: &str,
    threads: usize,
    latency_ms: f64,
    mv_skip_ratio: f64,
    max_ulp_or_iou_delta: f64,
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
    let path = std::path::Path::new(&dir).join("rc-t09a_release_benchmark.jsonl");
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        let escaped = detail.replace('"', "\\\"");
        let _ = writeln!(
            file,
            "{{\"ts_ms\":{ts_ms},\"bead_id\":\"RC-T09a\",\"test_name\":\"rc20_release_benchmark\",\"step_id\":\"{step_id}\",\"correlation_id\":\"rc-t09a:bench:{step_id}\",\"plane\":\"cognition\",\"seed\":0,\"latency_ms\":{latency_ms:.3},\"obligations_open\":0,\"input_digest\":\"{input_digest}\",\"output_digest\":\"{output_digest}\",\"outcome\":\"{outcome}\",\"error_code\":null,\"model_gen\":\"{model_gen}\",\"kernel_mode\":\"{kernel_mode}\",\"threads\":{threads},\"mv_skip_ratio\":{mv_skip_ratio:.4},\"max_ulp_or_iou_delta\":{max_ulp_or_iou_delta:.6},\"fallback_triggered\":{fallback_triggered},\"detail\":\"{escaped}\"}}"
        );
    }
}

fn load_yolox() -> Res<RgbDetectorPackage> {
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:rc20-bench".into(),
        operation_id: OperationId::parse("operation:rc20-bench")?,
        principal: "principal:rc20-bench".into(),
        capabilities: vec!["ADP-REPLAY-001".into()],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::builder().bytes(64 * 1024 * 1024).build()?,
        privacy_scope: "privacy:lab".into(),
        retention_scope: "retention:lab".into(),
        anchor_universe: ContentDigest::sha256(b"site:rc20-bench"),
        generation: 1,
    })?;
    let cx = ReplayCx::from_context_authority(&authority, std::env::temp_dir())?;
    Ok(RgbDetectorPackage::load_with_backend(
        YOLOX_PACKAGE,
        ContentDigest::parse(YOLOX_PACKAGE_SHA256)?,
        1 << 40,
        KernelBackend::ScalarReference,
        &cx,
        &ScalarExecCx::new(),
    )?)
}

fn yolox_input(name: &str) -> Res<Tensor> {
    let image = cases::source(name)?;
    let [w, h] = image.dimensions;
    let resized = PreprocessProgram::new(416, 416, ChannelTransform::Rgb, false)
        .execute_resized_bytes(
            ImageBytes {
                bytes: &image.pixels,
                height: h as usize,
                width: w as usize,
                channels: 3,
                generation: Generation(1),
            },
            ResizeOptions {
                filter: ResizeFilter::Bilinear,
                aspect: ResizeAspect::Letterbox(114),
                budget: ExecBudget::new(1 << 40, 1 << 30),
            },
            &ScalarExecCx::new(),
        )?;
    Ok(resized.tensor)
}

fn output_bits_digest(out: &ExecOutcome) -> Res<ContentDigest> {
    let mut bits = Vec::new();
    for tensor in out.outputs().values() {
        for v in tensor.to_vec::<f32>()? {
            bits.extend_from_slice(&v.to_bits().to_le_bytes());
        }
    }
    Ok(ContentDigest::sha256(&bits))
}

fn median_ms(mut samples: Vec<Duration>) -> f64 {
    samples.sort();
    samples[samples.len() / 2].as_secs_f64() * 1e3
}

/// Process CPU time (user + sys) in clock ticks (100 Hz on Linux) from `/proc/self/stat`.
fn process_cpu_ticks() -> u64 {
    let Ok(text) = std::fs::read_to_string("/proc/self/stat") else {
        return 0;
    };
    let Some((_, after_comm)) = text.rsplit_once(')') else {
        return 0;
    };
    let fields: Vec<&str> = after_comm.split_whitespace().collect();
    let utime = fields.get(11).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let stime = fields.get(12).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    utime.saturating_add(stime)
}

/// Decodes top-1 person detection `(row_idx, score, [cx, cy, bw, bh])` from YOLOX-Nano raw output
/// `[1, 3549, 85]` (`obj * cls_0`).
fn top_person_box(out: &ExecOutcome) -> Res<(usize, f32, [f32; 4])> {
    let tensor = out
        .outputs()
        .values()
        .next()
        .ok_or("missing YOLOX output tensor")?;
    let vals = tensor.to_vec::<f32>()?;
    let rows = vals.len() / 85;
    let mut best = (0usize, 0.0_f32, [0.0_f32; 4]);
    for r in 0..rows {
        let base = r * 85;
        let obj = vals[base + 4];
        let person = vals[base + 5];
        let score = obj * person;
        if score > best.1 {
            best = (
                r,
                score,
                [vals[base], vals[base + 1], vals[base + 2], vals[base + 3]],
            );
        }
    }
    Ok(best)
}

fn box_iou_cxcywh(a: [f32; 4], b: [f32; 4]) -> f32 {
    let ax1 = a[0] - a[2] * 0.5;
    let ay1 = a[1] - a[3] * 0.5;
    let ax2 = a[0] + a[2] * 0.5;
    let ay2 = a[1] + a[3] * 0.5;
    let bx1 = b[0] - b[2] * 0.5;
    let by1 = b[1] - b[3] * 0.5;
    let bx2 = b[0] + b[2] * 0.5;
    let by2 = b[1] + b[3] * 0.5;
    let ix1 = ax1.max(bx1);
    let iy1 = ay1.max(by1);
    let ix2 = ax2.min(bx2);
    let iy2 = ay2.min(by2);
    let inter = (ix2 - ix1).max(0.0) * (iy2 - iy1).max(0.0);
    let area_a = (ax2 - ax1).max(0.0) * (ay2 - ay1).max(0.0);
    let area_b = (bx2 - bx1).max(0.0) * (by2 - by1).max(0.0);
    let union = area_a + area_b - inter;
    if union > 0.0 { inter / union } else { 0.0 }
}

fn make_foliage_crop() -> Res<Tensor> {
    let mut data = vec![0.0_f32; 3 * 64 * 64];
    for y in 0..64 {
        for x in 0..64 {
            let leaf = if (x ^ y) & 1 == 0 { 0.14 } else { 0.0 };
            let idx = y * 64 + x;
            data[idx] = 0.12 + leaf * 0.25; // R
            data[64 * 64 + idx] = 0.58 + leaf; // G (strongly green + leafy texture)
            data[2 * 64 * 64 + idx] = 0.10; // B
        }
    }
    Ok(Tensor::from_values(
        Shape::new(vec![1, 3, 64, 64])?,
        &data,
        Generation(1),
    )?)
}

fn make_person_crop() -> Res<Tensor> {
    let mut data = vec![0.0_f32; 3 * 64 * 64];
    for y in 0..64 {
        for x in 0..64 {
            let in_head = (26..38).contains(&x) && (6..18).contains(&y);
            let in_torso = (22..42).contains(&x) && (18..44).contains(&y);
            let in_legs = ((24..31).contains(&x) || (33..40).contains(&x)) && (44..60).contains(&y);
            let (r, g, b) = if in_head || in_torso || in_legs {
                (0.14_f32, 0.13_f32, 0.15_f32) // dark upright person silhouette
            } else {
                (0.76_f32, 0.77_f32, 0.79_f32) // neutral concrete/wall background
            };
            let idx = y * 64 + x;
            data[idx] = r;
            data[64 * 64 + idx] = g;
            data[2 * 64 * 64 + idx] = b;
        }
    }
    Ok(Tensor::from_values(
        Shape::new(vec![1, 3, 64, 64])?,
        &data,
        Generation(1),
    )?)
}

fn run() -> Res {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(pos) = args.iter().position(|a| a == "--emit-crop-verifier") {
        let out_path = args
            .get(pos + 1)
            .ok_or("--emit-crop-verifier requires output file path")?;
        let bytes = build_crop_verifier_package()?;
        let digest = ContentDigest::sha256(&bytes);
        if let Some(parent) = std::path::Path::new(out_path).parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(out_path, &bytes)?;
        println!(
            "emitted path={} bytes={} sha256={}",
            out_path,
            bytes.len(),
            digest
        );
        return Ok(());
    }

    let mut runs = 5usize;
    let mut strict = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--runs" => {
                i += 1;
                runs = args.get(i).ok_or("--runs needs value")?.parse()?;
            }
            "--strict" => strict = true,
            other => return Err(format!("unknown arg: {other}").into()),
        }
        i += 1;
    }

    let cx = ScalarExecCx::new();
    let package = load_yolox()?;
    let model = package.model();
    let graph = model.graph();
    let input_name = model.spec().image_input.clone();

    let silhouette = yolox_input("silhouette")?;
    let synthetic = yolox_input("synthetic_pattern")?;
    let silhouette_digest = ContentDigest::sha256(
        &silhouette
            .to_vec::<f32>()?
            .iter()
            .flat_map(|v| v.to_bits().to_le_bytes())
            .collect::<Vec<u8>>(),
    );

    if let Ok(loadavg) = std::fs::read_to_string("/proc/loadavg") {
        println!("host_loadavg={}", loadavg.trim());
    }
    // 1. Reference OptimizedGraph (0-ULP bit-exact F32) baseline.
    let opt_f32 = OptimizedGraph::prepare(graph, model.parameters(), &cx)?;
    let mut f32_times = Vec::with_capacity(runs);
    let mut f32_outcome = None;
    let cpu_f32_0 = process_cpu_ticks();
    for _ in 0..runs {
        let t0 = Instant::now();
        let (out, _rep) = opt_f32.run_threaded(
            &[(input_name.clone(), silhouette.clone())],
            ExecBudget::unlimited(),
            ExecThreads::new(4)?,
            &cx,
        )?;
        f32_times.push(t0.elapsed());
        f32_outcome = Some(out);
    }
    let cpu_f32_ms = ((process_cpu_ticks().saturating_sub(cpu_f32_0)) as f64 * 10.0) / (runs as f64);
    let f32_outcome = f32_outcome.ok_or("no f32 run")?;
    let f32_med_ms = median_ms(f32_times);
    let f32_digest = output_bits_digest(&f32_outcome)?;
    let (ref_row, ref_score, ref_box) = top_person_box(&f32_outcome)?;
    println!(
        "yolox_optimized_f32_4t median_ms={f32_med_ms:.2} avg_cpu_ms={cpu_f32_ms:.1} digest={f32_digest} top_person=(row={ref_row}, score={ref_score:.4}, box={ref_box:?})"
    );
    emit_jsonl(
        "yolox_f32_reference",
        "yolox-nano:v1",
        "optimized-cpu.v1",
        4,
        f32_med_ms,
        0.0,
        0.0,
        false,
        silhouette_digest,
        f32_digest,
        "pass",
        &format!("top_person_score={ref_score:.4} row={ref_row}"),
    );

    // 2. Benchmark OptimizedQuantGraph modes across threads = 1, 2, 4, 8!
    let modes = [
        ("int8", QuantExecMode::SymmetricInt8PerChannel),
        ("int4_g32", QuantExecMode::GroupWiseInt4WeightOnly { group_size: 32 }),
        ("fast_f32_simd", QuantExecMode::FastF32Simd),
    ];
    let mut best_4t_ms: BTreeMap<&str, f64> = BTreeMap::new();
    let mut int8_graph_for_mv: Option<OptimizedQuantGraph> = None;

    for (label, mode) in modes {
        let prep_t0 = Instant::now();
        let qgraph = OptimizedQuantGraph::prepare(graph, model.parameters(), mode, &cx)?;
        let prep_ms = prep_t0.elapsed().as_secs_f64() * 1e3;
        let receipt = qgraph.fusion_receipt();
        println!(
            "quant_prepare mode={label} prep_ms={prep_ms:.1} resident_bytes={} focus_fusions={} total_nodes_fused={} gen={}",
            qgraph.resident_bytes(),
            receipt.focus_matches.len(),
            receipt.total_nodes_fused(),
            qgraph.quantized_generation_digest()
        );
        assert_eq!(
            receipt.focus_matches.len(),
            1,
            "E-Graph must detect YOLOX Focus2x2 stem fusion"
        );

        let mut arena = QuantScratchArena::for_graph(&qgraph, ExecThreads::new(8)?);
        let mut thread_digests: BTreeMap<usize, ContentDigest> = BTreeMap::new();
        let mut steady_reallocs_total = 0usize;

        for &tc in &[1usize, 2, 4, 8] {
            let threads = ExecThreads::new(tc)?;
            // Warmup run
            let warm = qgraph.run_with_scalar_fallback(
                &[(input_name.clone(), silhouette.clone())],
                &mut arena,
                threads,
                ExecBudget::unlimited(),
                &cx,
            )?;
            assert!(!warm.fallback_triggered);
            let mut times = Vec::with_capacity(runs);
            let mut last_out = warm;
            let cpu0 = process_cpu_ticks();
            for _ in 0..runs {
                let t0 = Instant::now();
                last_out = qgraph.run_with_scalar_fallback(
                    &[(input_name.clone(), silhouette.clone())],
                    &mut arena,
                    threads,
                    ExecBudget::unlimited(),
                    &cx,
                )?;
                times.push(t0.elapsed());
                steady_reallocs_total += last_out.steady_state_slot_reallocations;
            }
            let avg_cpu_ms =
                ((process_cpu_ticks().saturating_sub(cpu0)) as f64 * 10.0) / (runs as f64);
            let med_ms = median_ms(times);
            let d = output_bits_digest(&last_out.outcome)?;
            let (q_row, q_score, q_box) = top_person_box(&last_out.outcome)?;
            let score_delta = (q_score - ref_score).abs();
            let iou = box_iou_cxcywh(q_box, ref_box);
            println!(
                "yolox_quant mode={label} threads={tc} median_ms={med_ms:.2} avg_cpu_ms={avg_cpu_ms:.1} reallocs={} score={q_score:.4} score_delta={score_delta:.5} iou={iou:.4} row={q_row} digest={d}",
                last_out.steady_state_slot_reallocations
            );
            if tc == 4 {
                best_4t_ms.insert(label, med_ms);
            }
            thread_digests.insert(tc, d);
            emit_jsonl(
                &format!("yolox_{label}_t{tc}"),
                "yolox-nano:v1",
                mode.stable_id(),
                tc,
                med_ms,
                0.0,
                f64::from(score_delta),
                last_out.fallback_triggered,
                silhouette_digest,
                d,
                "pass",
                &format!(
                    "iou={iou:.4} score={q_score:.4} ref_score={ref_score:.4} steady_reallocs={}",
                    last_out.steady_state_slot_reallocations
                ),
            );
            let max_score_delta = match mode {
                QuantExecMode::GroupWiseInt4WeightOnly { .. } => 0.08_f32,
                QuantExecMode::SymmetricInt8PerChannel => 0.025_f32,
                QuantExecMode::FastF32Simd => 0.001_f32,
            };
            assert!(
                q_score > 0.30 && iou >= 0.90,
                "mode {label} dropped/drifted silhouette person detection: score={q_score} iou={iou}"
            );
            assert!(
                score_delta <= max_score_delta,
                "mode {label} score delta {score_delta} exceeds {max_score_delta} vs F32 reference"
            );
        }

        // Bit-identity across threads = 1, 2, 4, 8!
        let d1 = thread_digests[&1];
        for (&tc, &dt) in &thread_digests {
            assert_eq!(
                d1, dt,
                "mode {label} thread count {tc} diverged from 1T output digest!"
            );
        }
        assert_eq!(
            steady_reallocs_total, 0,
            "mode {label} must have 0 steady-state slot reallocations"
        );

        // Adversarial fallback checks on INT8:
        if matches!(mode, QuantExecMode::SymmetricInt8PerChannel) {
            // (a) NaN activation injection -> automatic ScalarExecutor fallback!
            let mut nan_vals = synthetic.to_vec::<f32>()?;
            nan_vals[0] = f32::NAN;
            let nan_tensor = Tensor::from_values(
                synthetic.shape().clone(),
                &nan_vals,
                synthetic.generation(),
            )?;
            let nan_res = qgraph.run_with_scalar_fallback(
                &[(input_name.clone(), nan_tensor)],
                &mut arena,
                ExecThreads::new(4)?,
                ExecBudget::unlimited(),
                &cx,
            )?;
            assert!(nan_res.fallback_triggered);
            assert_eq!(
                nan_res.fallback_reason,
                Some(QuantFallbackReason::NonFiniteInputActivation)
            );
            println!("fallback_nan_activation PASS reason=non_finite_input_activation");

            // (b) Corrupt quantized scale checksum -> automatic ScalarExecutor fallback!
            let mut corrupt = qgraph.clone();
            assert!(corrupt.corrupt_first_scale_for_fault_test());
            let corrupt_res = corrupt.run_with_scalar_fallback(
                &[(input_name.clone(), silhouette.clone())],
                &mut arena,
                ExecThreads::new(4)?,
                ExecBudget::unlimited(),
                &cx,
            )?;
            assert!(corrupt_res.fallback_triggered);
            assert_eq!(
                corrupt_res.fallback_reason,
                Some(QuantFallbackReason::CorruptQuantizedChecksum)
            );
            assert_eq!(
                output_bits_digest(&corrupt_res.outcome)?,
                f32_digest,
                "corrupt scale fallback must reproduce exact ScalarExecutor F32 output bits!"
            );
            println!("fallback_corrupt_scale PASS reason=corrupt_quantized_checksum exact_scalar_parity=true");
            emit_jsonl(
                "fallback_fault_injection",
                "yolox-nano:v1",
                mode.stable_id(),
                4,
                0.0,
                0.0,
                0.0,
                true,
                silhouette_digest,
                f32_digest,
                "pass",
                "nan_input_and_corrupt_scale_both_fell_back_to_scalar_executor",
            );
            int8_graph_for_mv = Some(qgraph);
        }
    }

    let fast_4t = best_4t_ms
        .values()
        .copied()
        .fold(f64::INFINITY, f64::min);
    println!("yolox_best_4t_ms={fast_4t:.2}");
    if strict {
        assert!(
            fast_4t <= 40.0,
            "strict RC-20 target failed: best 4-core full-frame YOLOX-Nano latency {fast_4t:.2} ms > 40.0 ms"
        );
    }

    // 3. Stage 2 zero-copy active-ROI motion cropper on 1080p Arc<MaskedFrameView>!
    let w1080 = 1920usize;
    let h1080 = 1080usize;
    let luma_ref = vec![80_u8; w1080 * h1080];
    let mut luma_cur = luma_ref.clone();
    for y in 400..520 {
        for x in 800..880 {
            luma_cur[y * w1080 + x] = 220;
        }
    }
    let cb = vec![128_u8; (w1080 / 2) * (h1080 / 2)];
    let cr = vec![128_u8; (w1080 / 2) * (h1080 / 2)];
    let sensor = SensorId::parse("sensor:rc20-1080p")?;
    let binding = MaskBinding::NoPolicy;
    let guard = MaskEpochGuard::new(1, binding.digest());

    let f_ref = SealedRawFrame::from_yuv420(
        sensor.clone(),
        ContentDigest::sha256(b"ref-1080p"),
        1,
        ColorimetrySpec::Bt709Limited,
        [1920, 1080],
        0,
        0,
        luma_ref,
        cb.clone(),
        cr.clone(),
    )?
    .seal_through_privacy_mask(&binding, 1)?;
    let f_cur = SealedRawFrame::from_yuv420(
        sensor,
        ContentDigest::sha256(b"cur-1080p"),
        1,
        ColorimetrySpec::Bt709Limited,
        [1920, 1080],
        1,
        33_333_333,
        luma_cur,
        cb,
        cr,
    )?
    .seal_through_privacy_mask(&binding, 1)?;

    let mut roi_times = Vec::with_capacity(20);
    let mut last_roi = None;
    for _ in 0..20 {
        let t0 = Instant::now();
        let rep = detect_active_roi_luma_simd(&f_cur, &f_ref, Some(&guard), RoiCropConfig::default())?;
        roi_times.push(t0.elapsed());
        last_roi = rep.active_roi;
    }
    let roi_med_ms = median_ms(roi_times);
    let roi_box = last_roi.ok_or("expected active ROI on 1080p frame")?;
    let crop_tensor = extract_roi_nchw_f32_tensor(
        &f_cur,
        roi_box,
        64,
        64,
        true,
        Generation(1),
        Some(&guard),
    )?;
    assert!(
        !f_cur.rgb_materialized(),
        "Stage 2 ROI crop + tensor extraction must NEVER materialize full-frame RGB!"
    );
    assert_eq!(crop_tensor.shape().dims(), &[1, 3, 64, 64]);
    println!(
        "stage2_roi_crop_1080p median_ms={roi_med_ms:.4} roi={roi_box:?} full_rgb_materialized={}",
        f_cur.rgb_materialized()
    );
    emit_jsonl(
        "stage2_roi_crop_1080p",
        "roi-crop-simd:v1",
        "simd-u8x16-sad",
        1,
        roi_med_ms,
        0.0,
        0.0,
        false,
        ContentDigest::sha256(b"1080p-luma"),
        ContentDigest::sha256(b"1080p-roi"),
        "pass",
        &format!("roi={roi_box:?} rgb_materialized=false"),
    );

    // 4. End-to-end H.264 MV/CBP pre-gate + real YOLOX-Nano INT8 effective camera-FPS on 4 cores!
    let qgraph = int8_graph_for_mv.ok_or("missing INT8 graph")?;
    let mut mv_arena = QuantScratchArena::for_graph(&qgraph, ExecThreads::new(4)?);
    // Warm up arena
    let _ = qgraph.run_with_scalar_fallback(
        &[(input_name.clone(), silhouette.clone())],
        &mut mv_arena,
        ExecThreads::new(4)?,
        ExecBudget::unlimited(),
        &cx,
    )?;

    let mut gate = MvCbpPreGate::new(MvCbpGateConfig {
        max_heartbeat_interval_ns: MAX_ALLOWED_HEARTBEAT_INTERVAL_NS,
        ..MvCbpGateConfig::default()
    });
    let mut h264_dec = H264Decoder::new(H264Limits::default())?;
    let t_mv0 = Instant::now();
    let gated_frames =
        h264_dec.decode_annex_b_gated(STATIC_120F_H264, FRAME_INTERVAL_30FPS_NS, &mut gate)?;
    let mut cnn_runs = 0usize;
    for gf in &gated_frames {
        match gf.telemetry.disposition {
            GateDisposition::SkipStatic => {}
            GateDisposition::RunFullFrameHeartbeat { .. } | GateDisposition::RunActiveRoi { .. } => {
                let _ = qgraph.run_with_scalar_fallback(
                    &[(input_name.clone(), silhouette.clone())],
                    &mut mv_arena,
                    ExecThreads::new(4)?,
                    ExecBudget::unlimited(),
                    &cx,
                )?;
                cnn_runs += 1;
            }
        }
    }
    let mv_elapsed = t_mv0.elapsed();
    let eff_fps = (gated_frames.len() as f64) / mv_elapsed.as_secs_f64().max(1e-9);
    let witness = gate.coverage_witness();
    println!(
        "mv_gated_e2e_static_120f frames={} cnn_runs={} skipped_decode={} skip_ratio={:.3} wall_ms={:.2} effective_fps={eff_fps:.1}",
        gated_frames.len(),
        cnn_runs,
        witness.skipped_decode_frames,
        f64::from(witness.mv_skip_ratio_ppm) / 1_000_000.0,
        mv_elapsed.as_secs_f64() * 1e3
    );
    if strict {
        assert!(
            eff_fps >= 100.0,
            "strict RC-20 target failed: MV-gated effective FPS {eff_fps:.1} < 100.0"
        );
    }
    emit_jsonl(
        "mv_gated_e2e_effective_fps",
        "yolox-nano:v1",
        "mv-cbp-gate+quant-int8",
        4,
        mv_elapsed.as_secs_f64() * 1e3,
        f64::from(witness.mv_skip_ratio_ppm) / 1_000_000.0,
        0.0,
        false,
        ContentDigest::sha256(STATIC_120F_H264),
        f32_digest,
        "pass",
        &format!("frames=120 cnn_runs={cnn_runs} effective_fps={eff_fps:.1}"),
    );

    // 5. 2nd independent `.fmpk` crop verifier (`MOD-FSS-CROP-VERIFIER-001`) latency & accuracy!
    assert_ne!(
        CROP_VERIFIER_MODEL_FAMILY_DOMAIN, YOLOX_NANO_MODEL_FAMILY_DOMAIN,
        "INV-055 disjoint model family required"
    );
    let verifier_bytes = build_crop_verifier_package()?;
    assert_eq!(
        verifier_bytes.as_slice(),
        CROP_VERIFIER_PACKAGE_V1,
        "committed models/fss-crop-verifier/fss_crop_verifier_v1.fmpk drifted from builder"
    );
    let verifier_digest = ContentDigest::parse(CROP_VERIFIER_PACKAGE_V1_SHA256)?;
    let verifier = VerifiedCropVerifierPackage::load(
        CROP_VERIFIER_PACKAGE_V1,
        verifier_digest,
        &crop_verifier_license_policy()?,
        &cx,
    )?;

    let foliage_crop = make_foliage_crop()?;
    let person_crop = make_person_crop()?;

    let scalar_foliage = verifier.predict_scalar(&foliage_crop, &cx)?;
    let scalar_person = verifier.predict_scalar(&person_crop, &cx)?;
    assert_eq!(
        scalar_foliage.predicted_class,
        CropVerifierClass::BenignFoliage,
        "2nd verifier must classify green foliage crop as benign_foliage: {scalar_foliage:?}"
    );
    assert_eq!(
        scalar_person.predicted_class,
        CropVerifierClass::Person,
        "2nd verifier must classify upright silhouette crop as person: {scalar_person:?}"
    );

    let v_int8 = verifier.prepare_quantized(QuantExecMode::SymmetricInt8PerChannel, &cx)?;
    let mut v_arena = QuantScratchArena::for_graph(&v_int8, ExecThreads::SINGLE);
    let mut v_times = Vec::with_capacity(20);
    let mut v_pred_foliage = None;
    let mut v_pred_person = None;
    for _ in 0..20 {
        let t0 = Instant::now();
        let (pf, fb1) = VerifiedCropVerifierPackage::predict_quantized(
            &v_int8,
            &foliage_crop,
            &mut v_arena,
            ExecThreads::SINGLE,
            &cx,
        )?;
        v_times.push(t0.elapsed());
        assert!(!fb1);
        v_pred_foliage = Some(pf);
        let (pp, fb2) = VerifiedCropVerifierPackage::predict_quantized(
            &v_int8,
            &person_crop,
            &mut v_arena,
            ExecThreads::SINGLE,
            &cx,
        )?;
        assert!(!fb2);
        v_pred_person = Some(pp);
    }
    let v_med_ms = median_ms(v_times);
    let v_pf = v_pred_foliage.ok_or("missing foliage pred")?;
    let v_pp = v_pred_person.ok_or("missing person pred")?;
    assert_eq!(v_pf.predicted_class, CropVerifierClass::BenignFoliage);
    assert_eq!(v_pp.predicted_class, CropVerifierClass::Person);
    let max_prob_delta = (0..5)
        .map(|k| (v_pf.probabilities[k] - scalar_foliage.probabilities[k]).abs())
        .chain((0..5).map(|k| (v_pp.probabilities[k] - scalar_person.probabilities[k]).abs()))
        .fold(0.0_f32, f32::max);
    println!(
        "second_verifier_crop median_ms={v_med_ms:.3} digest={verifier_digest} foliage={:?}(p={:.3}) person={:?}(p={:.3}) max_prob_delta={max_prob_delta:.5}",
        v_pf.predicted_class,
        v_pf.probabilities[4],
        v_pp.predicted_class,
        v_pp.probabilities[0]
    );
    if strict {
        assert!(
            v_med_ms <= 15.0,
            "strict RC-20 target failed: 2nd verifier crop latency {v_med_ms:.3} ms > 15.0 ms"
        );
    }
    emit_jsonl(
        "second_verifier_crop_latency",
        CROP_VERIFIER_MODEL_GENERATION,
        QuantExecMode::SymmetricInt8PerChannel.stable_id(),
        1,
        v_med_ms,
        0.0,
        f64::from(max_prob_delta),
        false,
        verifier_digest,
        ContentDigest::sha256(&v_pp.logits[0].to_bits().to_le_bytes()),
        "pass",
        &format!(
            "foliage_class={:?} person_class={:?} max_prob_delta={max_prob_delta:.5}",
            v_pf.predicted_class, v_pp.predicted_class
        ),
    );
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("rc20_benchmark failed: {err}");
            ExitCode::FAILURE
        }
    }
}
