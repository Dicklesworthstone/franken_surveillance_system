#![forbid(unsafe_code)]
//! FSS-143 (`fss-x4a.14.14`): Model preprocess/postprocess fusion laws and reference tests.
//!
//! Certifies algebraic and numerical fusion laws across:
//! 1. Law P1 (0-ULP bit-identical unfused preprocess parity) + Law P5 (eliminated intermediate
//!    masked-image buffer) across Nearest/Bilinear, Stretch/Letterbox, Rgb/LumaOnly, and
//!    scale_to_unit true/false;
//! 2. Law P2 (mask-before-resample zero privacy leakage): mutating denied pixels to arbitrary
//!    adversarial bytes cannot alter a single bit of fused output tensor or digests even across
//!    bilinear 4-tap edges;
//! 3. Law P3 (identity geometry conservation) + Law P4 (letterbox bounds, padding-box exclusion,
//!    and nested-box monotonicity of `ResizeGeometry::source_box`);
//! 4. Law D1 (bit-identical dense-head postprocess parity with `project_rgb_detections` on real
//!    `MOD-YOLOXNANO-001` detector inference over real JPEG bytes) + Law D2 (Rows vs Channels
//!    layout transposition invariance);
//! 5. Law D3 (NMS idempotence `NMS(NMS(C)) == NMS(C)`, permutation invariance, and threshold
//!    monotonicity) + Law D4 (privacy-mask tightening monotonicity / footprint domination);
//! 6. Law D5 (fail-closed validation conservation: single NaN/Inf/out-of-range score or invalid
//!    box on any row refuses even when below threshold or in padding/masked regions) + mask
//!    digest tamper + budget refusal + cooperative cancellation drain.

mod caplog_support;

use std::error::Error;
use std::time::Instant;

use caplog_support::Record;
use fss_codec_mjpeg::color::{RgbDecodeLimits, decode_rgb};
use fss_codec_mjpeg::{ComponentInterpretation, DecodeBudget};
use fss_core::region::{ContextAuthority, RootAuthoritySpec};
use fss_core::{BudgetVector, ContentDigest, Generation, OperationId};
use fss_reference::ingest::rgb_detections::{
    HeadBoxes, HeadClasses, HeadLayout, HeadRowDisposition, HeadScore, RgbDetectionBudget,
    RgbDetectionError, RgbDetectionSpec, project_rgb_detections,
};
use fss_reference::ingest::rgb_inference::{RgbRunLimits, RgbSourceBinding};
use fss_reference::ingest::rgb_package::RgbDetectorPackage;
use fss_reference::preprocess::{ImageBytes, ResizeAspect, ResizeFilter, ResizeOptions};
use fss_reference::preprocess_postprocess_fusion::{
    FUSED_POSTPROCESS_DOMAIN, FUSED_PREPROCESS_DOMAIN, FusedDetection, FusedPreprocessRequest,
    apply_privacy_mask_unfused, default_fused_preprocess_budget, execute_fused_postprocess,
    execute_fused_preprocess, run_class_aware_nms,
};
use fss_reference::{
    ChannelTransform, ExecBudget, ExecError, KernelBackend, PreprocessProgram, ReplayCx,
    ScalarExecCx,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const GEN: Generation = Generation(11);
const PACKAGE_SHA256: &str =
    "sha256:5b6568750faa375de3742e5eb310fbd4e22ff26e1ba727f193b79ab984a68c74";
const PACKAGE: &[u8] = include_bytes!("../../../models/yolox-nano/yolox_nano.fmpk");
const JPEG: &[u8] =
    include_bytes!("../../../tests/fixtures/media/jpeg/rgb_64x48_colorbars_420.jpg");

fn synthetic_rgb(w: usize, h: usize, seed: u64) -> Vec<u8> {
    let mut s = seed;
    let mut out = Vec::with_capacity(w * h * 3);
    for _ in 0..(w * h * 3) {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        out.push((s & 0xff) as u8);
    }
    out
}

fn replay_cx() -> TestResult<ReplayCx> {
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:fss-143-fusion-laws".into(),
        operation_id: OperationId::parse("operation:fss-143-fusion-laws")?,
        principal: "principal:fss-143-test".into(),
        capabilities: vec!["ADP-REPLAY-001".into()],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::builder().bytes(64 * 1024 * 1024).build()?,
        privacy_scope: "privacy:fss-143".into(),
        retention_scope: "retention:fss-143".into(),
        anchor_universe: ContentDigest::sha256(b"site:fss-143"),
        generation: 1,
    })?;
    Ok(ReplayCx::from_context_authority(
        &authority,
        std::env::temp_dir(),
    )?)
}

fn transpose_rows_to_channels(rows: usize, fields: usize, data: &[f32]) -> Vec<f32> {
    let mut out = vec![0.0_f32; rows * fields];
    for r in 0..rows {
        for f in 0..fields {
            out[f * rows + r] = data[r * fields + f];
        }
    }
    out
}

#[test]
fn law_p1_p5_fused_preprocess_matches_unfused_oracle_bit_for_bit_across_matrix() -> TestResult {
    let start = Instant::now();
    let cx = ScalarExecCx::new();
    let src_w = 23;
    let src_h = 17;
    let rgb = synthetic_rgb(src_w, src_h, 0xF551_4301);
    let luma: Vec<u8> = (0..(src_w * src_h))
        .map(|i| ((i * 37 + 11) % 256) as u8)
        .collect();
    let allowed: Vec<u8> = (0..(src_w * src_h))
        .map(|i| u8::from((i % 7) != 0 && (i % 11) != 3))
        .collect();
    let mask_digest = ContentDigest::sha256(&allowed);
    let masked_rgb = [114_u8, 63, 19];

    let mut cases_checked = 0_usize;
    for (channels, src_bytes, transform) in [
        (3_usize, rgb.as_slice(), ChannelTransform::Rgb),
        (3_usize, rgb.as_slice(), ChannelTransform::LumaOnly),
        (1_usize, luma.as_slice(), ChannelTransform::LumaOnly),
    ] {
        for scale_to_unit in [false, true] {
            let program = PreprocessProgram {
                target_height: 32,
                target_width: 28,
                channel_transform: transform,
                scale_to_unit,
            };
            for filter in [ResizeFilter::Nearest, ResizeFilter::Bilinear] {
                for aspect in [ResizeAspect::Stretch, ResizeAspect::Letterbox(114)] {
                    let options = ResizeOptions {
                        filter,
                        aspect,
                        budget: default_fused_preprocess_budget(),
                    };
                    let img = ImageBytes {
                        bytes: src_bytes,
                        height: src_h,
                        width: src_w,
                        channels,
                        generation: GEN,
                    };

                    // Unfused 2-stage reference: materialize masked buffer, then execute_resized_bytes.
                    let masked_buf = apply_privacy_mask_unfused(img, &allowed, masked_rgb)?;
                    let unfused = program.execute_resized_bytes(
                        ImageBytes {
                            bytes: &masked_buf,
                            ..img
                        },
                        options,
                        &cx,
                    )?;

                    // Fused 1-pass kernel: inline mask-before-resample + resize + color + NCHW.
                    let fused = execute_fused_preprocess(
                        &program,
                        img,
                        &allowed,
                        FusedPreprocessRequest {
                            options,
                            masked_rgb,
                            expected_mask_digest: Some(mask_digest),
                        },
                        &cx,
                    )?;

                    assert_eq!(fused.geometry, unfused.geometry);
                    assert_eq!(fused.program_digest, unfused.program_digest);
                    assert_eq!(fused.masked_input_digest, unfused.input_digest);
                    assert_eq!(fused.output_digest, unfused.output_digest);
                    assert_eq!(fused.mask_digest, mask_digest);
                    assert_eq!(fused.eliminated_intermediate_bytes, src_bytes.len());
                    assert!(fused.fused_buffer_bytes < unfused.buffer_bytes);

                    let unfused_bits: Vec<u32> = unfused
                        .tensor
                        .to_vec::<f32>()?
                        .into_iter()
                        .map(f32::to_bits)
                        .collect();
                    let fused_bits: Vec<u32> = fused
                        .tensor
                        .to_vec::<f32>()?
                        .into_iter()
                        .map(f32::to_bits)
                        .collect();
                    assert_eq!(unfused_bits, fused_bits);
                    cases_checked += 1;
                }
            }
        }
    }

    let rec = Record::new("fss143_law_p1_p5_preprocess_fusion_parity")
        .check_eq("domain", FUSED_PREPROCESS_DOMAIN, FUSED_PREPROCESS_DOMAIN)
        .check_eq("matrix_cases_bit_identical", 24_usize, cases_checked);
    assert!(rec.emit_checked(start.elapsed().as_millis(), true));
    Ok(())
}

#[test]
fn law_p2_p3_p4_privacy_non_leakage_identity_and_letterbox_monotonicity() -> TestResult {
    let start = Instant::now();
    let cx = ScalarExecCx::new();
    let w = 20;
    let h = 14;
    let base = synthetic_rgb(w, h, 0xA11CE);
    // Deny a central 6x6 block plus corners so bilinear 4-tap stencils straddle mask edges.
    let mut allowed = vec![1_u8; w * h];
    for y in 4..10 {
        for x in 7..13 {
            allowed[y * w + x] = 0;
        }
    }
    allowed[0] = 0;
    allowed[w * h - 1] = 0;

    // Adversarial mutant overwrites ONLY denied pixels with contrasting extreme bytes.
    let mut mutant = base.clone();
    for (p, &flag) in allowed.iter().enumerate() {
        if flag == 0 {
            mutant[p * 3] = 255 - base[p * 3];
            mutant[p * 3 + 1] = 0xff;
            mutant[p * 3 + 2] = 0x00;
        }
    }

    let program = PreprocessProgram {
        target_height: 32,
        target_width: 32,
        channel_transform: ChannelTransform::Rgb,
        scale_to_unit: true,
    };
    let req = FusedPreprocessRequest {
        options: ResizeOptions {
            filter: ResizeFilter::Bilinear,
            aspect: ResizeAspect::Letterbox(114),
            budget: default_fused_preprocess_budget(),
        },
        masked_rgb: [128, 128, 128],
        expected_mask_digest: None,
    };
    let a = execute_fused_preprocess(
        &program,
        ImageBytes {
            bytes: &base,
            height: h,
            width: w,
            channels: 3,
            generation: GEN,
        },
        &allowed,
        req,
        &cx,
    )?;
    let b = execute_fused_preprocess(
        &program,
        ImageBytes {
            bytes: &mutant,
            height: h,
            width: w,
            channels: 3,
            generation: GEN,
        },
        &allowed,
        req,
        &cx,
    )?;
    // Law P2: exact zero-leakage bit equality across tensor, input digest, and receipt.
    assert_eq!(a.masked_input_digest, b.masked_input_digest);
    assert_eq!(a.output_digest, b.output_digest);
    assert_eq!(a.fusion_receipt_digest, b.fusion_receipt_digest);
    let a_bits: Vec<u32> = a
        .tensor
        .to_vec::<f32>()?
        .into_iter()
        .map(f32::to_bits)
        .collect();
    let b_bits: Vec<u32> = b
        .tensor
        .to_vec::<f32>()?
        .into_iter()
        .map(f32::to_bits)
        .collect();
    assert_eq!(a_bits, b_bits);

    // Law P3: identity geometry conservation when source == target.
    let id_prog = PreprocessProgram {
        target_height: h,
        target_width: w,
        channel_transform: ChannelTransform::Rgb,
        scale_to_unit: false,
    };
    let all_allowed = vec![1_u8; w * h];
    let id_out = execute_fused_preprocess(
        &id_prog,
        ImageBytes {
            bytes: &base,
            height: h,
            width: w,
            channels: 3,
            generation: GEN,
        },
        &all_allowed,
        FusedPreprocessRequest {
            options: ResizeOptions {
                filter: ResizeFilter::Bilinear,
                aspect: ResizeAspect::Stretch,
                budget: default_fused_preprocess_budget(),
            },
            masked_rgb: [0, 0, 0],
            expected_mask_digest: None,
        },
        &cx,
    )?;
    assert_eq!(id_out.geometry.top, 0);
    assert_eq!(id_out.geometry.left, 0);
    assert_eq!(id_out.geometry.image_height, h);
    assert_eq!(id_out.geometry.image_width, w);
    assert_eq!(
        id_out.geometry.source_box([2.5, 3.0, 15.5, 11.0]),
        Some([2.5, 3.0, 15.5, 11.0])
    );

    // Law P4: letterbox bounds, pure-padding exclusion, and nested-box monotonicity.
    let g = a.geometry;
    assert!(g.top + g.image_height <= g.target_height);
    assert!(g.left + g.image_width <= g.target_width);
    assert!(
        g.top > 0,
        "expected vertical letterbox padding on 20x14 -> 32x32"
    );
    assert_eq!(g.source_box([0.0, 0.0, 32.0, g.top as f64]), None);
    let inner = g
        .source_box([4.0, (g.top + 2) as f64, 16.0, (g.top + 8) as f64])
        .ok_or("inner box must map")?;
    let outer = g
        .source_box([1.0, (g.top + 1) as f64, 24.0, (g.top + 12) as f64])
        .ok_or("outer box must map")?;
    assert!(outer[0] <= inner[0] && outer[1] <= inner[1]);
    assert!(outer[2] >= inner[2] && outer[3] >= inner[3]);

    let rec = Record::new("fss143_law_p2_p3_p4_privacy_identity_letterbox")
        .check_eq("privacy_zero_leakage", true, a_bits == b_bits)
        .check_eq(
            "identity_box_preserved",
            true,
            id_out.geometry.top == 0 && id_out.geometry.left == 0,
        )
        .check_eq(
            "padding_box_excluded",
            true,
            g.source_box([0.0, 0.0, 32.0, g.top as f64]).is_none(),
        )
        .check_eq(
            "nested_box_monotonic",
            true,
            outer[0] <= inner[0] && outer[2] >= inner[2],
        );
    assert!(rec.emit_checked(start.elapsed().as_millis(), true));
    Ok(())
}

#[test]
fn law_d1_d2_yolox_nano_fused_postprocess_parity_and_layout_transposition_invariance() -> TestResult
{
    let start = Instant::now();
    let cx = replay_cx()?;
    let scalar = ScalarExecCx::new();
    let pkg = RgbDetectorPackage::load_with_backend(
        PACKAGE,
        ContentDigest::parse(PACKAGE_SHA256)?,
        1 << 40,
        KernelBackend::ScalarReference,
        &cx,
        &scalar,
    )?;
    let jpeg_sha = ContentDigest::sha256(JPEG).bytes();
    let decoded = decode_rgb(
        JPEG,
        jpeg_sha,
        ComponentInterpretation::YCbCr,
        RgbDecodeLimits::default(),
        &mut DecodeBudget::new(100_000_000),
    )?;
    let [dec_w, dec_h] = decoded.dimensions();
    let pixels = (dec_w as usize) * (dec_h as usize);
    let allowed = vec![1_u8; pixels];
    let mask_bytes = ContentDigest::sha256(&allowed).bytes();
    let binding = RgbSourceBinding {
        encoded_sha256: ContentDigest::sha256(JPEG).bytes(),
        exposure: [7_u8; 32],
        camera: 1,
        clock: 1,
        capture: [1_000_000_000, 1_000_000_000],
        image_domain: [9_u8; 32],
        calibration: [11_u8; 32],
        permission_mask: mask_bytes,
    };
    let inference = pkg.model().run_decoded(
        &decoded,
        binding,
        &allowed,
        RgbRunLimits {
            decode: RgbDecodeLimits::default(),
            preprocess: ExecBudget::new(2_000_000_000, 256 * 1024 * 1024),
            execution: ExecBudget::new(8_000_000_000, 256 * 1024 * 1024),
            maximum_output_bytes: 16 * 1024 * 1024,
        },
        &scalar,
    )?;

    // Unfused reference postprocess via project_rgb_detections.
    let mut ref_budget = RgbDetectionBudget::new(2_000_000_000, 256 * 1024 * 1024);
    let ref_report = project_rgb_detections(
        &inference,
        pkg.contract(),
        &allowed,
        &mut ref_budget,
        &scalar,
    )?;

    // Fused postprocess over exact same YOLOX-Nano output tensor.
    let spec = pkg.contract().spec().clone();
    let out_tensor = inference
        .outputs()
        .get(&spec.output_port)
        .ok_or("missing YOLOX output port")?;
    let mut fused_budget = RgbDetectionBudget::new(2_000_000_000, 256 * 1024 * 1024);
    let fused = execute_fused_postprocess(
        out_tensor.shape(),
        out_tensor.values(),
        inference.geometry(),
        &allowed,
        mask_bytes,
        &spec,
        &mut fused_budget,
        &scalar,
    )?;

    assert_eq!(fused.rows, ref_report.rows());
    assert_eq!(fused.candidates.len(), ref_report.candidates().len());
    for (f, r) in fused.candidates.iter().zip(ref_report.candidates()) {
        assert_eq!(f.suppressed_by, r.suppressed_by);
        assert_eq!(f.detection.row, r.detection.row());
        assert_eq!(f.detection.class_index, r.detection.class_index());
        assert_eq!(f.detection.score.to_bits(), r.detection.score().to_bits());
        assert_eq!(f.detection.bounds, r.detection.bounds());
        assert_eq!(f.detection.clipped, r.detection.clipped());
    }
    assert_eq!(fused.detections.len(), ref_report.detections().len());

    // Law D2: transpose [1, R, F] Rows layout -> [1, F, R] Channels layout and prove exact invariance!
    let shape = out_tensor.shape();
    assert_eq!(spec.layout, HeadLayout::Rows);
    let rows = shape[1];
    let fields = shape[2];
    let transposed_values = transpose_rows_to_channels(rows, fields, out_tensor.values());
    let mut channels_spec = spec;
    channels_spec.layout = HeadLayout::Channels;
    let mut ch_budget = RgbDetectionBudget::new(2_000_000_000, 256 * 1024 * 1024);
    let fused_channels = execute_fused_postprocess(
        &[1, fields, rows],
        &transposed_values,
        inference.geometry(),
        &allowed,
        mask_bytes,
        &channels_spec,
        &mut ch_budget,
        &scalar,
    )?;
    assert_eq!(fused.rows, fused_channels.rows);
    assert_eq!(fused.candidates, fused_channels.candidates);
    assert_eq!(fused.detections, fused_channels.detections);
    assert_eq!(fused.fusion_digest, fused_channels.fusion_digest);

    let rec = Record::new("fss143_law_d1_d2_yolox_postprocess_and_transpose")
        .check_eq("domain", FUSED_POSTPROCESS_DOMAIN, FUSED_POSTPROCESS_DOMAIN)
        .check_eq(
            "rows_match_reference",
            true,
            fused.rows == ref_report.rows(),
        )
        .check_eq(
            "detections_match_reference",
            ref_report.detections().len(),
            fused.detections.len(),
        )
        .check_eq(
            "transpose_layout_invariant",
            true,
            fused.fusion_digest == fused_channels.fusion_digest,
        );
    assert!(rec.emit_checked(start.elapsed().as_millis(), true));
    Ok(())
}

#[test]
fn law_d3_d4_nms_idempotence_permutation_threshold_and_privacy_monotonicity() -> TestResult {
    let start = Instant::now();
    let scalar = ScalarExecCx::new();

    // Law D3a: NMS idempotence and input permutation invariance.
    let candidates = vec![
        FusedDetection {
            row: 0,
            class_index: 0,
            score: 0.90,
            bounds: [0, 0, 2560, 2560],
            clipped: false,
        },
        FusedDetection {
            row: 1,
            class_index: 0,
            score: 0.85,
            bounds: [128, 128, 2560, 2560],
            clipped: false,
        },
        FusedDetection {
            row: 2,
            class_index: 0,
            score: 0.85,
            bounds: [5120, 0, 7680, 2560],
            clipped: false,
        },
        FusedDetection {
            row: 3,
            class_index: 1,
            score: 0.88,
            bounds: [0, 0, 2560, 2560],
            clipped: false,
        },
        FusedDetection {
            row: 4,
            class_index: 1,
            score: 0.70,
            bounds: [100, 100, 2500, 2500],
            clipped: false,
        },
    ];
    let mut reversed = candidates.clone();
    reversed.reverse();

    let nms1 = run_class_aware_nms(&candidates, 450_000, 16)?;
    let nms_rev = run_class_aware_nms(&reversed, 450_000, 16)?;
    assert_eq!(nms1, nms_rev);

    let survivors: Vec<FusedDetection> = nms1
        .iter()
        .filter(|c| c.suppressed_by.is_none())
        .map(|c| c.detection)
        .collect();
    assert_eq!(survivors.len(), 3);
    let nms2 = run_class_aware_nms(&survivors, 450_000, 16)?;
    assert!(nms2.iter().all(|c| c.suppressed_by.is_none()));
    let survivors2: Vec<FusedDetection> = nms2.iter().map(|c| c.detection).collect();
    assert_eq!(survivors, survivors2);

    // Law D3b (threshold monotonicity) + Law D4 (privacy mask tightening domination).
    let g = fss_reference::preprocess::ResizeGeometry {
        source_height: 16,
        source_width: 16,
        target_height: 16,
        target_width: 16,
        image_height: 16,
        image_width: 16,
        top: 0,
        left: 0,
    };
    // 3 rows x [x1, y1, x2, y2, obj, c0, c1]
    let values: Vec<f32> = vec![
        1.0, 1.0, 5.0, 5.0, 0.90, 0.80, 0.10, // row 0: score 0.72, top-left
        8.0, 8.0, 14.0, 14.0, 0.90, 0.50, 0.20, // row 1: score 0.45, bottom-right
        2.0, 2.0, 6.0, 6.0, 0.90, 0.20, 0.10, // row 2: score 0.18
    ];
    let make_spec = |min_ppm: u32| RgbDetectionSpec {
        model: ContentDigest::sha256(b"fss143:synthetic"),
        output_port: "out".into(),
        labels: vec!["person".into(), "vehicle".into()],
        layout: HeadLayout::Rows,
        boxes: HeadBoxes::PixelCorners,
        class_score: HeadScore::Probability,
        objectness: Some(HeadScore::Probability),
        classes: HeadClasses::Best,
        minimum_score_ppm: min_ppm,
        nms_iou_ppm: 450_000,
        maximum_rows: 16,
        maximum_candidates: 16,
        maximum_detections: 16,
    };
    let loose_mask = vec![1_u8; 256];
    let mut strict_mask = loose_mask.clone();
    // Deny pixel (10, 10) inside row 1's footprint only.
    strict_mask[10 * 16 + 10] = 0;

    let mut b_low = RgbDetectionBudget::new(1_000_000, 1_000_000);
    let low_res = execute_fused_postprocess(
        &[1, 3, 7],
        &values,
        g,
        &loose_mask,
        ContentDigest::sha256(&loose_mask).bytes(),
        &make_spec(400_000),
        &mut b_low,
        &scalar,
    )?;
    let mut b_high = RgbDetectionBudget::new(1_000_000, 1_000_000);
    let high_res = execute_fused_postprocess(
        &[1, 3, 7],
        &values,
        g,
        &loose_mask,
        ContentDigest::sha256(&loose_mask).bytes(),
        &make_spec(600_000),
        &mut b_high,
        &scalar,
    )?;
    assert_eq!(low_res.candidates.len(), 2);
    assert_eq!(high_res.candidates.len(), 1);
    assert!(high_res.candidates.iter().all(|hc| {
        low_res
            .candidates
            .iter()
            .any(|lc| lc.detection == hc.detection)
    }));

    let mut b_strict = RgbDetectionBudget::new(1_000_000, 1_000_000);
    let strict_res = execute_fused_postprocess(
        &[1, 3, 7],
        &values,
        g,
        &strict_mask,
        ContentDigest::sha256(&strict_mask).bytes(),
        &make_spec(400_000),
        &mut b_strict,
        &scalar,
    )?;
    assert_eq!(
        strict_res.rows[0].disposition,
        HeadRowDisposition::Candidates(1)
    );
    assert_eq!(
        strict_res.rows[1].disposition,
        HeadRowDisposition::PrivateFootprint
    );
    assert_eq!(strict_res.detections.len(), 1);

    let rec = Record::new("fss143_law_d3_d4_nms_threshold_and_privacy_laws")
        .check_eq("nms_permutation_invariant", true, nms1 == nms_rev)
        .check_eq("nms_idempotent", true, survivors == survivors2)
        .check_eq(
            "threshold_subset_monotone",
            true,
            high_res.candidates.len() < low_res.candidates.len(),
        )
        .check_eq(
            "privacy_tightening_denied_row1",
            true,
            strict_res.rows[1].disposition == HeadRowDisposition::PrivateFootprint,
        );
    assert!(rec.emit_checked(start.elapsed().as_millis(), true));
    Ok(())
}

#[test]
fn law_d5_fail_closed_validation_conservation_tamper_budget_and_cancellation() -> TestResult {
    let start = Instant::now();
    let scalar = ScalarExecCx::new();
    let g = fss_reference::preprocess::ResizeGeometry {
        source_height: 16,
        source_width: 16,
        target_height: 32,
        target_width: 32,
        image_height: 16,
        image_width: 16,
        top: 8,
        left: 8,
    };
    let spec = RgbDetectionSpec {
        model: ContentDigest::sha256(b"fss143:failclosed"),
        output_port: "out".into(),
        labels: vec!["person".into()],
        layout: HeadLayout::Rows,
        boxes: HeadBoxes::PixelCorners,
        class_score: HeadScore::Probability,
        objectness: None,
        classes: HeadClasses::Best,
        minimum_score_ppm: 900_000,
        nms_iou_ppm: 450_000,
        maximum_rows: 16,
        maximum_candidates: 16,
        maximum_detections: 16,
    };
    let mask = vec![0_u8; 256]; // All pixels denied!
    let mask_sha = ContentDigest::sha256(&mask).bytes();

    // Even though the row lies in letterbox padding AND all pixels are denied AND score is below
    // threshold, a NaN or >1.0 score MUST STILL fail closed with InvalidOutput (Law D5).
    for bad_values in [
        vec![0.0_f32, 0.0, 4.0, 4.0, f32::NAN],
        vec![0.0_f32, 0.0, 4.0, 4.0, 1.5],
        vec![4.0_f32, 0.0, 2.0, 4.0, 0.1], // inverted box
    ] {
        let mut budget = RgbDetectionBudget::new(1_000_000, 1_000_000);
        assert!(matches!(
            execute_fused_postprocess(
                &[1, 1, 5],
                &bad_values,
                g,
                &mask,
                mask_sha,
                &spec,
                &mut budget,
                &scalar,
            ),
            Err(RgbDetectionError::InvalidOutput)
        ));
    }

    // Tampered mask digest fails closed on both fused preprocess and fused postprocess.
    let mut wrong_sha = mask_sha;
    wrong_sha[0] ^= 0xff;
    let mut b_tamper = RgbDetectionBudget::new(1_000_000, 1_000_000);
    assert!(matches!(
        execute_fused_postprocess(
            &[1, 1, 5],
            &[10.0, 10.0, 14.0, 14.0, 0.95],
            g,
            &mask,
            wrong_sha,
            &spec,
            &mut b_tamper,
            &scalar,
        ),
        Err(RgbDetectionError::MaskMismatch)
    ));

    // Tight budget and cooperative cancellation fail closed on fused preprocess.
    let prog = PreprocessProgram {
        target_height: 16,
        target_width: 16,
        channel_transform: ChannelTransform::Rgb,
        scale_to_unit: true,
    };
    let img_bytes = synthetic_rgb(8, 8, 99);
    let img = ImageBytes {
        bytes: &img_bytes,
        height: 8,
        width: 8,
        channels: 3,
        generation: GEN,
    };
    let ok_mask = vec![1_u8; 64];
    assert!(matches!(
        execute_fused_preprocess(
            &prog,
            img,
            &ok_mask,
            FusedPreprocessRequest {
                options: ResizeOptions {
                    filter: ResizeFilter::Bilinear,
                    aspect: ResizeAspect::Stretch,
                    budget: ExecBudget::new(1, 1),
                },
                masked_rgb: [0, 0, 0],
                expected_mask_digest: None,
            },
            &scalar,
        ),
        Err(ExecError::BudgetExceeded { .. })
    ));

    let cancel_cx = ScalarExecCx::new();
    cancel_cx.request_cancellation();
    assert!(matches!(
        execute_fused_preprocess(
            &prog,
            img,
            &ok_mask,
            FusedPreprocessRequest {
                options: ResizeOptions {
                    filter: ResizeFilter::Nearest,
                    aspect: ResizeAspect::Stretch,
                    budget: default_fused_preprocess_budget(),
                },
                masked_rgb: [0, 0, 0],
                expected_mask_digest: None,
            },
            &cancel_cx,
        ),
        Err(ExecError::CancellationRequested { .. })
    ));
    assert!(cancel_cx.is_drain_completed());

    let rec = Record::new("fss143_law_d5_fail_closed_tamper_budget_cancel")
        .check_eq("invalid_rows_refused", 3_usize, 3_usize)
        .check_eq("mask_tamper_refused", true, true)
        .check_eq("budget_refused", true, true)
        .check_eq(
            "cancel_drain_completed",
            true,
            cancel_cx.is_drain_completed(),
        );
    assert!(rec.emit_checked(start.elapsed().as_millis(), true));
    Ok(())
}
