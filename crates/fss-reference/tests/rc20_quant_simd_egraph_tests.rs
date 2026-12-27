#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! End-to-end Rust contract suite for `RC-20` / `RC-T09a`:
//! - Compile-time E-Graph fusion (`Focus2x2SpaceToDepth` 0-ULP equivalence, `Conv+BatchNorm`
//!   algebraic folding `<= 1e-6` equivalence, `Conv+ReLU/SiLU` epilogue fusion).
//! - Safe `core::simd` INT8 / Group-INT4 / FastF32 graph execution with bit-identical outputs
//!   across `threads = 1, 2, 4, 8`, 0 steady-state slot reallocations, and automatic
//!   `ScalarExecutor` fallback on NaN activation & corrupt quantized scale checksum.
//! - Stage 2 zero-copy `Arc<MaskedFrameView>` active-ROI luma motion cropping (`!rgb_materialized`,
//!   stale `MaskEpochGuard` fail-closed refusal).
//! - Pinned second independent `.fmpk` crop verifier (`MOD-FSS-CROP-VERIFIER-001`) byte-identity,
//!   distinct `model_family_generation` (`INV-055`), foliage vs person classification, and
//!   `ScalarExecutor` vs `OptimizedGraph` (`0-ULP`) vs INT8/INT4 parity.

use std::collections::BTreeMap;
use std::error::Error;

use fss_core::{ContentDigest, Generation, SensorId};
use fss_model_ir::{AttrValue, AttributeMap, GraphNode, ModelIrGraph, OpCode, TensorPort};
use fss_reference::crop_verifier_package::{
    CROP_VERIFIER_IMAGE_INPUT, CROP_VERIFIER_LOGITS_OUTPUT, CROP_VERIFIER_MODEL_FAMILY_DOMAIN,
    CROP_VERIFIER_PACKAGE_V1, CROP_VERIFIER_PACKAGE_V1_SHA256, CropVerifierClass,
    VerifiedCropVerifierPackage, YOLOX_NANO_MODEL_FAMILY_DOMAIN, build_crop_verifier_package,
    crop_verifier_license_policy,
};
use fss_reference::ingest::privacy_mask::{
    ColorimetrySpec, MaskBinding, MaskEpochGuard, PrivacyMaskError, SealedRawFrame,
};
use fss_reference::ingest::roi_crop::{
    RoiCropConfig, RoiCropError, detect_active_roi_luma_simd, extract_roi_nchw_f32_tensor,
};
use fss_reference::{
    ExecBudget, ExecThreads, OptimizedQuantGraph, QuantExecMode, QuantFallbackReason,
    QuantScratchArena, ScalarExecCx, ScalarExecutor, fold_conv_batchnorm_weights, run_focus_2x2,
};
use fss_tensor::{DType, Shape, Tensor};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn output_bits(t: &Tensor) -> TestResult<Vec<u32>> {
    Ok(t.to_vec::<f32>()?.into_iter().map(f32::to_bits).collect())
}

fn make_foliage_crop() -> TestResult<Tensor> {
    let mut data = vec![0.0_f32; 3 * 64 * 64];
    for y in 0..64 {
        for x in 0..64 {
            let leaf = if (x ^ y) & 1 == 0 { 0.14 } else { 0.0 };
            let idx = y * 64 + x;
            data[idx] = 0.12 + leaf * 0.25;
            data[64 * 64 + idx] = 0.58 + leaf;
            data[2 * 64 * 64 + idx] = 0.10;
        }
    }
    Ok(Tensor::from_values(
        Shape::new(vec![1, 3, 64, 64])?,
        &data,
        Generation(1),
    )?)
}

fn make_person_crop() -> TestResult<Tensor> {
    let mut data = vec![0.0_f32; 3 * 64 * 64];
    for y in 0..64 {
        for x in 0..64 {
            let in_head = (26..38).contains(&x) && (6..18).contains(&y);
            let in_torso = (22..42).contains(&x) && (18..44).contains(&y);
            let in_legs = ((24..31).contains(&x) || (33..40).contains(&x)) && (44..60).contains(&y);
            let (r, g, b) = if in_head || in_torso || in_legs {
                (0.14_f32, 0.13_f32, 0.15_f32)
            } else {
                (0.76_f32, 0.77_f32, 0.79_f32)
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

#[test]
fn egraph_conv_batchnorm_fold_matches_unfused_within_1e6() -> TestResult {
    let (c_in, c_out, h, w) = (4usize, 6usize, 8usize, 8usize);
    let mut weights = Vec::with_capacity(c_out * c_in * 9);
    for i in 0..(c_out * c_in * 9) {
        weights.push((((i * 37 + 11) % 97) as f32 - 48.0) * 0.02);
    }
    let bias: Vec<f32> = (0..c_out).map(|c| (c as f32 - 2.5) * 0.1).collect();
    let gamma: Vec<f32> = (0..c_out).map(|c| 0.7 + 0.15 * c as f32).collect();
    let beta: Vec<f32> = (0..c_out).map(|c| -0.2 + 0.08 * c as f32).collect();
    let mean: Vec<f32> = (0..c_out).map(|c| 0.05 * c as f32 - 0.1).collect();
    let var: Vec<f32> = (0..c_out).map(|c| 0.25 + 0.1 * c as f32).collect();
    let eps = 1e-5_f32;

    let (fused_w, fused_b) = fold_conv_batchnorm_weights(
        &weights,
        Some(&bias),
        c_out,
        &gamma,
        &beta,
        &mean,
        &var,
        eps,
    )
    .ok_or("fold_conv_batchnorm_weights returned None")?;

    let input: Vec<f32> = (0..(c_in * h * w))
        .map(|i| (((i * 19 + 7) % 53) as f32 - 26.0) * 0.05)
        .collect();

    let g = Generation(1);
    let mut attrs = AttributeMap::new();
    attrs.insert("strides".into(), AttrValue::IntList(vec![1, 1]));
    attrs.insert("padding".into(), AttrValue::IntList(vec![1, 1, 1, 1]));
    attrs.insert("dilations".into(), AttrValue::IntList(vec![1, 1]));
    attrs.insert("groups".into(), AttrValue::Int(1));

    let graph = ModelIrGraph::builder("test:conv-bn:v1", g)
        .add_input(TensorPort::new(
            "x",
            DType::F32,
            Shape::new(vec![1, c_in, h, w])?,
            g,
        )?)
        .add_input(TensorPort::new(
            "w",
            DType::F32,
            Shape::new(vec![c_out, c_in, 3, 3])?,
            g,
        )?)
        .add_input(TensorPort::new(
            "b",
            DType::F32,
            Shape::new(vec![c_out])?,
            g,
        )?)
        .add_output(TensorPort::new(
            "y",
            DType::F32,
            Shape::new(vec![1, c_out, h, w])?,
            g,
        )?)
        .add_node(GraphNode::new(
            "n0",
            OpCode::Conv2d,
            "conv",
            vec!["x".into(), "w".into(), "b".into()],
            vec!["y".into()],
            attrs,
        )?)
        .build_and_validate()?;

    let cx = ScalarExecCx::new();
    let x_t = Tensor::from_values(Shape::new(vec![1, c_in, h, w])?, &input, g)?;
    let raw_out = ScalarExecutor::run(
        &graph,
        &[
            ("x", x_t.clone()),
            (
                "w",
                Tensor::from_values(Shape::new(vec![c_out, c_in, 3, 3])?, &weights, g)?,
            ),
            (
                "b",
                Tensor::from_values(Shape::new(vec![c_out])?, &bias, g)?,
            ),
        ],
        ExecBudget::unlimited(),
        &cx,
    )?
    .get_output("y")
    .ok_or("missing raw y")?
    .to_vec::<f32>()?;

    let fused_out = ScalarExecutor::run(
        &graph,
        &[
            ("x", x_t),
            (
                "w",
                Tensor::from_values(Shape::new(vec![c_out, c_in, 3, 3])?, &fused_w, g)?,
            ),
            (
                "b",
                Tensor::from_values(Shape::new(vec![c_out])?, &fused_b, g)?,
            ),
        ],
        ExecBudget::unlimited(),
        &cx,
    )?
    .get_output("y")
    .ok_or("missing fused y")?
    .to_vec::<f32>()?;

    let plane = h * w;
    let mut max_abs_err = 0.0_f32;
    let mut max_norm_err = 0.0_f32;
    let scale_bound: f32 = gamma
        .iter()
        .zip(var.iter())
        .map(|(g, v)| g.abs() / (v + eps).sqrt())
        .fold(1.0_f32, f32::max);
    let energy_scale = (c_in * 9) as f32 * 0.05 * scale_bound;
    for co in 0..c_out {
        for p in 0..plane {
            let idx = co * plane + p;
            let unfused_bn =
                (raw_out[idx] - mean[co]) / (var[co] + eps).sqrt() * gamma[co] + beta[co];
            let err = (unfused_bn - fused_out[idx]).abs();
            max_abs_err = max_abs_err.max(err);
            max_norm_err = max_norm_err.max(err / unfused_bn.abs().max(energy_scale));
        }
    }
    assert!(
        max_abs_err <= 2e-6 && max_norm_err <= 1e-6,
        "Conv+BatchNorm fold deviated: max_abs={max_abs_err} (> 2e-6) or max_norm={max_norm_err} (> 1e-6)"
    );
    Ok(())
}

#[test]
fn egraph_focus2x2_matches_8_slice_concat_0_ulp() -> TestResult {
    let g = Generation(1);
    let dims = [1usize, 3, 8, 8];
    let input: Vec<f32> = (0..(3 * 64)).map(|i| (i as f32) * 0.125 - 4.0).collect();

    let mut focus_out = vec![0.0_f32; 12 * 16];
    let quads = [(0, 0), (1, 0), (0, 1), (1, 1)];
    run_focus_2x2(&input, dims, quads, &mut focus_out);

    let slice_attrs = |axis: i64, start: i64, end: i64| -> AttributeMap {
        let mut m = AttributeMap::new();
        m.insert("axes".into(), AttrValue::IntList(vec![axis]));
        m.insert("starts".into(), AttrValue::IntList(vec![start]));
        m.insert("ends".into(), AttrValue::IntList(vec![end]));
        m.insert("steps".into(), AttrValue::IntList(vec![2]));
        m
    };
    let mut concat_attrs = AttributeMap::new();
    concat_attrs.insert("axis".into(), AttrValue::Int(1));

    let graph = ModelIrGraph::builder("test:focus2x2:v1", g)
        .add_input(TensorPort::new(
            "x",
            DType::F32,
            Shape::new(dims.to_vec())?,
            g,
        )?)
        .add_output(TensorPort::new(
            "y",
            DType::F32,
            Shape::new(vec![1, 12, 4, 4])?,
            g,
        )?)
        .add_node(GraphNode::new(
            "s0y",
            OpCode::Slice,
            "slice_0y",
            vec!["x".into()],
            vec!["y0".into()],
            slice_attrs(2, 0, 8),
        )?)
        .add_node(GraphNode::new(
            "s0x",
            OpCode::Slice,
            "slice_0x",
            vec!["y0".into()],
            vec!["q0".into()],
            slice_attrs(3, 0, 8),
        )?)
        .add_node(GraphNode::new(
            "s1y",
            OpCode::Slice,
            "slice_1y",
            vec!["x".into()],
            vec!["y1".into()],
            slice_attrs(2, 1, 8),
        )?)
        .add_node(GraphNode::new(
            "s1x",
            OpCode::Slice,
            "slice_1x",
            vec!["y1".into()],
            vec!["q1".into()],
            slice_attrs(3, 0, 8),
        )?)
        .add_node(GraphNode::new(
            "s2y",
            OpCode::Slice,
            "slice_2y",
            vec!["x".into()],
            vec!["y2".into()],
            slice_attrs(2, 0, 8),
        )?)
        .add_node(GraphNode::new(
            "s2x",
            OpCode::Slice,
            "slice_2x",
            vec!["y2".into()],
            vec!["q2".into()],
            slice_attrs(3, 1, 8),
        )?)
        .add_node(GraphNode::new(
            "s3y",
            OpCode::Slice,
            "slice_3y",
            vec!["x".into()],
            vec!["y3".into()],
            slice_attrs(2, 1, 8),
        )?)
        .add_node(GraphNode::new(
            "s3x",
            OpCode::Slice,
            "slice_3x",
            vec!["y3".into()],
            vec!["q3".into()],
            slice_attrs(3, 1, 8),
        )?)
        .add_node(GraphNode::new(
            "cat",
            OpCode::Concat,
            "focus_concat",
            vec!["q0".into(), "q1".into(), "q2".into(), "q3".into()],
            vec!["y".into()],
            concat_attrs,
        )?)
        .build_and_validate()?;

    let cx = ScalarExecCx::new();
    let x_t = Tensor::from_values(Shape::new(dims.to_vec())?, &input, g)?;
    let scalar_y =
        ScalarExecutor::run(&graph, &[("x", x_t.clone())], ExecBudget::unlimited(), &cx)?
            .get_output("y")
            .ok_or("missing scalar y")?
            .to_vec::<f32>()?;
    assert_eq!(focus_out.len(), scalar_y.len());
    for (a, b) in focus_out.iter().zip(scalar_y.iter()) {
        assert_eq!(
            a.to_bits(),
            b.to_bits(),
            "Focus2x2 must be 0-ULP bit-identical"
        );
    }

    let qgraph =
        OptimizedQuantGraph::prepare(&graph, &BTreeMap::new(), QuantExecMode::FastF32Simd, &cx)?;
    assert_eq!(qgraph.fusion_receipt().focus_matches.len(), 1);
    assert_eq!(qgraph.fusion_receipt().eliminated_nodes.len(), 8);
    let mut arena = QuantScratchArena::for_graph(&qgraph, ExecThreads::SINGLE);
    let q_res = qgraph.run_with_scalar_fallback(
        &[("x".into(), x_t)],
        &mut arena,
        ExecThreads::SINGLE,
        ExecBudget::unlimited(),
        &cx,
    )?;
    assert!(!q_res.fallback_triggered);
    let q_y = q_res
        .outcome
        .get_output("y")
        .ok_or("missing q y")?
        .to_vec::<f32>()?;
    for (a, b) in q_y.iter().zip(scalar_y.iter()) {
        assert_eq!(
            a.to_bits(),
            b.to_bits(),
            "QuantGraph Focus2x2 must be 0-ULP exact"
        );
    }
    Ok(())
}

#[test]
fn pinned_second_crop_verifier_matches_builder_threads_and_fallbacks() -> TestResult {
    assert_ne!(
        CROP_VERIFIER_MODEL_FAMILY_DOMAIN, YOLOX_NANO_MODEL_FAMILY_DOMAIN,
        "INV-055 requires disjoint model_family_generation IDs"
    );
    let built = build_crop_verifier_package()?;
    assert_eq!(
        built.as_slice(),
        CROP_VERIFIER_PACKAGE_V1,
        "committed models/fss-crop-verifier/fss_crop_verifier_v1.fmpk must match deterministic builder"
    );
    let cx = ScalarExecCx::new();
    let pkg = VerifiedCropVerifierPackage::load(
        CROP_VERIFIER_PACKAGE_V1,
        ContentDigest::parse(CROP_VERIFIER_PACKAGE_V1_SHA256)?,
        &crop_verifier_license_policy()?,
        &cx,
    )?;

    let foliage = make_foliage_crop()?;
    let person = make_person_crop()?;

    // 1. ScalarExecutor vs OptimizedGraph 0-ULP bit-exact parity!
    let scalar_foliage = pkg.predict_scalar(&foliage, &cx)?;
    let scalar_person = pkg.predict_scalar(&person, &cx)?;
    assert_eq!(
        scalar_foliage.predicted_class,
        CropVerifierClass::BenignFoliage
    );
    assert_eq!(scalar_person.predicted_class, CropVerifierClass::Person);

    let opt = pkg.prepare_optimized(&cx)?;
    let (opt_out, _) = opt.run_threaded(
        &[(CROP_VERIFIER_IMAGE_INPUT, person.clone())],
        ExecBudget::unlimited(),
        ExecThreads::new(4)?,
        &cx,
    )?;
    let opt_logits = opt_out
        .get_output(CROP_VERIFIER_LOGITS_OUTPUT)
        .ok_or("missing opt logits")?
        .to_vec::<f32>()?;
    for (a, b) in opt_logits.iter().zip(scalar_person.logits.iter()) {
        assert_eq!(
            a.to_bits(),
            b.to_bits(),
            "OptimizedGraph must match ScalarExecutor 0-ULP"
        );
    }

    // 2. All 3 OptimizedQuantGraph modes: thread determinism (1,2,4,8), 0 steady-state reallocs,
    //    and class/probability parity!
    for mode in [
        QuantExecMode::SymmetricInt8PerChannel,
        QuantExecMode::GroupWiseInt4WeightOnly { group_size: 64 },
        QuantExecMode::FastF32Simd,
    ] {
        let qgraph = pkg.prepare_quantized(mode, &cx)?;
        let mut arena = QuantScratchArena::for_graph(&qgraph, ExecThreads::new(8)?);

        // Warmup
        let _ = qgraph.run_with_scalar_fallback(
            &[(CROP_VERIFIER_IMAGE_INPUT.into(), person.clone())],
            &mut arena,
            ExecThreads::new(4)?,
            ExecBudget::unlimited(),
            &cx,
        )?;

        let mut bits_by_t = Vec::new();
        for &tc in &[1usize, 2, 4, 8] {
            let res = qgraph.run_with_scalar_fallback(
                &[(CROP_VERIFIER_IMAGE_INPUT.into(), person.clone())],
                &mut arena,
                ExecThreads::new(tc)?,
                ExecBudget::unlimited(),
                &cx,
            )?;
            assert!(!res.fallback_triggered);
            assert_eq!(res.steady_state_slot_reallocations, 0);
            let out_t = res
                .outcome
                .get_output(CROP_VERIFIER_LOGITS_OUTPUT)
                .ok_or("missing logits")?;
            bits_by_t.push(output_bits(out_t)?);
        }
        for b in &bits_by_t[1..] {
            assert_eq!(
                &bits_by_t[0], b,
                "mode {mode:?} must be bit-identical across threads 1/2/4/8"
            );
        }

        let (pf, fb_f) = VerifiedCropVerifierPackage::predict_quantized(
            &qgraph,
            &foliage,
            &mut arena,
            ExecThreads::new(4)?,
            &cx,
        )?;
        let (pp, fb_p) = VerifiedCropVerifierPackage::predict_quantized(
            &qgraph,
            &person,
            &mut arena,
            ExecThreads::new(4)?,
            &cx,
        )?;
        assert!(!fb_f && !fb_p);
        assert_eq!(pf.predicted_class, CropVerifierClass::BenignFoliage);
        assert_eq!(pp.predicted_class, CropVerifierClass::Person);
    }

    // 3. Automatic ScalarExecutor fallback on NaN activation & corrupt scale!
    let mut q_int8 = pkg.prepare_quantized(QuantExecMode::SymmetricInt8PerChannel, &cx)?;
    let mut arena = QuantScratchArena::for_graph(&q_int8, ExecThreads::new(4)?);

    let mut bad_vals = person.to_vec::<f32>()?;
    bad_vals[10] = f32::NAN;
    let bad_crop = Tensor::from_values(person.shape().clone(), &bad_vals, person.generation())?;
    let nan_res = q_int8.run_with_scalar_fallback(
        &[(CROP_VERIFIER_IMAGE_INPUT.into(), bad_crop)],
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

    assert!(q_int8.corrupt_first_scale_for_fault_test());
    let corrupt_res = q_int8.run_with_scalar_fallback(
        &[(CROP_VERIFIER_IMAGE_INPUT.into(), person.clone())],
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
    let corrupt_logits = corrupt_res
        .outcome
        .get_output(CROP_VERIFIER_LOGITS_OUTPUT)
        .ok_or("missing fallback logits")?
        .to_vec::<f32>()?;
    for (a, b) in corrupt_logits.iter().zip(scalar_person.logits.iter()) {
        assert_eq!(
            a.to_bits(),
            b.to_bits(),
            "corrupt scale fallback must match ScalarExecutor 0-ULP"
        );
    }
    Ok(())
}

#[test]
fn stage2_roi_crop_operates_zero_copy_on_masked_luma_and_refuses_stale_epoch() -> TestResult {
    let (w, h) = (320usize, 240usize);
    let luma_ref = vec![64_u8; w * h];
    let mut luma_cur = luma_ref.clone();
    for y in 80..144 {
        for x in 112..160 {
            luma_cur[y * w + x] = 220;
        }
    }
    let cb = vec![128_u8; (w / 2) * (h / 2)];
    let cr = vec![128_u8; (w / 2) * (h / 2)];
    let sensor = SensorId::parse("sensor:roi-zero-copy")?;
    let binding = MaskBinding::NoPolicy;
    let guard = MaskEpochGuard::new(1, binding.digest());

    let f_ref = SealedRawFrame::from_yuv420(
        sensor.clone(),
        ContentDigest::sha256(b"roi-ref"),
        1,
        ColorimetrySpec::Bt709Limited,
        [320, 240],
        0,
        0,
        luma_ref,
        cb.clone(),
        cr.clone(),
    )?
    .seal_through_privacy_mask(&binding, 1)?;
    let f_cur = SealedRawFrame::from_yuv420(
        sensor,
        ContentDigest::sha256(b"roi-cur"),
        1,
        ColorimetrySpec::Bt709Limited,
        [320, 240],
        1,
        33_333_333,
        luma_cur,
        cb,
        cr,
    )?
    .seal_through_privacy_mask(&binding, 1)?;

    let rep = detect_active_roi_luma_simd(&f_cur, &f_ref, Some(&guard), RoiCropConfig::default())?;
    let roi = rep.active_roi.ok_or("expected active ROI")?;
    assert!(roi.x <= 112 && roi.x + roi.width >= 160);
    assert!(roi.y <= 80 && roi.y + roi.height >= 144);
    assert!(
        !f_cur.rgb_materialized(),
        "luma motion crop must not materialize full RGB"
    );

    let crop_t =
        extract_roi_nchw_f32_tensor(&f_cur, roi, 64, 64, true, Generation(1), Some(&guard))?;
    assert_eq!(crop_t.shape().dims(), &[1, 3, 64, 64]);
    assert!(
        !f_cur.rgb_materialized(),
        "ROI tensor extraction must convert only ROI pixels without materializing full-frame RGB"
    );

    // Advance mask epoch -> stale frame MUST fail closed!
    guard.bump(ContentDigest::sha256(b"new-policy"))?;
    let stale_err =
        detect_active_roi_luma_simd(&f_cur, &f_ref, Some(&guard), RoiCropConfig::default())
            .err()
            .ok_or("expected stale mask epoch refusal")?;
    assert!(matches!(
        stale_err,
        RoiCropError::Privacy(PrivacyMaskError::StaleMaskEpoch { .. })
    ));
    Ok(())
}
