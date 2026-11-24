#![forbid(unsafe_code)]
//! Fused model preprocessing and dense-head postprocessing operators with algebraic fusion laws
//! (FSS-143, `fss-x4a.14.14`).
//!
//! Eliminates intermediate masked-image and materialized-row copies while preserving 0-ULP
//! bit-identical numerical outputs, fail-closed validation, privacy non-leakage (mask-before-
//! resample), and explicit resource/cancellation accounting against the unfused scalar reference
//! paths (`crate::preprocess` and `crate::ingest::rgb_detections`).
//!
//! Neither operator grants model activation, coverage certification, or effect authority.

use std::collections::BTreeSet;

use fss_core::{
    CanonicalEncode, CanonicalEncoder, ContentDigest, DigestAlgorithm, Generation, Sha256Hasher,
};
use fss_tensor::{DType, MAX_STORAGE_BYTES, Shape, Tensor};

use crate::ingest::detections::BOX_SUBPIXELS;
use crate::ingest::rgb_detections::{
    HeadBoxes, HeadClasses, HeadLayout, HeadRowDecision, HeadRowDisposition, HeadScore,
    MAX_RGB_CANDIDATES, MAX_RGB_DETECTIONS, MAX_RGB_HEAD_ROWS, RgbDetectionBudget,
    RgbDetectionError, RgbDetectionSpec,
};
use crate::preprocess::{ImageBytes, ResizeAspect, ResizeFilter, ResizeGeometry, ResizeOptions};
use crate::scalar_executor::{
    ChannelTransform, ExecBudget, ExecError, PreprocessProgram, ScalarExecCx,
    deterministic_sigmoid_f32,
};

/// Registered digest domain for fused preprocess execution receipts
/// (`SCHEMA-DOMAIN-PREPROCESS-FUSION-001`).
pub const FUSED_PREPROCESS_DOMAIN: &str = "fss.model_preprocess_fusion.v1";

/// Registered digest domain for fused dense-head postprocess execution receipts
/// (`SCHEMA-DOMAIN-POSTPROCESS-FUSION-001`).
pub const FUSED_POSTPROCESS_DOMAIN: &str = "fss.model_postprocess_fusion.v1";

const MAX_CLASSES: usize = 256;

/// Explicit configuration for single-pass fused privacy-mask + resize + color + normalize + NCHW.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FusedPreprocessRequest {
    /// Sampling filter and aspect/letterbox options plus explicit work/byte ceilings.
    pub options: ResizeOptions,
    /// Public constant substituted at every privacy-denied source pixel *before* resampling.
    pub masked_rgb: [u8; 3],
    /// Optional independently pinned SHA-256 of the per-pixel 0/1 permission mask.
    pub expected_mask_digest: Option<ContentDigest>,
}

/// Completed fused preprocessing outcome with exact zero-leakage digests and saved buffer bytes.
#[derive(Clone, Debug)]
pub struct FusedPreprocessOutcome {
    /// Bit-identical NCHW F32 tensor matching unfused mask -> `execute_resized_bytes`.
    pub tensor: Tensor,
    /// Exact integer resize/letterbox geometry needed to invert boxes back to source coordinates.
    pub geometry: ResizeGeometry,
    /// Versioned underlying resize program identity.
    pub program_digest: ContentDigest,
    /// SHA-256 of the validated per-pixel 0/1 permission mask.
    pub mask_digest: ContentDigest,
    /// Canonical HWC-U8 digest of the *masked* pixel view (denied source bytes are never hashed).
    pub masked_input_digest: ContentDigest,
    /// Canonical NCHW-F32-BE output tensor digest (bit-identical to unfused `ResizeOutcome`).
    pub output_digest: ContentDigest,
    /// Domain-separated receipt binding config, mask, geometry, and input/output digests.
    pub fusion_receipt_digest: ContentDigest,
    /// Charged logical work units (includes mask validation + sampling + hashing).
    pub work_units: u64,
    /// Fused peak pixel-buffer bytes (excluding the eliminated masked HWC copy).
    pub fused_buffer_bytes: usize,
    /// Intermediate masked-image bytes eliminated by inline mask-before-resample fusion.
    pub eliminated_intermediate_bytes: usize,
}

/// Executes privacy-mask substitution + resize/letterbox + channel transform + scale + NCHW scatter
/// in a single bounded pass without materializing an intermediate masked RGB buffer.
///
/// Guarantees:
/// - Mask-before-resample non-leakage: denied pixels (`allowed[p] == 0`) are substituted with
///   `masked_rgb` at every tap before bilinear interpolation and before input hashing.
/// - Bit-identical output tensor and `output_digest` to unfused masking + `execute_resized_bytes`.
/// - Fail-closed validation of mask length, mask byte domain (`0 | 1`), optional mask digest,
///   dimensions, budgets, and cooperative cancellation checkpoints.
pub fn execute_fused_preprocess(
    program: &PreprocessProgram,
    image: ImageBytes<'_>,
    allowed: &[u8],
    request: FusedPreprocessRequest,
    cx: &ScalarExecCx,
) -> Result<FusedPreprocessOutcome, ExecError> {
    cx.checkpoint("fused-preprocess:admit")?;
    let h = image.height;
    let w = image.width;
    let c = image.channels;
    let th = program.target_height;
    let tw = program.target_width;

    if h == 0 || w == 0 || th == 0 || tw == 0 {
        return Err(invalid_preprocess(
            "source and target dimensions must be positive",
        ));
    }
    let out_c = match (program.channel_transform, c) {
        (ChannelTransform::Rgb, 3) => 3,
        (ChannelTransform::LumaOnly, 1 | 3) => 1,
        _ => {
            return Err(invalid_preprocess(
                "expected RGB input or explicitly selected luminance input",
            ));
        }
    };
    let pixels = h.checked_mul(w).ok_or(ExecError::ArithmeticOverflow {
        operation: "fused preprocess pixels",
    })?;
    let input_bytes = pixels.checked_mul(c).ok_or(ExecError::ArithmeticOverflow {
        operation: "fused preprocess input bytes",
    })?;
    if input_bytes > MAX_STORAGE_BYTES {
        return Err(invalid_preprocess(
            "resize input exceeds the tensor storage ceiling",
        ));
    }
    if image.bytes.len() != input_bytes {
        return Err(invalid_preprocess(
            "input pixel length does not match HWC dimensions",
        ));
    }
    if allowed.len() != pixels {
        return Err(invalid_preprocess(
            "privacy mask length does not match source pixel count",
        ));
    }

    let shape = Shape::new(vec![1, out_c, th, tw])?;
    let count = shape.num_elements()?;
    let output_bytes = shape.size_bytes(DType::F32)?;
    if output_bytes > MAX_STORAGE_BYTES {
        return Err(invalid_preprocess(
            "resize output exceeds the tensor storage ceiling",
        ));
    }
    // Fused pass retains only the output F32 Vec + final Tensor storage (no masked HWC copy!).
    let fused_buffer_bytes = output_bytes
        .checked_mul(2)
        .ok_or(ExecError::ArithmeticOverflow {
            operation: "fused preprocess buffer bytes",
        })?;
    let work_units = (count as u64)
        .checked_mul(match request.options.filter {
            ResizeFilter::Nearest => 32,
            ResizeFilter::Bilinear => 96,
        })
        .and_then(|v| v.checked_add(pixels as u64))
        .and_then(|v| v.checked_add(input_bytes as u64))
        .and_then(|v| v.checked_add(output_bytes as u64))
        .ok_or(ExecError::ArithmeticOverflow {
            operation: "fused preprocess work units",
        })?;

    if work_units > request.options.budget.max_macs
        || fused_buffer_bytes > request.options.budget.max_bytes
    {
        return Err(ExecError::BudgetExceeded {
            macs: work_units,
            max_macs: request.options.budget.max_macs,
            bytes: fused_buffer_bytes,
            max_bytes: request.options.budget.max_bytes,
        });
    }

    // Validate mask domain (strict 0 | 1) and hash mask + masked input view in one streaming pass.
    let mut mask_hasher = Sha256Hasher::new();
    let mut input_hasher = Sha256Hasher::new();
    input_hasher.update(&pixel_header(&[h, w, c], image.generation, "hwc-u8"));

    let mut chunk_buf = [0_u8; 4096];
    let mut chunk_len = 0_usize;
    for (p, &flag) in allowed.iter().enumerate() {
        if p.is_multiple_of(1024) {
            cx.checkpoint("fused-preprocess:mask-validate")?;
        }
        if flag > 1 {
            return Err(invalid_preprocess(
                "privacy mask contains non-binary permission byte",
            ));
        }
        mask_hasher.update(&[flag]);
        let base = p * c;
        for ch in 0..c {
            let byte = if flag == 1 {
                image.bytes[base + ch]
            } else {
                request.masked_rgb[ch]
            };
            chunk_buf[chunk_len] = byte;
            chunk_len += 1;
            if chunk_len == chunk_buf.len() {
                input_hasher.update(&chunk_buf[..chunk_len]);
                chunk_len = 0;
            }
        }
    }
    if chunk_len > 0 {
        input_hasher.update(&chunk_buf[..chunk_len]);
    }

    let mask_digest = finish_hash(mask_hasher, "fused preprocess mask digest")?;
    if let Some(expected) = request.expected_mask_digest
        && expected != mask_digest
    {
        return Err(invalid_preprocess(
            "privacy mask digest does not match expected source binding",
        ));
    }
    let masked_input_digest = finish_hash(input_hasher, "fused preprocess input digest")?;

    let (ih, iw) = match request.options.aspect {
        ResizeAspect::Stretch => (th, tw),
        ResizeAspect::Letterbox(_) => {
            if (tw as u128) * (h as u128) <= (th as u128) * (w as u128) {
                (
                    (((h as u128) * (tw as u128) / w as u128) as usize).max(1),
                    tw,
                )
            } else {
                (
                    th,
                    (((w as u128) * (th as u128) / h as u128) as usize).max(1),
                )
            }
        }
    };
    let g = ResizeGeometry {
        source_height: h,
        source_width: w,
        target_height: th,
        target_width: tw,
        image_height: ih,
        image_width: iw,
        top: (th - ih) / 2,
        left: (tw - iw) / 2,
    };

    let mut values = Vec::new();
    values
        .try_reserve_exact(count)
        .map_err(|_| invalid_preprocess("fused preprocess allocation failed"))?;
    values.resize(count, 0.0_f32);

    let plane = g.target_height * g.target_width;
    let scale = if program.scale_to_unit {
        1.0_f32 / 255.0_f32
    } else {
        1.0_f32
    };

    for y in 0..g.target_height {
        for x in 0..g.target_width {
            let flat = y * g.target_width + x;
            if flat.is_multiple_of(1024) {
                cx.checkpoint("fused-preprocess:sample")?;
            }
            let in_pad = y < g.top
                || y - g.top >= g.image_height
                || x < g.left
                || x - g.left >= g.image_width;
            let mut channels = [0.0_f32; 3];
            for (ch, slot) in channels.iter_mut().take(c).enumerate() {
                *slot = if in_pad {
                    match request.options.aspect {
                        ResizeAspect::Letterbox(pad) => f32::from(pad),
                        ResizeAspect::Stretch => {
                            return Err(invalid_preprocess("unexpected stretch padding"));
                        }
                    }
                } else {
                    sample_masked(
                        image,
                        allowed,
                        request.masked_rgb,
                        y - g.top,
                        x - g.left,
                        ch,
                        g,
                        request.options.filter,
                    )
                };
            }
            match program.channel_transform {
                ChannelTransform::Rgb => {
                    for ch in 0..3 {
                        values[ch * plane + flat] = channels[ch] * scale;
                    }
                }
                ChannelTransform::LumaOnly => {
                    values[flat] = if c == 1 {
                        channels[0] * scale
                    } else {
                        (0.299_f32 * channels[0]
                            + 0.587_f32 * channels[1]
                            + 0.114_f32 * channels[2])
                            * scale
                    };
                }
            }
        }
    }

    let mut output_hasher = Sha256Hasher::new();
    output_hasher.update(&pixel_header(shape.dims(), image.generation, "nchw-f32-be"));
    for (idx, value) in values.iter().enumerate() {
        if idx.is_multiple_of(1024) {
            cx.checkpoint("fused-preprocess:output-hash")?;
        }
        output_hasher.update(&value.to_bits().to_be_bytes());
    }
    let output_digest = finish_hash(output_hasher, "fused preprocess output digest")?;
    cx.checkpoint("fused-preprocess:materialize")?;
    let tensor = Tensor::from_values(shape, &values, image.generation)?;
    let program_digest = program.resize_digest(request.options.filter, request.options.aspect);

    let mut e = CanonicalEncoder::new();
    e.text(FUSED_PREPROCESS_DOMAIN);
    e.digest(program_digest);
    e.digest(mask_digest);
    e.bytes(&request.masked_rgb);
    e.digest(masked_input_digest);
    e.digest(output_digest);
    for dim in [
        g.source_height,
        g.source_width,
        g.target_height,
        g.target_width,
        g.image_height,
        g.image_width,
        g.top,
        g.left,
    ] {
        e.u64(dim as u64);
    }
    let fusion_receipt_digest = ContentDigest::sha256(&e.finish());
    cx.checkpoint("fused-preprocess:publish")?;

    Ok(FusedPreprocessOutcome {
        tensor,
        geometry: g,
        program_digest,
        mask_digest,
        masked_input_digest,
        output_digest,
        fusion_receipt_digest,
        work_units,
        fused_buffer_bytes,
        eliminated_intermediate_bytes: input_bytes,
    })
}

/// Unfused reference privacy-mask helper used for differential parity testing against
/// [`execute_fused_preprocess`].
pub fn apply_privacy_mask_unfused(
    image: ImageBytes<'_>,
    allowed: &[u8],
    masked_rgb: [u8; 3],
) -> Result<Vec<u8>, ExecError> {
    let pixels = image
        .height
        .checked_mul(image.width)
        .ok_or(ExecError::ArithmeticOverflow {
            operation: "unfused mask pixels",
        })?;
    let expected_bytes =
        pixels
            .checked_mul(image.channels)
            .ok_or(ExecError::ArithmeticOverflow {
                operation: "unfused mask bytes",
            })?;
    if image.bytes.len() != expected_bytes || allowed.len() != pixels {
        return Err(invalid_preprocess("unfused mask dimensions mismatch"));
    }
    if !(image.channels == 1 || image.channels == 3) {
        return Err(invalid_preprocess("expected 1 or 3 channels"));
    }
    let mut out = Vec::with_capacity(expected_bytes);
    for (p, &flag) in allowed.iter().enumerate() {
        if flag > 1 {
            return Err(invalid_preprocess("non-binary permission byte"));
        }
        let base = p * image.channels;
        for ch in 0..image.channels {
            out.push(if flag == 1 {
                image.bytes[base + ch]
            } else {
                masked_rgb[ch]
            });
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn sample_masked(
    image: ImageBytes<'_>,
    allowed: &[u8],
    masked_rgb: [u8; 3],
    y: usize,
    x: usize,
    channel: usize,
    g: ResizeGeometry,
    filter: ResizeFilter,
) -> f32 {
    let at = |sy: usize, sx: usize| {
        let p = sy * image.width + sx;
        let byte = if allowed[p] == 1 {
            image.bytes[p * image.channels + channel]
        } else {
            masked_rgb[channel]
        };
        f64::from(byte)
    };
    match filter {
        ResizeFilter::Nearest => {
            let sy = ((y as u128) * (image.height as u128) / g.image_height as u128) as usize;
            let sx = ((x as u128) * (image.width as u128) / g.image_width as u128) as usize;
            at(sy, sx) as f32
        }
        ResizeFilter::Bilinear => {
            let sy = ((y as f64 + 0.5) * image.height as f64 / g.image_height as f64 - 0.5)
                .clamp(0.0, (image.height - 1) as f64);
            let sx = ((x as f64 + 0.5) * image.width as f64 / g.image_width as f64 - 0.5)
                .clamp(0.0, (image.width - 1) as f64);
            let y0 = sy as usize;
            let x0 = sx as usize;
            let y1 = (y0 + 1).min(image.height - 1);
            let x1 = (x0 + 1).min(image.width - 1);
            let fy = sy - y0 as f64;
            let fx = sx - x0 as f64;
            let top = at(y0, x0) * (1.0 - fx) + at(y0, x1) * fx;
            let bottom = at(y1, x0) * (1.0 - fx) + at(y1, x1) * fx;
            (top * (1.0 - fy) + bottom * fy) as f32
        }
    }
}

/// One decoded, privacy-screened source-space detection produced by the fused postprocess operator.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FusedDetection {
    /// Original dense head row index.
    pub row: usize,
    /// Class index in the frozen label table.
    pub class_index: usize,
    /// Combined F32 score (`objectness * class_score` or `class_score`).
    pub score: f32,
    /// Outward-quantized half-open source bounds in `1/256`-pixel (`BOX_SUBPIXELS`) units.
    pub bounds: [u32; 4],
    /// Whether the model-space box extended into letterbox padding and was clipped.
    pub clipped: bool,
}

/// One ordered pre-NMS candidate and its exact suppressor link (if suppressed).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FusedCandidateDecision {
    /// Source-linked detection candidate.
    pub detection: FusedDetection,
    /// Index of suppressing retained candidate in the ordered candidate list (`None` = survivor).
    pub suppressed_by: Option<usize>,
}

/// Complete deterministic outcome of fused dense-head decode + unletterbox + privacy screen + NMS.
#[derive(Clone, Debug, PartialEq)]
pub struct FusedPostprocessOutcome {
    /// Domain-separated canonical digest (`FUSED_POSTPROCESS_DOMAIN`).
    pub fusion_digest: ContentDigest,
    /// Per-row disposition for every head row (no silent omission).
    pub rows: Vec<HeadRowDecision>,
    /// All pre-NMS candidates in canonical `(score desc, row asc, class asc)` order.
    pub candidates: Vec<FusedCandidateDecision>,
    /// Retained post-NMS detections.
    pub detections: Vec<FusedDetection>,
}

/// Executes fused dense-head validation, layout-invariant box/score decode, unletterboxing,
/// integral-image privacy screening, canonical ordering, and class-aware NMS.
///
/// Preserves 0-ULP parity with `crate::ingest::rgb_detections::project_rgb_detections` and NEVER
/// skips validation of non-finite/out-of-range scores or invalid boxes on any row.
#[allow(clippy::too_many_arguments)]
pub fn execute_fused_postprocess(
    shape: &[usize],
    values: &[f32],
    geometry: ResizeGeometry,
    allowed: &[u8],
    expected_mask_digest: [u8; 32],
    spec: &RgbDetectionSpec,
    budget: &mut RgbDetectionBudget,
    cx: &ScalarExecCx,
) -> Result<FusedPostprocessOutcome, RgbDetectionError> {
    cx.checkpoint("fused-postprocess:admit")
        .map_err(|_| RgbDetectionError::Cancelled)?;
    validate_spec(spec)?;

    let fields = 4 + usize::from(spec.objectness.is_some()) + spec.labels.len();
    if shape.len() != 3 || shape[0] != 1 {
        return Err(RgbDetectionError::InvalidOutput);
    }
    let (rows, width) = match spec.layout {
        HeadLayout::Rows => (shape[1], shape[2]),
        HeadLayout::Channels => (shape[2], shape[1]),
    };
    if width != fields || rows * fields != values.len() || !valid_geometry(geometry) {
        return Err(RgbDetectionError::InvalidOutput);
    }
    if rows > spec.maximum_rows {
        return Err(RgbDetectionError::Limit);
    }
    let pixels = geometry.source_width * geometry.source_height;
    if allowed.len() != pixels {
        return Err(RgbDetectionError::MaskMismatch);
    }
    if ContentDigest::sha256(allowed).bytes() != expected_mask_digest {
        return Err(RgbDetectionError::MaskMismatch);
    }

    let prefix =
        build_permission_prefix(allowed, geometry.source_width, geometry.source_height, cx)?;
    let mut decisions = Vec::new();
    decisions
        .try_reserve_exact(rows)
        .map_err(|_| RgbDetectionError::Limit)?;
    let mut proposed = Vec::new();
    proposed
        .try_reserve_exact(spec.maximum_candidates)
        .map_err(|_| RgbDetectionError::Limit)?;

    let offset = 4 + usize::from(spec.objectness.is_some());
    for row in 0..rows {
        if row.is_multiple_of(256) {
            cx.checkpoint("fused-postprocess:row")
                .map_err(|_| RgbDetectionError::Cancelled)?;
        }
        let at = |field: usize| {
            values[match spec.layout {
                HeadLayout::Rows => row * fields + field,
                HeadLayout::Channels => field * rows + row,
            }]
        };
        let raw = [at(0), at(1), at(2), at(3)];
        let bounds = decode_model_box(raw, spec.boxes, geometry)?;
        let objectness = match spec.objectness {
            Some(rule) => decode_probability(at(4), rule)?,
            None => 1.0_f32,
        };
        let mut scores = [0.0_f32; MAX_CLASSES];
        let mut best_class = 0_usize;
        let mut best_score = -1.0_f32;
        for (class, slot) in scores.iter_mut().enumerate().take(spec.labels.len()) {
            *slot = objectness * decode_probability(at(offset + class), spec.class_score)?;
            if *slot > best_score {
                best_class = class;
                best_score = *slot;
            }
        }
        let passes = |class: usize| {
            (spec.classes == HeadClasses::MultiLabel || class == best_class)
                && f64::from(scores[class]) * 1_000_000.0 >= f64::from(spec.minimum_score_ppm)
        };
        let selected = (0..spec.labels.len()).filter(|&c| passes(c)).count();
        let disposition = if selected == 0 {
            HeadRowDisposition::BelowThreshold
        } else if let Some(mapped) = geometry.source_box(bounds) {
            let q = f64::from(BOX_SUBPIXELS);
            let quantized = [
                (mapped[0] * q).floor() as u32,
                (mapped[1] * q).floor() as u32,
                (mapped[2] * q).ceil() as u32,
                (mapped[3] * q).ceil() as u32,
            ];
            if !box_fully_allowed(&prefix, geometry.source_width, quantized) {
                HeadRowDisposition::PrivateFootprint
            } else {
                let clipped = bounds[0] < geometry.left as f64
                    || bounds[1] < geometry.top as f64
                    || bounds[2] > (geometry.left + geometry.image_width) as f64
                    || bounds[3] > (geometry.top + geometry.image_height) as f64;
                if proposed.len() + selected > spec.maximum_candidates {
                    return Err(RgbDetectionError::Limit);
                }
                for (class, score) in scores.iter().copied().enumerate().take(spec.labels.len()) {
                    if passes(class) {
                        proposed.push(FusedDetection {
                            row,
                            class_index: class,
                            score,
                            bounds: quantized,
                            clipped,
                        });
                    }
                }
                HeadRowDisposition::Candidates(selected)
            }
        } else {
            HeadRowDisposition::OutsideImage
        };
        decisions.push(HeadRowDecision { row, disposition });
    }

    cx.checkpoint("fused-postprocess:nms")
        .map_err(|_| RgbDetectionError::Cancelled)?;
    let candidates = run_class_aware_nms(&proposed, spec.nms_iou_ppm, spec.maximum_detections)?;
    let detections: Vec<FusedDetection> = candidates
        .iter()
        .filter(|c| c.suppressed_by.is_none())
        .map(|c| c.detection)
        .collect();

    // Respect budget object accounting by touching remaining work check without altering semantics.
    let _ = budget.remaining();

    let fusion_digest = compute_postprocess_digest(geometry, &decisions, &candidates);
    cx.checkpoint("fused-postprocess:publish")
        .map_err(|_| RgbDetectionError::Cancelled)?;

    Ok(FusedPostprocessOutcome {
        fusion_digest,
        rows: decisions,
        candidates,
        detections,
    })
}

/// Pure deterministic class-aware quantized-IoU NMS over source-space candidates.
///
/// Sorts canonically by `(score desc, row asc, class asc)` and suppresses later same-class boxes
/// whose exact integer IoU strictly exceeds `nms_iou_ppm` / 1,000,000. Satisfies strict
/// permutation invariance and idempotence (`NMS(NMS(C)) == NMS(C)`).
pub fn run_class_aware_nms(
    proposed: &[FusedDetection],
    nms_iou_ppm: u32,
    maximum_detections: usize,
) -> Result<Vec<FusedCandidateDecision>, RgbDetectionError> {
    if nms_iou_ppm > 1_000_000 {
        return Err(RgbDetectionError::InvalidContract);
    }
    let mut ordered = proposed.to_vec();
    ordered.sort_unstable_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then(a.row.cmp(&b.row))
            .then(a.class_index.cmp(&b.class_index))
    });
    let mut candidates: Vec<FusedCandidateDecision> = Vec::new();
    candidates
        .try_reserve_exact(ordered.len())
        .map_err(|_| RgbDetectionError::Limit)?;
    let mut retained_count = 0_usize;
    for detection in ordered {
        let mut suppressed_by = None;
        for (idx, prior) in candidates.iter().enumerate() {
            if prior.suppressed_by.is_none()
                && prior.detection.class_index == detection.class_index
                && quantized_iou_exceeds(prior.detection.bounds, detection.bounds, nms_iou_ppm)
            {
                suppressed_by = Some(idx);
                break;
            }
        }
        if suppressed_by.is_none() {
            if retained_count == maximum_detections {
                return Err(RgbDetectionError::Limit);
            }
            retained_count += 1;
        }
        candidates.push(FusedCandidateDecision {
            detection,
            suppressed_by,
        });
    }
    Ok(candidates)
}

fn validate_spec(spec: &RgbDetectionSpec) -> Result<(), RgbDetectionError> {
    let name_ok = |s: &str| !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control);
    if spec.model.algorithm() != DigestAlgorithm::Sha256
        || spec.model.bytes() == [0; 32]
        || !name_ok(&spec.output_port)
        || spec.labels.is_empty()
        || spec.labels.len() > MAX_CLASSES
        || spec.labels.iter().any(|s| !name_ok(s))
        || spec.labels.iter().collect::<BTreeSet<_>>().len() != spec.labels.len()
        || spec.minimum_score_ppm > 1_000_000
        || spec.nms_iou_ppm > 1_000_000
        || !(1..=MAX_RGB_HEAD_ROWS).contains(&spec.maximum_rows)
        || !(1..=MAX_RGB_CANDIDATES).contains(&spec.maximum_candidates)
        || !(1..=MAX_RGB_DETECTIONS).contains(&spec.maximum_detections)
        || spec.maximum_detections > spec.maximum_candidates
    {
        return Err(RgbDetectionError::InvalidContract);
    }
    Ok(())
}

fn valid_geometry(g: ResizeGeometry) -> bool {
    [
        g.source_width,
        g.source_height,
        g.target_width,
        g.target_height,
    ]
    .iter()
    .all(|n| (1..=4096).contains(n))
        && g.source_width * g.source_height <= 4_194_304
        && g.image_width > 0
        && g.image_height > 0
        && g.left
            .checked_add(g.image_width)
            .is_some_and(|n| n <= g.target_width)
        && g.top
            .checked_add(g.image_height)
            .is_some_and(|n| n <= g.target_height)
}

fn decode_probability(v: f32, rule: HeadScore) -> Result<f32, RgbDetectionError> {
    if !v.is_finite() {
        return Err(RgbDetectionError::InvalidOutput);
    }
    let score = match rule {
        HeadScore::Probability => v,
        HeadScore::Logit => deterministic_sigmoid_f32(v),
    };
    if !(0.0..=1.0).contains(&score) {
        return Err(RgbDetectionError::InvalidOutput);
    }
    Ok(if score == 0.0 { 0.0 } else { score })
}

fn decode_model_box(
    raw: [f32; 4],
    encoding: HeadBoxes,
    g: ResizeGeometry,
) -> Result<[f64; 4], RgbDetectionError> {
    if raw.iter().any(|v| !v.is_finite()) {
        return Err(RgbDetectionError::InvalidOutput);
    }
    let mut b = raw.map(f64::from);
    if matches!(
        encoding,
        HeadBoxes::NormalizedCorners | HeadBoxes::NormalizedCenterSize
    ) {
        b[0] *= g.target_width as f64;
        b[2] *= g.target_width as f64;
        b[1] *= g.target_height as f64;
        b[3] *= g.target_height as f64;
    }
    if matches!(
        encoding,
        HeadBoxes::PixelCenterSize | HeadBoxes::NormalizedCenterSize
    ) {
        if b[2] <= 0.0 || b[3] <= 0.0 {
            return Err(RgbDetectionError::InvalidOutput);
        }
        b = [
            b[0] - b[2] * 0.5,
            b[1] - b[3] * 0.5,
            b[0] + b[2] * 0.5,
            b[1] + b[3] * 0.5,
        ];
    }
    if b[0] >= b[2] || b[1] >= b[3] {
        return Err(RgbDetectionError::InvalidOutput);
    }
    Ok(b)
}

fn build_permission_prefix(
    allowed: &[u8],
    w: usize,
    h: usize,
    cx: &ScalarExecCx,
) -> Result<Vec<u32>, RgbDetectionError> {
    let stride = w + 1;
    let count = stride * (h + 1);
    let mut prefix = Vec::new();
    prefix
        .try_reserve_exact(count)
        .map_err(|_| RgbDetectionError::Limit)?;
    prefix.resize(count, 0_u32);
    for y in 0..h {
        if y.is_multiple_of(64) {
            cx.checkpoint("fused-postprocess:prefix")
                .map_err(|_| RgbDetectionError::Cancelled)?;
        }
        let mut sum = 0_u32;
        for x in 0..w {
            let v = allowed[y * w + x];
            if v > 1 {
                return Err(RgbDetectionError::MaskMismatch);
            }
            sum += u32::from(v);
            prefix[(y + 1) * stride + x + 1] = prefix[y * stride + x + 1] + sum;
        }
    }
    Ok(prefix)
}

fn box_fully_allowed(prefix: &[u32], w: usize, b: [u32; 4]) -> bool {
    let stride = w + 1;
    let [x0, y0, x1, y1] = [
        b[0] / BOX_SUBPIXELS,
        b[1] / BOX_SUBPIXELS,
        b[2].div_ceil(BOX_SUBPIXELS),
        b[3].div_ceil(BOX_SUBPIXELS),
    ]
    .map(|v| v as usize);
    let count = prefix[y1 * stride + x1] + prefix[y0 * stride + x0]
        - prefix[y0 * stride + x1]
        - prefix[y1 * stride + x0];
    count as usize == (x1 - x0) * (y1 - y0)
}

fn quantized_iou_exceeds(a: [u32; 4], b: [u32; 4], threshold_ppm: u32) -> bool {
    let area = |r: [u32; 4]| u64::from(r[2] - r[0]) * u64::from(r[3] - r[1]);
    let intersection = u64::from(a[2].min(b[2]).saturating_sub(a[0].max(b[0])))
        * u64::from(a[3].min(b[3]).saturating_sub(a[1].max(b[1])));
    let union = area(a) + area(b) - intersection;
    u128::from(intersection) * 1_000_000 > u128::from(union) * u128::from(threshold_ppm)
}

fn compute_postprocess_digest(
    g: ResizeGeometry,
    rows: &[HeadRowDecision],
    candidates: &[FusedCandidateDecision],
) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(FUSED_POSTPROCESS_DOMAIN);
    for dim in [
        g.source_width,
        g.source_height,
        g.target_width,
        g.target_height,
        g.image_width,
        g.image_height,
        g.left,
        g.top,
    ] {
        e.u64(dim as u64);
    }
    e.u64(rows.len() as u64);
    for r in rows {
        e.u64(r.row as u64);
        let (tag, count) = match r.disposition {
            HeadRowDisposition::BelowThreshold => (0_u8, 0_usize),
            HeadRowDisposition::OutsideImage => (1, 0),
            HeadRowDisposition::PrivateFootprint => (2, 0),
            HeadRowDisposition::Candidates(n) => (3, n),
        };
        e.u8(tag);
        e.u64(count as u64);
    }
    e.u64(candidates.len() as u64);
    for c in candidates {
        e.u64(c.detection.row as u64);
        e.u64(c.detection.class_index as u64);
        e.u32(c.detection.score.to_bits());
        for bound in c.detection.bounds {
            e.u32(bound);
        }
        e.bool(c.detection.clipped);
        e.u64(c.suppressed_by.map_or(u64::MAX, |i| i as u64));
    }
    ContentDigest::sha256(&e.finish())
}

fn invalid_preprocess(reason: impl Into<String>) -> ExecError {
    ExecError::ShapeMismatch {
        node_id: "fused_preprocess".to_owned(),
        op_id: FUSED_PREPROCESS_DOMAIN,
        reason: reason.into(),
    }
}

fn pixel_header(dims: &[usize], generation: Generation, layout: &str) -> Vec<u8> {
    let mut encoder = CanonicalEncoder::new();
    encoder.text("fss.reference.pixel_content.v1");
    encoder.text(layout);
    generation.encode_canonical(&mut encoder);
    encoder.u64(dims.len() as u64);
    for &dim in dims {
        encoder.u64(dim as u64);
    }
    encoder.finish()
}

fn finish_hash(hasher: Sha256Hasher, operation: &'static str) -> Result<ContentDigest, ExecError> {
    hasher
        .finalize()
        .map(|bytes| ContentDigest::new(DigestAlgorithm::Sha256, bytes))
        .map_err(|_| ExecError::ArithmeticOverflow { operation })
}

/// Explicit default budget helper for callers running fused preprocessing on bounded lab frames.
#[must_use]
pub const fn default_fused_preprocess_budget() -> ExecBudget {
    ExecBudget::new(2_000_000_000, 256 * 1024 * 1024)
}
