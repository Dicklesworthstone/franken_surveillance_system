#![forbid(unsafe_code)]
//! Optional second-model review of *admitted* source-grid proposals (RC-95).
//! A classifier on a selected crop cannot independently confirm the detector.

use std::time::Duration;

use fss_core::ContentDigest;
use fss_tensor::Tensor;

use super::{
    DecodedFrame, FramePixels, PackageDetectError as Error, PackageDetectLimits,
    PackageDetectReport, PackageDetectRequest, RgbDetectionReport, RgbDetectorPackage,
    RgbInference, finish_report, frame_error, run_selected_detection,
};
use crate::ingest::detections::BOX_SUBPIXELS;
use crate::kernel_dispatch::{KernelDispatchPolicy, StaticDispatchPlan};
use crate::squeezenet_verifier_package::{
    SQUEEZENET11_IMAGE_INPUT, SQUEEZENET11_INPUT_SIDE as SIDE, SQUEEZENET11_LOGITS_OUTPUT,
    VerifiedSqueezeNet11Package, decode_squeezenet_prediction,
    preprocess_rgb_u8_to_squeezenet_tensor, squeezenet11_license_policy,
};
use crate::{ExecBudget, ReplayCx, RetainedSource, ScalarExecCx};

mod render;

#[cfg(test)]
mod tests;

/// Only this pinned pair has an admitted crop recipe. A caller's digest
/// establishes which file they requested, not permission to substitute a graph.
pub const DETECTOR_ARCHIVE: &str =
    "sha256:5b6568750faa375de3742e5eb310fbd4e22ff26e1ba727f193b79ab984a68c74";
/// FMPK v1 including the frozen graph, weights, license and preprocessing spec.
pub const VERIFIER_ARCHIVE: &str =
    "sha256:3ed8f0e807686df4f88895be2c910c0abf4f5ad0438648ac35adb4efc439fe16";
/// Whole-preview limit, including every frame in the supplied range.
pub const MAX_REVIEW_CROPS: usize = 64;

/// A bounded, uncalibrated analysis. The caller supplies a monotonic elapsed
/// clock for diagnostics only. Its readings never enter a decision or digest.
pub struct ReviewRequest<'a> {
    /// Exact package after local license and digest admission.
    pub verifier: &'a VerifiedSqueezeNet11Package,
    /// Explicit invocation-wide crop allowance, in display and survivor order.
    pub max_crops: usize,
    /// Request owner cancellation and deadline, in addition to both computation contexts.
    pub stopped: &'a dyn Fn() -> bool,
    /// Time since the request started, including package admission.
    pub elapsed: &'a dyn Fn() -> Duration,
}

/// An ephemeral review. It is neither a retained event nor a publishable detector record.
///
/// ```compile_fail,E0277
/// use fss_core::effect::EffectIntent;
/// use fss_reference::ingest::package_detect::review::ProposalReview;
///
/// fn forbidden_review_effect(review: ProposalReview) {
///     // adr-0001/inv-5-review: a second prediction still cannot authorize an effect.
///     let _: EffectIntent = review.into();
/// }
/// ```
pub struct ProposalReview {
    json: String,
    timings: Vec<Duration>,
    first: Option<(Duration, Duration)>,
    optimized_runs: Vec<crate::OptimizedRunReport>,
    ready: Duration,
}

impl ProposalReview {
    /// Complete deterministic report with the original detector report embedded.
    pub fn json(&self) -> &str {
        &self.json
    }

    /// Transfer the complete preview without copying its parent frame array.
    pub fn into_json(self) -> String {
        self.json
    }

    /// Crop, preprocessing, dispatch and result validation times in report order.
    pub fn crop_times(&self) -> &[Duration] {
        &self.timings
    }

    /// Time to the first surviving proposal and its classification, including
    /// package admission. No surviving box means both observations are censored.
    pub fn first_review_elapsed(&self) -> Option<(Duration, Duration)> {
        self.first
    }

    /// Per-crop resource telemetry, empty on the scalar reference backend.
    /// Thread use and scratch space depend on the host and stay out of JSON.
    pub fn optimized_runs(&self) -> &[crate::OptimizedRunReport] {
        &self.optimized_runs
    }

    /// Elapsed request time through the entire analysis, before final source revalidation.
    pub fn analysis_elapsed(&self) -> Duration {
        self.ready
    }
}

struct Observation {
    segment: usize,
    row: usize,
    class: usize,
    bounds: [u32; 4],
    source_rgb: ContentDigest,
    inference: ContentDigest,
    crop: ContentDigest,
    input: ContentDigest,
    output: ContentDigest,
    top_class: usize,
    top_logit: u32,
    executed_macs: u64,
    allocated_bytes: usize,
}

pub(super) struct Reviewer<'a> {
    request: ReviewRequest<'a>,
    plan: StaticDispatchPlan,
    execution: ExecBudget,
    rows: Vec<Observation>,
    timings: Vec<Duration>,
    first: Option<(Duration, Duration)>,
    optimized_runs: Vec<crate::OptimizedRunReport>,
    proposals: usize,
}

/// Run the same decoder, privacy projection, detector and NMS as the ordinary
/// preview. The source owner must still revalidate all retained reads before
/// releasing the result, just as for [super::run_package_detection].
pub fn run_proposal_review(
    source: &dyn RetainedSource,
    detector: &RgbDetectorPackage,
    request: &PackageDetectRequest,
    limits: &PackageDetectLimits,
    review: ReviewRequest<'_>,
    cx: &ReplayCx,
    scalar: &ScalarExecCx,
) -> Result<ProposalReview, Error> {
    let checkpoint = || admit(cx, scalar, review.stopped);
    checkpoint()?;
    let license = squeezenet11_license_policy()
        .map_err(frame_error(request.first_segment))?
        .check_manifest(review.verifier.manifest())
        .map_err(frame_error(request.first_segment))?;
    if detector.archive_digest().to_text() != DETECTOR_ARCHIVE
        || review.verifier.archive_digest().to_text() != VERIFIER_ARCHIVE
        || review.verifier.license().decision_digest() != license.decision_digest()
        || !(1..=MAX_REVIEW_CROPS).contains(&review.max_crops)
        || !(1..=super::MAX_PACKAGE_DETECT_FRAMES).contains(&request.segment_count)
        || limits.run.maximum_output_bytes < 1000 * size_of::<f32>()
    {
        return Err(Error::InvalidRequest);
    }
    let policy = KernelDispatchPolicy {
        backend: detector.model().backend(),
        threads: detector.model().execution_threads(),
        ..KernelDispatchPolicy::default()
    };
    let prepared = review.verifier.review_plan(policy, scalar);
    checkpoint()?;
    let plan = prepared.map_err(frame_error(request.first_segment))?;
    plan.receipt()
        .verify_self()
        .map_err(frame_error(request.first_segment))?;
    if plan.receipt().graph_digest != review.verifier.graph_digest()
        || plan.receipt().total_macs > limits.run.execution.max_macs
        || plan.receipt().total_arena_bytes > limits.run.execution.max_bytes
    {
        return Err(Error::InvalidRequest);
    }
    let mut reviewer = Reviewer {
        rows: Vec::with_capacity(review.max_crops),
        timings: Vec::with_capacity(review.max_crops),
        first: None,
        optimized_runs: Vec::with_capacity(review.max_crops),
        request: review,
        plan,
        execution: limits.run.execution,
        proposals: 0,
    };
    let report = run_selected_detection(
        source,
        detector,
        request,
        limits,
        cx,
        scalar,
        None,
        Some(&mut reviewer),
        |contract, root, format, frames, mask| {
            finish_report(detector, request, contract, root, format, frames, mask)
        },
    )?;
    admit(cx, scalar, reviewer.request.stopped)?;
    let json = render::report(detector, &report, &reviewer)?;
    let ready = (reviewer.request.elapsed)();
    admit(cx, scalar, reviewer.request.stopped)?;
    Ok(ProposalReview {
        json,
        timings: reviewer.timings,
        first: reviewer.first,
        optimized_runs: reviewer.optimized_runs,
        ready,
    })
}

fn admit(cx: &ReplayCx, scalar: &ScalarExecCx, stopped: &dyn Fn() -> bool) -> Result<(), Error> {
    if stopped()
        || cx.checkpoint("proposal_review").is_err()
        || scalar.checkpoint("proposal_review").is_err()
    {
        return Err(Error::Cancelled);
    }
    Ok(())
}

impl Reviewer<'_> {
    pub(super) fn observe(
        &mut self,
        frame: &DecodedFrame,
        allowed: &[u8],
        inference: &RgbInference,
        detections: &RgbDetectionReport,
        cx: &ReplayCx,
        scalar: &ScalarExecCx,
    ) -> Result<(), Error> {
        let stopped = self.request.stopped;
        let check = || admit(cx, scalar, stopped);
        check()?;
        let rgb = match &frame.pixels {
            FramePixels::Jpeg(image) => image.pixels(),
            FramePixels::MaskedJpeg { rgb, .. } | FramePixels::Video { rgb, .. } => rgb,
        };
        let remaining = self.request.max_crops - self.rows.len();
        self.proposals += detections.detections().len();
        for proposal in detections.detections().iter().take(remaining) {
            check()?;
            let start = (self.request.elapsed)();
            let bounds = proposal.bounds();
            let crop = sample(
                frame.segment,
                rgb,
                allowed,
                frame.dimensions,
                bounds,
                &check,
            )?;
            let input = preprocess_rgb_u8_to_squeezenet_tensor(&crop)
                .map_err(frame_error(frame.segment))?;
            let input_digest = input.content_digest().map_err(frame_error(frame.segment))?;
            check()?;
            let dispatch =
                self.plan
                    .execute(&[(SQUEEZENET11_IMAGE_INPUT, input)], self.execution, scalar);
            check()?;
            let dispatch = dispatch.map_err(frame_error(frame.segment))?;
            if let Some(run) = dispatch.optimized_report {
                self.optimized_runs.push(run);
            }
            let output = dispatch
                .outcome
                .get_output(SQUEEZENET11_LOGITS_OUTPUT)
                .ok_or_else(|| review_failure(frame.segment))?;
            let (top_class, top_logit) = prediction(output, frame.segment)?;
            self.rows.push(Observation {
                segment: frame.segment,
                row: proposal.row(),
                class: proposal.class_index(),
                bounds,
                source_rgb: frame.rgb_digest(),
                inference: inference.identity(),
                crop: ContentDigest::sha256(&crop),
                input: input_digest,
                output: output
                    .content_digest()
                    .map_err(frame_error(frame.segment))?,
                top_class,
                top_logit,
                executed_macs: dispatch.outcome.executed_macs(),
                allocated_bytes: dispatch.outcome.allocated_bytes(),
            });
            let finished = (self.request.elapsed)();
            self.timings.push(finished.saturating_sub(start));
            self.first.get_or_insert((start, finished));
        }
        check()
    }
}

// The request already passed preflight. Preserve the segment for reconciliation
// without exposing crop coordinates, mask membership or the verifier logits.
fn review_failure(segment: usize) -> Error {
    Error::Frame {
        segment,
        source: "proposal review unavailable for this segment".into(),
    }
}

fn prediction(output: &Tensor, segment: usize) -> Result<(usize, u32), Error> {
    let logits = output.to_vec::<f32>().map_err(frame_error(segment))?;
    if !logits.iter().all(|v| v.is_finite()) {
        return Err(review_failure(segment));
    }
    let prediction = decode_squeezenet_prediction(&logits).map_err(frame_error(segment))?;
    let (index, logit, _) = prediction.top5[0];
    Ok((index, logit.to_bits()))
}

/// Source-space half-open XYXY in 1/256 px. Map each target pixel center
/// directly into that interval. No color interpolation reads a neighboring
/// region. Check the whole touched rectangle, even unsampled pixels.
fn sample(
    segment: usize,
    rgb: &[u8],
    allowed: &[u8],
    [width, height]: [u32; 2],
    [left, top, right, bottom]: [u32; 4],
    check: &dyn Fn() -> Result<(), Error>,
) -> Result<Vec<u8>, Error> {
    let pixel_count = (width as usize)
        .checked_mul(height as usize)
        .ok_or_else(|| review_failure(segment))?;
    if left >= right
        || top >= bottom
        || right.div_ceil(BOX_SUBPIXELS) > width
        || bottom.div_ceil(BOX_SUBPIXELS) > height
        || Some(rgb.len()) != pixel_count.checked_mul(3)
        || allowed.len() != pixel_count
    {
        return Err(review_failure(segment));
    }
    let stride = width as usize;
    let start = (left / BOX_SUBPIXELS) as usize;
    let end = right.div_ceil(BOX_SUBPIXELS) as usize;
    for row in top / BOX_SUBPIXELS..bottom.div_ceil(BOX_SUBPIXELS) {
        check()?;
        let line = row as usize * stride;
        if !allowed[line + start..line + end].iter().all(|v| *v == 1) {
            return Err(review_failure(segment));
        }
    }
    let coordinate = |n: usize, a: u32, b: u32| {
        let delta = (2 * n + 1) as u64 * u64::from(b - a) / (2 * SIDE) as u64;
        ((u64::from(a) + delta) / u64::from(BOX_SUBPIXELS)) as usize
    };
    let mut crop = Vec::with_capacity(SIDE * SIDE * 3);
    for row in 0..SIDE {
        check()?;
        let y = coordinate(row, top, bottom);
        for col in 0..SIDE {
            let x = coordinate(col, left, right);
            let offset = (y * stride + x) * 3;
            crop.extend_from_slice(&rgb[offset..offset + 3]);
        }
    }
    Ok(crop)
}
