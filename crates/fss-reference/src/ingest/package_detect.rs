#![forbid(unsafe_code)]
//! Retained recording -> verified RGB detector package -> source-space detector proposals.
//!
//! Reads completed retained imports only (JPEG/MJPEG, H.264 Annex-B, H.265/HEVC Annex-B)
//! through the canonical codecs. JPEG frames are decoded to RGB with the native color decoder;
//! H.264/H.265 frames are converted from their decoded 4:2:0 planes (luma and chroma) through the
//! declared BT.601 limited-range transform ([`super::recorded_decode::video_rgb`]). Nothing is
//! published, activated or alerted: the result is a complete, deterministic JSON report of
//! uncalibrated proposals with exact source, inference, contract and package identities. An
//! empty frame is not evidence of absence. The sensor's current privacy mask
//! ([`super::privacy_mask`]) is applied to every decoded RGB frame before the model sees it, and
//! the same mask is the per-pixel permission of the RGB privacy projection, so no detection may
//! touch a masked pixel; the report names the binding. [`super::package_event`] can retain a report as
//! cognition-plane evidence for the recorded-event workflow.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;
use std::fmt::Write as _;

use fss_codec_mjpeg::color::{DecodedRgb, RgbDecodeLimits, RgbDecodeReceipt, decode_rgb};
use fss_codec_mjpeg::{ComponentInterpretation, DecodeBudget, DecodeError};
use fss_core::{ContentDigest, DigestAlgorithm, SensorCapsule};

use super::package_event::{PackageDetectionRecord, PackageEventError};
use super::privacy_mask::{MaskBinding, PrivacyMaskError, current_mask};
use super::recorded_decode::h264::{DecoderLimits, RecordedH264Range, RecordedH264Request};
use super::recorded_decode::h265::{
    DecoderLimits as H265DecoderLimits, RecordedH265Range, RecordedH265Request,
};
use super::recorded_decode::video_rgb::{VIDEO_RGB_COLOR, video_rgb_receipt};
use super::recorded_decode::{RecordedDecodeError, source_capsule};
use super::rgb_detections::{
    RgbDetectionBudget, RgbDetectionContract, RgbDetectionError, RgbDetectionReport,
    project_rgb_detections,
};
use super::rgb_inference::{RgbInference, RgbInferenceError, RgbRunLimits, RgbSourceBinding};
use super::rgb_package::RgbDetectorPackage;
use super::{FileIngestError, RetainedFileImport, RetainedReadLimits};
use crate::{ExecBudget, ExecError, ReplayCx, RetainedSource, ScalarExecCx};

/// Explicit two-package review of admitted detections on the same source.
pub mod review;
/// Motion-independent, budgeted detector bursts with no tracking across sampling gaps.
pub mod sentinel;

/// Report schema identity (also its digest domain; the digest is SHA-256 of the JSON bytes).
pub const PACKAGE_DETECTION_REPORT_SCHEMA: &str = "fss.package_detection_report.v1";
/// Largest admitted frame range for one bounded invocation.
pub const MAX_PACKAGE_DETECT_FRAMES: usize = 64;

/// Exact retained source range and optional explicit threshold override.
#[derive(Clone, Debug)]
pub struct PackageDetectRequest {
    /// Completed retained import.
    pub import_identity: ContentDigest,
    /// First zero-based segment (H.264: an IDR; H.265: an IRAP).
    pub first_segment: usize,
    /// Number of contiguous segments, 1..=[`MAX_PACKAGE_DETECT_FRAMES`].
    pub segment_count: usize,
    /// Explicit JPEG component interpretation; H.264/H.265 require YCbCr.
    pub interpretation: ComponentInterpretation,
    /// `None` uses the package's own threshold; `Some` is an explicit operator override.
    pub minimum_score_ppm: Option<u32>,
}

/// Independent read, decode, inference and detection bounds.
#[derive(Clone, Copy, Debug)]
pub struct PackageDetectLimits {
    /// Custody-read ceilings per segment.
    pub read: RetainedReadLimits,
    /// JPEG RGB decode ceilings.
    pub jpeg: RgbDecodeLimits,
    /// Cumulative JPEG codec work.
    pub jpeg_work_units: u64,
    /// H.264 codec ceilings (`max_pictures` is narrowed to the range).
    pub h264: DecoderLimits,
    /// H.265 codec ceilings (`max_pictures` is narrowed to the range).
    pub h265: H265DecoderLimits,
    /// Per-frame preprocessing and model-execution ceilings.
    pub run: RgbRunLimits,
    /// Cumulative detection-head work units.
    pub detection_work_units: u64,
    /// Per-frame detection scratch bytes.
    pub detection_scratch_bytes: usize,
}
impl Default for PackageDetectLimits {
    fn default() -> Self {
        let jpeg = RgbDecodeLimits::default();
        Self {
            read: RetainedReadLimits::default(),
            jpeg,
            jpeg_work_units: jpeg.rgb_work_bound(),
            h264: DecoderLimits::default(),
            h265: H265DecoderLimits::default(),
            run: RgbRunLimits {
                decode: RgbDecodeLimits::default(),
                preprocess: ExecBudget::new(2_000_000_000, 256 * 1024 * 1024),
                execution: ExecBudget::new(8_000_000_000, 256 * 1024 * 1024),
                maximum_output_bytes: 16 * 1024 * 1024,
            },
            detection_work_units: 2_000_000_000,
            detection_scratch_bytes: 256 * 1024 * 1024,
        }
    }
}

/// Typed refusal; no partial report is returned.
#[derive(Debug)]
pub enum PackageDetectError {
    /// Range, interpretation, format or review plan outside the request's preflight bounds.
    InvalidRequest,
    /// Retained custody, decode, inference or detection refused; see the source error.
    Frame {
        /// Segment being processed.
        segment: usize,
        /// Underlying refusal.
        source: Box<dyn Error>,
    },
    /// Owner cancellation.
    Cancelled,
}
impl PackageDetectError {
    /// Registered stable error identity (registries/ERRORS.md).
    #[must_use]
    pub fn stable_id(&self) -> &'static str {
        match self {
            Self::InvalidRequest => "ERR-PACKAGE-DETECT-REQUEST-001",
            Self::Frame { .. } => "ERR-PACKAGE-DETECT-001",
            Self::Cancelled => "ERR-PACKAGE-DETECT-CANCELLED-001",
        }
    }
}
impl fmt::Display for PackageDetectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest => f.write_str("package detection request outside its contract"),
            Self::Frame { segment, source } => write!(
                f,
                "package detection refused at segment {segment}: {source}"
            ),
            Self::Cancelled => f.write_str("package detection cancelled"),
        }
    }
}
impl Error for PackageDetectError {}

/// One completed frame: exact source, inference and complete head projection.
#[derive(Debug)]
pub struct PackageDetectFrame {
    /// Retained segment index.
    pub segment: usize,
    /// Retained source capsule.
    pub capsule: SensorCapsule,
    /// Retained source-capsule payload digest.
    pub capsule_digest: ContentDigest,
    /// `jpeg_rgb` (native color decode) or `ycbcr420_bt601_limited_rgb` (declared video
    /// transform over decoded luma and chroma).
    pub color: &'static str,
    /// Coded width and height.
    pub dimensions: [u32; 2],
    /// Complete numerical inference (all output tensors retained).
    pub inference: RgbInference,
    /// Complete head projection (rows, candidates, survivors).
    pub detections: RgbDetectionReport,
}

/// Complete report over the requested range.
///
/// Reports can only be constructed by the native detector. Public fields remain inspectable,
/// but changing them invalidates the private producer binding: a modified report cannot be
/// converted into a native detection record or retained as one.
#[derive(Debug)]
pub struct PackageDetectReport {
    /// Exact completed import.
    pub import_identity: ContentDigest,
    /// Published import root.
    pub import_root: ContentDigest,
    /// Retained media format (`mjpeg`, `annexb` or `hevc`).
    pub media_format: String,
    /// First requested segment.
    pub first_segment: usize,
    /// Requested segment count.
    pub segment_count: usize,
    /// Applied inclusive score threshold (package default or explicit override), ppm.
    pub minimum_score_ppm: u32,
    /// Completed frames in decode/display order.
    pub frames: Vec<PackageDetectFrame>,
    /// Contract actually applied.
    pub contract: ContentDigest,
    /// Canonical JSON rendering.
    pub json: String,
    /// SHA-256 of the JSON bytes.
    pub digest: ContentDigest,
    /// Privacy mask binding applied to every frame.
    pub privacy: MaskBinding,
    // Never serialized or supplied by callers. The unbound state exists only while
    // `finish_report` is constructing a report; no unbound report leaves that function.
    producer_binding: Option<PackageDetectProducerBinding>,
}

/// In-process provenance from the native computation, independent of the mutable public view.
/// The record seals every retained field and the exact rendered JSON digest. Full capsule
/// metadata and privacy policy are also bound, including fields absent from the record schema.
#[derive(Debug)]
struct PackageDetectProducerBinding {
    record_digest: ContentDigest,
    capsule_metadata: Vec<ContentDigest>,
    privacy: MaskBinding,
}

impl PackageDetectReport {
    /// Validate a freshly reconstructed record against the native producer's private binding.
    /// This is a verifier only: no caller-accessible path can mint or replace the binding.
    pub(in crate::ingest) fn verify_producer_record(
        &self,
        record: &PackageDetectionRecord,
    ) -> Result<(), PackageEventError> {
        let binding = self
            .producer_binding
            .as_ref()
            .ok_or(PackageEventError::Mismatch)?;
        if self.digest != ContentDigest::sha256(self.json.as_bytes())
            || binding.privacy != self.privacy
            || binding.capsule_metadata.len() != self.frames.len()
            || binding
                .capsule_metadata
                .iter()
                .zip(&self.frames)
                .any(|(digest, frame)| *digest != frame.capsule.metadata_digest())
            || binding.record_digest != ContentDigest::sha256(&record.encode()?)
        {
            return Err(PackageEventError::Mismatch);
        }
        Ok(())
    }
}

fn frame_error<E: Error + 'static>(segment: usize) -> impl FnOnce(E) -> PackageDetectError {
    move |e| PackageDetectError::Frame {
        segment,
        source: Box::new(e),
    }
}

fn ingest_error(segment: usize) -> impl FnOnce(FileIngestError) -> PackageDetectError {
    move |e| match e {
        FileIngestError::CancellationRequested { .. } => PackageDetectError::Cancelled,
        other => PackageDetectError::Frame {
            segment,
            source: Box::new(other),
        },
    }
}

fn privacy_mask_error(segment: usize) -> impl FnOnce(PrivacyMaskError) -> PackageDetectError {
    move |e| match e {
        PrivacyMaskError::Cancelled => PackageDetectError::Cancelled,
        other => PackageDetectError::Frame {
            segment,
            source: Box::new(other),
        },
    }
}

fn decode_error(segment: usize) -> impl FnOnce(DecodeError) -> PackageDetectError {
    move |e| match e {
        DecodeError::Cancelled => PackageDetectError::Cancelled,
        other => PackageDetectError::Frame {
            segment,
            source: Box::new(other),
        },
    }
}

fn recorded_decode_error(segment: usize) -> impl FnOnce(RecordedDecodeError) -> PackageDetectError {
    move |e| match e {
        RecordedDecodeError::Cancelled => PackageDetectError::Cancelled,
        other => PackageDetectError::Frame {
            segment,
            source: Box::new(other),
        },
    }
}

fn inference_error(segment: usize) -> impl FnOnce(RgbInferenceError) -> PackageDetectError {
    move |e| match e {
        RgbInferenceError::Execution(ExecError::CancellationRequested { .. })
        | RgbInferenceError::Decode(DecodeError::Cancelled) => PackageDetectError::Cancelled,
        other => PackageDetectError::Frame {
            segment,
            source: Box::new(other),
        },
    }
}

fn detection_error(segment: usize) -> impl FnOnce(RgbDetectionError) -> PackageDetectError {
    move |e| match e {
        RgbDetectionError::Cancelled => PackageDetectError::Cancelled,
        other => PackageDetectError::Frame {
            segment,
            source: Box::new(other),
        },
    }
}

fn nonzero_u64(digest: ContentDigest) -> u64 {
    let b = digest.bytes();
    u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]).max(1)
}

fn binding(
    capsule: &SensorCapsule,
    capsule_digest: ContentDigest,
    import_root: ContentDigest,
    permission: ContentDigest,
    segment: usize,
) -> Result<RgbSourceBinding, PackageDetectError> {
    let time = |t: i128| {
        u64::try_from(t).map_err(|_| PackageDetectError::Frame {
            segment,
            source: "capture time outside the unsigned nanosecond range".into(),
        })
    };
    Ok(RgbSourceBinding {
        encoded_sha256: capsule.source_digest.bytes(),
        exposure: capsule_digest.bytes(),
        camera: nonzero_u64(ContentDigest::sha256(capsule.sensor_id.as_str().as_bytes())),
        clock: nonzero_u64(ContentDigest::sha256(
            capsule.clock_basis.as_str().as_bytes(),
        )),
        capture: [
            time(capsule.capture.earliest.0)?,
            time(capsule.capture.latest.0)?,
        ],
        image_domain: import_root.bytes(),
        // No calibration exists for a retained file import: a fixed, explicit sentinel.
        calibration: ContentDigest::sha256(b"fss.package_detection.uncalibrated").bytes(),
        permission_mask: permission.bytes(),
    })
}

/// Decoded RGB of one retained frame: native JPEG color or the declared video transform.
pub(crate) enum FramePixels {
    /// Native JPEG color decode (no mask policy: explicitly unmasked).
    Jpeg(DecodedRgb),
    /// Native JPEG color decode with the sensor's privacy mask applied.
    MaskedJpeg {
        rgb: Vec<u8>,
        receipt: RgbDecodeReceipt,
    },
    /// H.264/H.265 4:2:0 planes through the declared BT.601 limited-range transform.
    Video {
        rgb: Vec<u8>,
        receipt: RgbDecodeReceipt,
    },
}

/// One decoded retained frame ready for inference.
pub(crate) struct DecodedFrame {
    pub(crate) segment: usize,
    pub(crate) capsule: SensorCapsule,
    pub(crate) capsule_digest: ContentDigest,
    pub(crate) dimensions: [u32; 2],
    pub(crate) pixels: FramePixels,
    pub(crate) mask: MaskBinding,
}

/// Retained video picture identities needed to convert and bind its RGB.
pub(crate) struct VideoPicture<'a> {
    pub(crate) segment: u64,
    pub(crate) capsule: &'a SensorCapsule,
    pub(crate) capsule_digest: ContentDigest,
    pub(crate) dimensions: [u32; 2],
    pub(crate) codec_receipt: ContentDigest,
    pub(crate) i420: ContentDigest,
    pub(crate) rgb: Result<Vec<u8>, RecordedDecodeError>,
    pub(crate) mask: MaskBinding,
}

impl DecodedFrame {
    /// Binds converted video RGB to its retained frame receipt.
    pub(crate) fn video(picture: VideoPicture<'_>) -> Result<Self, PackageDetectError> {
        let segment =
            usize::try_from(picture.segment).map_err(|_| PackageDetectError::InvalidRequest)?;
        let rgb = picture.rgb.map_err(frame_error(segment))?;
        let receipt = video_rgb_receipt(
            picture.capsule.source_digest.bytes(),
            picture.codec_receipt,
            picture.i420,
            picture.dimensions,
            &rgb,
        );
        Ok(Self {
            segment,
            capsule: picture.capsule.clone(),
            capsule_digest: picture.capsule_digest,
            dimensions: picture.dimensions,
            pixels: FramePixels::Video { rgb, receipt },
            mask: picture.mask,
        })
    }
    /// Native JPEG RGB decode with `mask` applied before any consumer sees it.
    pub(crate) fn jpeg(
        segment: usize,
        capsule: SensorCapsule,
        capsule_digest: ContentDigest,
        image: DecodedRgb,
        mask: MaskBinding,
    ) -> Result<Self, PackageDetectError> {
        let dimensions = image.dimensions();
        let pixels = match mask
            .mask_rgb_decode(image.pixels(), image.receipt())
            .map_err(frame_error(segment))?
        {
            None => FramePixels::Jpeg(image),
            Some((rgb, receipt)) => FramePixels::MaskedJpeg { rgb, receipt },
        };
        Ok(Self {
            segment,
            capsule,
            capsule_digest,
            dimensions,
            pixels,
            mask,
        })
    }
    /// SHA-256 of the packed RGB the model sees before privacy projection and resize.
    pub(crate) fn rgb_digest(&self) -> ContentDigest {
        let bytes = match &self.pixels {
            FramePixels::Jpeg(image) => image.receipt().rgb_sha256,
            FramePixels::MaskedJpeg { receipt, .. } | FramePixels::Video { receipt, .. } => {
                receipt.rgb_sha256
            }
        };
        ContentDigest::new(DigestAlgorithm::Sha256, bytes)
    }
}

/// Inference and head projection of decoded frames through one verified package.
pub(crate) struct FrameRun<'a> {
    pub(crate) package: &'a RgbDetectorPackage,
    pub(crate) contract: &'a RgbDetectionContract,
    pub(crate) run: RgbRunLimits,
    pub(crate) import_root: ContentDigest,
    pub(crate) budget: RgbDetectionBudget,
    pub(crate) scalar: &'a ScalarExecCx,
    pub(crate) cx: &'a ReplayCx,
}
impl FrameRun<'_> {
    pub(crate) fn infer(
        &mut self,
        d: DecodedFrame,
    ) -> Result<PackageDetectFrame, PackageDetectError> {
        self.infer_with_review(d, None)
    }

    fn infer_with_review(
        &mut self,
        d: DecodedFrame,
        reviewer: Option<&mut review::Reviewer<'_>>,
    ) -> Result<PackageDetectFrame, PackageDetectError> {
        self.cx
            .checkpoint("package_detect:frame")
            .map_err(|_| PackageDetectError::Cancelled)?;
        // The sensor's retained privacy mask is the per-pixel permission: masked pixels are
        // projected out again before the model and screen every detection. Without a policy
        // every pixel is admitted, and that choice is bound into the source binding as a digest.
        let allowed = d
            .mask
            .allowed(d.dimensions)
            .map_err(frame_error(d.segment))?;
        let source = binding(
            &d.capsule,
            d.capsule_digest,
            self.import_root,
            ContentDigest::sha256(&allowed),
            d.segment,
        )?;
        let model = self.package.model();
        let (inference, color) = match &d.pixels {
            FramePixels::Jpeg(image) => (
                model.run_decoded(image, source, &allowed, self.run, self.scalar),
                "jpeg_rgb",
            ),
            FramePixels::MaskedJpeg { rgb, receipt } => (
                model.run_rgb_pixels(rgb, *receipt, source, &allowed, self.run, self.scalar),
                "jpeg_rgb",
            ),
            FramePixels::Video { rgb, receipt } => (
                model.run_rgb_pixels(rgb, *receipt, source, &allowed, self.run, self.scalar),
                VIDEO_RGB_COLOR,
            ),
        };
        let inference = inference.map_err(inference_error(d.segment))?;
        let detections = project_rgb_detections(
            &inference,
            self.contract,
            &allowed,
            &mut self.budget,
            self.scalar,
        )
        .map_err(detection_error(d.segment))?;
        if let Some(reviewer) = reviewer {
            reviewer.observe(&d, &allowed, &inference, &detections, self.cx, self.scalar)?;
        }
        Ok(PackageDetectFrame {
            segment: d.segment,
            capsule: d.capsule,
            capsule_digest: d.capsule_digest,
            color,
            dimensions: d.dimensions,
            inference,
            detections,
        })
    }
}

/// Run a verified package over a retained range. `scalar` owns inference cancellation.
/// Frames are decoded and inferred one at a time; no decoded range is buffered.
/// The source and context must belong to the same deployment; the authority head is checked
/// before and after computation. Immutable callers keep the original owner through
/// [`crate::retained_source::ImmutableRetainedSource::revalidate_snapshot_metadata`] and
/// [`crate::retained_source::ImmutableRetainedSource::revalidate`] before releasing the report.
/// Those final reads share the original allowance. This function never acquires a publisher.
pub fn run_package_detection(
    deployment: &dyn RetainedSource,
    package: &RgbDetectorPackage,
    request: &PackageDetectRequest,
    limits: &PackageDetectLimits,
    cx: &ReplayCx,
    scalar: &ScalarExecCx,
) -> Result<PackageDetectReport, PackageDetectError> {
    run_selected_detection(
        deployment,
        package,
        request,
        limits,
        cx,
        scalar,
        None,
        None,
        |contract, import_root, media_format, frames, privacy| {
            finish_report(
                package,
                request,
                contract,
                import_root,
                media_format,
                frames,
                privacy,
            )
        },
    )
}

// A sparse selection is an internal execution primitive, never a sparse report labelled
// complete. Its caller must partition the outputs into fully observed contiguous bursts.
#[allow(clippy::too_many_arguments)]
fn run_selected_detection<T>(
    deployment: &dyn RetainedSource,
    package: &RgbDetectorPackage,
    request: &PackageDetectRequest,
    limits: &PackageDetectLimits,
    cx: &ReplayCx,
    scalar: &ScalarExecCx,
    selection: Option<&BTreeSet<usize>>,
    mut reviewer: Option<&mut review::Reviewer<'_>>,
    finish: impl FnOnce(
        &RgbDetectionContract,
        ContentDigest,
        String,
        Vec<PackageDetectFrame>,
        MaskBinding,
    ) -> Result<T, PackageDetectError>,
) -> Result<T, PackageDetectError> {
    cx.checkpoint("package_detect:begin")
        .map_err(|_| PackageDetectError::Cancelled)?;
    scalar
        .checkpoint("package_detect:begin")
        .map_err(|_| PackageDetectError::Cancelled)?;
    if request.segment_count == 0
        || request.segment_count > MAX_PACKAGE_DETECT_FRAMES
        || request
            .first_segment
            .checked_add(request.segment_count)
            .is_none()
    {
        return Err(PackageDetectError::InvalidRequest);
    }
    let end = request.first_segment + request.segment_count;
    if selection.is_some_and(|segments| {
        segments
            .iter()
            .any(|segment| *segment < request.first_segment || *segment >= end)
    }) {
        return Err(PackageDetectError::InvalidRequest);
    }
    let mut admission = FrameAdmission::new(selection);
    let owned;
    let contract: &RgbDetectionContract = match request.minimum_score_ppm {
        None => package.contract(),
        Some(ppm) => {
            owned = package
                .contract_with_threshold(ppm)
                .map_err(frame_error(request.first_segment))?;
            &owned
        }
    };
    let first = request.first_segment;
    validate_source_owner(deployment, cx, first)?;
    let retained = RetainedFileImport::open(deployment, request.import_identity, limits.read, cx)
        .map_err(ingest_error(first))?;
    let end = first + request.segment_count;
    if end > retained.manifest().segment_spans.len() {
        return Err(PackageDetectError::InvalidRequest);
    }
    let media_format = retained.manifest().format.clone();
    let import_root = retained.import_root();
    let (first_capsule, _) =
        source_capsule(deployment, &retained, first).map_err(recorded_decode_error(first))?;
    let privacy =
        current_mask(deployment, &first_capsule.sensor_id).map_err(privacy_mask_error(first))?;
    let mut run = FrameRun {
        package,
        contract,
        run: limits.run,
        import_root,
        budget: RgbDetectionBudget::new(
            limits.detection_work_units,
            limits.detection_scratch_bytes,
        ),
        scalar,
        cx,
    };
    let mut infer = |frame| run.infer_with_review(frame, reviewer.as_deref_mut());
    let mut frames = Vec::with_capacity(request.segment_count);
    match media_format.as_str() {
        "mjpeg" | "avimjpeg" => {
            let mut budget = DecodeBudget::new(limits.jpeg_work_units);
            let mut chunks = super::VerifiedChunkCache::default();
            for segment in first..end {
                if !admission.admit(segment)? {
                    continue;
                }
                let (capsule, capsule_digest) = source_capsule(deployment, &retained, segment)
                    .map_err(recorded_decode_error(segment))?;
                let bytes = retained
                    .read_segment_cached(deployment, segment, limits.read, cx, &mut chunks)
                    .map_err(ingest_error(segment))?;
                let image = decode_rgb(
                    &bytes,
                    capsule.source_digest.bytes(),
                    request.interpretation,
                    limits.jpeg,
                    &mut budget,
                )
                .map_err(decode_error(segment))?;
                if capsule.sensor_id != first_capsule.sensor_id {
                    return Err(PackageDetectError::InvalidRequest);
                }
                frames.push(infer(DecodedFrame::jpeg(
                    segment,
                    capsule,
                    capsule_digest,
                    image,
                    privacy.clone(),
                )?)?);
            }
        }
        "annexb" | "mp4avc" | "mkvavc" | "flvavc" => {
            let h264 = DecoderLimits {
                max_pictures: request.segment_count as u64,
                ..limits.h264
            };
            let mut range = RecordedH264Range::open(
                deployment,
                RecordedH264Request {
                    import_identity: request.import_identity,
                    first_segment: first,
                    segment_count: request.segment_count,
                    interpretation: request.interpretation,
                    read_limits: limits.read,
                    decoder_limits: h264,
                },
                cx,
            )
            .map_err(recorded_decode_error(first))?;
            while let Some(frame) = range
                .next_frame(deployment, cx)
                .map_err(recorded_decode_error(first))?
            {
                let r = frame.receipt();
                let segment = usize::try_from(r.segment_index())
                    .map_err(|_| PackageDetectError::InvalidRequest)?;
                if !admission.admit(segment)? {
                    continue;
                }
                frames.push(infer(DecodedFrame::video(VideoPicture {
                    segment: r.segment_index(),
                    capsule: r.capsule(),
                    capsule_digest: r.capsule_digest(),
                    dimensions: r.dimensions(),
                    codec_receipt: r.digest(),
                    i420: r.i420_sha256(),
                    rgb: frame.to_rgb(),
                    mask: frame.mask().clone(),
                })?)?);
            }
        }
        "hevc" | "mp4hevc" | "mkvhevc" => {
            let h265 = H265DecoderLimits {
                max_pictures: request.segment_count as u64,
                ..limits.h265
            };
            let mut range = RecordedH265Range::open(
                deployment,
                RecordedH265Request {
                    import_identity: request.import_identity,
                    first_segment: first,
                    segment_count: request.segment_count,
                    interpretation: request.interpretation,
                    read_limits: limits.read,
                    decoder_limits: h265,
                },
                cx,
            )
            .map_err(recorded_decode_error(first))?;
            while let Some(frame) = range
                .next_frame(deployment, cx)
                .map_err(recorded_decode_error(first))?
            {
                let r = frame.receipt();
                let segment = usize::try_from(r.segment_index())
                    .map_err(|_| PackageDetectError::InvalidRequest)?;
                if !admission.admit(segment)? {
                    continue;
                }
                frames.push(infer(DecodedFrame::video(VideoPicture {
                    segment: r.segment_index(),
                    capsule: r.capsule(),
                    capsule_digest: r.capsule_digest(),
                    dimensions: r.dimensions(),
                    codec_receipt: r.digest(),
                    i420: r.i420_sha256(),
                    rgb: frame.to_rgb(),
                    mask: frame.mask().clone(),
                })?)?);
            }
        }
        _ => return Err(PackageDetectError::InvalidRequest),
    }
    admission.finish()?;
    let result = finish(contract, import_root, media_format, frames, privacy)?;
    validate_source_owner(deployment, cx, first)?;
    cx.checkpoint("package_detect:complete")
        .map_err(|_| PackageDetectError::Cancelled)?;
    scalar
        .checkpoint("package_detect:complete")
        .map_err(|_| PackageDetectError::Cancelled)?;
    Ok(result)
}

fn validate_source_owner(
    deployment: &dyn RetainedSource,
    cx: &ReplayCx,
    segment: usize,
) -> Result<(), PackageDetectError> {
    if cx.root_dir() != deployment.root() || !cx.io_authority().is_valid() {
        return Err(PackageDetectError::Frame {
            segment,
            source: "source context does not own this deployment".into(),
        });
    }
    deployment.verify_read_head().map_err(frame_error(segment))
}

// Shared canonical rendering: ordinary detection and every sentinel burst use identical bytes.
pub(in crate::ingest) fn finish_report(
    package: &RgbDetectorPackage,
    request: &PackageDetectRequest,
    contract: &RgbDetectionContract,
    import_root: ContentDigest,
    media_format: String,
    frames: Vec<PackageDetectFrame>,
    privacy: MaskBinding,
) -> Result<PackageDetectReport, PackageDetectError> {
    let json = render(package, request, contract, &media_format, &frames, &privacy)
        .map_err(|_| PackageDetectError::InvalidRequest)?;
    let mut report = PackageDetectReport {
        import_identity: request.import_identity,
        import_root,
        media_format,
        first_segment: request.first_segment,
        segment_count: request.segment_count,
        minimum_score_ppm: contract.spec().minimum_score_ppm,
        contract: contract.digest(),
        digest: ContentDigest::sha256(json.as_bytes()),
        json,
        frames,
        privacy,
        producer_binding: None,
    };
    // Seal the actual computation before exposing any mutable report fields. Neither a
    // caller-recomputed JSON hash nor genuine results transplanted from another frame can
    // manufacture this binding. Reuse the existing canonical record encoding; no durable
    // format or honest report identity changes.
    let record = PackageDetectionRecord::from_native_report_fields(package, &report)
        .map_err(frame_error(request.first_segment))?;
    let record_bytes = record
        .encode()
        .map_err(frame_error(request.first_segment))?;
    report.producer_binding = Some(PackageDetectProducerBinding {
        record_digest: ContentDigest::sha256(&record_bytes),
        capsule_metadata: report
            .frames
            .iter()
            .map(|frame| frame.capsule.metadata_digest())
            .collect(),
        privacy: report.privacy.clone(),
    });
    Ok(report)
}

// Enforce exact selected identities before RGB conversion/inference, including when a video
// decoder emits display order rather than segment order. Duplicates cannot spend extra budget;
// missing selected pictures (including suppressed CRA leading pictures) refuse the whole run.
struct FrameAdmission<'a> {
    selection: Option<&'a BTreeSet<usize>>,
    seen: BTreeSet<usize>,
}
impl<'a> FrameAdmission<'a> {
    fn new(selection: Option<&'a BTreeSet<usize>>) -> Self {
        Self {
            selection,
            seen: BTreeSet::new(),
        }
    }
    fn admit(&mut self, segment: usize) -> Result<bool, PackageDetectError> {
        let Some(selection) = self.selection else {
            return Ok(true);
        };
        if !selection.contains(&segment) {
            return Ok(false);
        }
        if !self.seen.insert(segment) {
            return Err(PackageDetectError::Frame {
                segment,
                source: "selected picture was emitted more than once".into(),
            });
        }
        Ok(true)
    }
    fn finish(&self) -> Result<(), PackageDetectError> {
        if let Some(selection) = self.selection
            && let Some(segment) = selection.difference(&self.seen).next()
        {
            return Err(PackageDetectError::Frame {
                segment: *segment,
                source:
                    "selected sentinel picture was not decoded; no complete burst report exists"
                        .into(),
            });
        }
        Ok(())
    }
}

pub(super) fn json_string(value: &str) -> String {
    let mut out = String::from("\"");
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn render(
    package: &RgbDetectorPackage,
    request: &PackageDetectRequest,
    contract: &RgbDetectionContract,
    media_format: &str,
    frames: &[PackageDetectFrame],
    privacy: &MaskBinding,
) -> Result<String, fmt::Error> {
    let spec = contract.spec();
    let mut s = String::new();
    write!(
        s,
        "{{\"schema\":\"{PACKAGE_DETECTION_REPORT_SCHEMA}\",\"package_digest\":\"{}\",\"manifest_digest\":\"{}\",\"model_id\":{},\"generation\":{},\"model_digest\":\"{}\",\"graph_digest\":\"{}\",\"contract_digest\":\"{}\",\"source_import\":\"{}\",\"media_format\":{},\"first_segment\":{},\"segment_count\":{},\"privacy_mask\":{},\"minimum_score_ppm\":{},\"nms_iou_ppm\":{},\"box_subpixels\":{},\"labels\":[",
        package.archive_digest(),
        package.manifest_digest(),
        json_string(package.manifest().model_id().as_str()),
        json_string(package.manifest().generation().as_str()),
        package.model().digest(),
        package.graph_digest(),
        contract.digest(),
        request.import_identity,
        json_string(media_format),
        request.first_segment,
        request.segment_count,
        privacy.to_json(),
        spec.minimum_score_ppm,
        spec.nms_iou_ppm,
        super::detections::BOX_SUBPIXELS
    )?;
    for (i, label) in spec.labels.iter().enumerate() {
        if i != 0 {
            s.push(',');
        }
        s.push_str(&json_string(label));
    }
    s.push_str("],\"frames\":[");
    for (i, f) in frames.iter().enumerate() {
        if i != 0 {
            s.push(',');
        }
        let c = &f.capsule;
        let g = f.detections.geometry();
        let suppressed = f
            .detections
            .candidates()
            .iter()
            .filter(|c| c.suppressed_by.is_some())
            .count();
        write!(
            s,
            "{{\"segment\":{},\"capsule_id\":{},\"capsule_digest\":\"{}\",\"sensor_id\":{},\"sequence\":{},\"capture\":{{\"earliest_ns\":\"{}\",\"latest_ns\":\"{}\",\"clock_basis\":{},\"gap_before\":{}}},\"color\":\"{}\",\"dimensions\":[{},{}],\"letterbox\":{{\"image\":[{},{}],\"left\":{},\"top\":{}}},\"inference_identity\":\"{}\",\"input_digest\":\"{}\",\"output_digest\":\"{}\",\"executed_macs\":{},\"detection_report_digest\":\"{}\",\"rows\":{},\"candidates\":{},\"suppressed\":{},\"detections\":[",
            f.segment,
            json_string(c.capsule_id.as_str()),
            f.capsule_digest,
            json_string(c.sensor_id.as_str()),
            c.sequence,
            c.capture.earliest.0,
            c.capture.latest.0,
            json_string(c.clock_basis.as_str()),
            c.gap_before,
            f.color,
            f.dimensions[0],
            f.dimensions[1],
            g.image_width,
            g.image_height,
            g.left,
            g.top,
            f.inference.identity(),
            f.inference.input_digest(),
            f.inference.output_digest(),
            f.inference.executed_macs(),
            f.detections.digest(),
            f.detections.rows().len(),
            f.detections.candidates().len(),
            suppressed
        )?;
        for (j, d) in f.detections.detections().iter().enumerate() {
            if j != 0 {
                s.push(',');
            }
            let label = spec.labels.get(d.class_index()).map_or("", String::as_str);
            write!(
                s,
                "{{\"row\":{},\"class_index\":{},\"label\":{},\"score\":{},\"bounds_subpixel\":[{},{},{},{}],\"clipped\":{}}}",
                d.row(),
                d.class_index(),
                json_string(label),
                d.score(),
                d.bounds()[0],
                d.bounds()[1],
                d.bounds()[2],
                d.bounds()[3],
                d.clipped()
            )?;
        }
        s.push_str("]}");
    }
    s.push_str("],\"complete\":true,\"model_outputs\":\"uncalibrated\",\"quality_claim\":\"none\",\"absence_certifiable\":false,\"effects_authorized\":false}\n");
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fss_codec_mjpeg::DecodeError;

    /// Minimal synthetic baseline 4:4:4 YCbCr JPEG encoder for testing default work bounds on
    /// full 4MP UniFi G4 dimensions (2688x1512) without external crates.
    fn synthetic_444_jpeg(width: u16, height: u16) -> Vec<u8> {
        let mut out = vec![0xff, 0xd8];
        let push_seg = |buf: &mut Vec<u8>, marker: u8, payload: &[u8]| {
            buf.extend_from_slice(&[0xff, marker]);
            buf.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
            buf.extend_from_slice(payload);
        };
        let mut dqt = vec![8_u8; 65];
        dqt[0] = 0;
        push_seg(&mut out, 0xdb, &dqt);
        // DC Huffman: 1 symbol of length 1 -> code 0 = category 0 (zero diff).
        // AC Huffman: 1 symbol of length 1 -> code 0 = EOB (0x00).
        let mut dht = vec![0_u8; 17];
        dht[1] = 1;
        dht.push(0);
        let mut ac = vec![0_u8; 17];
        ac[0] = 0x10;
        ac[1] = 1;
        ac.push(0);
        dht.extend_from_slice(&ac);
        push_seg(&mut out, 0xc4, &dht);
        let mut sof = vec![8];
        sof.extend_from_slice(&height.to_be_bytes());
        sof.extend_from_slice(&width.to_be_bytes());
        sof.push(3);
        sof.extend_from_slice(&[1, 0x11, 0, 2, 0x11, 0, 3, 0x11, 0]);
        push_seg(&mut out, 0xc0, &sof);
        push_seg(&mut out, 0xda, &[3, 1, 0, 2, 0, 3, 0, 0, 63, 0]);
        // Each block takes 2 zero bits (DC cat 0 + AC EOB), 3 blocks/MCU = 6 zero bits/MCU.
        let mcus = usize::from(width).div_ceil(8) * usize::from(height).div_ceil(8);
        let total_bits = mcus * 6;
        let full_bytes = total_bits / 8;
        let rem_bits = total_bits % 8;
        out.resize(out.len() + full_bytes, 0);
        if rem_bits != 0 {
            // Pad remaining low bits with 1s per JPEG byte alignment rule.
            out.push((1_u8 << (8 - rem_bits)) - 1);
        }
        out.extend_from_slice(&[0xff, 0xd9]);
        out
    }

    #[test]
    fn default_limits_admit_2688x1512_444_jpeg_without_budget_exhaustion() -> Result<(), DecodeError>
    {
        let limits = PackageDetectLimits::default();
        assert!(limits.jpeg_work_units >= limits.jpeg.rgb_work_bound());
        let bytes = synthetic_444_jpeg(2688, 1512);
        let digest = ContentDigest::sha256(&bytes).bytes();
        let mut budget = DecodeBudget::new(limits.jpeg_work_units);
        let decoded = decode_rgb(
            &bytes,
            digest,
            ComponentInterpretation::YCbCr,
            limits.jpeg,
            &mut budget,
        )?;
        assert_eq!(decoded.dimensions(), [2688, 1512]);
        assert_eq!(decoded.receipt().mcus, 63_504);
        assert_eq!(decoded.receipt().entropy_blocks, 190_512);
        assert!(budget.used() > 1_480_000_000);
        assert!(budget.used() <= limits.jpeg_work_units);

        // Explicit tiny caller override still exhausts and fails closed.
        let mut tiny = DecodeBudget::new(100_000);
        assert!(matches!(
            decode_rgb(
                &bytes,
                digest,
                ComponentInterpretation::YCbCr,
                limits.jpeg,
                &mut tiny,
            ),
            Err(DecodeError::BudgetExhausted)
        ));
        Ok(())
    }
}
