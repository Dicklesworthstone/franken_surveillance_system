#![forbid(unsafe_code)]
//! Operator commands using the same retained-source and canonical codec path as the library.

use super::{ParseResult, RunResult, Values, malformed, number, text, value, write_new};
use fss_codec_jpeg_encode::EncodeBudget;
use fss_core::{CanonicalEncode, ContentDigest, SensorCapsule};
use fss_reference::ingest::pixel_change::{
    PixelChangeConfig, PixelChangeDetector, PixelChangeError, PixelChangeObservation,
    PixelChangeStatistics, VideoPixelChangeObservation,
};
use fss_reference::ingest::recorded_decode::h264::{
    DecoderLimits, MAX_H264_RANGE_SEGMENTS, RecordedH264Frame, RecordedH264Range,
    RecordedH264Request,
};
use fss_reference::ingest::recorded_decode::h265::{
    DecoderLimits as H265DecoderLimits, RecordedH265Frame, RecordedH265Range, RecordedH265Request,
};
use fss_reference::ingest::recorded_decode::video_budget::{
    RecordedVideoDecodeBudget, VIDEO_DECODE_WORK_MODEL,
};
use fss_reference::ingest::recorded_decode::window::{DecodedOutputWindow, FrameWindowSelector};
use fss_reference::ingest::recorded_decode::{
    ComponentInterpretation, DecodeBudget, DecodeLimits, RecordedDecodeError,
    RecordedDecodeRequest, RecordedFrame,
};
use fss_reference::ingest::{RetainedFileImport, RetainedReadLimits};
use fss_reference::{ReferenceDeployment, ReplayCx};
use std::io::Write;
use std::path::{Path, PathBuf};

#[path = "frame_range.rs"]
mod frame_range;
#[path = "gray_matroska_stream.rs"]
mod gray_matroska_stream;
#[path = "jpeg_stream.rs"]
mod jpeg_stream;
#[path = "output_window.rs"]
mod output_window;
#[path = "pgm_stream.rs"]
mod pgm_stream;

#[path = "export_options.rs"]
mod export_options;
#[path = "movie_export.rs"]
mod movie_export;
#[path = "movie_output.rs"]
mod movie_output;
#[path = "movie_timing.rs"]
mod movie_timing;
use export_options::{ExportOptions, MatroskaTiming};

const MAX_SCAN_FRAMES: usize = 128;

#[derive(Clone, Copy, Debug)]
enum FrameMode {
    Decode,
    Read,
    Verify,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OutputFormat {
    Pgm,
    Mjpeg,
    GrayMatroska,
}

#[derive(Debug)]
pub(super) struct FrameAction {
    mode: FrameMode,
    request: RecordedDecodeRequest,
    /// Contiguous JPEG frames, or native video access units beginning at an IDR/IRAP.
    segment_count: usize,
    work_units: u64,
    export: ExportOptions,
    receipt_output: Option<PathBuf>,
    output_window: Option<DecodedOutputWindow>,
}

#[derive(Debug)]
pub(super) struct MotionAction {
    request: RecordedDecodeRequest,
    frame_count: usize,
    work_units: u64,
    maximum_comparisons: u64,
    thresholds: PixelChangeConfig,
    report_output: PathBuf,
}

#[derive(Debug)]
pub(super) enum Action {
    Frame(FrameAction),
    Motion(MotionAction),
    MovieExport(movie_export::Action),
}
impl Action {
    pub(super) fn identity(&self) -> ContentDigest {
        match self {
            Self::Frame(a) => a.request.import_identity,
            Self::Motion(a) => a.request.import_identity,
            Self::MovieExport(a) => a.identity(),
        }
    }
    pub(super) fn name(&self) -> &'static str {
        match self {
            Self::Frame(a) => match a.mode {
                FrameMode::Decode => "decode",
                FrameMode::Read => "read-decoded",
                FrameMode::Verify => "verify-decoded",
            },
            Self::Motion(_) => "motion",
            Self::MovieExport(_) => "export-movie",
        }
    }
}

pub(super) fn is_command(command: &str) -> bool {
    matches!(
        command,
        "decode" | "read-decoded" | "verify-decoded" | "motion" | "export-movie"
    )
}

pub(super) fn accepts_option(command: &str, option: &str) -> bool {
    if command == "export-movie" {
        return movie_export::accepts_option(option);
    }
    if !is_command(command) {
        return false;
    }
    matches!(
        option,
        "--interpretation" | "--max-pixels" | "--max-dimension" | "--max-markers"
    ) || (command != "read-decoded" && option == "--work-units")
        || (command != "motion"
            && matches!(
                option,
                "--segment"
                    | "--segment-count"
                    | "--output"
                    | "--receipt-out"
                    | "--output-format"
                    | "--jpeg-quality"
                    | "--encode-work-units"
                    | "--output-window-ns"
                    | "--output-clock-basis"
                    | "--output-rate"
                    | "--max-output-bytes"
            ))
        || (command == "motion"
            && matches!(
                option,
                "--start-segment"
                    | "--frame-count"
                    | "--pixel-delta"
                    | "--minimum-changed-pixels"
                    | "--minimum-changed-ppm"
                    | "--max-comparisons"
                    | "--report-out"
            ))
}

pub(super) fn parse(
    command: &str,
    identity: ContentDigest,
    read_limits: RetainedReadLimits,
    values: &Values,
) -> ParseResult<Action> {
    if command == "export-movie" {
        return movie_export::parse(identity, read_limits, values).map(Action::MovieExport);
    }
    let interpretation = match text(values, "--interpretation")? {
        "gray" => ComponentInterpretation::Grayscale,
        "ycbcr" => ComponentInterpretation::YCbCr,
        _ => return Err(malformed("interpretation must be explicitly gray or ycbcr")),
    };
    let decode_limits = parse_decode_limits(read_limits, values)?;
    let request = RecordedDecodeRequest {
        import_identity: identity,
        segment_index: number(
            values,
            if command == "motion" {
                "--start-segment"
            } else {
                "--segment"
            },
            None,
        )?,
        interpretation,
        read_limits,
        decode_limits,
    };
    if command == "motion" {
        let frame_count: usize = number(values, "--frame-count", None)?;
        if frame_count == 0
            || frame_count > MAX_SCAN_FRAMES
            || request.segment_index.checked_add(frame_count).is_none()
        {
            return Err(malformed(
                "frame count must be 1..128 and its source range must not overflow",
            ));
        }
        let default_work = decode_limits
            .luma_work_bound()
            .saturating_mul(frame_count as u64);
        let work_units = number(values, "--work-units", Some(default_work))?;
        let thresholds = PixelChangeConfig {
            minimum_delta: number(values, "--pixel-delta", None)?,
            minimum_changed_pixels: number(values, "--minimum-changed-pixels", None)?,
            minimum_changed_fraction_ppm: number(values, "--minimum-changed-ppm", Some(0))?,
        };
        thresholds.validate().map_err(|_| {
            malformed("pixel-change thresholds must be positive and fraction <=1000000 ppm")
        })?;
        Ok(Action::Motion(MotionAction {
            request,
            frame_count,
            work_units,
            thresholds,
            maximum_comparisons: number(values, "--max-comparisons", Some(64_000_000_u64))?,
            report_output: PathBuf::from(value(values, "--report-out")?),
        }))
    } else {
        let mode = match command {
            "decode" => FrameMode::Decode,
            "read-decoded" => FrameMode::Read,
            "verify-decoded" => FrameMode::Verify,
            _ => return Err(malformed("unsupported decoded-frame operation")),
        };
        let segment_count: usize = number(values, "--segment-count", Some(1))?;
        if segment_count == 0
            || segment_count > MAX_H264_RANGE_SEGMENTS
            || request.segment_index.checked_add(segment_count).is_none()
        {
            return Err(malformed(
                "segment count must be 1..1024 and its source range must not overflow",
            ));
        }
        let default_work = decode_limits
            .luma_work_bound()
            .saturating_mul(segment_count as u64);
        let work_units = number(values, "--work-units", Some(default_work))?;
        if segment_count > 1 && values.contains_key("--receipt-out") {
            return Err(malformed(
                "--receipt-out requires a single JPEG frame, not a range",
            ));
        }
        let export = ExportOptions::parse(values)?;
        if export.maximum_output_bytes.is_some()
            && !matches!(mode, FrameMode::Decode)
            && export.output_format == OutputFormat::Pgm
            && segment_count == 1
        {
            return Err(malformed(
                "read/verify output byte bounds require mjpeg, gray-mkv or a JPEG range",
            ));
        }
        Ok(Action::Frame(FrameAction {
            mode,
            request,
            segment_count,
            work_units,
            export,
            receipt_output: values.get("--receipt-out").map(PathBuf::from),
            output_window: output_window::parse(values)?,
        }))
    }
}

fn parse_decode_limits(
    read_limits: RetainedReadLimits,
    values: &Values,
) -> ParseResult<DecodeLimits> {
    let defaults = DecodeLimits::default();
    let decode_limits = DecodeLimits {
        maximum_bytes: usize::try_from(
            read_limits
                .max_segment_bytes
                .min(defaults.maximum_bytes as u64),
        )
        .map_err(|_| malformed("compressed segment limit cannot be represented"))?,
        maximum_dimension: number(values, "--max-dimension", Some(defaults.maximum_dimension))?,
        maximum_pixels: number(values, "--max-pixels", Some(defaults.maximum_pixels))?,
        maximum_markers: number(values, "--max-markers", Some(defaults.maximum_markers))?,
    };
    if decode_limits.maximum_dimension == 0
        || decode_limits.maximum_dimension > 4096
        || decode_limits.maximum_pixels == 0
        || decode_limits.maximum_pixels > 4_194_304
        || decode_limits.maximum_markers == 0
        || decode_limits.maximum_markers > 4096
    {
        return Err(malformed(
            "positive codec limits required: dimension <=4096, pixels <=4194304, markers <=4096",
        ));
    }
    Ok(decode_limits)
}

pub(super) fn run(
    action: &Action,
    retained: &RetainedFileImport,
    deployment: &mut ReferenceDeployment,
    root: &Path,
    cx: &ReplayCx,
    out: &mut impl Write,
) -> RunResult<()> {
    match action {
        Action::Frame(action)
            if matches!(
                retained.manifest().format.as_str(),
                "annexb" | "mp4avc" | "mkvavc" | "flvavc"
            ) =>
        {
            run_video_decode(action, retained, false, deployment, root, cx, out)
        }
        Action::Frame(action)
            if matches!(
                retained.manifest().format.as_str(),
                "hevc" | "mp4hevc" | "mkvhevc"
            ) =>
        {
            run_video_decode(action, retained, true, deployment, root, cx, out)
        }
        Action::Frame(action) if action.segment_count > 1 => {
            run_jpeg_range(action, retained, deployment, root, cx, out)
        }
        Action::Frame(action) => run_frame(action, retained, deployment, root, cx, out),
        Action::Motion(action) => run_motion(action, retained, deployment, root, cx, out),
        Action::MovieExport(action) => {
            movie_export::run(action, retained, deployment, root, cx, out)
        }
    }
}

/// Exact retained selection pins for downstream scene matching. This exposes metadata,
/// not source pixels, and never changes the source clock or sensor identity.
fn source_selection_lines(
    out: &mut impl Write,
    import: ContentDigest,
    segment: u64,
    capsule: &SensorCapsule,
) -> RunResult<()> {
    let capsule_digest = ContentDigest::sha256(&capsule.try_canonical_bytes()?);
    writeln!(out, "source_import_identity={import}")?;
    writeln!(out, "source_segment={segment}")?;
    writeln!(out, "source_capsule_digest={capsule_digest}")?;
    writeln!(out, "source_encoded_digest={}", capsule.source_digest)?;
    writeln!(out, "source_sensor_id={}", capsule.sensor_id)?;
    writeln!(out, "source_stream_id={}", capsule.stream_id)?;
    writeln!(out, "source_clock_basis={}", capsule.clock_basis)?;
    Ok(())
}

fn load_jpeg_frame(
    mode: FrameMode,
    deployment: &mut ReferenceDeployment,
    request: &RecordedDecodeRequest,
    budget: &mut DecodeBudget<'_>,
    cx: &ReplayCx,
) -> RunResult<RecordedFrame> {
    let frame = match mode {
        FrameMode::Decode => RecordedFrame::decode_and_publish(deployment, request, budget, cx)?,
        FrameMode::Read | FrameMode::Verify => RecordedFrame::open(deployment, request, cx)?,
    };
    if matches!(mode, FrameMode::Verify) {
        frame.verify_by_replay(deployment, request, budget, cx)?;
    }
    Ok(frame)
}

fn run_frame(
    action: &FrameAction,
    retained: &RetainedFileImport,
    deployment: &mut ReferenceDeployment,
    root: &Path,
    cx: &ReplayCx,
    out: &mut impl Write,
) -> RunResult<()> {
    if action.export.maximum_output_bytes.is_some()
        && action.export.output_format == OutputFormat::Pgm
    {
        return Err(std::io::Error::other(
            "PGM --max-output-bytes requires native video or a JPEG range",
        )
        .into());
    }
    let mut selection = output_window::prepare(action, retained)?;
    let mut image_export = if action.export.output_format != OutputFormat::Pgm {
        prepare_video_export(action, root, cx)?
    } else {
        None
    };
    let mut budget = DecodeBudget::new(action.work_units);
    let frame = load_jpeg_frame(action.mode, deployment, &action.request, &mut budget, cx)?;
    if let Some(selector) = &mut selection {
        let capsule = frame.receipt().capsule();
        selector.observe(
            0,
            action.request.segment_index as u64,
            capsule,
            ContentDigest::sha256(&capsule.try_canonical_bytes()?),
            cx.is_cancelled(),
        )?;
    }
    // A single JPEG outside the requested interval is an empty selection, not a successful
    // zero-frame output. Finalize this decision before any image or receipt file is created.
    let selection_receipt = output_window::finish(selection, 1, cx)?;
    if action.export.output_format != OutputFormat::Pgm {
        let cancelled = || cx.is_cancelled();
        let mut encode_budget =
            EncodeBudget::with_cancellation_probe(action.export.encode_work_units, &cancelled);
        let result = (|| {
            if let Some(export) = &mut image_export {
                export.frame(
                    jpeg_stream::FrameInput {
                        dimensions: frame.receipt().dimensions(),
                        pixels: frame.pixels(),
                        luma_sha256: frame.receipt().codec().luma_sha256,
                        decode_receipt: frame.receipt().digest()?,
                    },
                    &mut encode_budget,
                    cx,
                )?;
            }
            finish_video_export(image_export, cx, out)
        })();
        encode_usage_lines(&action.export, &encode_budget, result.is_ok(), out)?;
        result?;
    } else if let Some(path) = &action.export.output {
        let bytes = frame.pgm_bytes();
        write_new(path, &bytes, root, cx)?;
        writeln!(out, "pgm_sha256={}", ContentDigest::sha256(&bytes))?;
    }
    if let Some(path) = &action.receipt_output {
        write_new(path, &frame.receipt().encoded()?, root, cx)?;
    }
    output_window::report(
        action.output_window.as_ref(),
        selection_receipt.as_ref(),
        out,
    )?;
    let receipt = frame.receipt();
    let [width, height] = receipt.dimensions();
    writeln!(out, "decode_identity={}", receipt.identity())?;
    writeln!(out, "decode_root={}", frame.publication_root())?;
    writeln!(out, "decode_receipt_digest={}", receipt.digest()?)?;
    writeln!(
        out,
        "decode_authority_sequence={}",
        frame.authority_anchor().commit_sequence
    )?;
    source_selection_lines(
        out,
        action.request.import_identity,
        action.request.segment_index as u64,
        receipt.capsule(),
    )?;
    writeln!(out, "source_capsule={}", receipt.capsule().capsule_id)?;
    writeln!(
        out,
        "capture_earliest_ns={}",
        receipt.capsule().capture.earliest.0
    )?;
    writeln!(
        out,
        "capture_latest_ns={}",
        receipt.capsule().capture.latest.0
    )?;
    writeln!(out, "clock_basis={}", receipt.capsule().clock_basis)?;
    writeln!(
        out,
        "width={width}\nheight={height}\npixel_format=jpeg_full_range_y"
    )?;
    writeln!(
        out,
        "luma_sha256={}",
        fss_core::ContentDigest::new(
            fss_core::DigestAlgorithm::Sha256,
            receipt.codec().luma_sha256
        )
    )?;
    writeln!(
        out,
        "decoder_identity={}",
        fss_core::ContentDigest::new(fss_core::DigestAlgorithm::Sha256, receipt.codec().decoder)
    )?;
    writeln!(out, "recorded_decode_work_units={}", receipt.work_units())?;
    privacy_lines(out, receipt.mask_policy(), receipt.mask_binding())?;
    writeln!(out, "this_request_decode_work_units={}", budget.used())?;
    writeln!(
        out,
        "replay_verified={}",
        matches!(action.mode, FrameMode::Verify)
    )?;
    writeln!(out, "decode_complete=true")?;
    Ok(())
}

struct JpegRangeOutput<'a, W: Write> {
    selection: Option<FrameWindowSelector>,
    export: Option<FrameExport>,
    out: &'a mut W,
    selected: usize,
}

/// Each JPEG keeps its own custody/receipt. Only complete traversal can finalize the export;
/// a later refusal leaves earlier retained frames valid but never certifies the private prefix.
fn run_jpeg_range(
    action: &FrameAction,
    retained: &RetainedFileImport,
    deployment: &mut ReferenceDeployment,
    root: &Path,
    cx: &ReplayCx,
    out: &mut impl Write,
) -> RunResult<()> {
    let cancelled = || cx.is_cancelled();
    let mut budget = DecodeBudget::with_cancellation_probe(action.work_units, &cancelled);
    let mut encode_budget =
        EncodeBudget::with_cancellation_probe(action.export.encode_work_units, &cancelled);
    let result: RunResult<(usize, usize)> = (|| {
        cx.checkpoint("file_cli:jpeg_range")?;
        if !matches!(retained.manifest().format.as_str(), "mjpeg" | "avimjpeg") {
            return Err(RecordedDecodeError::UnsupportedMedia.into());
        }
        if action.receipt_output.is_some() {
            return Err(std::io::Error::other(
                "--receipt-out requires a single JPEG frame, not a range",
            )
            .into());
        }
        let range = frame_range::FrameRange::new(
            action.request.segment_index,
            action.segment_count,
            retained.manifest().segment_spans.len(),
        )?;
        let state = JpegRangeOutput {
            selection: output_window::prepare(action, retained)?,
            export: prepare_video_export(action, root, cx)?,
            out: &mut *out,
            selected: 0,
        };
        range.run(
            &mut budget,
            state,
            |segment, budget| {
                cx.checkpoint("file_cli:jpeg_range_load")?;
                let mut request = action.request.clone();
                request.segment_index = segment;
                load_jpeg_frame(action.mode, deployment, &request, budget, cx)
            },
            |state, ordinal, segment, frame| {
                cx.checkpoint("file_cli:jpeg_range_frame")?;
                let receipt = frame.receipt();
                if let Some(selector) = &mut state.selection
                    && !selector.observe(
                        ordinal as u64,
                        segment as u64,
                        receipt.capsule(),
                        ContentDigest::sha256(&receipt.capsule().try_canonical_bytes()?),
                        cx.is_cancelled(),
                    )?
                {
                    return Ok(());
                }
                if let Some(export) = &mut state.export {
                    export.frame(
                        jpeg_stream::FrameInput {
                            dimensions: receipt.dimensions(),
                            pixels: frame.pixels(),
                            luma_sha256: receipt.codec().luma_sha256,
                            decode_receipt: receipt.digest()?,
                        },
                        &mut encode_budget,
                        cx,
                    )?;
                }
                jpeg_range_frame_lines(action, &frame, ordinal, segment, state.out)?;
                state.selected += 1;
                Ok(())
            },
            |state, processed| {
                cx.checkpoint("file_cli:jpeg_range_complete")?;
                let selection_receipt =
                    output_window::finish(state.selection, processed as u64, cx)?;
                finish_video_export(state.export, cx, state.out)?;
                output_window::report(
                    action.output_window.as_ref(),
                    selection_receipt.as_ref(),
                    state.out,
                )?;
                Ok((processed, state.selected))
            },
        )
    })();
    encode_usage_lines(&action.export, &encode_budget, result.is_ok(), out)?;
    writeln!(
        out,
        "jpeg_range_first_segment={}",
        action.request.segment_index
    )?;
    writeln!(out, "jpeg_range_segment_count={}", action.segment_count)?;
    writeln!(out, "this_request_decode_work_units={}", budget.used())?;
    writeln!(out, "maximum_decode_work_units={}", action.work_units)?;
    writeln!(out, "remaining_decode_work_units={}", budget.remaining())?;
    if let Ok((processed, selected)) = result.as_ref() {
        writeln!(out, "jpeg_frames_processed={processed}")?;
        writeln!(out, "jpeg_frames_selected={selected}")?;
        writeln!(
            out,
            "replay_verified={}",
            matches!(action.mode, FrameMode::Verify)
        )?;
    }
    writeln!(out, "decode_complete={}", result.is_ok())?;
    result.map(|_| ())
}

fn jpeg_range_frame_lines(
    action: &FrameAction,
    frame: &RecordedFrame,
    ordinal: usize,
    segment: usize,
    out: &mut impl Write,
) -> RunResult<()> {
    let receipt = frame.receipt();
    source_selection_lines(
        out,
        action.request.import_identity,
        segment as u64,
        receipt.capsule(),
    )?;
    writeln!(out, "frame_output_index={ordinal}\nframe_segment={segment}")?;
    writeln!(out, "frame_decode_identity={}", receipt.identity())?;
    writeln!(out, "frame_decode_root={}", frame.publication_root())?;
    writeln!(out, "frame_receipt_digest={}", receipt.digest()?)?;
    writeln!(
        out,
        "frame_decode_authority_sequence={}",
        frame.authority_anchor().commit_sequence
    )?;
    let [width, height] = receipt.dimensions();
    writeln!(out, "frame_width={width}\nframe_height={height}")?;
    writeln!(out, "frame_pixel_format=jpeg_full_range_y")?;
    writeln!(
        out,
        "frame_luma_sha256={}",
        ContentDigest::new(
            fss_core::DigestAlgorithm::Sha256,
            receipt.codec().luma_sha256
        )
    )?;
    writeln!(
        out,
        "frame_decoder_identity={}",
        ContentDigest::new(fss_core::DigestAlgorithm::Sha256, receipt.codec().decoder)
    )?;
    writeln!(
        out,
        "frame_recorded_decode_work_units={}",
        receipt.work_units()
    )?;
    writeln!(
        out,
        "frame_capture_earliest_ns={}",
        receipt.capsule().capture.earliest.0
    )?;
    writeln!(
        out,
        "frame_capture_latest_ns={}",
        receipt.capsule().capture.latest.0
    )?;
    privacy_lines(out, receipt.mask_policy(), receipt.mask_binding())?;
    Ok(())
}

/// One cumulative allowance for range creation, parameter sets, decode-ahead and all outputs.
/// Failure retains consumed work and an explicit incomplete marker; no native frame is published.
fn run_video_decode(
    action: &FrameAction,
    retained: &RetainedFileImport,
    hevc: bool,
    deployment: &mut ReferenceDeployment,
    root: &Path,
    cx: &ReplayCx,
    out: &mut impl Write,
) -> RunResult<()> {
    if !matches!(action.mode, FrameMode::Decode) {
        return Err(RecordedDecodeError::UnsupportedMedia.into());
    }
    if action.receipt_output.is_some() {
        return Err(std::io::Error::other(
            "--receipt-out applies to published JPEG decode receipts only",
        )
        .into());
    }
    let mut budget = RecordedVideoDecodeBudget::new(action.work_units);
    let cancelled = || cx.is_cancelled();
    let mut encode_budget =
        EncodeBudget::with_cancellation_probe(action.export.encode_work_units, &cancelled);
    let result = if hevc {
        run_h265(
            action,
            retained,
            deployment,
            root,
            cx,
            out,
            (&mut budget, &mut encode_budget),
        )
    } else {
        run_h264(
            action,
            retained,
            deployment,
            root,
            cx,
            out,
            (&mut budget, &mut encode_budget),
        )
    };
    encode_usage_lines(&action.export, &encode_budget, result.is_ok(), out)?;
    writeln!(out, "decode_work_units={}", budget.used())?;
    writeln!(out, "decode_work_unit_model={VIDEO_DECODE_WORK_MODEL}")?;
    writeln!(out, "maximum_decode_work_units={}", action.work_units)?;
    writeln!(out, "remaining_decode_work_units={}", budget.remaining())?;
    writeln!(out, "decode_complete={}", result.is_ok())?;
    result
}

fn encode_usage_lines(
    action: &ExportOptions,
    budget: &EncodeBudget<'_>,
    complete: bool,
    out: &mut impl Write,
) -> RunResult<()> {
    if action.output_format == OutputFormat::Mjpeg {
        writeln!(out, "encode_work_units={}", budget.used())?;
        writeln!(
            out,
            "encode_work_unit_model={}",
            fss_codec_jpeg_encode::ENCODE_WORK_MODEL
        )?;
        writeln!(
            out,
            "maximum_encode_work_units={}",
            action.encode_work_units
        )?;
        writeln!(out, "remaining_encode_work_units={}", budget.remaining())?;
        writeln!(out, "mjpeg_export_complete={complete}")?;
    } else if action.output_format == OutputFormat::GrayMatroska && !complete {
        writeln!(out, "gray_mkv_export_complete=false")?;
    }
    Ok(())
}

enum FrameExport {
    Pgm(pgm_stream::PgmExport),
    Mjpeg(jpeg_stream::JpegExport),
    GrayMatroska(gray_matroska_stream::MatroskaExport),
}

impl FrameExport {
    fn frame(
        &mut self,
        input: jpeg_stream::FrameInput<'_>,
        budget: &mut EncodeBudget<'_>,
        cx: &ReplayCx,
    ) -> std::io::Result<()> {
        match self {
            Self::Pgm(export) => export.frame(input.dimensions, input.pixels, cx),
            Self::Mjpeg(export) => export.frame(input, budget, cx),
            Self::GrayMatroska(export) => export.frame(
                gray_matroska_stream::FrameInput {
                    dimensions: input.dimensions,
                    pixels: input.pixels,
                    luma_sha256: input.luma_sha256,
                    decode_receipt: input.decode_receipt,
                },
                cx,
            ),
        }
    }

    fn frame_at(
        &mut self,
        input: jpeg_stream::FrameInput<'_>,
        timing: movie_timing::FrameTiming,
        cx: &ReplayCx,
    ) -> std::io::Result<()> {
        match self {
            Self::GrayMatroska(export) => export.frame_at(
                gray_matroska_stream::FrameInput {
                    dimensions: input.dimensions,
                    pixels: input.pixels,
                    luma_sha256: input.luma_sha256,
                    decode_receipt: input.decode_receipt,
                },
                timing.start_ns,
                timing.end_ns,
                cx,
            ),
            _ => Err(std::io::Error::other(
                "movie timing requires lossless Matroska output",
            )),
        }
    }
}

fn prepare_video_export(
    action: &FrameAction,
    root: &Path,
    cx: &ReplayCx,
) -> RunResult<Option<FrameExport>> {
    prepare_output_export(&action.export, action.segment_count, root, cx)
}

fn prepare_output_export(
    action: &ExportOptions,
    maximum_frames: usize,
    root: &Path,
    cx: &ReplayCx,
) -> RunResult<Option<FrameExport>> {
    // With no export requested there is no output buffer, destination, or output hash.
    Ok(action
        .output
        .as_deref()
        .map(|path| {
            let maximum = action
                .maximum_output_bytes
                .unwrap_or(match action.output_format {
                    OutputFormat::Pgm => pgm_stream::DEFAULT_OUTPUT_BYTES,
                    OutputFormat::Mjpeg => jpeg_stream::DEFAULT_OUTPUT_BYTES,
                    OutputFormat::GrayMatroska => gray_matroska_stream::DEFAULT_OUTPUT_BYTES,
                });
            match action.output_format {
                OutputFormat::Pgm => {
                    pgm_stream::PgmExport::prepare(path, root, maximum, maximum_frames, cx)
                        .map(FrameExport::Pgm)
                }
                OutputFormat::Mjpeg => jpeg_stream::JpegExport::prepare(
                    path,
                    root,
                    maximum,
                    maximum_frames,
                    action.jpeg_quality,
                    cx,
                )
                .map(FrameExport::Mjpeg),
                OutputFormat::GrayMatroska => gray_matroska_stream::MatroskaExport::prepare(
                    path,
                    root,
                    maximum,
                    maximum_frames,
                    match action.matroska_timing {
                        Some(MatroskaTiming::Uniform(rate)) => rate,
                        _ => {
                            return Err(std::io::Error::other(
                                "movie timing requires an authenticated movie selection",
                            ));
                        }
                    },
                    cx,
                )
                .map(FrameExport::GrayMatroska),
            }
        })
        .transpose()?)
}

fn finish_video_export(
    export: Option<FrameExport>,
    cx: &ReplayCx,
    out: &mut impl Write,
) -> RunResult<()> {
    match export {
        Some(FrameExport::Pgm(export)) => {
            let receipt = export.finish(cx)?;
            writeln!(out, "pgm_sha256={}", receipt.digest)?;
            writeln!(
                out,
                "pgm_bytes={}\npgm_frames={}",
                receipt.bytes, receipt.frames
            )?;
        }
        Some(FrameExport::Mjpeg(export)) => {
            let receipt = export.finish(cx)?;
            writeln!(out, "mjpeg_sha256={}", receipt.digest)?;
            writeln!(
                out,
                "mjpeg_bytes={}\nmjpeg_frames={}",
                receipt.bytes, receipt.frames
            )?;
            writeln!(
                out,
                "mjpeg_frame_receipts_sha256={}",
                receipt.frame_receipts_digest
            )?;
            writeln!(
                out,
                "mjpeg_frame_receipts_domain={}",
                jpeg_stream::FRAME_RECEIPTS_DOMAIN
            )?;
            writeln!(out, "mjpeg_encoder_identity={}", receipt.encoder)?;
            writeln!(out, "mjpeg_quality={}", receipt.quality)?;
            writeln!(out, "mjpeg_recorded_work_units={}", receipt.work_units)?;
            writeln!(out, "mjpeg_pixel_format=grayscale_luma\nmjpeg_lossy=true")?;
            writeln!(out, "mjpeg_timing=not_embedded\nmjpeg_published=false")?;
            writeln!(out, "mjpeg_exact_redaction_pixels=false")?;
        }
        Some(FrameExport::GrayMatroska(export)) => {
            gray_matroska_stream::report(export.finish(cx)?, out)?;
        }
        None => {}
    }
    Ok(())
}

/// H.264 pictures predict from earlier pictures: decode the IDR-led range and export every
/// requested frame. The result is a deterministic derivation of retained custody; unlike JPEG
/// decode it is not published, so read-decoded/verify-decoded refuse Annex-B imports.
fn run_h264(
    action: &FrameAction,
    retained: &RetainedFileImport,
    deployment: &mut ReferenceDeployment,
    root: &Path,
    cx: &ReplayCx,
    out: &mut impl Write,
    budgets: (&mut RecordedVideoDecodeBudget, &mut EncodeBudget<'_>),
) -> RunResult<()> {
    let (budget, encode_budget) = budgets;
    let mut selection = output_window::prepare(action, retained)?;
    let mut export = prepare_video_export(action, root, cx)?;
    let limits = action.request.decode_limits;
    let decoder_limits = DecoderLimits {
        max_width: limits.maximum_dimension,
        max_height: limits.maximum_dimension,
        max_macroblocks: u32::try_from(limits.maximum_pixels / 256)
            .map_err(|_| std::io::Error::other("pixel ceiling"))?,
        max_pictures: action.segment_count as u64,
        max_nal_bytes: limits.maximum_bytes.min(16 * 1024 * 1024),
        max_slices_per_picture: u32::try_from(limits.maximum_markers)
            .map_err(|_| RecordedDecodeError::Limit)?
            .min(DecoderLimits::default().max_slices_per_picture),
        ..DecoderLimits::default()
    };
    let request = RecordedH264Request {
        import_identity: action.request.import_identity,
        first_segment: action.request.segment_index,
        segment_count: action.segment_count,
        interpretation: action.request.interpretation,
        read_limits: action.request.read_limits,
        decoder_limits,
    };
    let mut range = RecordedH264Range::open_with_budget(deployment, request, budget, cx)?;
    privacy_lines(out, range.mask().policy_digest(), range.mask().digest())?;
    writeln!(
        out,
        "h264_range_first_segment={}\nh264_range_segment_count={}",
        action.request.segment_index, action.segment_count
    )?;
    while let Some(frame) = range.next_frame_with_budget(deployment, budget, cx)? {
        if let Some(selector) = &mut selection
            && !selector.observe(
                frame.output_index(),
                frame.segment_index(),
                frame.capsule(),
                frame.capsule_digest(),
                cx.is_cancelled(),
            )?
        {
            continue;
        }
        if let Some(export) = &mut export {
            export.frame(
                jpeg_stream::FrameInput {
                    dimensions: frame.dimensions(),
                    pixels: frame.pixels(),
                    luma_sha256: frame.receipt().luma_sha256().bytes(),
                    decode_receipt: frame.receipt().digest(),
                },
                encode_budget,
                cx,
            )?;
        }
        let receipt = frame.receipt();
        source_selection_lines(
            out,
            action.request.import_identity,
            receipt.segment_index(),
            receipt.capsule(),
        )?;
        writeln!(out, "frame_output_index={}", frame.output_index())?;
        let [width, height] = receipt.dimensions();
        writeln!(
            out,
            "frame_segment={}\nframe_idr={}\nframe_width={width}\nframe_height={height}",
            receipt.segment_index(),
            receipt.is_idr()
        )?;
        writeln!(
            out,
            "frame_luma_sha256={}\nframe_i420_sha256={}\nframe_receipt_digest={}",
            receipt.luma_sha256(),
            receipt.i420_sha256(),
            receipt.digest()
        )?;
        writeln!(
            out,
            "frame_capture_earliest_ns={}\nframe_capture_latest_ns={}",
            receipt.capsule().capture.earliest.0,
            receipt.capsule().capture.latest.0
        )?;
    }
    let selection_receipt = output_window::finish(selection, range.decoded(), cx)?;
    finish_video_export(export, cx, out)?;
    output_window::report(
        action.output_window.as_ref(),
        selection_receipt.as_ref(),
        out,
    )?;
    writeln!(
        out,
        "pixel_format=h264_yuv420p_luma\ndecoder_identity={}",
        range.decoder_identity()
    )?;
    writeln!(
        out,
        "h264_frames_decoded={}\ndecode_published=false",
        range.decoded()
    )?;
    Ok(())
}

/// H.265 ranges start at an IRAP picture. When that is a CRA/BLA, its RASL pictures predict from
/// pictures before the range: the codec skips them, and each skipped segment is listed instead of
/// a frame. Like H.264, the frames are a deterministic, unpublished derivation of custody.
fn run_h265(
    action: &FrameAction,
    retained: &RetainedFileImport,
    deployment: &mut ReferenceDeployment,
    root: &Path,
    cx: &ReplayCx,
    out: &mut impl Write,
    budgets: (&mut RecordedVideoDecodeBudget, &mut EncodeBudget<'_>),
) -> RunResult<()> {
    let (budget, encode_budget) = budgets;
    let mut selection = output_window::prepare(action, retained)?;
    let mut export = prepare_video_export(action, root, cx)?;
    let limits = action.request.decode_limits;
    let decoder_limits = H265DecoderLimits {
        max_width: limits.maximum_dimension,
        max_height: limits.maximum_dimension,
        max_luma_samples: limits.maximum_pixels as u64,
        max_pictures: action.segment_count as u64,
        max_nal_bytes: limits.maximum_bytes.min(16 * 1024 * 1024),
        max_slices_per_picture: u32::try_from(limits.maximum_markers)
            .map_err(|_| RecordedDecodeError::Limit)?
            .min(H265DecoderLimits::default().max_slices_per_picture),
        ..H265DecoderLimits::default()
    };
    let request = RecordedH265Request {
        import_identity: action.request.import_identity,
        first_segment: action.request.segment_index,
        segment_count: action.segment_count,
        interpretation: action.request.interpretation,
        read_limits: action.request.read_limits,
        decoder_limits,
    };
    let mut range = RecordedH265Range::open_with_budget(deployment, request, budget, cx)?;
    let mut decoder_identity =
        fss_reference::ingest::recorded_decode::h265::h265_decoder_identity();
    let mut saw_main10 = false;
    privacy_lines(out, range.mask().policy_digest(), range.mask().digest())?;
    writeln!(
        out,
        "h265_range_first_segment={}\nh265_range_segment_count={}",
        action.request.segment_index, action.segment_count
    )?;
    while let Some(frame) = range.next_frame_with_budget(deployment, budget, cx)? {
        if let Some(selector) = &mut selection
            && !selector.observe(
                frame.output_index(),
                frame.segment_index(),
                frame.capsule(),
                frame.capsule_digest(),
                cx.is_cancelled(),
            )?
        {
            continue;
        }
        if let Some(export) = &mut export {
            export.frame(
                jpeg_stream::FrameInput {
                    dimensions: frame.dimensions(),
                    pixels: frame.pixels(),
                    luma_sha256: frame.receipt().luma_sha256().bytes(),
                    decode_receipt: frame.receipt().digest(),
                },
                encode_budget,
                cx,
            )?;
        }
        let receipt = frame.receipt();
        source_selection_lines(
            out,
            action.request.import_identity,
            receipt.segment_index(),
            receipt.capsule(),
        )?;
        writeln!(out, "frame_output_index={}", frame.output_index())?;
        let [width, height] = receipt.dimensions();
        writeln!(
            out,
            "frame_segment={}\nframe_nal_unit_type={}\nframe_irap={}\nframe_idr={}\nframe_width={width}\nframe_height={height}",
            receipt.segment_index(),
            receipt.nal_unit_type(),
            receipt.is_irap(),
            receipt.is_idr()
        )?;
        if receipt.decoder_identity()
            != fss_reference::ingest::recorded_decode::h265::h265_decoder_identity()
        {
            decoder_identity = receipt.decoder_identity();
            writeln!(out, "frame_decoder_identity={}", receipt.decoder_identity())?;
        }
        if frame.bit_depth() == 10 {
            saw_main10 = true;
            let transfer_label = match frame.color_provenance().transfer_kind {
                fss_reference::ingest::recorded_decode::h265::HdrTransferKind::SdrBt709 => {
                    "sdr_bt709"
                }
                fss_reference::ingest::recorded_decode::h265::HdrTransferKind::SdrBt601 => {
                    "sdr_bt601"
                }
                fss_reference::ingest::recorded_decode::h265::HdrTransferKind::HdrPqSt2084 => {
                    "hdr_pq_st2084"
                }
                fss_reference::ingest::recorded_decode::h265::HdrTransferKind::HdrHlg => "hdr_hlg",
                fss_reference::ingest::recorded_decode::h265::HdrTransferKind::Other(_) => {
                    "unspecified"
                }
            };
            writeln!(
                out,
                "frame_bit_depth={}\nframe_color_transfer={transfer_label}",
                frame.bit_depth()
            )?;
            if let Some(i420_10le) = frame.i420_10le_sha256() {
                writeln!(out, "frame_i420_10le_sha256={i420_10le}")?;
            }
        }
        writeln!(
            out,
            "frame_luma_sha256={}\nframe_i420_sha256={}\nframe_receipt_digest={}",
            receipt.luma_sha256(),
            receipt.i420_sha256(),
            receipt.digest()
        )?;
        writeln!(
            out,
            "frame_capture_earliest_ns={}\nframe_capture_latest_ns={}",
            receipt.capsule().capture.earliest.0,
            receipt.capsule().capture.latest.0
        )?;
    }
    for segment in range.skipped_rasl_segments() {
        writeln!(out, "skipped_rasl_segment={segment}")?;
    }
    let selection_receipt = output_window::finish(selection, range.decoded(), cx)?;
    finish_video_export(export, cx, out)?;
    output_window::report(
        action.output_window.as_ref(),
        selection_receipt.as_ref(),
        out,
    )?;
    let pixel_format = if saw_main10 {
        "h265_yuv420p10_luma"
    } else {
        "h265_yuv420p_luma"
    };
    writeln!(
        out,
        "pixel_format={pixel_format}\ndecoder_identity={}",
        decoder_identity
    )?;
    writeln!(
        out,
        "h265_frames_decoded={}\nh265_rasl_skipped={}\ndecode_published=false",
        range.decoded(),
        range.skipped_rasl_segments().len()
    )?;
    Ok(())
}

/// The privacy transform applied to the served pixels, as typed `key=value` lines.
fn privacy_lines(
    out: &mut impl Write,
    policy: Option<ContentDigest>,
    binding: ContentDigest,
) -> RunResult<()> {
    match policy {
        Some(policy) => writeln!(
            out,
            "privacy_mask_binding=sensor_policy\nprivacy_mask_policy={policy}\napplied_redaction_transform={}",
            fss_reference::ingest::privacy_mask::mask_transform().as_str()
        )?,
        None => writeln!(
            out,
            "privacy_mask_binding=no_policy_declared\nprivacy_mask_policy=none\napplied_redaction_transform=none"
        )?,
    }
    writeln!(out, "privacy_mask_binding_digest={binding}")?;
    Ok(())
}

fn observation_json(segment: usize, observation: &PixelChangeObservation) -> String {
    let predecessor = observation
        .predecessor_root
        .map(|root| format!("\"{root}\""))
        .unwrap_or_else(|| "null".to_owned());
    let resets = observation
        .reset_reasons
        .iter()
        .map(|reason| format!("\"{}\"", reason.as_str()))
        .collect::<Vec<_>>()
        .join(",");
    let comparison = comparison_json(&observation.statistics);
    // Digests, stable IDs, and enum spellings are validated portable strings, not arbitrary text.
    format!(
        "{{\"segment\":{segment},\"frame_root\":\"{}\",\"predecessor_root\":{predecessor},\"capsule_id\":\"{}\",\"capture_earliest_ns\":\"{}\",\"capture_latest_ns\":\"{}\",\"reset_reasons\":[{resets}],\"comparison\":{comparison}}}",
        observation.frame_root,
        observation.capsule_id,
        observation.capture.earliest.0,
        observation.capture.latest.0
    )
}

fn comparison_json(statistics: &Option<PixelChangeStatistics>) -> String {
    match statistics {
        None => "null".to_owned(),
        Some(statistics) => {
            let bounds = statistics
                .changed_bounds
                .map(|b| format!("[{}, {}, {}, {}]", b.left, b.top, b.right, b.bottom))
                .unwrap_or_else(|| "null".to_owned());
            format!(
                "{{\"compared_pixels\":{},\"changed_pixels\":{},\"absolute_difference_sum\":{},\"maximum_difference\":{},\"changed_bounds_half_open\":{},\"candidate\":{}}}",
                statistics.compared_pixels,
                statistics.changed_pixels,
                statistics.absolute_difference_sum,
                statistics.maximum_difference,
                bounds,
                statistics.candidate
            )
        }
    }
}

fn run_motion(
    action: &MotionAction,
    retained: &RetainedFileImport,
    deployment: &mut ReferenceDeployment,
    root: &Path,
    cx: &ReplayCx,
    out: &mut impl Write,
) -> RunResult<()> {
    let start = action.request.segment_index;
    let end = start
        .checked_add(action.frame_count)
        .ok_or_else(|| std::io::Error::other("scan range overflow"))?;
    if end > retained.manifest().segment_spans.len() {
        return Err(std::io::Error::other(
            "scan range exceeds retained recording; nothing decoded",
        )
        .into());
    }
    if matches!(
        retained.manifest().format.as_str(),
        "annexb" | "mp4avc" | "mkvavc" | "flvavc" | "hevc" | "mp4hevc" | "mkvhevc"
    ) {
        return run_video_motion(action, retained, deployment, root, cx, out);
    }
    let mut budget = DecodeBudget::new(action.work_units);
    let mut detector = PixelChangeDetector::new(action.thresholds, action.maximum_comparisons)?;
    let mut observations = Vec::with_capacity(action.frame_count);
    let mut next = start;
    let result = (|| -> RunResult<()> {
        for segment in start..end {
            next = segment;
            let mut request = action.request.clone();
            request.segment_index = segment;
            let frame = RecordedFrame::decode_and_publish(deployment, &request, &mut budget, cx)?;
            let observation = detector.push(&frame, cx)?;
            observations.push(observation_json(segment, &observation));
            next = segment + 1;
        }
        Ok(())
    })();
    let complete = result.is_ok();
    let error = if complete {
        "null"
    } else {
        "\"analysis_incomplete\""
    };
    let report = format!(
        concat!(
            "{{\"format\":\"fss.recorded_pixel_change_report.v1\",\"import_identity\":\"{}\",",
            "\"source_manifest_digest\":\"{}\",\"configuration_digest\":\"{}\",",
            "\"minimum_delta\":{},\"minimum_changed_pixels\":{},\"minimum_changed_fraction_ppm\":{},",
            "\"start_segment\":{},\"requested_frames\":{},\"observations\":[{}],",
            "\"complete\":{},\"next_segment\":{},\"resume_start_segment\":{},\"error\":{},",
            "\"decode_work_units\":{},\"pixel_comparisons\":{},\"absence_certifiable\":false}}\n"
        ),
        retained.import_identity(),
        retained.manifest_digest(),
        action.thresholds.digest(),
        action.thresholds.minimum_delta,
        action.thresholds.minimum_changed_pixels,
        action.thresholds.minimum_changed_fraction_ppm,
        start,
        action.frame_count,
        observations.join(",\n"),
        complete,
        next,
        next.saturating_sub(1).max(start),
        error,
        budget.used(),
        detector.comparisons_used()
    );
    // On ordinary failures a complete JSON document retains progress and an explicit next frame.
    // Cancelled/revoked authority cannot export: already committed frame roots remain recoverable.
    let export = write_new(&action.report_output, report.as_bytes(), root, cx);
    writeln!(out, "motion_complete={complete}")?;
    writeln!(out, "motion_observations={}", observations.len())?;
    writeln!(out, "motion_next_segment={next}")?;
    writeln!(out, "motion_decode_work_units={}", budget.used())?;
    writeln!(
        out,
        "motion_pixel_comparisons={}",
        detector.comparisons_used()
    )?;
    if export.is_ok() {
        writeln!(
            out,
            "motion_report_sha256={}",
            ContentDigest::sha256(report.as_bytes())
        )?;
    }
    result?;
    export?;
    Ok(())
}

/// The canonical video range owns prediction, display order, custody checks and privacy.
/// This adapter never constructs a JPEG frame or claims an unpublished receipt is a root.
enum MotionVideoRange {
    H264(Box<RecordedH264Range>),
    H265(Box<RecordedH265Range>),
}

enum MotionVideoFrame {
    H264(RecordedH264Frame),
    H265(RecordedH265Frame),
}

impl MotionVideoRange {
    #[allow(clippy::result_large_err)] // RecordedDecodeError is shared with the reference decode path
    fn open(
        action: &MotionAction,
        retained: &RetainedFileImport,
        deployment: &ReferenceDeployment,
        budget: &mut RecordedVideoDecodeBudget,
        cx: &ReplayCx,
    ) -> Result<Self, RecordedDecodeError> {
        let limits = action.request.decode_limits;
        match retained.manifest().format.as_str() {
            "annexb" | "mp4avc" | "mkvavc" | "flvavc" => {
                // Round down: a caller's pixel or dimension ceiling must never be widened to
                // the next macroblock. The codec checks coded dimensions before allocation.
                let decoder_limits = DecoderLimits {
                    max_width: limits.maximum_dimension,
                    max_height: limits.maximum_dimension,
                    max_macroblocks: u32::try_from(limits.maximum_pixels / 256)
                        .map_err(|_| RecordedDecodeError::Limit)?,
                    max_pictures: action.frame_count as u64,
                    max_nal_bytes: limits.maximum_bytes.min(16 * 1024 * 1024),
                    max_slices_per_picture: u32::try_from(limits.maximum_markers)
                        .map_err(|_| RecordedDecodeError::Limit)?,
                    ..DecoderLimits::default()
                };
                let request = RecordedH264Request {
                    import_identity: action.request.import_identity,
                    first_segment: action.request.segment_index,
                    segment_count: action.frame_count,
                    interpretation: action.request.interpretation,
                    read_limits: action.request.read_limits,
                    decoder_limits,
                };
                Ok(Self::H264(Box::new(RecordedH264Range::open_with_budget(
                    deployment, request, budget, cx,
                )?)))
            }
            "hevc" | "mp4hevc" | "mkvhevc" => {
                let decoder_limits = H265DecoderLimits {
                    max_width: limits.maximum_dimension,
                    max_height: limits.maximum_dimension,
                    max_luma_samples: limits.maximum_pixels as u64,
                    max_pictures: action.frame_count as u64,
                    max_nal_bytes: limits.maximum_bytes.min(16 * 1024 * 1024),
                    max_slices_per_picture: u32::try_from(limits.maximum_markers)
                        .map_err(|_| RecordedDecodeError::Limit)?,
                    ..H265DecoderLimits::default()
                };
                let request = RecordedH265Request {
                    import_identity: action.request.import_identity,
                    first_segment: action.request.segment_index,
                    segment_count: action.frame_count,
                    interpretation: action.request.interpretation,
                    read_limits: action.request.read_limits,
                    decoder_limits,
                };
                Ok(Self::H265(Box::new(RecordedH265Range::open_with_budget(
                    deployment, request, budget, cx,
                )?)))
            }
            _ => Err(RecordedDecodeError::UnsupportedMedia),
        }
    }

    #[allow(clippy::result_large_err)] // RecordedDecodeError is shared with the reference decode path
    fn next(
        &mut self,
        deployment: &ReferenceDeployment,
        budget: &mut RecordedVideoDecodeBudget,
        cx: &ReplayCx,
    ) -> Result<Option<MotionVideoFrame>, RecordedDecodeError> {
        match self {
            Self::H264(range) => range
                .next_frame_with_budget(deployment, budget, cx)
                .map(|frame| frame.map(MotionVideoFrame::H264)),
            Self::H265(range) => range
                .next_frame_with_budget(deployment, budget, cx)
                .map(|frame| frame.map(MotionVideoFrame::H265)),
        }
    }

    fn next_source_segment(&self) -> usize {
        match self {
            Self::H264(range) => range.next_source_segment(),
            Self::H265(range) => range.next_source_segment(),
        }
    }

    fn decoded(&self) -> u64 {
        match self {
            Self::H264(range) => range.decoded(),
            Self::H265(range) => range.decoded(),
        }
    }

    fn skipped_rasl_segments(&self) -> &[usize] {
        match self {
            Self::H264(_) => &[],
            Self::H265(range) => range.skipped_rasl_segments(),
        }
    }
}

impl MotionVideoFrame {
    fn segment(&self) -> u64 {
        match self {
            Self::H264(frame) => frame.segment_index(),
            Self::H265(frame) => frame.segment_index(),
        }
    }

    fn observe(
        &self,
        detector: &mut PixelChangeDetector,
        cx: &ReplayCx,
    ) -> Result<VideoPixelChangeObservation, PixelChangeError> {
        match self {
            Self::H264(frame) => detector.push_h264(frame, cx),
            Self::H265(frame) => detector.push_h265(frame, cx),
        }
    }

    fn observation_json(&self, observation: &VideoPixelChangeObservation) -> String {
        let (receipt, luma, source_root, source_capsule_digest, decoder, mask, policy, dimensions) =
            match self {
                Self::H264(frame) => {
                    let receipt = frame.receipt();
                    (
                        receipt.encoded(),
                        receipt.luma_sha256(),
                        receipt.import_root(),
                        receipt.capsule_digest(),
                        receipt.decoder_identity(),
                        receipt.mask_binding(),
                        receipt.mask_policy(),
                        receipt.dimensions(),
                    )
                }
                Self::H265(frame) => {
                    let receipt = frame.receipt();
                    (
                        receipt.encoded(),
                        receipt.luma_sha256(),
                        receipt.import_root(),
                        receipt.capsule_digest(),
                        receipt.decoder_identity(),
                        receipt.mask_binding(),
                        receipt.mask_policy(),
                        receipt.dimensions(),
                    )
                }
            };
        let predecessor = observation
            .predecessor_receipt_digest
            .map(|digest| format!("\"{digest}\""))
            .unwrap_or_else(|| "null".to_owned());
        let policy = policy
            .map(|digest| format!("\"{digest}\""))
            .unwrap_or_else(|| "null".to_owned());
        let resets = observation
            .reset_reasons
            .iter()
            .map(|reason| format!("\"{}\"", reason.as_str()))
            .collect::<Vec<_>>()
            .join(",");
        let encoded = receipt
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let comparison = comparison_json(&observation.statistics);
        format!(
            concat!(
                "{{\"segment\":{},\"display_index\":{},\"frame_receipt_digest\":\"{}\",",
                "\"predecessor_receipt_digest\":{predecessor},\"decode_published\":false,",
                "\"receipt_encoding\":\"hex\",\"frame_receipt\":\"{encoded}\",",
                "\"source_import_root\":\"{source_root}\",\"source_capsule_digest\":\"{source_capsule_digest}\",",
                "\"capsule_id\":\"{}\",\"capture_earliest_ns\":\"{}\",\"capture_latest_ns\":\"{}\",",
                "\"width\":{},\"height\":{},\"luma_sha256\":\"{luma}\",\"decoder_identity\":\"{decoder}\",",
                "\"privacy_mask_policy\":{policy},\"privacy_mask_binding_digest\":\"{mask}\",",
                "\"reset_reasons\":[{resets}],\"comparison\":{comparison}}}"
            ),
            observation.segment_index,
            observation.output_index,
            observation.frame_receipt_digest,
            observation.capsule_id,
            observation.capture.earliest.0,
            observation.capture.latest.0,
            dimensions[0],
            dimensions[1],
            predecessor = predecessor,
            encoded = encoded,
            source_root = source_root,
            source_capsule_digest = source_capsule_digest,
            luma = luma,
            decoder = decoder,
            policy = policy,
            mask = mask,
            resets = resets,
            comparison = comparison
        )
    }
}

fn motion_error_json(error: &(dyn std::error::Error + 'static)) -> String {
    if let Some(error) = error.downcast_ref::<RecordedDecodeError>() {
        return format!(
            "{{\"kind\":\"decode_refusal\",\"refusal_id\":\"{}\"}}",
            error.stable_id()
        );
    }
    let kind = match error.downcast_ref::<PixelChangeError>() {
        Some(PixelChangeError::BudgetExceeded) => "comparison_budget_exceeded",
        Some(PixelChangeError::Cancelled) => "cancelled",
        Some(PixelChangeError::OutOfOrder) => "out_of_order",
        Some(PixelChangeError::InvalidConfig) => "invalid_configuration",
        Some(PixelChangeError::InvalidImage) => "invalid_image",
        None => "analysis_incomplete",
    };
    format!("{{\"kind\":\"{kind}\"}}")
}

fn run_video_motion(
    action: &MotionAction,
    retained: &RetainedFileImport,
    deployment: &ReferenceDeployment,
    root: &Path,
    cx: &ReplayCx,
    out: &mut impl Write,
) -> RunResult<()> {
    let start = action.request.segment_index;
    let end = start
        .checked_add(action.frame_count)
        .ok_or(RecordedDecodeError::Limit)?;
    let mut budget = RecordedVideoDecodeBudget::new(action.work_units);
    let mut detector = PixelChangeDetector::new(action.thresholds, action.maximum_comparisons)?;
    let mut observations = Vec::with_capacity(action.frame_count);
    let mut observed = vec![false; action.frame_count];
    let mut range = None;
    let mut failure_segment = None;
    let result = (|| -> RunResult<()> {
        range = Some(MotionVideoRange::open(
            action,
            retained,
            deployment,
            &mut budget,
            cx,
        )?);
        let source = range.as_mut().ok_or(RecordedDecodeError::Unavailable)?;
        loop {
            let next_frame = source.next(deployment, &mut budget, cx);
            let next_frame = match next_frame {
                Ok(frame) => frame,
                Err(error) => {
                    // A single call may feed several access units before it can return a B
                    // picture. Locate input refusals after that work, never at the old cursor.
                    // Custody/receipt/output failures without a bound source position stay
                    // unattributed; explicit segment-bearing errors are selected below.
                    if matches!(
                        error,
                        RecordedDecodeError::H264(_)
                            | RecordedDecodeError::H265(_)
                            | RecordedDecodeError::Limit
                            | RecordedDecodeError::Source(_)
                    ) {
                        failure_segment = (source.next_source_segment() < end)
                            .then_some(source.next_source_segment());
                    }
                    return Err(error.into());
                }
            };
            let Some(frame) = next_frame else {
                break;
            };
            let segment = usize::try_from(frame.segment())
                .map_err(|_| RecordedDecodeError::InvalidReceipt)?;
            failure_segment = Some(segment);
            let offset = segment
                .checked_sub(start)
                .filter(|offset| *offset < observed.len())
                .ok_or(RecordedDecodeError::InvalidReceipt)?;
            if observed[offset] {
                return Err(RecordedDecodeError::InvalidReceipt.into());
            }
            let observation = frame.observe(&mut detector, cx)?;
            observations.push(frame.observation_json(&observation));
            observed[offset] = true;
            failure_segment = None;
        }
        Ok(())
    })();
    let skipped = range
        .as_ref()
        .map(MotionVideoRange::skipped_rasl_segments)
        .unwrap_or(&[]);
    let unobserved = (start..end)
        .filter(|segment| !observed[*segment - start])
        .collect::<Vec<_>>();
    // A decode cursor can pass B pictures that have not been compared yet. Account by original
    // source segment instead; a skipped RASL is classified but remains explicitly unobserved.
    let next = unobserved
        .iter()
        .copied()
        .find(|segment| !skipped.contains(segment))
        .unwrap_or(end);
    let complete = result.is_ok();
    let error = result
        .as_ref()
        .err()
        .map(|error| motion_error_json(error.as_ref()))
        .unwrap_or_else(|| "null".to_owned());
    let failure_segment = result
        .as_ref()
        .err()
        .and_then(|error| match error.downcast_ref::<RecordedDecodeError>() {
            Some(
                RecordedDecodeError::H264RangeNotIdr { segment }
                | RecordedDecodeError::H264SourceGap { segment }
                | RecordedDecodeError::H264AccessUnit { segment }
                | RecordedDecodeError::H265RangeNotIrap { segment }
                | RecordedDecodeError::H265SourceGap { segment }
                | RecordedDecodeError::H265AccessUnit { segment },
            ) => Some(*segment),
            _ => failure_segment,
        })
        .map(|segment| segment.to_string())
        .unwrap_or_else(|| "null".to_owned());
    let segments_json = |segments: &[usize]| {
        segments
            .iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    let frames_decoded = range.as_ref().map(MotionVideoRange::decoded).unwrap_or(0);
    let report = format!(
        concat!(
            "{{\"format\":\"fss.recorded_pixel_change_report.v2\",\"import_identity\":\"{}\",",
            "\"source_import_root\":\"{}\",\"source_manifest_digest\":\"{}\",\"media_format\":\"{}\",",
            "\"configuration_digest\":\"{}\",\"minimum_delta\":{},\"minimum_changed_pixels\":{},\"minimum_changed_fraction_ppm\":{},",
            "\"start_segment\":{start},\"requested_segments\":{},\"frame_order\":\"decoder_display_order\",",
            "\"observations\":[{}],\"complete\":{complete},\"next_segment\":{next},\"failure_segment\":{failure_segment},",
            "\"resume_strategy\":\"replay_original_random_access_range\",\"resume_start_segment\":{start},\"resume_segment_count\":{},",
            "\"unobserved_segments\":[{}],\"skipped_rasl_segments\":[{}],\"all_requested_segments_observed\":{},",
            "\"error\":{error},\"decode_work_units\":{},\"decode_work_unit_model\":\"{VIDEO_DECODE_WORK_MODEL}\",",
            "\"maximum_decode_work_units\":{},\"frames_decoded\":{frames_decoded},\"pixel_comparisons\":{},",
            "\"decode_published\":false,\"absence_certifiable\":false}}\n"
        ),
        retained.import_identity(),
        retained.import_root(),
        retained.manifest_digest(),
        retained.manifest().format,
        action.thresholds.digest(),
        action.thresholds.minimum_delta,
        action.thresholds.minimum_changed_pixels,
        action.thresholds.minimum_changed_fraction_ppm,
        action.frame_count,
        observations.join(",\n"),
        action.frame_count,
        segments_json(&unobserved),
        segments_json(skipped),
        unobserved.is_empty(),
        budget.used(),
        action.work_units,
        detector.comparisons_used(),
        start = start,
        complete = complete,
        next = next,
        failure_segment = failure_segment,
        error = error,
        VIDEO_DECODE_WORK_MODEL = VIDEO_DECODE_WORK_MODEL,
        frames_decoded = frames_decoded
    );
    // Cancellation/revocation must still pass the common export boundary. Successful earlier
    // observations remain receipt-backed by custody even if the next decode/comparison refuses.
    let export = write_new(&action.report_output, report.as_bytes(), root, cx);
    writeln!(
        out,
        "motion_complete={complete}\nmotion_observations={}\nmotion_next_segment={next}",
        observations.len()
    )?;
    writeln!(
        out,
        "motion_resume_start_segment={start}\nmotion_resume_segment_count={}",
        action.frame_count
    )?;
    writeln!(
        out,
        "motion_decode_work_units={}\nmotion_decode_work_unit_model={VIDEO_DECODE_WORK_MODEL}",
        budget.used()
    )?;
    writeln!(
        out,
        "motion_pixel_comparisons={}\ndecode_published=false",
        detector.comparisons_used()
    )?;
    if export.is_ok() {
        writeln!(
            out,
            "motion_report_sha256={}",
            ContentDigest::sha256(report.as_bytes())
        )?;
    }
    result?;
    export?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    fn base_decode_values() -> Values {
        Values::from([
            ("--interpretation".to_owned(), OsString::from("ycbcr")),
            ("--segment".to_owned(), OsString::from("0")),
        ])
    }

    fn base_motion_values(frames: usize) -> Values {
        Values::from([
            ("--interpretation".to_owned(), OsString::from("ycbcr")),
            ("--start-segment".to_owned(), OsString::from("0")),
            (
                "--frame-count".to_owned(),
                OsString::from(frames.to_string()),
            ),
            ("--pixel-delta".to_owned(), OsString::from("16")),
            ("--minimum-changed-pixels".to_owned(), OsString::from("8")),
            ("--report-out".to_owned(), OsString::from("motion.json")),
        ])
    }

    #[test]
    fn default_work_units_derive_from_decode_limits_and_scale_with_count() {
        let identity = ContentDigest::sha256(b"media-work-bound-test");
        let read_limits = RetainedReadLimits::default();
        let default_bound = DecodeLimits::default().luma_work_bound();
        // 4MP 4:4:4 UniFi G4 baseline JPEG requires ~789M luma work units; default must exceed it.
        assert!(default_bound > 800_000_000);

        let single = parse("decode", identity, read_limits, &base_decode_values())
            .expect("single decode parse");
        match single {
            Action::Frame(frame) => assert_eq!(frame.work_units, default_bound),
            other => panic!("expected frame action, got {other:?}"),
        }

        let mut range_values = base_decode_values();
        range_values.insert("--segment-count".to_owned(), OsString::from("5"));
        let range = parse("decode", identity, read_limits, &range_values).expect("range parse");
        match range {
            Action::Frame(frame) => {
                assert_eq!(frame.work_units, default_bound.saturating_mul(5));
            }
            other => panic!("expected frame action, got {other:?}"),
        }

        let motion =
            parse("motion", identity, read_limits, &base_motion_values(8)).expect("motion parse");
        match motion {
            Action::Motion(action) => {
                assert_eq!(action.work_units, default_bound.saturating_mul(8));
            }
            other => panic!("expected motion action, got {other:?}"),
        }

        // Narrowed --max-pixels scales the default dynamically without requiring --work-units.
        let mut narrow = base_decode_values();
        narrow.insert("--max-pixels".to_owned(), OsString::from("262144"));
        narrow.insert("--max-dimension".to_owned(), OsString::from("512"));
        let narrow_action = parse("decode", identity, read_limits, &narrow).expect("narrow parse");
        let narrow_limits = DecodeLimits {
            maximum_pixels: 262_144,
            maximum_dimension: 512,
            ..DecodeLimits::default()
        };
        match narrow_action {
            Action::Frame(frame) => {
                assert_eq!(frame.work_units, narrow_limits.luma_work_bound());
                assert!(frame.work_units < default_bound);
            }
            other => panic!("expected frame action, got {other:?}"),
        }

        // Explicit tiny --work-units override is preserved so BudgetExhausted still fails closed.
        let mut explicit = base_decode_values();
        explicit.insert("--work-units".to_owned(), OsString::from("1024"));
        let explicit_action =
            parse("decode", identity, read_limits, &explicit).expect("explicit override");
        match explicit_action {
            Action::Frame(frame) => assert_eq!(frame.work_units, 1024),
            other => panic!("expected frame action, got {other:?}"),
        }
    }
}
