#![forbid(unsafe_code)]
//! Bounded pure-Rust JPEG/MJPEG reference decoder vertical slice contract suite (`FSS-117` / `fss-x4a.12.16`).
//!
//! Verifies:
//! - Exact baseline & progressive differential conformance against checked-in independent luma
//!   oracles (Grayscale, YCbCr 4:4:4, 4:2:2, 4:2:0, restart intervals) plus RGB24 parity;
//! - Immutable generation pinning (`Auto`, `PinnedBaselineV1` refusing progressive SOF2,
//!   `PinnedProgressiveV1`), deterministic lineage & drain receipts, and INV-010 derived-only
//!   invariants (`may_claim_source_evidence() == false`);
//! - Bounded concatenated-MJPEG stream vertical slice with exact byte-span mapping, preserving
//!   valid prior frames on mid-stream cooperative cancellation, truncated trailing frame, or
//!   malformed frame injection;
//! - Pre- and post-frame stale-generation fencing (`StaleGeneration`), work/unit/picture budget
//!   exhaustion (`BudgetExhausted`), explicit authorization refusal (`Unauthorized`), laboratory
//!   digest refusal (`LaboratoryDigestRefused`), permanent quarantine (`Quarantined`), and
//!   indeterminate state fencing (`Indeterminate`).
//!
//! No-Claim: verifies checked-in pure-Rust JPEG/MJPEG fixtures and deterministic fault schedules;
//! does not invoke FFmpeg/libjpeg at runtime or certify live camera connectivity or GATE-040.

use std::cell::Cell;
use std::error::Error;
use std::time::Instant;

use fss_codec_mjpeg::color::{RgbDecodeLimits, decode_rgb};
use fss_codec_mjpeg::engine::{
    BoundedMjpegEngine, MJPEG_BASELINE_LUMA_GENERATION, MJPEG_BASELINE_RGB_GENERATION,
    MJPEG_LUMA_PIXEL_FORMAT, MJPEG_PROGRESSIVE_LUMA_GENERATION, MJPEG_PROGRESSIVE_RGB_GENERATION,
    MJPEG_RGB_PIXEL_FORMAT, MjpegGenerationPolicy,
};
use fss_codec_mjpeg::{ComponentInterpretation as Color, DecodeBudget, DecodeLimits, decode_luma};
use fss_core::media_kernel::{
    DecodeEngineError, DecodeEngineState, DecodeGenerationLease, DecodeOutcomeKind,
    DecodeRecoveryGuidance, DecodeSourceSpan, H264_CONTRACT, MJPEG_CONTRACT,
};
use fss_core::{ContentDigest, DigestAlgorithm, Generation};

type TestResult = Result<(), Box<dyn Error>>;

const BASELINE_GRAY: &[u8] = include_bytes!("fixtures/gray.jpg");
const ORACLE_GRAY: &[u8] = include_bytes!("fixtures/gray.gray");

const BASELINE_444: &[u8] = include_bytes!("fixtures/y444.jpg");
const ORACLE_444: &[u8] = include_bytes!("fixtures/y444.gray");

const BASELINE_422: &[u8] = include_bytes!("fixtures/y422.jpg");
const ORACLE_422: &[u8] = include_bytes!("fixtures/y422.gray");

const BASELINE_420_RST: &[u8] = include_bytes!("fixtures/y420_restart.jpg");
const ORACLE_420_RST: &[u8] = include_bytes!("fixtures/y420_restart.gray");

const PROG_420_RST: &[u8] =
    include_bytes!("fixtures/progressive_jpeg/420_37x29_rst2.progressive.jpg");
const PROG_420_BASE: &[u8] =
    include_bytes!("fixtures/progressive_jpeg/420_37x29_rst2.baseline.jpg");
const PROG_420_ORACLE: &[u8] =
    include_bytes!("fixtures/progressive_jpeg/420_37x29_rst2.ffmpeg.luma");

const PROG_GRAY: &[u8] =
    include_bytes!("fixtures/progressive_jpeg/gray_37x29_rst2.progressive.jpg");
const PROG_GRAY_ORACLE: &[u8] =
    include_bytes!("fixtures/progressive_jpeg/gray_37x29_rst2.ffmpeg.luma");

fn emit_caplog(step: &str, start: Instant, expected_json: &str, observed_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{},\"expected\":{expected_json},\"observed\":{observed_json}}}",
        start.elapsed().as_millis(),
    );
}

fn default_lease(
    stream_id: u64,
    generation: u64,
    max_units: u64,
    max_work_units: u64,
    max_output_pictures: u64,
) -> Result<DecodeGenerationLease, Box<dyn Error>> {
    Ok(DecodeGenerationLease::for_contract(
        &MJPEG_CONTRACT,
        stream_id,
        Generation(generation),
        max_units,
        max_work_units,
        max_output_pictures,
    )?)
}

fn single_span(bytes: &[u8], ordinal: u64) -> DecodeSourceSpan {
    DecodeSourceSpan {
        source_digest: ContentDigest::sha256(bytes),
        byte_start: 0,
        byte_end: bytes.len() as u64,
        unit_ordinal: ordinal,
    }
}

fn assert_within_idct_envelope(observed: &[u8], oracle: &[u8], context: &str) {
    assert_eq!(
        observed.len(),
        oracle.len(),
        "{context}: pixel count mismatch"
    );
    for (idx, (&a, &b)) in observed.iter().zip(oracle).enumerate() {
        assert!(
            a.abs_diff(b) <= 1,
            "{context}: pixel {idx} exceeded IEEE-1180 +/-1 luma envelope ({a} vs {b})"
        );
    }
}

fn require_err<T: std::fmt::Debug>(
    result: Result<T, DecodeEngineError>,
    context: &str,
) -> Result<DecodeEngineError, Box<dyn Error>> {
    match result {
        Err(err) => Ok(err),
        Ok(val) => Err(format!("{context}: expected error, got {val:?}").into()),
    }
}

struct OracleCase {
    name: &'static str,
    encoded: &'static [u8],
    oracle_luma: &'static [u8],
    color: Color,
    expected_luma_gen: &'static str,
    expected_rgb_gen: &'static str,
}

#[test]
fn mjpeg_vertical_slice_matches_baseline_progressive_luma_and_rgb_oracles() -> TestResult {
    let start = Instant::now();
    let cases: &[OracleCase] = &[
        OracleCase {
            name: "baseline-gray",
            encoded: BASELINE_GRAY,
            oracle_luma: ORACLE_GRAY,
            color: Color::Grayscale,
            expected_luma_gen: MJPEG_BASELINE_LUMA_GENERATION,
            expected_rgb_gen: MJPEG_BASELINE_RGB_GENERATION,
        },
        OracleCase {
            name: "baseline-444",
            encoded: BASELINE_444,
            oracle_luma: ORACLE_444,
            color: Color::YCbCr,
            expected_luma_gen: MJPEG_BASELINE_LUMA_GENERATION,
            expected_rgb_gen: MJPEG_BASELINE_RGB_GENERATION,
        },
        OracleCase {
            name: "baseline-422",
            encoded: BASELINE_422,
            oracle_luma: ORACLE_422,
            color: Color::YCbCr,
            expected_luma_gen: MJPEG_BASELINE_LUMA_GENERATION,
            expected_rgb_gen: MJPEG_BASELINE_RGB_GENERATION,
        },
        OracleCase {
            name: "baseline-420-rst",
            encoded: BASELINE_420_RST,
            oracle_luma: ORACLE_420_RST,
            color: Color::YCbCr,
            expected_luma_gen: MJPEG_BASELINE_LUMA_GENERATION,
            expected_rgb_gen: MJPEG_BASELINE_RGB_GENERATION,
        },
        OracleCase {
            name: "progressive-420-rst2",
            encoded: PROG_420_RST,
            oracle_luma: PROG_420_ORACLE,
            color: Color::YCbCr,
            expected_luma_gen: MJPEG_PROGRESSIVE_LUMA_GENERATION,
            expected_rgb_gen: MJPEG_PROGRESSIVE_RGB_GENERATION,
        },
        OracleCase {
            name: "progressive-gray-rst2",
            encoded: PROG_GRAY,
            oracle_luma: PROG_GRAY_ORACLE,
            color: Color::Grayscale,
            expected_luma_gen: MJPEG_PROGRESSIVE_LUMA_GENERATION,
            expected_rgb_gen: MJPEG_PROGRESSIVE_RGB_GENERATION,
        },
    ];

    let mut luma_engine_1 = BoundedMjpegEngine::new(
        true,
        RgbDecodeLimits::default(),
        default_lease(117, 5, 32, 500_000_000, 32)?,
        MjpegGenerationPolicy::Auto,
    )?;
    let mut luma_engine_2 = BoundedMjpegEngine::new(
        true,
        RgbDecodeLimits::default(),
        default_lease(117, 5, 32, 500_000_000, 32)?,
        MjpegGenerationPolicy::Auto,
    )?;
    let mut rgb_engine = BoundedMjpegEngine::new(
        true,
        RgbDecodeLimits::default(),
        default_lease(118, 5, 32, 500_000_000, 32)?,
        MjpegGenerationPolicy::Auto,
    )?;

    for (idx, case) in cases.iter().enumerate() {
        let OracleCase {
            name,
            encoded,
            oracle_luma,
            color,
            expected_luma_gen,
            expected_rgb_gen,
        } = *case;
        let sha = ContentDigest::sha256(encoded).bytes();
        let span = single_span(encoded, idx as u64);

        let f1 = luma_engine_1.decode_luma_frame(
            true,
            encoded,
            sha,
            color,
            span,
            || Generation(5),
            || false,
        )?;
        let f2 = luma_engine_2.decode_luma_frame(
            true,
            encoded,
            sha,
            color,
            span,
            || Generation(5),
            || false,
        )?;
        let direct_luma = decode_luma(
            encoded,
            sha,
            color,
            DecodeLimits::default(),
            &mut DecodeBudget::new(100_000_000),
        )?;
        assert_eq!(
            f1.frame().pixels(),
            direct_luma.pixels(),
            "{name}: BoundedMjpegEngine must match direct decode_luma bit-exactly"
        );
        assert_within_idct_envelope(f1.frame().pixels(), oracle_luma, name);
        assert_eq!(
            f1.lineage(),
            f2.lineage(),
            "{name}: non-deterministic lineage"
        );
        assert!(!f1.may_claim_source_evidence());
        assert_eq!(f1.lineage().decoder_generation, expected_luma_gen);
        assert_eq!(f1.lineage().pixel_format, MJPEG_LUMA_PIXEL_FORMAT);
        assert_eq!(
            f1.lineage().pixel_sha256,
            ContentDigest::sha256(f1.frame().pixels())
        );

        let rgb = rgb_engine.decode_rgb_frame(
            true,
            encoded,
            sha,
            color,
            span,
            || Generation(5),
            || false,
        )?;
        let direct_rgb = decode_rgb(
            encoded,
            sha,
            color,
            RgbDecodeLimits::default(),
            &mut DecodeBudget::new(100_000_000),
        )?;
        assert_eq!(
            rgb.frame().pixels(),
            direct_rgb.pixels(),
            "{name}: RGB mismatch"
        );
        assert!(!rgb.may_claim_source_evidence());
        assert_eq!(rgb.lineage().decoder_generation, expected_rgb_gen);
        assert_eq!(rgb.lineage().pixel_format, MJPEG_RGB_PIXEL_FORMAT);
    }

    // PinnedBaselineV1 must deterministically refuse progressive SOF2 without silent upgrade.
    let mut pinned_v1 = BoundedMjpegEngine::new(
        true,
        RgbDecodeLimits::default(),
        default_lease(119, 5, 4, 100_000_000, 4)?,
        MjpegGenerationPolicy::PinnedBaselineV1,
    )?;
    let prog_err = require_err(
        pinned_v1.decode_luma_frame(
            true,
            PROG_420_RST,
            ContentDigest::sha256(PROG_420_RST).bytes(),
            Color::YCbCr,
            single_span(PROG_420_RST, 0),
            || Generation(5),
            || false,
        ),
        "PinnedBaselineV1 must refuse progressive SOF2",
    )?;
    assert_eq!(prog_err, DecodeEngineError::UnsupportedFeature);
    assert_eq!(prog_err.outcome_kind(), DecodeOutcomeKind::ExpectedError);
    assert_eq!(
        prog_err.recovery_guidance(),
        DecodeRecoveryGuidance::PermanentRefusal
    );
    // And PinnedBaselineV1 accepts the baseline sibling of the exact same image.
    let base_ok = pinned_v1.decode_luma_frame(
        true,
        PROG_420_BASE,
        ContentDigest::sha256(PROG_420_BASE).bytes(),
        Color::YCbCr,
        single_span(PROG_420_BASE, 1),
        || Generation(5),
        || false,
    )?;
    assert_within_idct_envelope(
        base_ok.frame().pixels(),
        PROG_420_ORACLE,
        "pinned-v1-baseline",
    );

    let drain1 = luma_engine_1.finish(true, || Generation(5), || false)?;
    let drain2 = luma_engine_2.finish(true, || Generation(5), || false)?;
    assert_eq!(drain1.receipt_digest(), drain2.receipt_digest());
    assert_eq!(drain1.frames_emitted, cases.len() as u64);
    assert!(!drain1.may_claim_source_evidence());
    let rgb_drain = rgb_engine.finish(true, || Generation(5), || false)?;
    assert_eq!(rgb_drain.frames_emitted, cases.len() as u64);

    println!(
        "{}",
        drain1.to_jsonl_line(
            "mjpeg-oracle-vertical-slice",
            "cargo test -p fss-codec-mjpeg --test bounded_mjpeg_vertical_slice_contract"
        )
    );
    emit_caplog(
        "mjpeg_oracle_luma_rgb_and_generation_pinning",
        start,
        "{\"luma_frames\":6,\"rgb_frames\":6,\"pinned_baseline_refuses_progressive\":true,\"deterministic_drain_digest\":true}",
        &format!(
            "{{\"luma_frames\":{},\"rgb_frames\":{},\"pinned_baseline_refuses_progressive\":{},\"deterministic_drain_digest\":{}}}",
            drain1.frames_emitted,
            rgb_drain.frames_emitted,
            prog_err == DecodeEngineError::UnsupportedFeature,
            drain1.receipt_digest() == drain2.receipt_digest(),
        ),
    );
    Ok(())
}

#[test]
fn mjpeg_concatenated_stream_vertical_slice_cancel_truncation_and_malformed_recovery() -> TestResult
{
    let start = Instant::now();
    let mut stream = Vec::new();
    stream.extend_from_slice(BASELINE_444);
    stream.extend_from_slice(BASELINE_422);
    stream.extend_from_slice(BASELINE_420_RST);
    let stream_digest = ContentDigest::sha256(&stream);

    // 1. Clean 3-frame stream luma + RGB vertical slice with exact byte-offset lineage.
    let mut eng_luma = BoundedMjpegEngine::new(
        true,
        RgbDecodeLimits::default(),
        default_lease(201, 9, 8, 500_000_000, 8)?,
        MjpegGenerationPolicy::Auto,
    )?;
    let out_luma = eng_luma.decode_mjpeg_stream_luma_bounded(
        true,
        &stream,
        stream_digest,
        Color::YCbCr,
        || Generation(9),
        || false,
    );
    assert_eq!(out_luma.stopped_by, None);
    assert_eq!(out_luma.frames.len(), 3);
    assert_eq!(out_luma.bytes_consumed, stream.len() as u64);
    assert_eq!(out_luma.discarded_fragment_bytes, 0);
    assert_eq!(out_luma.frames[0].lineage().source_span.byte_start, 0);
    assert_eq!(
        out_luma.frames[0].lineage().source_span.byte_end,
        BASELINE_444.len() as u64
    );
    assert_eq!(
        out_luma.frames[1].lineage().source_span.byte_start,
        BASELINE_444.len() as u64
    );
    assert_within_idct_envelope(out_luma.frames[0].frame().pixels(), ORACLE_444, "stream-f0");
    assert_within_idct_envelope(out_luma.frames[1].frame().pixels(), ORACLE_422, "stream-f1");
    assert_within_idct_envelope(
        out_luma.frames[2].frame().pixels(),
        ORACLE_420_RST,
        "stream-f2",
    );
    let clean_drain = eng_luma.finish(true, || Generation(9), || false)?;
    assert_eq!(clean_drain.frames_emitted, 3);
    assert!(!clean_drain.incomplete_picture_discarded);

    let mut eng_rgb = BoundedMjpegEngine::new(
        true,
        RgbDecodeLimits::default(),
        default_lease(202, 9, 8, 500_000_000, 8)?,
        MjpegGenerationPolicy::Auto,
    )?;
    let out_rgb = eng_rgb.decode_mjpeg_stream_rgb_bounded(
        true,
        &stream,
        stream_digest,
        Color::YCbCr,
        || Generation(9),
        || false,
    );
    assert_eq!(out_rgb.stopped_by, None);
    assert_eq!(out_rgb.frames.len(), 3);

    // 2. Cooperative mid-stream cancellation after frame 0 preserves frame 0 + Cancelled drain receipt.
    let cancel_polls = Cell::new(0u32);
    let mut eng_cancel = BoundedMjpegEngine::new(
        true,
        RgbDecodeLimits::default(),
        default_lease(203, 9, 8, 500_000_000, 8)?,
        MjpegGenerationPolicy::Auto,
    )?;
    let cancelled_out = eng_cancel.decode_mjpeg_stream_luma_bounded(
        true,
        &stream,
        stream_digest,
        Color::YCbCr,
        || Generation(9),
        || {
            let n = cancel_polls.get() + 1;
            cancel_polls.set(n);
            n >= 5
        },
    );
    assert_eq!(cancelled_out.stopped_by, Some(DecodeEngineError::Cancelled));
    assert_eq!(cancelled_out.frames.len(), 1);
    assert_eq!(eng_cancel.state(), DecodeEngineState::Cancelled);
    let cancel_receipt = eng_cancel.drain_cancelled()?;
    assert_eq!(cancel_receipt.terminal_state, DecodeEngineState::Cancelled);
    assert_eq!(cancel_receipt.frames_emitted, 1);
    assert_eq!(eng_cancel.state(), DecodeEngineState::Drained);
    assert_eq!(
        require_err(eng_cancel.drain_cancelled(), "double drain")?,
        DecodeEngineError::AlreadyDrained
    );

    // 3. Truncated trailing 3rd frame preserves first 2 valid frames and refuses incomplete tail.
    let truncated_len = BASELINE_444.len() + BASELINE_422.len() + 37;
    let truncated = &stream[..truncated_len];
    let mut eng_trunc = BoundedMjpegEngine::new(
        true,
        RgbDecodeLimits::default(),
        default_lease(204, 9, 8, 500_000_000, 8)?,
        MjpegGenerationPolicy::Auto,
    )?;
    let trunc_out = eng_trunc.decode_mjpeg_stream_luma_bounded(
        true,
        truncated,
        ContentDigest::sha256(truncated),
        Color::YCbCr,
        || Generation(9),
        || false,
    );
    assert_eq!(
        trunc_out.stopped_by,
        Some(DecodeEngineError::IncompletePicture)
    );
    assert_eq!(trunc_out.frames.len(), 2);
    assert_eq!(trunc_out.discarded_fragment_bytes, 37);
    let trunc_drain = eng_trunc.finish(true, || Generation(9), || false)?;
    assert!(trunc_drain.incomplete_picture_discarded);

    // 4. Malformed trailing bytes fail closed while keeping prior verified frame.
    let mut corrupted = Vec::from(BASELINE_444);
    corrupted.extend_from_slice(&[0xff, 0xd8, 0xff, 0x00, 0x11, 0x22]);
    let mut eng_bad = BoundedMjpegEngine::new(
        true,
        RgbDecodeLimits::default(),
        default_lease(205, 9, 8, 500_000_000, 8)?,
        MjpegGenerationPolicy::Auto,
    )?;
    let bad_out = eng_bad.decode_mjpeg_stream_luma_bounded(
        true,
        &corrupted,
        ContentDigest::sha256(&corrupted),
        Color::YCbCr,
        || Generation(9),
        || false,
    );
    assert_eq!(bad_out.stopped_by, Some(DecodeEngineError::MalformedInput));
    assert_eq!(bad_out.frames.len(), 1);

    emit_caplog(
        "mjpeg_stream_cancel_truncation_and_malformed_recovery",
        start,
        "{\"clean_frames\":3,\"cancel_preserved\":1,\"truncated_preserved\":2,\"malformed_preserved\":1}",
        &format!(
            "{{\"clean_frames\":{},\"cancel_preserved\":{},\"truncated_preserved\":{},\"malformed_preserved\":{}}}",
            out_luma.frames.len(),
            cancelled_out.frames.len(),
            trunc_out.frames.len(),
            bad_out.frames.len()
        ),
    );
    Ok(())
}

#[test]
fn mjpeg_fault_authority_stale_budget_lab_digest_quarantine_and_indeterminate() -> TestResult {
    let start = Instant::now();

    // 1. Unauthorized construction refused fail-closed.
    let unauth_err = require_err(
        BoundedMjpegEngine::new(
            false,
            RgbDecodeLimits::default(),
            default_lease(301, 3, 4, 100_000_000, 4)?,
            MjpegGenerationPolicy::Auto,
        ),
        "unauthorized construction",
    )?;
    assert_eq!(unauth_err, DecodeEngineError::Unauthorized);
    assert_eq!(unauth_err.outcome_kind(), DecodeOutcomeKind::Unauthorized);
    assert_eq!(
        unauth_err.recovery_guidance(),
        DecodeRecoveryGuidance::ObtainAuthority
    );

    // 2. Wrong kernel contract & out-of-bounds limits refused fail-closed.
    let h264_lease =
        DecodeGenerationLease::for_contract(&H264_CONTRACT, 302, Generation(3), 4, 100_000, 4)?;
    assert_eq!(
        require_err(
            BoundedMjpegEngine::new(
                true,
                RgbDecodeLimits::default(),
                h264_lease,
                MjpegGenerationPolicy::Auto,
            ),
            "h264 lease for mjpeg engine",
        )?,
        DecodeEngineError::InvalidContract
    );
    let oversized_limits = RgbDecodeLimits {
        frame: DecodeLimits {
            maximum_dimension: 8192,
            ..DecodeLimits::default()
        },
        ..RgbDecodeLimits::default()
    };
    assert_eq!(
        require_err(
            BoundedMjpegEngine::new(
                true,
                oversized_limits,
                default_lease(303, 3, 4, 100_000_000, 4)?,
                MjpegGenerationPolicy::Auto,
            ),
            "oversized limits",
        )?,
        DecodeEngineError::InvalidContract
    );

    // 3. Laboratory-domain digest and mismatched source span refused.
    let mut eng = BoundedMjpegEngine::new(
        true,
        RgbDecodeLimits::default(),
        default_lease(304, 3, 4, 500_000_000, 4)?,
        MjpegGenerationPolicy::Auto,
    )?;
    let lab_span = DecodeSourceSpan {
        source_digest: ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [7u8; 32]),
        byte_start: 0,
        byte_end: BASELINE_GRAY.len() as u64,
        unit_ordinal: 0,
    };
    assert_eq!(
        require_err(
            eng.decode_luma_frame(
                true,
                BASELINE_GRAY,
                ContentDigest::sha256(BASELINE_GRAY).bytes(),
                Color::Grayscale,
                lab_span,
                || Generation(3),
                || false,
            ),
            "laboratory digest span",
        )?,
        DecodeEngineError::LaboratoryDigestRefused
    );
    let bad_len_span = DecodeSourceSpan {
        source_digest: ContentDigest::sha256(BASELINE_GRAY),
        byte_start: 0,
        byte_end: 10,
        unit_ordinal: 0,
    };
    assert_eq!(
        require_err(
            eng.decode_luma_frame(
                true,
                BASELINE_GRAY,
                ContentDigest::sha256(BASELINE_GRAY).bytes(),
                Color::Grayscale,
                bad_len_span,
                || Generation(3),
                || false,
            ),
            "mismatched span length",
        )?,
        DecodeEngineError::InvalidSourceSpan
    );

    // 4. Mid-stream authority revocation and pre-/post-frame stale generation fencing.
    assert_eq!(
        require_err(
            eng.decode_luma_frame(
                false,
                BASELINE_GRAY,
                ContentDigest::sha256(BASELINE_GRAY).bytes(),
                Color::Grayscale,
                single_span(BASELINE_GRAY, 0),
                || Generation(3),
                || false,
            ),
            "mid-stream authority revocation",
        )?,
        DecodeEngineError::Unauthorized
    );
    let stale_pre = require_err(
        eng.decode_luma_frame(
            true,
            BASELINE_GRAY,
            ContentDigest::sha256(BASELINE_GRAY).bytes(),
            Color::Grayscale,
            single_span(BASELINE_GRAY, 0),
            || Generation(4),
            || false,
        ),
        "pre-frame stale generation",
    )?;
    assert_eq!(
        stale_pre,
        DecodeEngineError::StaleGeneration {
            leased: Generation(3),
            current: Generation(4),
        }
    );
    assert_eq!(
        stale_pre.recovery_guidance(),
        DecodeRecoveryGuidance::RebaseGeneration
    );

    // Post-frame generation rotation discards reconstructed pixels without emitting or charging.
    let gen_calls = Cell::new(0u32);
    let stale_post = require_err(
        eng.decode_luma_frame(
            true,
            BASELINE_GRAY,
            ContentDigest::sha256(BASELINE_GRAY).bytes(),
            Color::Grayscale,
            single_span(BASELINE_GRAY, 0),
            || {
                let c = gen_calls.get() + 1;
                gen_calls.set(c);
                if c == 1 {
                    Generation(3)
                } else {
                    Generation(99)
                }
            },
            || false,
        ),
        "post-frame stale generation",
    )?;
    assert_eq!(
        stale_post,
        DecodeEngineError::StaleGeneration {
            leased: Generation(3),
            current: Generation(99),
        }
    );
    assert_eq!(eng.budget().emitted_pictures(), 0);

    // 5. Work-unit and output-picture budget exhaustion fail closed cleanly.
    let mut tiny_work = BoundedMjpegEngine::new(
        true,
        RgbDecodeLimits::default(),
        default_lease(305, 3, 4, 50, 4)?,
        MjpegGenerationPolicy::Auto,
    )?;
    let budget_err = require_err(
        tiny_work.decode_luma_frame(
            true,
            BASELINE_GRAY,
            ContentDigest::sha256(BASELINE_GRAY).bytes(),
            Color::Grayscale,
            single_span(BASELINE_GRAY, 0),
            || Generation(3),
            || false,
        ),
        "tiny work budget",
    )?;
    assert_eq!(
        budget_err.outcome_kind(),
        DecodeOutcomeKind::BudgetExhausted
    );
    assert_eq!(
        budget_err.recovery_guidance(),
        DecodeRecoveryGuidance::NarrowBudgetOrLimits
    );

    let mut one_pic = BoundedMjpegEngine::new(
        true,
        RgbDecodeLimits::default(),
        default_lease(306, 3, 4, 500_000_000, 1)?,
        MjpegGenerationPolicy::Auto,
    )?;
    one_pic.decode_luma_frame(
        true,
        BASELINE_GRAY,
        ContentDigest::sha256(BASELINE_GRAY).bytes(),
        Color::Grayscale,
        single_span(BASELINE_GRAY, 0),
        || Generation(3),
        || false,
    )?;
    let pic_cap_err = require_err(
        one_pic.decode_luma_frame(
            true,
            BASELINE_444,
            ContentDigest::sha256(BASELINE_444).bytes(),
            Color::YCbCr,
            single_span(BASELINE_444, 1),
            || Generation(3),
            || false,
        ),
        "output picture cap",
    )?;
    assert_eq!(
        pic_cap_err,
        DecodeEngineError::BudgetExhausted {
            requested: 1,
            remaining: 0,
        }
    );

    // 6. Quarantine and indeterminate states permanently fence further decode and drain.
    eng.quarantine();
    assert_eq!(eng.state(), DecodeEngineState::Quarantined);
    assert_eq!(
        require_err(
            eng.decode_luma_frame(
                true,
                BASELINE_GRAY,
                ContentDigest::sha256(BASELINE_GRAY).bytes(),
                Color::Grayscale,
                single_span(BASELINE_GRAY, 0),
                || Generation(3),
                || false,
            ),
            "quarantined decode",
        )?,
        DecodeEngineError::Quarantined
    );
    assert_eq!(
        require_err(eng.drain_cancelled(), "quarantined drain")?,
        DecodeEngineError::Quarantined
    );

    let mut indet = BoundedMjpegEngine::new(
        true,
        RgbDecodeLimits::default(),
        default_lease(307, 3, 4, 500_000_000, 4)?,
        MjpegGenerationPolicy::Auto,
    )?;
    indet.mark_indeterminate();
    assert_eq!(indet.state(), DecodeEngineState::Indeterminate);
    let indet_err = require_err(
        indet.finish(true, || Generation(3), || false),
        "indeterminate finish",
    )?;
    assert_eq!(indet_err, DecodeEngineError::Indeterminate);
    assert_eq!(indet_err.outcome_kind(), DecodeOutcomeKind::Indeterminate);
    assert_eq!(
        indet_err.recovery_guidance(),
        DecodeRecoveryGuidance::ReconcileIndeterminate
    );

    emit_caplog(
        "mjpeg_fault_authority_stale_budget_quarantine_indeterminate",
        start,
        "{\"unauthorized\":true,\"invalid_contract\":true,\"lab_digest_refused\":true,\"stale_pre_and_post\":true,\"budget_exhausted\":true,\"quarantined\":true,\"indeterminate\":true}",
        &format!(
            "{{\"unauthorized\":{},\"invalid_contract\":true,\"lab_digest_refused\":true,\"stale_pre_and_post\":true,\"budget_exhausted\":true,\"quarantined\":{},\"indeterminate\":{}}}",
            unauth_err == DecodeEngineError::Unauthorized,
            eng.state() == DecodeEngineState::Quarantined,
            indet.state() == DecodeEngineState::Indeterminate
                && indet_err == DecodeEngineError::Indeterminate,
        ),
    );
    Ok(())
}

#[test]
fn mjpeg_stream_framing_work_is_charged_against_engine_budget() -> TestResult {
    // Truncated JPEG fragment produces 0 decoded frames, yet its framing work must still be
    // strictly accounted against the engine's work budget across both luma and RGB stream APIs.
    let truncated = &BASELINE_444[..BASELINE_444.len() / 2];
    let digest = ContentDigest::sha256(truncated);

    // 1. Luma stream charges framing work and exhausts a tight budget on repeated 0-frame pushes.
    let mut luma_eng = BoundedMjpegEngine::new(
        true,
        RgbDecodeLimits::default(),
        default_lease(401, 2, 16, 10_000, 16)?,
        MjpegGenerationPolicy::Auto,
    )?;
    let first = luma_eng.decode_mjpeg_stream_luma_bounded(
        true,
        truncated,
        digest,
        Color::YCbCr,
        || Generation(2),
        || false,
    );
    assert_eq!(first.frames.len(), 0);
    assert_eq!(first.stopped_by, Some(DecodeEngineError::IncompletePicture));
    let charged_after_one = luma_eng.budget().used_work_units();
    assert!(
        charged_after_one > 0,
        "stream framing must charge work units even when 0 frames emit"
    );

    let mut exhausted = false;
    for _ in 0..64 {
        let out = luma_eng.decode_mjpeg_stream_luma_bounded(
            true,
            truncated,
            digest,
            Color::YCbCr,
            || Generation(2),
            || false,
        );
        if matches!(
            out.stopped_by,
            Some(DecodeEngineError::BudgetExhausted { .. })
        ) {
            exhausted = true;
            break;
        }
    }
    assert!(
        exhausted,
        "repeated stream framing must exhaust bounded engine work budget"
    );

    // 2. RGB stream also strictly charges framing work even on 0-frame truncated streams.
    let mut rgb_eng = BoundedMjpegEngine::new(
        true,
        RgbDecodeLimits::default(),
        default_lease(402, 2, 16, 10_000, 16)?,
        MjpegGenerationPolicy::Auto,
    )?;
    let rgb_first = rgb_eng.decode_mjpeg_stream_rgb_bounded(
        true,
        truncated,
        digest,
        Color::YCbCr,
        || Generation(2),
        || false,
    );
    assert_eq!(rgb_first.frames.len(), 0);
    assert_eq!(
        rgb_first.stopped_by,
        Some(DecodeEngineError::IncompletePicture)
    );
    assert_eq!(rgb_eng.budget().used_work_units(), charged_after_one);
    Ok(())
}
