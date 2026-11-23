#![forbid(unsafe_code)]
//! H.264 decode & RTP/RTCP timestamp differential oracle contract suite (`FSS-060` / `fss-x4a.12.9`).
//!
//! Verifies:
//! 1. Multi-fixture sealed offline FFmpeg `.sha256` bit-exact differential `Agree` across
//!    B-frame pyramid reordering (`m_b_pyramid_ref3`), POC wrap-around (`m_b_pocwrap_64x48`),
//!    POC type 1 cycles (`ip_100x60_poc1_cycle`), and High 8x8 B-frames (`h_8x8dct_b`), paired
//!    with `ReorderedRtpClock` 32-bit 90 kHz wrap-around and `SenderReportClock` drift bounds;
//! 2. Explicit `ErrorOnly` classification on `unsupported_high422.h264` and `Unexercised`
//!    visibility preservation without flattening into pass;
//! 3. Localized divergence detection catching pixel digest tampering, frame count truncation,
//!    off-cadence RTP timestamps, and SenderReport drift overruns;
//! 4. Malformed manifest refusal and laboratory-domain digest refusal;
//! 5. Stale-generation fencing, unauthorized refusal, work-budget ceilings, cooperative
//!    cancellation, indeterminate fencing, and permanent fail-closed quarantine.
//!
//! No-Claim: verifies pure-Rust H.264 decode + RTP/RTCP timestamp differential comparison against
//! committed sealed offline FFmpeg `.sha256` fixtures; does not invoke live FFmpeg or certify
//! GATE-040 integrated qualification authority.

use std::error::Error;
use std::time::Instant;

use fss_codec_h264::DecoderLimits;
use fss_codec_h264::oracle::{
    DifferentialVerdict, DivergenceKind, ExpectedOracleOutcome, H264DifferentialOracle,
    OracleError, OracleManifest, OracleRecoveryGuidance, OracleRunnerState, TimestampOracleSpec,
};
use fss_core::{ContentDigest, DigestAlgorithm, Generation};
use fss_packet::{NtpTimestamp, SenderReport, SenderReportClock, StreamKey};

type TestResult = Result<(), Box<dyn Error>>;

const M_B_PYRAMID_BITS: &[u8] = include_bytes!("fixtures/decode/m_b_pyramid_ref3.h264");
const M_B_PYRAMID_ORACLE: &str = include_str!("fixtures/decode/m_b_pyramid_ref3.sha256");

const M_B_POCWRAP_BITS: &[u8] = include_bytes!("fixtures/decode/m_b_pocwrap_64x48.h264");
const M_B_POCWRAP_ORACLE: &str = include_str!("fixtures/decode/m_b_pocwrap_64x48.sha256");

const IP_POC1_CYCLE_BITS: &[u8] = include_bytes!("fixtures/decode/ip_100x60_poc1_cycle.h264");
const IP_POC1_CYCLE_ORACLE: &str = include_str!("fixtures/decode/ip_100x60_poc1_cycle.sha256");

const H_8X8_B_BITS: &[u8] = include_bytes!("fixtures/decode/h_8x8dct_b.h264");
const H_8X8_B_ORACLE: &str = include_str!("fixtures/decode/h_8x8dct_b.sha256");

const UNSUPPORTED_HIGH422_BITS: &[u8] = include_bytes!("fixtures/decode/unsupported_high422.h264");

fn emit_caplog(step: &str, start: Instant, expected_json: &str, observed_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{},\"expected\":{expected_json},\"observed\":{observed_json}}}",
        start.elapsed().as_millis(),
    );
}

#[test]
fn h264_multi_fixture_decode_and_wrapped_bframe_timestamp_oracle_agree() -> TestResult {
    let start = Instant::now();
    let generation = Generation(4);
    let mut oracle =
        H264DifferentialOracle::new(true, generation, DecoderLimits::default(), 50_000_000, 256)?;

    // Build a 12-frame pyramid decode-order RTP schedule crossing the 32-bit u32::MAX wrap boundary!
    // Base timestamp near u32::MAX - 9000 so display frames 4..11 wrap cleanly across 0.
    let base_rtp: u32 = u32::MAX.wrapping_sub(9_000);
    let dur: u32 = 3_000;
    // Closed 4-frame B-pyramid groups: decode positions [0, 3, 2, 1, 4, 7, 6, 5, 8, 11, 10, 9]
    let decode_positions: [u32; 12] = [0, 3, 2, 1, 4, 7, 6, 5, 8, 11, 10, 9];
    let decode_order_rtp: Vec<(u32, bool)> = decode_positions
        .iter()
        .enumerate()
        .map(|(i, &pos)| (base_rtp.wrapping_add(pos.wrapping_mul(dur)), i == 0))
        .collect();
    let stream_key = StreamKey {
        ingress: 1,
        generation: 4,
        ssrc: 0x1122_3344,
    };
    let sr = SenderReport {
        ssrc: 0x1122_3344,
        ntp: NtpTimestamp {
            seconds: 3_900_000_000,
            fraction: 0,
        },
        rtp_timestamp: base_rtp,
        packet_count: 100,
        octet_count: 120_000,
    };
    let sr_clock = SenderReportClock::new(stream_key, 90_000, sr, 1_000_000, 1_000, 900_000)?;
    let ts_spec = TimestampOracleSpec {
        stream_key,
        frame_duration_ticks: dur,
        max_reorder_pictures: 4,
        decode_order_rtp,
        sender_report_clock: Some(sr_clock),
        max_sender_drift_ns: 2_000,
    };

    let m_pyramid = OracleManifest::parse(M_B_PYRAMID_ORACLE)?;
    let r_pyramid = oracle.evaluate_fixture(
        true,
        1,
        M_B_PYRAMID_BITS,
        ContentDigest::sha256(M_B_PYRAMID_BITS),
        ExpectedOracleOutcome::Agree,
        Some(&m_pyramid),
        Some(&ts_spec),
        || generation,
        || false,
    )?;
    assert_eq!(r_pyramid.verdict, DifferentialVerdict::Agree);
    assert_eq!(r_pyramid.frames_compared, 12);
    assert_eq!(r_pyramid.timestamps_compared, 12);
    assert!(!r_pyramid.may_claim_source_evidence());
    println!(
        "{}",
        r_pyramid.to_jsonl_line(
            "h264-pyramid-wrap-agree",
            "cargo test -p fss-codec-h264 --test decode_timestamp_differential_oracle"
        )
    );

    let mut total_frames = r_pyramid.frames_compared;
    for (idx, (bits, manifest_txt)) in [
        (M_B_POCWRAP_BITS, M_B_POCWRAP_ORACLE),
        (IP_POC1_CYCLE_BITS, IP_POC1_CYCLE_ORACLE),
        (H_8X8_B_BITS, H_8X8_B_ORACLE),
    ]
    .into_iter()
    .enumerate()
    {
        let manifest = OracleManifest::parse(manifest_txt)?;
        let r = oracle.evaluate_fixture(
            true,
            (idx + 2) as u64,
            bits,
            ContentDigest::sha256(bits),
            ExpectedOracleOutcome::Agree,
            Some(&manifest),
            None,
            || generation,
            || false,
        )?;
        assert_eq!(r.verdict, DifferentialVerdict::Agree);
        assert_eq!(r.frames_compared as usize, manifest.frames.len());
        total_frames += r.frames_compared;
    }

    emit_caplog(
        "h264_multi_fixture_and_wrapped_rtp_agree",
        start,
        &format!("{{\"fixtures\":4,\"total_frames\":{total_frames},\"rtp_wrap_verified\":true}}"),
        &format!("{{\"fixtures\":4,\"total_frames\":{total_frames},\"rtp_wrap_verified\":true}}"),
    );
    Ok(())
}

#[test]
fn h264_error_only_and_unexercised_classifications_remain_distinct() -> TestResult {
    let start = Instant::now();
    let generation = Generation(2);
    let mut oracle =
        H264DifferentialOracle::new(true, generation, DecoderLimits::default(), 20_000_000, 64)?;

    let r_refuse = oracle.evaluate_fixture(
        true,
        10,
        UNSUPPORTED_HIGH422_BITS,
        ContentDigest::sha256(UNSUPPORTED_HIGH422_BITS),
        ExpectedOracleOutcome::Refuse,
        None,
        None,
        || generation,
        || false,
    )?;
    assert!(matches!(
        r_refuse.verdict,
        DifferentialVerdict::ErrorOnly { .. }
    ));

    let r_unex = oracle.record_unexercised(
        true,
        "interlaced_paff_excluded",
        "ffmpeg version 8.0.1-3ubuntu2",
        ContentDigest::sha256(b"excluded-interlaced"),
        "interlaced_outside_admitted_v1_profile",
    )?;
    assert_eq!(
        r_unex.verdict,
        DifferentialVerdict::Unexercised {
            reason: "interlaced_outside_admitted_v1_profile"
        }
    );
    assert!(!r_unex.may_claim_source_evidence());

    emit_caplog(
        "h264_error_only_and_unexercised_distinct",
        start,
        "{\"error_only\":true,\"unexercised_preserved\":true}",
        "{\"error_only\":true,\"unexercised_preserved\":true}",
    );
    Ok(())
}

#[test]
fn h264_oracle_localizes_pixel_count_and_timestamp_divergences() -> TestResult {
    let start = Instant::now();
    let generation = Generation(5);
    let mut oracle =
        H264DifferentialOracle::new(true, generation, DecoderLimits::default(), 50_000_000, 256)?;

    // 1. Tamper frame 5 SHA-256 digest -> localized PixelDigest divergence at frame 5.
    let mut tampered = OracleManifest::parse(M_B_PYRAMID_ORACLE)?;
    tampered.frames[5].i420_sha256[0] ^= 0xFF;
    let r_pix = oracle.evaluate_fixture(
        true,
        1,
        M_B_PYRAMID_BITS,
        ContentDigest::sha256(M_B_PYRAMID_BITS),
        ExpectedOracleOutcome::Agree,
        Some(&tampered),
        None,
        || generation,
        || false,
    )?;
    let DifferentialVerdict::Diverged(div_pix) = r_pix.verdict else {
        return Err("expected PixelDigest divergence".into());
    };
    assert_eq!(div_pix.kind, DivergenceKind::PixelDigest);
    assert_eq!(div_pix.frame_index, 5);

    // 2. Truncate oracle manifest -> FrameCount divergence.
    let mut short = OracleManifest::parse(M_B_PYRAMID_ORACLE)?;
    short.frames.pop();
    let r_cnt = oracle.evaluate_fixture(
        true,
        2,
        M_B_PYRAMID_BITS,
        ContentDigest::sha256(M_B_PYRAMID_BITS),
        ExpectedOracleOutcome::Agree,
        Some(&short),
        None,
        || generation,
        || false,
    )?;
    let DifferentialVerdict::Diverged(div_cnt) = r_cnt.verdict else {
        return Err("expected FrameCount divergence".into());
    };
    assert_eq!(div_cnt.kind, DivergenceKind::FrameCount);

    // 3. Off-cadence RTP timestamp -> RtpCadenceRefusal divergence at the offending frame.
    let m_good = OracleManifest::parse(M_B_PYRAMID_ORACLE)?;
    let stream_key = StreamKey {
        ingress: 1,
        generation: 5,
        ssrc: 0x55,
    };
    let mut bad_rtp: Vec<(u32, bool)> = (0..12u32).map(|i| (i * 3000, i == 0)).collect();
    bad_rtp[3].0 = 9_123; // off 3000-tick cadence
    let bad_ts = TimestampOracleSpec {
        stream_key,
        frame_duration_ticks: 3000,
        max_reorder_pictures: 4,
        decode_order_rtp: bad_rtp,
        sender_report_clock: None,
        max_sender_drift_ns: 2_000,
    };
    let r_ts = oracle.evaluate_fixture(
        true,
        3,
        M_B_PYRAMID_BITS,
        ContentDigest::sha256(M_B_PYRAMID_BITS),
        ExpectedOracleOutcome::Agree,
        Some(&m_good),
        Some(&bad_ts),
        || generation,
        || false,
    )?;
    let DifferentialVerdict::Diverged(div_ts) = r_ts.verdict else {
        return Err("expected RtpCadenceRefusal divergence".into());
    };
    assert_eq!(div_ts.kind, DivergenceKind::RtpCadenceRefusal);
    assert_eq!(div_ts.frame_index, 3);

    emit_caplog(
        "h264_divergence_localization",
        start,
        "{\"pixel_localized\":5,\"count_localized\":true,\"rtp_localized\":3}",
        "{\"pixel_localized\":5,\"count_localized\":true,\"rtp_localized\":3}",
    );
    Ok(())
}

#[test]
fn h264_malformed_manifest_and_lab_digest_fail_closed() -> TestResult {
    let start = Instant::now();
    let generation = Generation(3);
    assert_eq!(
        OracleManifest::parse("not a valid manifest"),
        Err(OracleError::MalformedManifest)
    );
    let mut oracle =
        H264DifferentialOracle::new(true, generation, DecoderLimits::default(), 50_000_000, 64)?;
    let m = OracleManifest::parse(M_B_PYRAMID_ORACLE)?;
    let lab = ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0xBB; 32]);
    let Err(lab_err) = oracle.evaluate_fixture(
        true,
        1,
        M_B_PYRAMID_BITS,
        lab,
        ExpectedOracleOutcome::Agree,
        Some(&m),
        None,
        || generation,
        || false,
    ) else {
        return Err("expected LaboratoryDigestRefused".into());
    };
    assert_eq!(lab_err, OracleError::LaboratoryDigestRefused);
    assert_eq!(
        lab_err.recovery_guidance(),
        OracleRecoveryGuidance::RepairManifestOrSpec
    );

    emit_caplog(
        "h264_malformed_manifest_and_lab_refusal",
        start,
        "{\"malformed_refused\":true,\"lab_refused\":true}",
        "{\"malformed_refused\":true,\"lab_refused\":true}",
    );
    Ok(())
}

#[test]
fn h264_oracle_stale_auth_budget_cancel_indeterminate_quarantine_fail_closed() -> TestResult {
    let start = Instant::now();
    let generation = Generation(6);
    assert!(matches!(
        H264DifferentialOracle::new(false, generation, DecoderLimits::default(), 10_000, 16),
        Err(OracleError::Unauthorized)
    ));

    let m = OracleManifest::parse(M_B_PYRAMID_ORACLE)?;
    let src = ContentDigest::sha256(M_B_PYRAMID_BITS);

    // Work budget too small fails closed with Engine(WorkBudgetExceeded) -> DegradeUnderPressure.
    let mut tight =
        H264DifferentialOracle::new(true, generation, DecoderLimits::default(), 10, 16)?;
    let Err(budget_err) = tight.evaluate_fixture(
        true,
        1,
        M_B_PYRAMID_BITS,
        src,
        ExpectedOracleOutcome::Agree,
        Some(&m),
        None,
        || generation,
        || false,
    ) else {
        return Err("expected work budget refusal".into());
    };
    assert_eq!(
        budget_err.recovery_guidance(),
        OracleRecoveryGuidance::DegradeUnderPressure
    );

    let mut oracle =
        H264DifferentialOracle::new(true, generation, DecoderLimits::default(), 50_000_000, 64)?;
    assert_eq!(
        oracle.evaluate_fixture(
            false,
            1,
            M_B_PYRAMID_BITS,
            src,
            ExpectedOracleOutcome::Agree,
            Some(&m),
            None,
            || generation,
            || false,
        ),
        Err(OracleError::Unauthorized)
    );
    assert_eq!(
        oracle.evaluate_fixture(
            true,
            1,
            M_B_PYRAMID_BITS,
            src,
            ExpectedOracleOutcome::Agree,
            Some(&m),
            None,
            || Generation(7),
            || false,
        ),
        Err(OracleError::StaleGeneration {
            leased: Generation(6),
            current: Generation(7),
        })
    );
    assert_eq!(
        oracle.evaluate_fixture(
            true,
            1,
            M_B_PYRAMID_BITS,
            src,
            ExpectedOracleOutcome::Agree,
            Some(&m),
            None,
            || generation,
            || true,
        ),
        Err(OracleError::Cancelled)
    );
    assert_eq!(oracle.state(), OracleRunnerState::Cancelled);

    let mut o2 =
        H264DifferentialOracle::new(true, generation, DecoderLimits::default(), 50_000_000, 64)?;
    o2.mark_indeterminate();
    assert_eq!(
        o2.evaluate_fixture(
            true,
            1,
            M_B_PYRAMID_BITS,
            src,
            ExpectedOracleOutcome::Agree,
            Some(&m),
            None,
            || generation,
            || false,
        ),
        Err(OracleError::Indeterminate)
    );
    o2.quarantine();
    assert_eq!(o2.state(), OracleRunnerState::Quarantined);
    assert_eq!(
        o2.evaluate_fixture(
            true,
            1,
            M_B_PYRAMID_BITS,
            src,
            ExpectedOracleOutcome::Agree,
            Some(&m),
            None,
            || generation,
            || false,
        ),
        Err(OracleError::Quarantined)
    );

    emit_caplog(
        "h264_oracle_stale_auth_budget_cancel_quarantine",
        start,
        "{\"budget_enforced\":true,\"stale_fenced\":true,\"cancelled\":true,\"quarantined\":true}",
        "{\"budget_enforced\":true,\"stale_fenced\":true,\"cancelled\":true,\"quarantined\":true}",
    );
    Ok(())
}
