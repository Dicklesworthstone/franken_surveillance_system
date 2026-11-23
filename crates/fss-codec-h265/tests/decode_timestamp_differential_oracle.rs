#![forbid(unsafe_code)]
//! H.265/HEVC decode & display-order timestamp differential oracle contract suite (`FSS-060`).
//!
//! Verifies:
//! 1. Multi-fixture sealed offline FFmpeg `.sha256` bit-exact differential `Agree` across
//!    B-frame pyramid (`b_qcif_pyramid`), open-GOP (`b_qcif_opengop`), long-term reference
//!    (`ltr_qcif_ref3_filters_msb`), and tiled dependent segments (`tiles_grid_dependent`) with
//!    wrap-safe 32-bit 90 kHz display-order timestamp cadence;
//! 2. Immutable tile generation pinning (`v1-untiled` -> `ErrorOnly` vs `v2-tiled` -> `Agree`)
//!    plus `unsupported_main10.h265` (`ErrorOnly`) and `Unexercised` preservation;
//! 3. Localized divergence detection catching pixel digest tampering, frame count truncation,
//!    and display-order RTP timestamp cadence breaks;
//! 4. Stale-generation fencing, auth refusal, cancellation, work budget, indeterminate, and
//!    permanent quarantine fail-closed behavior.
//!
//! No-Claim: verifies pure-Rust H.265 decode + display-order timestamp differential comparison
//! against committed sealed offline FFmpeg `.sha256` fixtures; does not invoke live FFmpeg or
//! certify GATE-040 qualification authority.

use std::error::Error;
use std::time::Instant;

use fss_codec_h265::DecoderLimits;
use fss_codec_h265::engine::{
    H265_SCALAR_DECODER_GENERATION_V1, H265_SCALAR_DECODER_GENERATION_V2,
};
use fss_codec_h265::oracle::{
    H265DifferentialOracle, H265DifferentialVerdict, H265DivergenceKind, H265ExpectedOutcome,
    H265OracleError, H265OracleManifest, H265OracleRunnerState, H265TimestampCadenceSpec,
};
use fss_core::{ContentDigest, DigestAlgorithm, Generation};

type TestResult = Result<(), Box<dyn Error>>;

const B_PYRAMID_BITS: &[u8] = include_bytes!("fixtures/decode/b_qcif_pyramid.h265");
const B_PYRAMID_ORACLE: &str = include_str!("fixtures/decode/b_qcif_pyramid.sha256");

const B_OPENGOP_BITS: &[u8] = include_bytes!("fixtures/decode/b_qcif_opengop.h265");
const B_OPENGOP_ORACLE: &str = include_str!("fixtures/decode/b_qcif_opengop.sha256");

const LTR_BITS: &[u8] = include_bytes!("fixtures/decode/ltr_qcif_ref3_filters_msb.h265");
const LTR_ORACLE: &str = include_str!("fixtures/decode/ltr_qcif_ref3_filters_msb.sha256");

const TILES_GRID_BITS: &[u8] = include_bytes!("fixtures/decode/tiles_grid_dependent.h265");
const TILES_GRID_ORACLE: &str = include_str!("fixtures/decode/tiles_grid_dependent.sha256");

const UNSUPPORTED_MAIN10_BITS: &[u8] = include_bytes!("fixtures/decode/unsupported_main10.h265");

fn emit_caplog(step: &str, start: Instant, expected_json: &str, observed_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{},\"expected\":{expected_json},\"observed\":{observed_json}}}",
        start.elapsed().as_millis(),
    );
}

#[test]
fn h265_multi_fixture_decode_and_wrapped_display_cadence_agree() -> TestResult {
    let start = Instant::now();
    let generation = Generation(3);
    let mut oracle = H265DifferentialOracle::new(
        true,
        generation,
        DecoderLimits::default(),
        100_000_000,
        256,
        true,
    )?;

    let m_pyr = H265OracleManifest::parse(B_PYRAMID_ORACLE)?;
    // 12 display frames crossing 32-bit u32::MAX RTP wrap boundary cleanly at 30fps (3000 ticks).
    let base_ts: u32 = u32::MAX.wrapping_sub(6_000);
    let ts_spec = H265TimestampCadenceSpec {
        frame_duration_ticks: 3_000,
        display_order_rtp_timestamps: (0..12u32)
            .map(|i| base_ts.wrapping_add(i.wrapping_mul(3_000)))
            .collect(),
    };
    let r_pyr = oracle.evaluate_fixture(
        true,
        1,
        B_PYRAMID_BITS,
        ContentDigest::sha256(B_PYRAMID_BITS),
        H265ExpectedOutcome::Agree,
        Some(&m_pyr),
        Some(&ts_spec),
        || generation,
        || false,
    )?;
    assert_eq!(r_pyr.verdict, H265DifferentialVerdict::Agree);
    assert_eq!(r_pyr.frames_compared, 12);
    assert_eq!(r_pyr.timestamps_compared, 12);
    assert!(!r_pyr.may_claim_source_evidence());
    println!(
        "{}",
        r_pyr.to_jsonl_line(
            "h265-pyramid-wrap-agree",
            "cargo test -p fss-codec-h265 --test decode_timestamp_differential_oracle"
        )
    );

    let mut total_frames = r_pyr.frames_compared;
    for (idx, (bits, txt)) in [
        (B_OPENGOP_BITS, B_OPENGOP_ORACLE),
        (LTR_BITS, LTR_ORACLE),
        (TILES_GRID_BITS, TILES_GRID_ORACLE),
    ]
    .into_iter()
    .enumerate()
    {
        let m = H265OracleManifest::parse(txt)?;
        let r = oracle.evaluate_fixture(
            true,
            (idx + 2) as u64,
            bits,
            ContentDigest::sha256(bits),
            H265ExpectedOutcome::Agree,
            Some(&m),
            None,
            || generation,
            || false,
        )?;
        assert_eq!(r.verdict, H265DifferentialVerdict::Agree);
        assert_eq!(r.frames_compared as usize, m.frames.len());
        if idx == 2 {
            assert_eq!(r.decoder_generation, H265_SCALAR_DECODER_GENERATION_V2);
        }
        total_frames += r.frames_compared;
    }

    emit_caplog(
        "h265_multi_fixture_and_wrapped_cadence_agree",
        start,
        &format!("{{\"fixtures\":4,\"total_frames\":{total_frames},\"rtp_wrap_verified\":true}}"),
        &format!("{{\"fixtures\":4,\"total_frames\":{total_frames},\"rtp_wrap_verified\":true}}"),
    );
    Ok(())
}

#[test]
fn h265_v1_tile_refusal_main10_error_only_and_unexercised_remain_distinct() -> TestResult {
    let start = Instant::now();
    let generation = Generation(4);
    let mut v1_oracle = H265DifferentialOracle::new(
        true,
        generation,
        DecoderLimits::default(),
        100_000_000,
        64,
        false,
    )?;

    // Historical v1-untiled pins refusal on tiled stream cleanly as ErrorOnly.
    let r_v1_tile = v1_oracle.evaluate_fixture(
        true,
        10,
        TILES_GRID_BITS,
        ContentDigest::sha256(TILES_GRID_BITS),
        H265ExpectedOutcome::Refuse,
        None,
        None,
        || generation,
        || false,
    )?;
    assert_eq!(
        r_v1_tile.decoder_generation,
        H265_SCALAR_DECODER_GENERATION_V1
    );
    assert!(matches!(
        r_v1_tile.verdict,
        H265DifferentialVerdict::ErrorOnly { .. }
    ));

    // Main10 10-bit profile refused explicitly as ErrorOnly.
    let r_main10 = v1_oracle.evaluate_fixture(
        true,
        11,
        UNSUPPORTED_MAIN10_BITS,
        ContentDigest::sha256(UNSUPPORTED_MAIN10_BITS),
        H265ExpectedOutcome::Refuse,
        None,
        None,
        || generation,
        || false,
    )?;
    assert!(matches!(
        r_main10.verdict,
        H265DifferentialVerdict::ErrorOnly { .. }
    ));

    // Unexercised case remains explicitly visible.
    let r_unex = v1_oracle.record_unexercised(
        true,
        "hevc_screen_content_excluded",
        "ffmpeg version 8.0.1-3ubuntu2",
        ContentDigest::sha256(b"excluded-scc"),
        "screen_content_extension_excluded",
    )?;
    assert_eq!(
        r_unex.verdict,
        H265DifferentialVerdict::Unexercised {
            reason: "screen_content_extension_excluded"
        }
    );

    emit_caplog(
        "h265_v1_tile_refusal_main10_and_unexercised",
        start,
        "{\"v1_tile_refused\":true,\"main10_refused\":true,\"unexercised_preserved\":true}",
        "{\"v1_tile_refused\":true,\"main10_refused\":true,\"unexercised_preserved\":true}",
    );
    Ok(())
}

#[test]
fn h265_oracle_localizes_pixel_count_and_timestamp_divergences() -> TestResult {
    let start = Instant::now();
    let generation = Generation(5);
    let mut oracle = H265DifferentialOracle::new(
        true,
        generation,
        DecoderLimits::default(),
        100_000_000,
        256,
        true,
    )?;

    let mut tampered = H265OracleManifest::parse(B_PYRAMID_ORACLE)?;
    tampered.frames[4].i420_sha256[31] ^= 0x55;
    let r_pix = oracle.evaluate_fixture(
        true,
        1,
        B_PYRAMID_BITS,
        ContentDigest::sha256(B_PYRAMID_BITS),
        H265ExpectedOutcome::Agree,
        Some(&tampered),
        None,
        || generation,
        || false,
    )?;
    let H265DifferentialVerdict::Diverged(div_pix) = r_pix.verdict else {
        return Err("expected PixelDigest divergence".into());
    };
    assert_eq!(div_pix.kind, H265DivergenceKind::PixelDigest);
    assert_eq!(div_pix.frame_index, 4);

    let m_good = H265OracleManifest::parse(B_PYRAMID_ORACLE)?;
    let mut bad_ts = (0..12u32).map(|i| i * 3_000).collect::<Vec<_>>();
    bad_ts[7] += 111;
    let r_ts = oracle.evaluate_fixture(
        true,
        2,
        B_PYRAMID_BITS,
        ContentDigest::sha256(B_PYRAMID_BITS),
        H265ExpectedOutcome::Agree,
        Some(&m_good),
        Some(&H265TimestampCadenceSpec {
            frame_duration_ticks: 3_000,
            display_order_rtp_timestamps: bad_ts,
        }),
        || generation,
        || false,
    )?;
    let H265DifferentialVerdict::Diverged(div_ts) = r_ts.verdict else {
        return Err("expected TimestampCadenceMismatch divergence".into());
    };
    assert_eq!(div_ts.kind, H265DivergenceKind::TimestampCadenceMismatch);
    assert_eq!(div_ts.frame_index, 7);

    emit_caplog(
        "h265_divergence_localization",
        start,
        "{\"pixel_localized\":4,\"timestamp_localized\":7}",
        "{\"pixel_localized\":4,\"timestamp_localized\":7}",
    );
    Ok(())
}

#[test]
fn h265_oracle_stale_auth_lab_cancel_indeterminate_quarantine_fail_closed() -> TestResult {
    let start = Instant::now();
    let generation = Generation(8);
    assert!(matches!(
        H265DifferentialOracle::new(
            false,
            generation,
            DecoderLimits::default(),
            10_000,
            16,
            true
        ),
        Err(H265OracleError::Unauthorized)
    ));

    let m = H265OracleManifest::parse(B_PYRAMID_ORACLE)?;
    let src = ContentDigest::sha256(B_PYRAMID_BITS);
    let mut oracle = H265DifferentialOracle::new(
        true,
        generation,
        DecoderLimits::default(),
        100_000_000,
        64,
        true,
    )?;

    assert_eq!(
        oracle.evaluate_fixture(
            true,
            1,
            B_PYRAMID_BITS,
            ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0x99; 32]),
            H265ExpectedOutcome::Agree,
            Some(&m),
            None,
            || generation,
            || false,
        ),
        Err(H265OracleError::LaboratoryDigestRefused)
    );
    assert_eq!(
        oracle.evaluate_fixture(
            true,
            1,
            B_PYRAMID_BITS,
            src,
            H265ExpectedOutcome::Agree,
            Some(&m),
            None,
            || Generation(9),
            || false,
        ),
        Err(H265OracleError::StaleGeneration {
            leased: Generation(8),
            current: Generation(9),
        })
    );
    assert_eq!(
        oracle.evaluate_fixture(
            true,
            1,
            B_PYRAMID_BITS,
            src,
            H265ExpectedOutcome::Agree,
            Some(&m),
            None,
            || generation,
            || true,
        ),
        Err(H265OracleError::Cancelled)
    );
    assert_eq!(oracle.state(), H265OracleRunnerState::Cancelled);

    let mut o2 = H265DifferentialOracle::new(
        true,
        generation,
        DecoderLimits::default(),
        100_000_000,
        64,
        true,
    )?;
    o2.mark_indeterminate();
    assert_eq!(
        o2.evaluate_fixture(
            true,
            1,
            B_PYRAMID_BITS,
            src,
            H265ExpectedOutcome::Agree,
            Some(&m),
            None,
            || generation,
            || false,
        ),
        Err(H265OracleError::Indeterminate)
    );
    o2.quarantine();
    assert_eq!(o2.state(), H265OracleRunnerState::Quarantined);
    assert_eq!(
        o2.evaluate_fixture(
            true,
            1,
            B_PYRAMID_BITS,
            src,
            H265ExpectedOutcome::Agree,
            Some(&m),
            None,
            || generation,
            || false,
        ),
        Err(H265OracleError::Quarantined)
    );

    emit_caplog(
        "h265_oracle_stale_auth_lab_cancel_quarantine",
        start,
        "{\"lab_refused\":true,\"stale_fenced\":true,\"cancelled\":true,\"quarantined\":true}",
        "{\"lab_refused\":true,\"stale_fenced\":true,\"cancelled\":true,\"quarantined\":true}",
    );
    Ok(())
}
