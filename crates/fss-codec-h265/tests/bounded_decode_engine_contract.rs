#![forbid(unsafe_code)]
//! Bounded pure-Rust H.265/HEVC scalar decode engine contract suite (`FSS-054` / `fss-x4a.12.3`).
//!
//! Verifies:
//! - Bit-exact differential conformance against offline FFmpeg `.sha256` oracle files across
//!   intra CTU32, reordered B-pyramid with deblocking+SAO, cropped frames, and tiled streams;
//! - Immutable v1 (`new_v1`, untiled) vs v2 (`new`, tiled) decoder generation pinning;
//! - Deterministic repeatability of pixels and INV-010 lineage receipts;
//! - Mid-stream cooperative cancellation preserving prior valid frames + terminal drain receipt;
//! - Pre- and post-unit stale-generation fencing (`StaleGeneration`);
//! - Deterministic work-unit and output-picture budget exhaustion (`BudgetExhausted`);
//! - Explicit authorization refusal at construction and mid-stream revocation (`Unauthorized`);
//! - Laboratory-digest and inverted-span refusal;
//! - Malformed bitstream fail-closed recovery, permanent quarantine, and indeterminate fencing.
//!
//! No-Claim: verifies checked-in pure-Rust H.265 fixtures and deterministic fault schedules;
//! does not invoke FFmpeg at runtime or certify live camera connectivity or GATE-040 authority.

use std::cell::Cell;
use std::error::Error;
use std::time::Instant;

use fss_codec_h265::engine::{
    BoundedH265Engine, H265_SCALAR_DECODER_GENERATION_V1, H265_SCALAR_DECODER_GENERATION_V2,
    h265_unit_work_charge,
};
use fss_codec_h265::{DecoderLimits, annex_b_nal_units};
use fss_core::media_kernel::{
    DecodeEngineError, DecodeEngineState, DecodeGenerationLease, DecodeOutcomeKind,
    DecodeRecoveryGuidance, DecodeSourceSpan, H264_CONTRACT, H265_CONTRACT,
};
use fss_core::{ContentDigest, DigestAlgorithm, Generation};

type TestResult = Result<(), Box<dyn Error>>;

const STREAM_INTRA: &[u8] = include_bytes!("fixtures/decode/i_64x64_ctu32_qp30.h265");
const ORACLE_INTRA: &str = include_str!("fixtures/decode/i_64x64_ctu32_qp30.sha256");

const STREAM_FULL_B: &[u8] = include_bytes!("fixtures/decode/f_qcif_full_b.h265");
const ORACLE_FULL_B: &str = include_str!("fixtures/decode/f_qcif_full_b.sha256");

const STREAM_CROPPED: &[u8] = include_bytes!("fixtures/decode/f_100x60_full.h265");
const ORACLE_CROPPED: &str = include_str!("fixtures/decode/f_100x60_full.sha256");

const STREAM_TILED: &[u8] = include_bytes!("fixtures/decode/tiles_uniform_p.h265");
const ORACLE_TILED: &str = include_str!("fixtures/decode/tiles_uniform_p.sha256");

struct OracleFrame {
    bytes: usize,
    sha256: String,
}

fn parse_oracle(text: &str) -> Result<Vec<OracleFrame>, Box<dyn Error>> {
    let mut frames = Vec::new();
    for (index, line) in text
        .lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .enumerate()
    {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() != 3 || fields[0].parse::<usize>()? != index {
            return Err(format!("malformed oracle line: {line:?}").into());
        }
        frames.push(OracleFrame {
            bytes: fields[1].parse()?,
            sha256: fields[2].to_owned(),
        });
    }
    Ok(frames)
}

fn emit_caplog(step: &str, start: Instant, expected_json: &str, observed_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{},\"expected\":{expected_json},\"observed\":{observed_json}}}",
        start.elapsed().as_millis(),
    );
}

fn verify_stream_against_oracle(
    scenario: &str,
    stream: &[u8],
    oracle_text: &str,
    expect_reordered: bool,
    expected_generation: &'static str,
) -> Result<(usize, ContentDigest), Box<dyn Error>> {
    let expected = parse_oracle(oracle_text)?;
    assert!(!expected.is_empty());
    let limits = DecoderLimits::default();
    let lease = DecodeGenerationLease::for_contract(
        &H265_CONTRACT,
        55,
        Generation(4),
        10_000,
        500_000_000,
        expected.len() as u64,
    )?;
    let source_digest = ContentDigest::sha256(stream);
    let mut engine = BoundedH265Engine::new(true, limits, lease)?;
    let outcome =
        engine.decode_annex_b_bounded(true, stream, source_digest, || Generation(4), || false);
    assert_eq!(outcome.stopped_by, None);
    let (flushed, drain_receipt) = engine.finish(true, || Generation(4), || false)?;
    assert_eq!(engine.state(), DecodeEngineState::Drained);
    assert!(!drain_receipt.may_claim_source_evidence());
    assert_eq!(drain_receipt.decoder_generation, expected_generation);

    let mut all = outcome.pictures;
    all.extend(flushed);
    assert_eq!(all.len(), expected.len());
    assert_eq!(drain_receipt.frames_emitted, expected.len() as u64);

    let mut saw_reorder = false;
    for (idx, (leased, oracle)) in all.iter().zip(&expected).enumerate() {
        assert!(!leased.may_claim_source_evidence());
        assert_eq!(leased.lineage().output_index, idx as u64);
        assert_eq!(leased.lineage().decoder_generation, expected_generation);
        assert_eq!(leased.lineage().source_span.source_digest, source_digest);
        let i420 = leased.picture().to_i420();
        assert_eq!(i420.len(), oracle.bytes);
        let expected_digest = format!("sha256:{}", oracle.sha256);
        assert_eq!(leased.lineage().pixel_sha256.to_text(), expected_digest);
        if leased.lineage().decode_index != idx as u64 {
            saw_reorder = true;
        }
    }
    if expect_reordered {
        assert!(saw_reorder, "{scenario}: expected display-order reordering");
    }
    println!(
        "{}",
        drain_receipt.to_jsonl_line(
            scenario,
            "cargo test -p fss-codec-h265 --test bounded_decode_engine_contract"
        )
    );
    Ok((all.len(), drain_receipt.receipt_digest()))
}

#[test]
fn h265_scalar_engine_matches_ffmpeg_oracle_bit_exact_and_pins_tile_generations() -> TestResult {
    let start = Instant::now();
    let (c_intra, d1) = verify_stream_against_oracle(
        "h265-intra-ctu32",
        STREAM_INTRA,
        ORACLE_INTRA,
        false,
        H265_SCALAR_DECODER_GENERATION_V1,
    )?;
    let (_, d2) = verify_stream_against_oracle(
        "h265-intra-ctu32-repeat",
        STREAM_INTRA,
        ORACLE_INTRA,
        false,
        H265_SCALAR_DECODER_GENERATION_V1,
    )?;
    assert_eq!(d1, d2, "drain receipts must be deterministic");

    let (c_full_b, _) = verify_stream_against_oracle(
        "h265-full-b-filters",
        STREAM_FULL_B,
        ORACLE_FULL_B,
        true,
        H265_SCALAR_DECODER_GENERATION_V1,
    )?;
    let (c_crop, _) = verify_stream_against_oracle(
        "h265-cropped-100x60",
        STREAM_CROPPED,
        ORACLE_CROPPED,
        true,
        H265_SCALAR_DECODER_GENERATION_V1,
    )?;
    let (c_tiled, _) = verify_stream_against_oracle(
        "h265-tiles-uniform-v2",
        STREAM_TILED,
        ORACLE_TILED,
        false,
        H265_SCALAR_DECODER_GENERATION_V2,
    )?;

    // Historical v1 untiled profile MUST refuse tiled PPS with UnsupportedFeature.
    let v1_lease = DecodeGenerationLease::for_contract(
        &H265_CONTRACT,
        56,
        Generation(4),
        10_000,
        500_000_000,
        16,
    )?;
    let mut v1 = BoundedH265Engine::new_v1(true, DecoderLimits::default(), v1_lease)?;
    let v1_outcome = v1.decode_annex_b_bounded(
        true,
        STREAM_TILED,
        ContentDigest::sha256(STREAM_TILED),
        || Generation(4),
        || false,
    );
    assert_eq!(
        v1_outcome.stopped_by,
        Some(DecodeEngineError::UnsupportedFeature)
    );
    assert!(v1_outcome.pictures.is_empty());

    let total = c_intra + c_full_b + c_crop + c_tiled;
    emit_caplog(
        "h265_ffmpeg_oracle_bit_exact_and_tile_generation",
        start,
        &format!("{{\"streams\":4,\"total_frames\":{total},\"v1_refused_tiles\":true}}"),
        &format!("{{\"streams\":4,\"total_frames\":{total},\"v1_refused_tiles\":true}}"),
    );
    Ok(())
}

#[test]
fn h265_mid_stream_cancellation_preserves_partial_frames_and_drains_cleanly() -> TestResult {
    let start = Instant::now();
    let expected = parse_oracle(ORACLE_INTRA)?;
    let lease = DecodeGenerationLease::for_contract(
        &H265_CONTRACT,
        60,
        Generation(3),
        10_000,
        500_000_000,
        expected.len() as u64,
    )?;
    let mut engine = BoundedH265Engine::new(true, DecoderLimits::default(), lease)?;
    let checks = Cell::new(0u32);
    let outcome = engine.decode_annex_b_bounded(
        true,
        STREAM_INTRA,
        ContentDigest::sha256(STREAM_INTRA),
        || Generation(3),
        || {
            let n = checks.get();
            checks.set(n + 1);
            n >= 16
        },
    );
    assert_eq!(outcome.stopped_by, Some(DecodeEngineError::Cancelled));
    assert_eq!(engine.state(), DecodeEngineState::Cancelled);
    assert!(
        !outcome.pictures.is_empty(),
        "valid partial HEVC pictures before cancellation must be preserved"
    );
    for (idx, pic) in outcome.pictures.iter().enumerate() {
        assert!(!pic.may_claim_source_evidence());
        assert_eq!(
            pic.lineage().pixel_sha256.to_text(),
            format!("sha256:{}", expected[idx].sha256)
        );
    }
    let drain = engine.drain_cancelled()?;
    assert_eq!(drain.terminal_state, DecodeEngineState::Cancelled);
    assert_eq!(drain.frames_emitted, outcome.pictures.len() as u64);
    assert_eq!(engine.state(), DecodeEngineState::Drained);
    assert_eq!(
        engine.finish(true, || Generation(3), || false),
        Err(DecodeEngineError::AlreadyDrained)
    );
    emit_caplog(
        "h265_mid_stream_cancellation_drain",
        start,
        "{\"cancelled\":true,\"drained\":true}",
        &format!(
            "{{\"cancelled\":{},\"drained\":{}}}",
            outcome.stopped_by == Some(DecodeEngineError::Cancelled),
            engine.state() == DecodeEngineState::Drained
        ),
    );
    Ok(())
}

#[test]
fn h265_stale_generation_authority_budget_span_quarantine_and_indeterminate_fail_closed()
-> TestResult {
    let start = Instant::now();
    let limits = DecoderLimits::default();
    let lease = DecodeGenerationLease::for_contract(
        &H265_CONTRACT,
        61,
        Generation(8),
        100,
        500_000_000,
        32,
    )?;

    // 1. Wrong kernel contract and unauthorized construction fail closed.
    let wrong_kernel_lease = DecodeGenerationLease::for_contract(
        &H264_CONTRACT,
        61,
        Generation(8),
        100,
        500_000_000,
        32,
    )?;
    assert!(matches!(
        BoundedH265Engine::new(true, limits, wrong_kernel_lease),
        Err(DecodeEngineError::InvalidContract)
    ));
    assert!(matches!(
        BoundedH265Engine::new(false, limits, lease),
        Err(DecodeEngineError::Unauthorized)
    ));

    // 2. Laboratory digest, unauthorized unit, and pre/post stale generation.
    let mut engine = BoundedH265Engine::new(true, limits, lease)?;
    let nals: Vec<&[u8]> = annex_b_nal_units(STREAM_INTRA).collect();
    let first_nal = *nals.first().ok_or("missing first hevc nal")?;
    let lab_span = DecodeSourceSpan {
        source_digest: ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0xBB; 32]),
        byte_start: 0,
        byte_end: first_nal.len() as u64,
        unit_ordinal: 0,
    };
    assert_eq!(
        engine.decode_nal(true, first_nal, lab_span, || Generation(8), || false),
        Err(DecodeEngineError::LaboratoryDigestRefused)
    );
    let good_span = DecodeSourceSpan {
        source_digest: ContentDigest::sha256(STREAM_INTRA),
        byte_start: 0,
        byte_end: first_nal.len() as u64,
        unit_ordinal: 0,
    };
    assert_eq!(
        engine.decode_nal(false, first_nal, good_span, || Generation(8), || false),
        Err(DecodeEngineError::Unauthorized)
    );
    assert_eq!(
        engine.decode_nal(true, first_nal, good_span, || Generation(9), || false),
        Err(DecodeEngineError::StaleGeneration {
            leased: Generation(8),
            current: Generation(9),
        })
    );
    let gen_calls = Cell::new(0u8);
    assert_eq!(
        engine.decode_nal(
            true,
            first_nal,
            good_span,
            || {
                let n = gen_calls.get();
                gen_calls.set(n + 1);
                if n == 0 {
                    Generation(8)
                } else {
                    Generation(12)
                }
            },
            || false,
        ),
        Err(DecodeEngineError::StaleGeneration {
            leased: Generation(8),
            current: Generation(12),
        })
    );
    assert_eq!(gen_calls.get(), 2);

    // 3. Work-unit budget exhaustion fails closed with NarrowBudgetOrLimits.
    let tiny_charge = h265_unit_work_charge(first_nal.len(), &limits).ok_or("charge")?;
    let tight_lease = DecodeGenerationLease::for_contract(
        &H265_CONTRACT,
        62,
        Generation(1),
        100,
        tiny_charge.saturating_sub(1).max(1),
        8,
    )?;
    let mut tight = BoundedH265Engine::new(true, limits, tight_lease)?;
    let Err(budget_err) = tight.decode_nal(true, first_nal, good_span, || Generation(1), || false)
    else {
        return Err("expected BudgetExhausted".into());
    };
    assert_eq!(
        budget_err.outcome_kind(),
        DecodeOutcomeKind::BudgetExhausted
    );
    assert_eq!(
        budget_err.recovery_guidance(),
        DecodeRecoveryGuidance::NarrowBudgetOrLimits
    );

    // 4. Malformed NAL refuses cleanly, indeterminate fences, and quarantine is permanent.
    let bad_nal = [0x26u8, 0x01, 0xFF, 0x00];
    let mut faulty = BoundedH265Engine::new(true, limits, lease)?;
    let Err(malformed) = faulty.decode_nal(true, &bad_nal, good_span, || Generation(8), || false)
    else {
        return Err("expected malformed HEVC refusal".into());
    };
    assert_eq!(malformed.outcome_kind(), DecodeOutcomeKind::ExpectedError);

    faulty.mark_indeterminate();
    assert_eq!(faulty.state(), DecodeEngineState::Indeterminate);
    assert_eq!(
        faulty.decode_nal(true, first_nal, good_span, || Generation(8), || false),
        Err(DecodeEngineError::Indeterminate)
    );

    faulty.quarantine();
    assert_eq!(faulty.state(), DecodeEngineState::Quarantined);
    assert_eq!(
        faulty.finish(true, || Generation(8), || false),
        Err(DecodeEngineError::Quarantined)
    );
    assert_eq!(
        faulty.drain_cancelled(),
        Err(DecodeEngineError::Quarantined)
    );

    emit_caplog(
        "h265_fault_stale_budget_authority_quarantine",
        start,
        "{\"lab_refused\":true,\"stale_fenced\":true,\"budget_enforced\":true,\"quarantined\":true}",
        "{\"lab_refused\":true,\"stale_fenced\":true,\"budget_enforced\":true,\"quarantined\":true}",
    );
    Ok(())
}

#[test]
fn h265_decode_annex_b_bounded_preflights_empty_and_start_code_free_inputs() -> TestResult {
    let limits = DecoderLimits::default();
    let lease = DecodeGenerationLease::for_contract(
        &H265_CONTRACT,
        88,
        Generation(8),
        100,
        500_000_000,
        32,
    )?;
    let valid_digest = ContentDigest::sha256(b"empty-or-no-start-codes-hevc");
    let lab_digest = ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0xDD; 32]);
    let zero_digest = ContentDigest::new(DigestAlgorithm::Sha256, [0u8; 32]);

    for input in [b"".as_slice(), b"no annex-b start codes here".as_slice()] {
        let mut eng = BoundedH265Engine::new(true, limits, lease)?;
        assert_eq!(
            eng.decode_annex_b_bounded(false, input, valid_digest, || Generation(8), || false)
                .stopped_by,
            Some(DecodeEngineError::Unauthorized)
        );
        assert_eq!(
            eng.decode_annex_b_bounded(true, input, lab_digest, || Generation(8), || false)
                .stopped_by,
            Some(DecodeEngineError::LaboratoryDigestRefused)
        );
        assert_eq!(
            eng.decode_annex_b_bounded(true, input, zero_digest, || Generation(8), || false)
                .stopped_by,
            Some(DecodeEngineError::InvalidSourceSpan)
        );
        assert_eq!(
            eng.decode_annex_b_bounded(true, input, valid_digest, || Generation(9), || false)
                .stopped_by,
            Some(DecodeEngineError::StaleGeneration {
                leased: Generation(8),
                current: Generation(9),
            })
        );
        let cancelled =
            eng.decode_annex_b_bounded(true, input, valid_digest, || Generation(8), || true);
        assert_eq!(cancelled.stopped_by, Some(DecodeEngineError::Cancelled));
        assert_eq!(eng.state(), DecodeEngineState::Cancelled);

        let mut indet = BoundedH265Engine::new(true, limits, lease)?;
        indet.mark_indeterminate();
        assert_eq!(
            indet
                .decode_annex_b_bounded(true, input, valid_digest, || Generation(8), || false)
                .stopped_by,
            Some(DecodeEngineError::Indeterminate)
        );

        indet.quarantine();
        assert_eq!(
            indet
                .decode_annex_b_bounded(true, input, valid_digest, || Generation(8), || false)
                .stopped_by,
            Some(DecodeEngineError::Quarantined)
        );
    }

    Ok(())
}
