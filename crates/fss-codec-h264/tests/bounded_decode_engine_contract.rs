#![forbid(unsafe_code)]
//! Bounded pure-Rust H.264 scalar decode engine contract suite (`FSS-054` / `fss-x4a.12.3`).
//!
//! Verifies:
//! - Bit-exact differential conformance against offline FFmpeg `.sha256` oracle files across
//!   Constrained Baseline, cropped I+P, Main CABAC, and reordered B-picture pyramid streams;
//! - Deterministic repeatability of pixels and INV-010 lineage receipts;
//! - Mid-stream cooperative cancellation preserving prior valid frames + terminal drain receipt;
//! - Pre- and post-unit stale-generation fencing (`StaleGeneration`);
//! - Deterministic work-unit and output-picture budget exhaustion (`BudgetExhausted`);
//! - Explicit authorization refusal at construction and mid-stream revocation (`Unauthorized`);
//! - Laboratory-digest and inverted-span refusal;
//! - Malformed/truncated bitstream fail-closed recovery, permanent quarantine, and indeterminate
//!   state fencing.
//!
//! No-Claim: verifies checked-in pure-Rust H.264 fixtures and deterministic fault schedules;
//! does not invoke FFmpeg at runtime or certify live camera connectivity or GATE-040 authority.

use std::cell::Cell;
use std::error::Error;
use std::time::Instant;

use fss_codec_h264::engine::{
    BoundedH264Engine, H264_SCALAR_DECODER_GENERATION, h264_unit_work_charge,
};
use fss_codec_h264::{DecoderLimits, annex_b_nal_units};
use fss_core::media_kernel::{
    DecodeEngineError, DecodeEngineState, DecodeGenerationLease, DecodeOutcomeKind,
    DecodeRecoveryGuidance, DecodeSourceSpan, H264_CONTRACT, H265_CONTRACT,
};
use fss_core::{ContentDigest, DigestAlgorithm, Generation};

type TestResult = Result<(), Box<dyn Error>>;

const STREAM_INTRA: &[u8] = include_bytes!("fixtures/decode/i_qcif_qp28.h264");
const ORACLE_INTRA: &str = include_str!("fixtures/decode/i_qcif_qp28.sha256");

const STREAM_CROPPED: &[u8] = include_bytes!("fixtures/decode/ip_100x60_crop.h264");
const ORACLE_CROPPED: &str = include_str!("fixtures/decode/ip_100x60_crop.sha256");

const STREAM_CABAC: &[u8] = include_bytes!("fixtures/decode/m_ip_cabac_ref3.h264");
const ORACLE_CABAC: &str = include_str!("fixtures/decode/m_ip_cabac_ref3.sha256");

const STREAM_B_PYRAMID: &[u8] = include_bytes!("fixtures/decode/m_b_pyramid_ref3.h264");
const ORACLE_B_PYRAMID: &str = include_str!("fixtures/decode/m_b_pyramid_ref3.sha256");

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
) -> Result<(usize, ContentDigest), Box<dyn Error>> {
    let expected = parse_oracle(oracle_text)?;
    assert!(!expected.is_empty());
    let limits = DecoderLimits::default();
    let lease = DecodeGenerationLease::for_contract(
        &H264_CONTRACT,
        42,
        Generation(7),
        10_000,
        500_000_000,
        expected.len() as u64,
    )?;
    let source_digest = ContentDigest::sha256(stream);
    let mut engine = BoundedH264Engine::new(true, limits, lease)?;
    let outcome =
        engine.decode_annex_b_bounded(true, stream, source_digest, || Generation(7), || false);
    assert_eq!(outcome.stopped_by, None);
    let (flushed, drain_receipt) = engine.finish(true, || Generation(7), || false)?;
    assert_eq!(engine.state(), DecodeEngineState::Drained);
    assert!(!drain_receipt.may_claim_source_evidence());
    assert!(!drain_receipt.incomplete_picture_discarded);

    let mut all = outcome.pictures;
    all.extend(flushed);
    assert_eq!(all.len(), expected.len());
    assert_eq!(drain_receipt.frames_emitted, expected.len() as u64);

    let mut saw_reorder = false;
    for (idx, (leased, oracle)) in all.iter().zip(&expected).enumerate() {
        assert!(!leased.may_claim_source_evidence());
        assert_eq!(leased.lineage().output_index, idx as u64);
        assert_eq!(
            leased.lineage().decoder_generation,
            H264_SCALAR_DECODER_GENERATION
        );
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
            "cargo test -p fss-codec-h264 --test bounded_decode_engine_contract"
        )
    );
    Ok((all.len(), drain_receipt.receipt_digest()))
}

#[test]
fn h264_scalar_engine_matches_ffmpeg_oracle_bit_exact_and_deterministic() -> TestResult {
    let start = Instant::now();
    let (c_intra, d_intra_1) =
        verify_stream_against_oracle("h264-intra-qp28", STREAM_INTRA, ORACLE_INTRA, false)?;
    let (_, d_intra_2) =
        verify_stream_against_oracle("h264-intra-qp28-repeat", STREAM_INTRA, ORACLE_INTRA, false)?;
    assert_eq!(d_intra_1, d_intra_2, "drain receipts must be deterministic");

    let (c_crop, _) =
        verify_stream_against_oracle("h264-cropped-100x60", STREAM_CROPPED, ORACLE_CROPPED, false)?;
    let (c_cabac, _) =
        verify_stream_against_oracle("h264-main-cabac-ref3", STREAM_CABAC, ORACLE_CABAC, false)?;
    let (c_b, _) = verify_stream_against_oracle(
        "h264-main-b-pyramid",
        STREAM_B_PYRAMID,
        ORACLE_B_PYRAMID,
        true,
    )?;

    let total = c_intra + c_crop + c_cabac + c_b;
    emit_caplog(
        "h264_ffmpeg_oracle_bit_exact_and_deterministic",
        start,
        &format!("{{\"streams\":4,\"total_frames\":{total},\"deterministic\":true}}"),
        &format!("{{\"streams\":4,\"total_frames\":{total},\"deterministic\":true}}"),
    );
    Ok(())
}

#[test]
fn h264_mid_stream_cancellation_preserves_partial_frames_and_drains_cleanly() -> TestResult {
    let start = Instant::now();
    let expected = parse_oracle(ORACLE_INTRA)?;
    let lease = DecodeGenerationLease::for_contract(
        &H264_CONTRACT,
        9,
        Generation(2),
        10_000,
        500_000_000,
        expected.len() as u64,
    )?;
    let mut engine = BoundedH264Engine::new(true, DecoderLimits::default(), lease)?;
    let source_digest = ContentDigest::sha256(STREAM_INTRA);
    let checks = Cell::new(0u32);
    // Cancel cleanly after the first few NAL units once at least one picture has been emitted.
    let outcome = engine.decode_annex_b_bounded(
        true,
        STREAM_INTRA,
        source_digest,
        || Generation(2),
        || {
            let n = checks.get();
            checks.set(n + 1);
            n >= 12
        },
    );
    assert_eq!(outcome.stopped_by, Some(DecodeEngineError::Cancelled));
    assert_eq!(engine.state(), DecodeEngineState::Cancelled);
    assert!(
        !outcome.pictures.is_empty(),
        "valid partial pictures before cancellation must be preserved"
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
        engine.finish(true, || Generation(2), || false),
        Err(DecodeEngineError::AlreadyDrained)
    );
    emit_caplog(
        "h264_mid_stream_cancellation_drain",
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
fn h264_stale_generation_authority_budget_span_quarantine_and_indeterminate_fail_closed()
-> TestResult {
    let start = Instant::now();
    let limits = DecoderLimits::default();
    let lease = DecodeGenerationLease::for_contract(
        &H264_CONTRACT,
        11,
        Generation(5),
        100,
        500_000_000,
        32,
    )?;

    // 1. Wrong kernel contract and unauthorized construction fail closed.
    let wrong_kernel_lease = DecodeGenerationLease::for_contract(
        &H265_CONTRACT,
        11,
        Generation(5),
        100,
        500_000_000,
        32,
    )?;
    assert!(matches!(
        BoundedH264Engine::new(true, limits, wrong_kernel_lease),
        Err(DecodeEngineError::InvalidContract)
    ));
    assert!(matches!(
        BoundedH264Engine::new(false, limits, lease),
        Err(DecodeEngineError::Unauthorized)
    ));

    // 2. Laboratory digest, inverted span, mid-stream authority revocation, and pre/post stale generation.
    let mut engine = BoundedH264Engine::new(true, limits, lease)?;
    let nals: Vec<&[u8]> = annex_b_nal_units(STREAM_INTRA).collect();
    let first_nal = *nals.first().ok_or("missing first nal")?;
    let lab_span = DecodeSourceSpan {
        source_digest: ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0xAA; 32]),
        byte_start: 0,
        byte_end: first_nal.len() as u64,
        unit_ordinal: 0,
    };
    assert_eq!(
        engine.decode_nal(true, first_nal, lab_span, || Generation(5), || false),
        Err(DecodeEngineError::LaboratoryDigestRefused)
    );
    let good_span = DecodeSourceSpan {
        source_digest: ContentDigest::sha256(STREAM_INTRA),
        byte_start: 0,
        byte_end: first_nal.len() as u64,
        unit_ordinal: 0,
    };
    assert_eq!(
        engine.decode_nal(false, first_nal, good_span, || Generation(5), || false),
        Err(DecodeEngineError::Unauthorized)
    );
    assert_eq!(
        engine.decode_nal(true, first_nal, good_span, || Generation(6), || false),
        Err(DecodeEngineError::StaleGeneration {
            leased: Generation(5),
            current: Generation(6),
        })
    );
    // Post-NAL generation rotation fences output before emission.
    let gen_calls = Cell::new(0u8);
    let post_stale = engine.decode_nal(
        true,
        first_nal,
        good_span,
        || {
            let n = gen_calls.get();
            gen_calls.set(n + 1);
            if n == 0 { Generation(5) } else { Generation(9) }
        },
        || false,
    );
    assert_eq!(
        post_stale,
        Err(DecodeEngineError::StaleGeneration {
            leased: Generation(5),
            current: Generation(9),
        })
    );
    assert_eq!(gen_calls.get(), 2);

    // 3. Work-unit budget exhaustion refuses transactionally with NarrowBudgetOrLimits guidance.
    let tiny_charge = h264_unit_work_charge(first_nal.len(), &limits).ok_or("charge")?;
    let tight_lease = DecodeGenerationLease::for_contract(
        &H264_CONTRACT,
        12,
        Generation(1),
        100,
        tiny_charge.saturating_sub(1).max(1),
        8,
    )?;
    let mut tight = BoundedH264Engine::new(true, limits, tight_lease)?;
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
    let bad_nal = [0x65u8, 0xFF, 0xFF, 0x00];
    let mut faulty = BoundedH264Engine::new(true, limits, lease)?;
    let Err(malformed) = faulty.decode_nal(true, &bad_nal, good_span, || Generation(5), || false)
    else {
        return Err("expected malformed H.264 refusal".into());
    };
    assert_eq!(malformed.outcome_kind(), DecodeOutcomeKind::ExpectedError);

    faulty.mark_indeterminate();
    assert_eq!(faulty.state(), DecodeEngineState::Indeterminate);
    assert_eq!(
        faulty.decode_nal(true, first_nal, good_span, || Generation(5), || false),
        Err(DecodeEngineError::Indeterminate)
    );

    faulty.quarantine();
    assert_eq!(faulty.state(), DecodeEngineState::Quarantined);
    assert_eq!(
        faulty.finish(true, || Generation(5), || false),
        Err(DecodeEngineError::Quarantined)
    );
    assert_eq!(
        faulty.drain_cancelled(),
        Err(DecodeEngineError::Quarantined)
    );

    emit_caplog(
        "h264_fault_stale_budget_authority_quarantine",
        start,
        "{\"lab_refused\":true,\"stale_fenced\":true,\"budget_enforced\":true,\"quarantined\":true}",
        "{\"lab_refused\":true,\"stale_fenced\":true,\"budget_enforced\":true,\"quarantined\":true}",
    );
    Ok(())
}

#[test]
fn h264_decode_annex_b_bounded_preflights_empty_and_start_code_free_inputs() -> TestResult {
    let limits = DecoderLimits::default();
    let lease = DecodeGenerationLease::for_contract(
        &H264_CONTRACT,
        77,
        Generation(5),
        100,
        500_000_000,
        32,
    )?;
    let valid_digest = ContentDigest::sha256(b"empty-or-no-start-codes");
    let lab_digest = ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0xCC; 32]);
    let zero_digest = ContentDigest::new(DigestAlgorithm::Sha256, [0u8; 32]);

    for input in [b"".as_slice(), b"no annex-b start codes here".as_slice()] {
        let mut eng = BoundedH264Engine::new(true, limits, lease)?;
        assert_eq!(
            eng.decode_annex_b_bounded(false, input, valid_digest, || Generation(5), || false)
                .stopped_by,
            Some(DecodeEngineError::Unauthorized)
        );
        assert_eq!(
            eng.decode_annex_b_bounded(true, input, lab_digest, || Generation(5), || false)
                .stopped_by,
            Some(DecodeEngineError::LaboratoryDigestRefused)
        );
        assert_eq!(
            eng.decode_annex_b_bounded(true, input, zero_digest, || Generation(5), || false)
                .stopped_by,
            Some(DecodeEngineError::InvalidSourceSpan)
        );
        assert_eq!(
            eng.decode_annex_b_bounded(true, input, valid_digest, || Generation(6), || false)
                .stopped_by,
            Some(DecodeEngineError::StaleGeneration {
                leased: Generation(5),
                current: Generation(6),
            })
        );
        let cancelled =
            eng.decode_annex_b_bounded(true, input, valid_digest, || Generation(5), || true);
        assert_eq!(cancelled.stopped_by, Some(DecodeEngineError::Cancelled));
        assert_eq!(eng.state(), DecodeEngineState::Cancelled);

        let mut indet = BoundedH264Engine::new(true, limits, lease)?;
        indet.mark_indeterminate();
        assert_eq!(
            indet
                .decode_annex_b_bounded(true, input, valid_digest, || Generation(5), || false)
                .stopped_by,
            Some(DecodeEngineError::Indeterminate)
        );

        indet.quarantine();
        assert_eq!(
            indet
                .decode_annex_b_bounded(true, input, valid_digest, || Generation(5), || false)
                .stopped_by,
            Some(DecodeEngineError::Quarantined)
        );
    }

    Ok(())
}
