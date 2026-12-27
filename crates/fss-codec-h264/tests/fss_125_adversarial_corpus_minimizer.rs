#![forbid(unsafe_code)]
//! FSS-125 (`fss-x4a.12.24`): H.264 malformed compressed-stream adversarial corpus and
//! deterministic Zeller `ddmin` minimizer contract suite.
//!
//! Verifies all 8 committed synthetic adversarial H.264 payloads in
//! `tests/fixtures/malformed_media/h264/` against both `fss_codec_h264::Decoder` and
//! `fss_codec_h264::engine::BoundedH264Engine`, and proves a pure-Rust two-phase
//! (Annex-B NAL-unit + byte-level) bounded Zeller `ddmin` minimizer shrinks hostile
//! inputs while preserving the exact typed `DecodeError` class deterministically.

use std::error::Error;
use std::time::Instant;

use fss_codec_h264::engine::BoundedH264Engine;
use fss_codec_h264::{DecodeError, Decoder, DecoderLimits, annex_b_nal_units};
use fss_core::media_kernel::{DecodeEngineError, DecodeGenerationLease, H264_CONTRACT};
use fss_core::{ContentDigest, Generation};

type TestResult = Result<(), Box<dyn Error>>;

struct AdversarialCase {
    name: &'static str,
    bytes: &'static [u8],
    expect_engine_error: Option<DecodeEngineError>,
}

const H264_CORPUS: [AdversarialCase; 8] = [
    AdversarialCase {
        name: "h264_01_forbidden_zero_bit",
        bytes: include_bytes!(
            "../../../tests/fixtures/malformed_media/h264/h264_01_forbidden_zero_bit.h264"
        ),
        expect_engine_error: Some(DecodeEngineError::MalformedInput),
    },
    AdversarialCase {
        name: "h264_02_truncated_sps_header",
        bytes: include_bytes!(
            "../../../tests/fixtures/malformed_media/h264/h264_02_truncated_sps_header.h264"
        ),
        expect_engine_error: Some(DecodeEngineError::MalformedInput),
    },
    AdversarialCase {
        name: "h264_03_unsupported_high422_profile",
        bytes: include_bytes!(
            "../../../tests/fixtures/malformed_media/h264/h264_03_unsupported_high422_profile.h264"
        ),
        expect_engine_error: Some(DecodeEngineError::UnsupportedFeature),
    },
    AdversarialCase {
        name: "h264_04_slice_without_sps",
        bytes: include_bytes!(
            "../../../tests/fixtures/malformed_media/h264/h264_04_slice_without_sps.h264"
        ),
        expect_engine_error: Some(DecodeEngineError::MissingParameterSet),
    },
    AdversarialCase {
        name: "h264_05_data_partition_nal",
        bytes: include_bytes!(
            "../../../tests/fixtures/malformed_media/h264/h264_05_data_partition_nal.h264"
        ),
        expect_engine_error: Some(DecodeEngineError::UnsupportedFeature),
    },
    AdversarialCase {
        name: "h264_06_corrupt_rbsp_epb",
        bytes: include_bytes!(
            "../../../tests/fixtures/malformed_media/h264/h264_06_corrupt_rbsp_epb.h264"
        ),
        expect_engine_error: Some(DecodeEngineError::LimitExceeded),
    },
    AdversarialCase {
        name: "h264_07_bogus_golomb_overflow",
        bytes: include_bytes!(
            "../../../tests/fixtures/malformed_media/h264/h264_07_bogus_golomb_overflow.h264"
        ),
        expect_engine_error: None,
    },
    AdversarialCase {
        name: "h264_08_truncated_idr_incomplete_pic",
        bytes: include_bytes!(
            "../../../tests/fixtures/malformed_media/h264/h264_08_truncated_idr_incomplete_pic.h264"
        ),
        expect_engine_error: None,
    },
];

const CLEAN_H264: &[u8] = include_bytes!("fixtures/decode/i_qcif_qp28.h264");

fn emit_caplog(step: &str, start: Instant, expected_json: &str, observed_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{},\"expected\":{expected_json},\"observed\":{observed_json}}}",
        start.elapsed().as_millis(),
    );
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MinimizeStatus {
    Minimized,
    BudgetExhausted,
    PredicateNotReproduced,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct MinimizeOutcome {
    status: MinimizeStatus,
    original_bytes: usize,
    minimized_bytes: usize,
    probes_used: usize,
    payload: Vec<u8>,
}

fn split_annex_b_with_start_codes(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut starts = Vec::new();
    let mut i = 0usize;
    while i + 3 <= bytes.len() {
        if bytes[i] == 0 && bytes[i + 1] == 0 && bytes[i + 2] == 1 {
            let begin = if i > 0 && bytes[i - 1] == 0 { i - 1 } else { i };
            if starts.last().copied() != Some(begin) {
                starts.push(begin);
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    if starts.is_empty() {
        return if bytes.is_empty() {
            Vec::new()
        } else {
            vec![bytes.to_vec()]
        };
    }
    let mut units = Vec::new();
    if starts[0] > 0 {
        units.push(bytes[..starts[0]].to_vec());
    }
    for (idx, &st) in starts.iter().enumerate() {
        let en = starts.get(idx + 1).copied().unwrap_or(bytes.len());
        if st < en {
            units.push(bytes[st..en].to_vec());
        }
    }
    units
}

fn ddmin_vec<T: Clone>(
    items: &[T],
    max_probes: usize,
    mut predicate: impl FnMut(&[T]) -> bool,
) -> (Vec<T>, usize, bool) {
    if max_probes == 0 {
        return (items.to_vec(), 0, true);
    }
    let mut best = items.to_vec();
    let mut probes = 0usize;
    let mut granularity = 2usize;
    let mut budget_hit = false;

    while best.len() >= 2 && probes < max_probes {
        let n = best.len();
        granularity = granularity.min(n);
        let base = n / granularity;
        let rem = n % granularity;
        let mut ranges = Vec::with_capacity(granularity);
        let mut pos = 0usize;
        for idx in 0..granularity {
            let size = base + usize::from(idx < rem);
            ranges.push((pos, pos + size));
            pos += size;
        }

        let mut reduced = false;
        for &(st, en) in &ranges {
            if probes >= max_probes {
                budget_hit = true;
                break;
            }
            if st == en || en - st == best.len() {
                continue;
            }
            probes += 1;
            if predicate(&best[st..en]) {
                best = best[st..en].to_vec();
                granularity = 2;
                reduced = true;
                break;
            }
        }
        if reduced {
            continue;
        }
        if budget_hit {
            break;
        }

        for &(st, en) in &ranges {
            if probes >= max_probes {
                budget_hit = true;
                break;
            }
            if st == en || en - st == best.len() {
                continue;
            }
            let mut cand = Vec::with_capacity(best.len() - (en - st));
            cand.extend_from_slice(&best[..st]);
            cand.extend_from_slice(&best[en..]);
            probes += 1;
            if predicate(&cand) {
                best = cand;
                granularity = granularity.saturating_sub(1).max(2);
                reduced = true;
                break;
            }
        }
        if reduced {
            continue;
        }
        if budget_hit || granularity >= n {
            break;
        }
        granularity = (granularity * 2).min(n);
    }

    if best.len() >= 2 && probes >= max_probes {
        budget_hit = true;
    }
    (best, probes, budget_hit)
}

fn minimize_h264_stream(
    raw: &[u8],
    max_probes: usize,
    mut predicate: impl FnMut(&[u8]) -> bool,
) -> MinimizeOutcome {
    if max_probes == 0 {
        return MinimizeOutcome {
            status: MinimizeStatus::BudgetExhausted,
            original_bytes: raw.len(),
            minimized_bytes: raw.len(),
            probes_used: 0,
            payload: raw.to_vec(),
        };
    }
    let mut probes_used = 1usize;
    if !predicate(raw) {
        return MinimizeOutcome {
            status: MinimizeStatus::PredicateNotReproduced,
            original_bytes: raw.len(),
            minimized_bytes: raw.len(),
            probes_used,
            payload: raw.to_vec(),
        };
    }

    let mut best = raw.to_vec();
    let mut budget_hit = false;

    // Phase 1: structural Annex-B NAL-unit ddmin.
    let units = split_annex_b_with_start_codes(&best);
    if units.len() >= 2 && probes_used < max_probes {
        let (kept_units, used1, hit1) = ddmin_vec(&units, max_probes - probes_used, |seq| {
            let mut joined = Vec::new();
            for u in seq {
                joined.extend_from_slice(u);
            }
            predicate(&joined)
        });
        probes_used += used1;
        budget_hit |= hit1;
        let mut joined = Vec::new();
        for u in kept_units {
            joined.extend_from_slice(&u);
        }
        best = joined;
    }

    // Phase 2: byte-level ddmin.
    if best.len() >= 2 && probes_used < max_probes {
        let (kept_bytes, used2, hit2) =
            ddmin_vec(&best, max_probes - probes_used, |slice| predicate(slice));
        probes_used += used2;
        budget_hit |= hit2;
        best = kept_bytes;
    } else if best.len() >= 2 && probes_used >= max_probes {
        budget_hit = true;
    }

    MinimizeOutcome {
        status: if budget_hit {
            MinimizeStatus::BudgetExhausted
        } else {
            MinimizeStatus::Minimized
        },
        original_bytes: raw.len(),
        minimized_bytes: best.len(),
        probes_used,
        payload: best,
    }
}

fn first_h264_decode_error(bytes: &[u8]) -> Option<DecodeError> {
    let mut dec = Decoder::new(DecoderLimits::default()).ok()?;
    for nal in annex_b_nal_units(bytes) {
        if let Err(err) = dec.decode_nal(nal) {
            return Some(err);
        }
    }
    dec.finish().err()
}

fn run_bounded_h264(
    bytes: &[u8],
    stream_id: u64,
) -> Result<(usize, Option<DecodeEngineError>), Box<dyn Error>> {
    let lease = DecodeGenerationLease::for_contract(
        &H264_CONTRACT,
        stream_id,
        Generation(125),
        1_024,
        200_000_000,
        16,
    )?;
    let mut eng = BoundedH264Engine::new(true, DecoderLimits::default(), lease)?;
    let outcome = eng.decode_annex_b_bounded(
        true,
        bytes,
        ContentDigest::sha256(bytes),
        || Generation(125),
        || false,
    );
    if outcome.stopped_by.is_some() {
        return Ok((outcome.pictures.len(), outcome.stopped_by));
    }
    match eng.finish(true, || Generation(125), || false) {
        Ok((flushed, _receipt)) => Ok((outcome.pictures.len() + flushed.len(), None)),
        Err(err) => Ok((outcome.pictures.len(), Some(err))),
    }
}

#[test]
fn h264_adversarial_corpus_refused_deterministically_with_zero_corrupt_frames() -> TestResult {
    let start = Instant::now();
    let mut refused_count = 0usize;
    for (idx, case) in H264_CORPUS.iter().enumerate() {
        let (pics1, err1) = run_bounded_h264(case.bytes, 1250 + idx as u64)?;
        let (pics2, err2) = run_bounded_h264(case.bytes, 2250 + idx as u64)?;
        assert_eq!(
            pics1, 0,
            "{}: corrupt stream must publish 0 frames",
            case.name
        );
        assert_eq!(pics1, pics2, "{}: non-deterministic frame count", case.name);
        assert_eq!(err1, err2, "{}: non-deterministic error", case.name);
        let err = err1.ok_or_else(|| format!("{}: expected typed refusal", case.name))?;
        if let Some(expected) = case.expect_engine_error {
            assert_eq!(
                err, expected,
                "{}: unexpected engine error class",
                case.name
            );
        } else {
            assert!(
                matches!(
                    err,
                    DecodeEngineError::MalformedInput
                        | DecodeEngineError::LimitExceeded
                        | DecodeEngineError::IncompletePicture
                ),
                "{}: expected malformed/limit/incomplete, got {err:?}",
                case.name
            );
        }
        refused_count += 1;
    }

    emit_caplog(
        "h264_adversarial_corpus_refused",
        start,
        "{\"cases\":8,\"refused\":8,\"corrupt_frames_published\":0}",
        &format!(
            "{{\"cases\":{},\"refused\":{},\"corrupt_frames_published\":0}}",
            H264_CORPUS.len(),
            refused_count,
        ),
    );
    Ok(())
}

#[test]
fn h264_ddmin_minimizer_shrinks_and_preserves_exact_error_deterministically() -> TestResult {
    let start = Instant::now();
    let targets = [0usize, 2, 4, 5]; // forbidden_zero_bit, unsupported_high422, data_partition, corrupt_epb
    let mut shrunk_cases = 0usize;

    for &idx in &targets {
        let case = &H264_CORPUS[idx];
        let target_err = first_h264_decode_error(case.bytes)
            .ok_or_else(|| format!("{}: expected decoder error", case.name))?;

        let m1 = minimize_h264_stream(case.bytes, 256, |cand| {
            first_h264_decode_error(cand).as_ref() == Some(&target_err)
        });
        let m2 = minimize_h264_stream(case.bytes, 256, |cand| {
            first_h264_decode_error(cand).as_ref() == Some(&target_err)
        });

        assert_eq!(m1.status, MinimizeStatus::Minimized, "{}", case.name);
        assert_eq!(
            m1.payload, m2.payload,
            "{}: ddmin must be deterministic",
            case.name
        );
        assert!(
            m1.minimized_bytes < m1.original_bytes,
            "{}: expected strict shrink ({} -> {})",
            case.name,
            m1.original_bytes,
            m1.minimized_bytes
        );
        assert_eq!(
            first_h264_decode_error(&m1.payload).as_ref(),
            Some(&target_err),
            "{}: minimized stream must preserve exact DecodeError",
            case.name
        );
        shrunk_cases += 1;
    }

    // Tight budget halts cleanly with BudgetExhausted.
    let bud = minimize_h264_stream(H264_CORPUS[0].bytes, 2, |cand| {
        first_h264_decode_error(cand).is_some()
    });
    assert_eq!(bud.status, MinimizeStatus::BudgetExhausted);
    assert!(bud.probes_used <= 2);

    // Negative control: clean valid H.264 stream never triggers failure predicate.
    let neg = minimize_h264_stream(CLEAN_H264, 64, |cand| {
        first_h264_decode_error(cand).is_some()
    });
    assert_eq!(neg.status, MinimizeStatus::PredicateNotReproduced);
    assert_eq!(neg.minimized_bytes, CLEAN_H264.len());

    emit_caplog(
        "h264_ddmin_minimizer_contract",
        start,
        "{\"shrunk_cases\":4,\"budget_enforced\":true,\"clean_negative_refused\":true}",
        &format!(
            "{{\"shrunk_cases\":{},\"budget_enforced\":{},\"clean_negative_refused\":{}}}",
            shrunk_cases,
            bud.status == MinimizeStatus::BudgetExhausted,
            neg.status == MinimizeStatus::PredicateNotReproduced,
        ),
    );
    Ok(())
}
