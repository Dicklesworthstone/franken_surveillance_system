#![forbid(unsafe_code)]
//! FSS-125 (`fss-x4a.12.24`): JPEG/MJPEG malformed compressed-stream adversarial corpus and
//! deterministic Zeller `ddmin` minimizer contract suite.

use std::error::Error;
use std::time::Instant;

use fss_codec_mjpeg::color::RgbDecodeLimits;
use fss_codec_mjpeg::engine::{BoundedMjpegEngine, MjpegGenerationPolicy};
use fss_codec_mjpeg::{
    ComponentInterpretation as Color, DecodeBudget, DecodeError, DecodeLimits, decode_luma,
};
use fss_core::media_kernel::{
    DecodeEngineError, DecodeGenerationLease, DecodeSourceSpan, MJPEG_CONTRACT,
};
use fss_core::{ContentDigest, Generation};

type TestResult = Result<(), Box<dyn Error>>;

struct AdversarialCase {
    name: &'static str,
    bytes: &'static [u8],
    color: Color,
    expect_engine_error: Option<DecodeEngineError>,
}

const MJPEG_CORPUS: [AdversarialCase; 8] = [
    AdversarialCase {
        name: "mjpeg_01_missing_soi",
        bytes: include_bytes!(
            "../../../tests/fixtures/malformed_media/mjpeg/mjpeg_01_missing_soi.jpg"
        ),
        color: Color::Grayscale,
        expect_engine_error: Some(DecodeEngineError::MalformedInput),
    },
    AdversarialCase {
        name: "mjpeg_02_zero_segment_length",
        bytes: include_bytes!(
            "../../../tests/fixtures/malformed_media/mjpeg/mjpeg_02_zero_segment_length.jpg"
        ),
        color: Color::Grayscale,
        expect_engine_error: Some(DecodeEngineError::MalformedInput),
    },
    AdversarialCase {
        name: "mjpeg_03_zero_dimensions_sof0",
        bytes: include_bytes!(
            "../../../tests/fixtures/malformed_media/mjpeg/mjpeg_03_zero_dimensions_sof0.jpg"
        ),
        color: Color::Grayscale,
        expect_engine_error: Some(DecodeEngineError::UnsupportedFeature),
    },
    AdversarialCase {
        name: "mjpeg_04_oversized_dimensions_sof0",
        bytes: include_bytes!(
            "../../../tests/fixtures/malformed_media/mjpeg/mjpeg_04_oversized_dimensions_sof0.jpg"
        ),
        color: Color::Grayscale,
        expect_engine_error: Some(DecodeEngineError::LimitExceeded),
    },
    AdversarialCase {
        name: "mjpeg_05_arithmetic_coding_sof9",
        bytes: include_bytes!(
            "../../../tests/fixtures/malformed_media/mjpeg/mjpeg_05_arithmetic_coding_sof9.jpg"
        ),
        color: Color::Grayscale,
        expect_engine_error: Some(DecodeEngineError::UnsupportedFeature),
    },
    AdversarialCase {
        name: "mjpeg_06_truncated_scan_no_eoi",
        bytes: include_bytes!(
            "../../../tests/fixtures/malformed_media/mjpeg/mjpeg_06_truncated_scan_no_eoi.jpg"
        ),
        color: Color::Grayscale,
        expect_engine_error: None,
    },
    AdversarialCase {
        name: "mjpeg_07_corrupt_huffman_overbooked",
        bytes: include_bytes!(
            "../../../tests/fixtures/malformed_media/mjpeg/mjpeg_07_corrupt_huffman_overbooked.jpg"
        ),
        color: Color::Grayscale,
        expect_engine_error: Some(DecodeEngineError::MalformedInput),
    },
    AdversarialCase {
        name: "mjpeg_08_restart_marker_desync",
        bytes: include_bytes!(
            "../../../tests/fixtures/malformed_media/mjpeg/mjpeg_08_restart_marker_desync.jpg"
        ),
        color: Color::YCbCr,
        expect_engine_error: Some(DecodeEngineError::MalformedInput),
    },
];

const CLEAN_JPEG: &[u8] = include_bytes!("fixtures/gray.jpg");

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

fn split_jpeg_segments(data: &[u8]) -> Vec<Vec<u8>> {
    let mut units = Vec::new();
    let mut i = 0usize;
    let n = data.len();
    while i < n {
        if i + 1 < n && data[i] == 0xFF && data[i + 1] != 0x00 && data[i + 1] != 0xFF {
            let marker = data[i + 1];
            if matches!(marker, 0xD8 | 0xD9 | 0x01 | 0xD0..=0xD7) {
                units.push(data[i..i + 2].to_vec());
                i += 2;
            } else if i + 3 < n {
                let seg_len = usize::from(u16::from_be_bytes([data[i + 2], data[i + 3]]));
                let end = n.min(i + 2 + seg_len.max(2));
                units.push(data[i..end].to_vec());
                i = end;
                if marker == 0xDA && i < n {
                    let start = i;
                    while i + 1 < n {
                        if data[i] == 0xFF
                            && data[i + 1] != 0x00
                            && !(0xD0..=0xD7).contains(&data[i + 1])
                        {
                            break;
                        }
                        i += 1;
                    }
                    if start < i {
                        units.push(data[start..i].to_vec());
                    }
                }
            } else {
                units.push(data[i..n].to_vec());
                break;
            }
        } else {
            let start = i;
            i += 1;
            while i < n
                && !(i + 1 < n && data[i] == 0xFF && data[i + 1] != 0x00 && data[i + 1] != 0xFF)
            {
                i += 1;
            }
            units.push(data[start..i].to_vec());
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

fn minimize_mjpeg_stream(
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

    let units = split_jpeg_segments(&best);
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

fn mjpeg_decode_error(bytes: &[u8], color: Color) -> Option<DecodeError> {
    let sha = ContentDigest::sha256(bytes).bytes();
    let mut budget = DecodeBudget::new(20_000_000);
    decode_luma(bytes, sha, color, DecodeLimits::default(), &mut budget).err()
}

fn run_bounded_mjpeg(
    bytes: &[u8],
    color: Color,
    stream_id: u64,
) -> Result<Option<DecodeEngineError>, Box<dyn Error>> {
    let lease = DecodeGenerationLease::for_contract(
        &MJPEG_CONTRACT,
        stream_id,
        Generation(125),
        16,
        100_000_000,
        4,
    )?;
    let mut eng = BoundedMjpegEngine::new(
        true,
        RgbDecodeLimits::default(),
        lease,
        MjpegGenerationPolicy::Auto,
    )?;
    let digest = ContentDigest::sha256(bytes);
    let span = DecodeSourceSpan {
        source_digest: digest,
        byte_start: 0,
        byte_end: bytes.len() as u64,
        unit_ordinal: 0,
    };
    let luma_err = eng
        .decode_luma_frame(
            true,
            bytes,
            digest.bytes(),
            color,
            span,
            || Generation(125),
            || false,
        )
        .err();
    Ok(luma_err)
}

#[test]
fn mjpeg_adversarial_corpus_refused_deterministically_with_zero_corrupt_frames() -> TestResult {
    let start = Instant::now();
    let mut refused_count = 0usize;
    for (idx, case) in MJPEG_CORPUS.iter().enumerate() {
        let err1 = run_bounded_mjpeg(case.bytes, case.color, 5250 + idx as u64)?;
        let err2 = run_bounded_mjpeg(case.bytes, case.color, 6250 + idx as u64)?;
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
                    DecodeEngineError::MalformedInput | DecodeEngineError::IncompletePicture
                ),
                "{}: unexpected error {err:?}",
                case.name
            );
        }
        refused_count += 1;
    }

    emit_caplog(
        "mjpeg_adversarial_corpus_refused",
        start,
        "{\"cases\":8,\"refused\":8,\"corrupt_frames_published\":0}",
        &format!(
            "{{\"cases\":{},\"refused\":{},\"corrupt_frames_published\":0}}",
            MJPEG_CORPUS.len(),
            refused_count,
        ),
    );
    Ok(())
}

#[test]
fn mjpeg_ddmin_minimizer_shrinks_and_preserves_exact_error_deterministically() -> TestResult {
    let start = Instant::now();
    let targets = [1usize, 2, 3, 4]; // zero_seg_len, zero_dims, oversized_dims, arithmetic_sof9
    let mut shrunk_cases = 0usize;

    for &idx in &targets {
        let case = &MJPEG_CORPUS[idx];
        let target_err = mjpeg_decode_error(case.bytes, case.color)
            .ok_or_else(|| format!("{}: expected decoder error", case.name))?;

        let m1 = minimize_mjpeg_stream(case.bytes, 256, |cand| {
            mjpeg_decode_error(cand, case.color).as_ref() == Some(&target_err)
        });
        let m2 = minimize_mjpeg_stream(case.bytes, 256, |cand| {
            mjpeg_decode_error(cand, case.color).as_ref() == Some(&target_err)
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
            mjpeg_decode_error(&m1.payload, case.color).as_ref(),
            Some(&target_err),
            "{}: minimized stream must preserve exact DecodeError",
            case.name
        );
        shrunk_cases += 1;
    }

    let bud = minimize_mjpeg_stream(MJPEG_CORPUS[1].bytes, 2, |cand| {
        mjpeg_decode_error(cand, Color::Grayscale).is_some()
    });
    assert_eq!(bud.status, MinimizeStatus::BudgetExhausted);
    assert!(bud.probes_used <= 2);

    let neg = minimize_mjpeg_stream(CLEAN_JPEG, 64, |cand| {
        mjpeg_decode_error(cand, Color::Grayscale).is_some()
    });
    assert_eq!(neg.status, MinimizeStatus::PredicateNotReproduced);
    assert_eq!(neg.minimized_bytes, CLEAN_JPEG.len());

    emit_caplog(
        "mjpeg_ddmin_minimizer_contract",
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
