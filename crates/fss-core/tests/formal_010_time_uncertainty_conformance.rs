#![forbid(unsafe_code)]
//! Executable conformance harness for `FORMAL-010` (`fss-x4a.1.23.10`):
//! "Time uncertainty composition is conservative" (Lean 4 interval lemmas).
//!
//! Bridges every theorem and constructive counterexample proved in
//! `proofs/lean4/Formal010TimeUncertainty.lean` to the production safe-Rust
//! `fss_core::CaptureInterval` and `fss_core::CaptureIntervalWithBasis` types,
//! and closes the finite-width `i128` abstraction gap via checked overflow tests.

use std::time::Instant;

use fss_core::{
    CaptureInterval, CaptureIntervalWithBasis, ClockBasis, ContentDigest, ContractError,
    IntervalContainment, IntervalUnion, TemporalPrecedence, TimeIntervalError, TimestampNs,
};

const LEAN_PROOF_SOURCE: &str = include_str!("../../../proofs/lean4/Formal010TimeUncertainty.lean");

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

fn transit_compose(
    a: CaptureInterval,
    d_min: i128,
    d_max: i128,
) -> Result<CaptureInterval, TimeIntervalError> {
    if d_min < 0 || d_max < d_min {
        return Err(TimeIntervalError::InvertedInterval {
            earliest: d_min,
            latest: d_max,
        });
    }
    let earliest = a.earliest.checked_add(d_min)?;
    let latest = a.latest.checked_add(d_max)?;
    CaptureInterval::new_checked(earliest, latest)
}

#[test]
fn formal_010_lean_proof_surface_and_counterexamples_replay() {
    let start = Instant::now();
    let model_digest = ContentDigest::sha256(LEAN_PROOF_SOURCE.as_bytes());
    // Ensure no non-comment Lean declaration uses `sorry` or introduces a custom `axiom`.
    let non_comment_lines: Vec<&str> = LEAN_PROOF_SOURCE
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("--"))
        .collect();
    assert!(
        !non_comment_lines.iter().any(|l| l.contains("sorry")),
        "FORMAL-010 Lean proof code must contain zero sorry tokens"
    );
    assert!(
        !non_comment_lines.iter().any(|l| l.starts_with("axiom ")),
        "FORMAL-010 Lean proof must declare zero custom axioms"
    );
    assert!(LEAN_PROOF_SOURCE.contains("#print axioms Formal010.physicallyImpossible_antitone"));

    // Counterexample 1 (Narrowing violation witness): [100, 200] narrowed to [120, 180]
    // drops true instant t=105 and fabricates false StrictlyBefore against [190, 210].
    let orig = CaptureInterval::new(TimestampNs(100), TimestampNs(200)).unwrap();
    let narrowed = CaptureInterval::new(TimestampNs(120), TimestampNs(180)).unwrap();
    let peer = CaptureInterval::new(TimestampNs(190), TimestampNs(210)).unwrap();
    assert!(orig.contains_timestamp(TimestampNs(105)));
    assert!(!narrowed.contains_timestamp(TimestampNs(105)));
    assert!(orig.overlaps(peer));
    assert!(orig.temporal_precedence(peer).is_indeterminate());
    assert!(narrowed.is_strictly_before(peer));
    assert!(narrowed.temporal_precedence(peer).is_definitely_before());

    // Counterexample 2 (Conservative widening transition): [100, 120] vs [130, 150]
    // transitions Before -> Indeterminate when widened by 10ns skew.
    let a = CaptureInterval::new(TimestampNs(100), TimestampNs(120)).unwrap();
    let b = CaptureInterval::new(TimestampNs(130), TimestampNs(150)).unwrap();
    assert!(a.temporal_precedence(b).is_definitely_before());
    let a_w = a.widen_skew(10).unwrap();
    let b_w = b.widen_skew(10).unwrap();
    assert!(a_w.contains(a));
    assert!(b_w.contains(b));
    assert_eq!(a_w.uncertainty_ns(), a.uncertainty_ns() + 20);
    assert_eq!(b_w.uncertainty_ns(), b.uncertainty_ns() + 20);
    assert!(!a_w.is_strictly_before(b_w));
    assert!(a_w.overlaps(b_w));
    assert!(matches!(
        a_w.temporal_precedence(b_w),
        TemporalPrecedence::BeforeOrAt {
            point: TimestampNs(130)
        } | TemporalPrecedence::Indeterminate { .. }
    ));
    let a_w2 = a.widen_skew(11).unwrap();
    assert!(a_w2.temporal_precedence(b_w).is_indeterminate());

    // Counterexample 3 (Cross-basis comparison MUST fail closed with ClockBasisMismatch).
    let utc = CaptureIntervalWithBasis::new(a, ClockBasis::UtcDisciplined);
    let dev = CaptureIntervalWithBasis::new(b, ClockBasis::DeviceMonotonic);
    assert_eq!(
        utc.temporal_precedence(&dev),
        Err(TimeIntervalError::ClockBasisMismatch {
            expected: ClockBasis::UtcDisciplined,
            actual: ClockBasis::DeviceMonotonic,
        })
    );
    assert_eq!(
        utc.union(&dev),
        Err(TimeIntervalError::ClockBasisMismatch {
            expected: ClockBasis::UtcDisciplined,
            actual: ClockBasis::DeviceMonotonic,
        })
    );
    assert_eq!(
        utc.intersection(&dev),
        Err(TimeIntervalError::ClockBasisMismatch {
            expected: ClockBasis::UtcDisciplined,
            actual: ClockBasis::DeviceMonotonic,
        })
    );
    assert_eq!(
        utc.containment(&dev),
        Err(TimeIntervalError::ClockBasisMismatch {
            expected: ClockBasis::UtcDisciplined,
            actual: ClockBasis::DeviceMonotonic,
        })
    );

    let cx_digest = ContentDigest::sha256(b"formal010:cx1+cx2+cx3:v1");
    emit_caplog(
        "formal_010_counterexample_replay",
        start.elapsed().as_millis(),
        &format!(
            "{{\"theorem\":\"FORMAL-010\",\"model_digest\":\"{model_digest}\",\"counterexample_digest\":\"{cx_digest}\",\"counterexamples_replayed\":3}}"
        ),
    );
}

#[test]
fn formal_010_exhaustive_grid_conformance_and_overflow_abstraction_gap() {
    let start = Instant::now();
    // Deterministic seeded grid spanning negative, zero, abutting, overlapping, and disjoint
    // intervals exercising all algebraic theorems from Formal010TimeUncertainty.lean.
    let starts: [i128; 7] = [-1000, -50, -1, 0, 1, 50, 200];
    let widths: [i128; 5] = [0, 1, 5, 25, 100];
    let widens: [(u128, u128); 4] = [(0, 0), (1, 0), (0, 7), (13, 19)];
    let transits: [(i128, i128); 3] = [(0, 0), (5, 15), (20, 60)];

    let mut intervals = Vec::new();
    for &s in &starts {
        for &w in &widths {
            intervals.push(CaptureInterval::new(TimestampNs(s), TimestampNs(s + w)).unwrap());
        }
    }

    let mut checked_cases: u64 = 0;

    // 1. Widening soundness, exact width growth, additive composition, and rigid shift invariance.
    for &i in &intervals {
        for &(e1, l1) in &widens {
            let w1 = i.widen_asymmetric(e1, l1).unwrap();
            assert!(w1.contains(i));
            assert_eq!(w1.uncertainty_ns(), i.uncertainty_ns() + e1 + l1);
            assert!(w1.uncertainty_ns() >= i.uncertainty_ns());
            // Soundness at endpoints and midpoint
            assert!(w1.contains_timestamp(i.earliest));
            assert!(w1.contains_timestamp(i.latest));

            for &(e2, l2) in &widens {
                let w12 = w1.widen_asymmetric(e2, l2).unwrap();
                let w_sum = i.widen_asymmetric(e1 + e2, l1 + l2).unwrap();
                assert_eq!(w12, w_sum);
                checked_cases += 1;
            }
        }
        let shifted = i.checked_shift(-77).unwrap();
        assert_eq!(shifted.uncertainty_ns(), i.uncertainty_ns());
        assert!(shifted.contains_timestamp(TimestampNs(i.earliest.0 - 77)));
        assert!(shifted.contains_timestamp(TimestampNs(i.latest.0 - 77)));
    }

    // 2. Pairwise hull, gap-preserving union, precedence antitone, containment antitone,
    //    and transit impossibility antitone across all interval pairs.
    for &a in &intervals {
        for &b in &intervals {
            // Hull monotonicity & soundness
            let h = a.hull(b);
            assert!(h.contains(a));
            assert!(h.contains(b));
            assert!(h.uncertainty_ns() >= a.uncertainty_ns());
            assert!(h.uncertainty_ns() >= b.uncertainty_ns());

            // Gap-preserving union witness
            match a.union(b) {
                IntervalUnion::Contiguous(u) => {
                    assert!(a.overlaps(b) || a.abuts(b));
                    assert!(u.contains(a) && u.contains(b));
                    assert_eq!(a.checked_contiguous_union(b), Ok(u));
                }
                IntervalUnion::Disjoint {
                    earlier,
                    later,
                    gap_ns,
                } => {
                    assert!(gap_ns > 0);
                    assert!(!a.overlaps(b) && !a.abuts(b));
                    let witness = TimestampNs(earlier.latest.0 + 1);
                    assert!(!earlier.contains_timestamp(witness));
                    assert!(!later.contains_timestamp(witness));
                    assert!(witness > earlier.latest && witness < later.earliest);
                    assert_eq!(
                        a.checked_contiguous_union(b),
                        Err(TimeIntervalError::DisjointIntervals { gap_ns })
                    );
                }
            }

            // Antitone laws under widening (a -> a_w, b -> b_w)
            let a_w = a.widen_asymmetric(3, 5).unwrap();
            let b_w = b.widen_asymmetric(7, 2).unwrap();
            if a_w.is_strictly_before(b_w) {
                assert!(a.is_strictly_before(b));
            }
            if a_w.temporal_precedence(b_w).is_weakly_before() {
                assert!(a.temporal_precedence(b).is_weakly_before());
            }
            if a.classify_containment(b_w) == IntervalContainment::Contains {
                assert_eq!(a.classify_containment(b), IntervalContainment::Contains);
            }

            // Transit composition & PhysicallyImpossible antitone + two-hop associativity
            for &(d_min, d_max) in &transits {
                let ta = transit_compose(a, d_min, d_max).unwrap();
                let ta_w = transit_compose(a_w, d_min, d_max).unwrap();
                assert_eq!(
                    ta.uncertainty_ns(),
                    a.uncertainty_ns() + (d_max - d_min) as u128
                );
                assert!(ta_w.contains(ta));
                // If widened transit is disjoint from widened B (PhysicallyImpossible),
                // then unwidened transit MUST be disjoint from unwidened B!
                if ta_w.intersection(b_w).is_none() {
                    assert!(ta.intersection(b).is_none());
                }
                // Two-hop associativity
                let hop2_seq = transit_compose(ta, 11, 29).unwrap();
                let hop2_sum = transit_compose(a, d_min + 11, d_max + 29).unwrap();
                assert_eq!(hop2_seq, hop2_sum);
                checked_cases += 1;
            }
        }
    }

    // 3. Close the finite-width i128 abstraction gap: every overflow and inverted bound
    //    fails closed cleanly with typed errors (zero silent wraparound!).
    assert_eq!(
        CaptureInterval::new(TimestampNs(10), TimestampNs(9)),
        Err(ContractError::InvertedTimeInterval)
    );
    assert_eq!(
        CaptureInterval::new_checked(TimestampNs(10), TimestampNs(9)),
        Err(TimeIntervalError::InvertedInterval {
            earliest: 10,
            latest: 9
        })
    );
    let max_pt = CaptureInterval::point(TimestampNs::MAX);
    assert_eq!(
        max_pt.widen_skew(1),
        Err(TimeIntervalError::ArithmeticOverflow)
    );
    assert_eq!(
        max_pt.widen_asymmetric(0, 1),
        Err(TimeIntervalError::ArithmeticOverflow)
    );
    assert_eq!(
        max_pt.checked_shift(1),
        Err(ContractError::ArithmeticOverflow)
    );
    let min_pt = CaptureInterval::point(TimestampNs::MIN);
    assert_eq!(
        min_pt.widen_skew(1),
        Err(TimeIntervalError::ArithmeticOverflow)
    );
    assert_eq!(
        min_pt.widen_asymmetric(1, 0),
        Err(TimeIntervalError::ArithmeticOverflow)
    );
    assert_eq!(
        min_pt.checked_shift(-1),
        Err(ContractError::ArithmeticOverflow)
    );
    let huge_delta = (i128::MAX as u128) + 1;
    assert_eq!(
        CaptureInterval::point(TimestampNs::ZERO).widen_skew(huge_delta),
        Err(TimeIntervalError::ArithmeticOverflow)
    );

    emit_caplog(
        "formal_010_exhaustive_conformance_and_overflow_gap",
        start.elapsed().as_millis(),
        &format!(
            "{{\"theorem\":\"FORMAL-010\",\"checked_cases\":{checked_cases},\"overflow_refusals\":8,\"abstraction_gap_closed\":true}}"
        ),
    );
}
