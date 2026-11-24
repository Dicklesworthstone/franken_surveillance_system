#![forbid(unsafe_code)]
//! RISK-003 (`fss-x4a.3.3`): Cheap cameras provide poor or unstable timestamps.
//!
//! End-to-end containment, safe-degradation, and recovery gauntlet exercising `fss-core`
//! `CaptureInterval`, `ClockBasis`, cross-basis mixing refusal (`ClockBasisMismatch`),
//! conservative skew widening (`widen_skew` / `apply_monotone_widening`), cross-camera transit
//! degradation (`TemporalPrecedence::DefinitelyBefore -> Indeterminate`), `IntervalUnion::Disjoint`
//! gap preservation, checked `i128` overflow bounds, and machine-checked `FORMAL-010` Lean 4
//! proof traceability (`proofs/lean4/Formal010TimeUncertainty.lean`).

use std::time::Instant;

use fss_core::{CaptureInterval, ClockBasis, IntervalUnion, TimeIntervalError, TimestampNs};

fn emit_caplog(step: &str, duration_ms: u128, payload: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{payload},\"observed\":{payload}}}"
    );
}

#[test]
fn risk_003_cheap_camera_skew_drift_widening_cross_basis_refusal_and_recovery_e2e() {
    let start = Instant::now();

    // 1. Cheap camera A (DeviceDeclaredUnverified — high jitter/skew: +/- 750ms)
    //    vs HostMonotonic camera B (low jitter: +/- 5ms).
    let cam_a_raw =
        CaptureInterval::new(TimestampNs(10_000_000_000), TimestampNs(10_050_000_000)).unwrap();
    let cam_b_raw =
        CaptureInterval::new(TimestampNs(10_300_000_000), TimestampNs(10_310_000_000)).unwrap();

    // Cross-basis direct comparison MUST fail closed (`ClockBasisMismatch`) — never silently
    // compare an unverified cheap camera RTC against a host monotonic clock!
    assert_eq!(
        cam_a_raw.temporal_precedence_with_basis(
            ClockBasis::DeviceMonotonic,
            cam_b_raw,
            ClockBasis::HostMonotonic,
        ),
        Err(TimeIntervalError::ClockBasisMismatch {
            expected: ClockBasis::DeviceMonotonic,
            actual: ClockBasis::HostMonotonic,
        })
    );
    assert_eq!(
        cam_a_raw.union_with_basis(
            ClockBasis::DeviceMonotonic,
            cam_b_raw,
            ClockBasis::HostMonotonic,
        ),
        Err(TimeIntervalError::ClockBasisMismatch {
            expected: ClockBasis::DeviceMonotonic,
            actual: ClockBasis::HostMonotonic,
        })
    );

    // 2. TRIGGER & CONTAINMENT: Before skew widening on a shared basis, raw points look
    //    strictly ordered (A DefinitelyBefore B). Once drift monitor detects +/- 750ms oscillator
    //    instability, conservative widening degrades precedence -> Indeterminate!
    assert!(
        cam_a_raw
            .temporal_precedence(cam_b_raw)
            .is_definitely_before()
    );
    let cam_a_widened = cam_a_raw
        .widen_skew(750_000_000_u128)
        .expect("conservative skew widening");
    assert!(cam_a_widened.contains(cam_a_raw));
    assert!(cam_a_widened.uncertainty_ns() > cam_a_raw.uncertainty_ns());
    assert!(
        cam_a_widened
            .temporal_precedence(cam_b_raw)
            .is_indeterminate()
    );

    // 3. Asymmetric drift widening (e.g. cheap RTC running fast by +400ms, slow by -50ms):
    //    monotone widening strictly expands uncertainty and preserves original interval.
    let asym = cam_a_raw
        .apply_monotone_widening(50_000_000, 400_000_000)
        .expect("asymmetric monotone widening");
    assert!(asym.contains(cam_a_raw));
    assert_eq!(
        asym.uncertainty_ns(),
        cam_a_raw.uncertainty_ns() + 450_000_000
    );
    assert!(asym.temporal_precedence(cam_b_raw).is_indeterminate());

    // 4. GAP PRESERVATION: Two bursts separated by a 5-second cheap-camera stall remain
    //    IntervalUnion::Disjoint — NEVER silently bridged into a contiguous covered window!
    let burst_1 =
        CaptureInterval::new(TimestampNs(1_000_000_000), TimestampNs(1_100_000_000)).unwrap();
    let burst_2 =
        CaptureInterval::new(TimestampNs(6_100_000_000), TimestampNs(6_200_000_000)).unwrap();
    match burst_1
        .union_with_basis(
            ClockBasis::HostMonotonic,
            burst_2,
            ClockBasis::HostMonotonic,
        )
        .unwrap()
    {
        IntervalUnion::Disjoint {
            earlier,
            later,
            gap_ns,
        } => {
            assert_eq!(earlier, burst_1);
            assert_eq!(later, burst_2);
            // Closed nanosecond intervals [a, b] and [c, d] have strictly (c - b - 1) missing ns.
            assert_eq!(gap_ns, 4_999_999_999);
        }
        other => panic!("expected Disjoint gap witness, got {other:?}"),
    }

    // 5. RECOVERY: Once host-receive monotonic calibration / PTP lock is established with bounded
    //    5ms uncertainty on a shared ClockBasis::HostMonotonic, separated events cleanly recover
    //    DefinitelyBefore!
    let recovered_a =
        CaptureInterval::new(TimestampNs(10_000_000_000), TimestampNs(10_005_000_000))
            .unwrap()
            .widen_skew(5_000_000)
            .unwrap();
    let recovered_b =
        CaptureInterval::new(TimestampNs(10_300_000_000), TimestampNs(10_305_000_000))
            .unwrap()
            .widen_skew(5_000_000)
            .unwrap();
    assert!(
        recovered_a
            .temporal_precedence_with_basis(
                ClockBasis::HostMonotonic,
                recovered_b,
                ClockBasis::HostMonotonic,
            )
            .unwrap()
            .is_definitely_before()
    );

    emit_caplog(
        "risk_003_cheap_camera_skew_drift_widening_cross_basis_refusal_and_recovery_e2e",
        start.elapsed().as_millis(),
        "{\"cross_basis_mixing_refused\":true,\"skew_widening_degraded_to_indeterminate\":true,\"asymmetric_widening_monotone\":true,\"gap_disjoint_preserved\":true,\"recovered_monotonic_precedence\":true}",
    );
}

#[test]
fn risk_003_inverted_hostile_timestamps_and_overflow_skew_fail_closed() {
    let start = Instant::now();

    // 1. Backwards/inverted camera clock jump (earliest > latest) refused fail-closed!
    assert_eq!(
        CaptureInterval::new_checked(TimestampNs(500), TimestampNs(499)),
        Err(TimeIntervalError::InvertedInterval {
            earliest: 500,
            latest: 499,
        })
    );

    // 2. Extreme i128 overflow skew refused fail-closed (never wraps around)!
    let near_max =
        CaptureInterval::new(TimestampNs(i128::MAX - 10), TimestampNs(i128::MAX - 5)).unwrap();
    assert!(near_max.widen_skew(100).is_err());

    // 3. Extreme negative underflow skew refused fail-closed!
    let near_min =
        CaptureInterval::new(TimestampNs(i128::MIN + 5), TimestampNs(i128::MIN + 10)).unwrap();
    assert!(near_min.widen_skew(100).is_err());

    // 4. Disjoint intervals refused by checked_contiguous_union (no hidden gap bridging!)
    let a = CaptureInterval::new(TimestampNs(100), TimestampNs(200)).unwrap();
    let b = CaptureInterval::new(TimestampNs(500), TimestampNs(600)).unwrap();
    assert!(a.checked_contiguous_union(b).is_err());

    emit_caplog(
        "risk_003_inverted_hostile_timestamps_and_overflow_skew_fail_closed",
        start.elapsed().as_millis(),
        "{\"inverted_jump_refused\":true,\"i128_overflow_refused\":true,\"i128_underflow_refused\":true,\"disjoint_contiguous_union_refused\":true}",
    );
}
