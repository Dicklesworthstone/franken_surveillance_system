#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `RC-T75` Independent Proof Suite for `RC-82`: Detectability Onset Witnesses, Exact Signed
//! Delay Enclosures `[c - b, d - a]`, Same-Clock Offset Invariance, Cross-Clock Refusal,
//! Censored/Unresolved Tail Honesty, and Exhaustive Clock-Assignment Oracle Parity.

use fss_core::ContentDigest;
use fss_reference::evaluation::detectability_onset::{
    ClockBasis, DelayQuantileStatus, DelaySignOrder, DetectabilityError, DetectabilityOnsetWitness,
    DetectabilityOutcome, EpisodeLifecycleRecord, SignedIntervalNs, StageTimestampWitness,
    compute_signed_delay_enclosure, evaluate_detectability_delays,
    exhaustive_clock_assignment_enclosure,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn basis_a() -> ClockBasis {
    ClockBasis {
        clock_basis_id: "site-1:ntp-era-1".to_owned(),
        clock_generation: 1,
    }
}

fn make_record(
    episode_id: &str,
    truth: (i128, i128),
    gap: Option<(i128, i128)>,
    onset: Option<(i128, i128)>,
    detect: Option<(i128, i128)>,
) -> Result<EpisodeLifecycleRecord, DetectabilityError> {
    let cb = basis_a();
    Ok(EpisodeLifecycleRecord {
        onset: DetectabilityOnsetWitness {
            episode_id: episode_id.to_owned(),
            property_id: "prop-1".to_owned(),
            observation_policy_id: "obs-pol-v1".to_owned(),
            source_evidence_digest: ContentDigest::sha256(episode_id.as_bytes()),
            clock_basis: cb.clone(),
            truth_interval: SignedIntervalNs::new(truth.0, truth.1)?,
            recorded_gap: match gap {
                Some((s, e)) => Some(SignedIntervalNs::new(s, e)?),
                None => None,
            },
            onset_interval: match onset {
                Some((s, e)) => Some(SignedIntervalNs::new(s, e)?),
                None => None,
            },
            wholly_unobservable: false,
            adjudication_conflicts: Vec::new(),
        },
        candidate_detection: match detect {
            Some((s, e)) => Some(StageTimestampWitness {
                clock_basis: cb,
                interval: SignedIntervalNs::new(s, e)?,
            }),
            None => None,
        },
        alert_decision: None,
        dispatch: None,
        provider_acceptance: None,
        delivery: None,
        censored_dropped_suffix: false,
        lost_acknowledgement: false,
        shared_view_group: None,
    })
}

#[test]
fn case_1_paired_legacy_550_vs_independent_onset_50_and_never_imputes_missing_onset() -> TestResult
{
    // Truth [100, 700], detection at 650, with [100, 599] gap:
    // - Legacy v1 delay is 550 (with or without gap).
    // - Exact adjudicated onset 600 yields delay [50, 50].
    // - Missing onset with gap [100, 599] MUST remain UnresolvedOnset (NEVER imputed to 600!).
    let with_onset = make_record(
        "ep-exact",
        (100, 700),
        Some((100, 599)),
        Some((600, 600)),
        Some((650, 650)),
    )?;
    let missing_onset = make_record(
        "ep-missing-onset",
        (100, 700),
        Some((100, 599)),
        None,
        Some((650, 650)),
    )?;

    let rep = evaluate_detectability_delays(&[with_onset, missing_onset], 100, true, &|| false)?;
    rep.verify_digest()?;
    assert_eq!(rep.observable_denominator, 2);
    assert_eq!(rep.detected_non_negative_count, 1);
    assert_eq!(rep.unresolved_onset_count, 1);
    assert_eq!(rep.deadline_lower_support, 1);
    assert_eq!(rep.deadline_upper_support, 2);
    assert!(matches!(
        rep.median_status,
        DelayQuantileStatus::UnknownTailCensored {
            unknown_tail_count: 1
        }
    ));

    let row_exact = &rep.rows[0];
    assert_eq!(row_exact.legacy_truth_relative_delay_ns, Some(550));
    let enc = row_exact
        .detection_delay_enclosure
        .ok_or("missing enclosure")?;
    assert_eq!(enc.lower_ns, 50);
    assert_eq!(enc.upper_ns, 50);
    assert_eq!(enc.order, DelaySignOrder::NonNegative);

    let row_missing = &rep.rows[1];
    assert_eq!(row_missing.legacy_truth_relative_delay_ns, Some(550));
    assert_eq!(row_missing.outcome, DetectabilityOutcome::UnresolvedOnset);
    assert!(row_missing.detection_delay_enclosure.is_none());
    Ok(())
}

#[test]
fn case_2_signed_enclosure_oracle_offset_invariance_widening_and_cross_clock_refusal() -> TestResult
{
    let cb = basis_a();
    let onset = SignedIntervalNs::new(580, 620)?;
    let det = SignedIntervalNs::new(610, 640)?;
    let sw = StageTimestampWitness {
        clock_basis: cb.clone(),
        interval: det,
    };

    // 2a. Exact match against exhaustive discrete clock assignment oracle!
    let enc =
        compute_signed_delay_enclosure("ep-straddle", "candidate_detection", &cb, onset, &sw)?;
    let (ora_lo, ora_hi) = exhaustive_clock_assignment_enclosure(onset, det);
    assert_eq!((enc.lower_ns, enc.upper_ns), (ora_lo, ora_hi));
    assert_eq!(enc.lower_ns, -10); // NEVER clamped to zero!
    assert_eq!(enc.upper_ns, 60);
    assert_eq!(enc.order, DelaySignOrder::AmbiguousStraddling);

    // 2b. Same-clock constant offset leaves enclosure byte-identical!
    let offset = 9_999_999_i128;
    let sw_shifted = StageTimestampWitness {
        clock_basis: cb.clone(),
        interval: det.shift_by(offset)?,
    };
    let enc_shifted = compute_signed_delay_enclosure(
        "ep-straddle",
        "candidate_detection",
        &cb,
        onset.shift_by(offset)?,
        &sw_shifted,
    )?;
    assert_eq!(enc, enc_shifted);

    // 2c. Widening uncertainty window CANNOT narrow the guaranteed range!
    let widened_onset = onset.widen_by(15)?;
    let enc_widened = compute_signed_delay_enclosure(
        "ep-straddle",
        "candidate_detection",
        &cb,
        widened_onset,
        &sw,
    )?;
    assert!(enc_widened.lower_ns <= enc.lower_ns);
    assert!(enc_widened.upper_ns >= enc.upper_ns);

    // 2d. Early candidate retains negative delay (never clamped to zero!).
    let early_sw = StageTimestampWitness {
        clock_basis: cb.clone(),
        interval: SignedIntervalNs::new(500, 550)?,
    };
    let enc_early =
        compute_signed_delay_enclosure("ep-early", "candidate_detection", &cb, onset, &early_sw)?;
    assert_eq!(enc_early.lower_ns, -120);
    assert_eq!(enc_early.upper_ns, -30);
    assert_eq!(enc_early.order, DelaySignOrder::EarlyNegative);

    // 2e. Uncalibrated cross-clock join or clock generation reset MUST fail closed!
    let reset_sw = StageTimestampWitness {
        clock_basis: ClockBasis {
            clock_basis_id: cb.clock_basis_id.clone(),
            clock_generation: 2, // clock reset!
        },
        interval: det,
    };
    assert!(matches!(
        compute_signed_delay_enclosure("ep-reset", "candidate_detection", &cb, onset, &reset_sw),
        Err(DetectabilityError::UncalibratedCrossClockJoin { .. })
    ));
    Ok(())
}

#[test]
fn case_3_censored_misses_disputes_lost_ack_and_dropping_slow_miss_invalidates_digest() -> TestResult
{
    let ep_fast = make_record(
        "ep-1-fast",
        (0, 200),
        None,
        Some((100, 100)),
        Some((120, 120)),
    )?;
    let ep_overlap = make_record(
        "ep-2-overlap",
        (0, 200),
        None,
        Some((100, 120)),
        Some((150, 200)),
    )?;
    let mut ep_censored = make_record("ep-3-censored", (0, 200), None, Some((100, 100)), None)?;
    ep_censored.censored_dropped_suffix = true;
    let ep_missed = make_record("ep-4-missed", (0, 200), None, Some((100, 100)), None)?;
    let mut ep_disputed = make_record(
        "ep-5-disputed",
        (0, 200),
        None,
        Some((100, 100)),
        Some((140, 140)),
    )?;
    ep_disputed
        .onset
        .adjudication_conflicts
        .push("annotator_a_vs_b".to_owned());
    let mut ep_lost_ack = make_record(
        "ep-6-lost-ack",
        (0, 200),
        None,
        Some((100, 100)),
        Some((130, 130)),
    )?;
    ep_lost_ack.lost_acknowledgement = true;

    let all = vec![
        ep_fast,
        ep_overlap,
        ep_censored,
        ep_missed,
        ep_disputed,
        ep_lost_ack,
    ];
    let rep_full = evaluate_detectability_delays(&all, 60, true, &|| false)?;
    rep_full.verify_digest()?;
    assert_eq!(rep_full.observable_denominator, 6);
    // ep-2-overlap has enclosure [30, 100] straddling deadline 60 -> NOT in lower support!
    assert_eq!(rep_full.deadline_lower_support, 1);
    assert_eq!(rep_full.deadline_upper_support, 5); // all except ep-4-missed
    assert_eq!(rep_full.censored_count, 1);
    assert_eq!(rep_full.missed_observable_count, 1);
    assert_eq!(rep_full.disputed_count, 1);
    assert_eq!(rep_full.lost_ack_count, 1);
    assert!(matches!(
        rep_full.median_status,
        DelayQuantileStatus::UnknownTailCensored {
            unknown_tail_count: 4
        }
    ));

    // Dropping the slow/missed episode MUST produce a strictly different report_digest!
    let without_miss: Vec<_> = all
        .into_iter()
        .filter(|e| e.onset.episode_id != "ep-4-missed")
        .collect();
    let rep_dropped = evaluate_detectability_delays(&without_miss, 60, true, &|| false)?;
    assert_ne!(rep_full.report_digest, rep_dropped.report_digest);

    // EarlyCandidate and AmbiguousOrder MUST NEVER claim guaranteed_within_deadline == true
    // even when upper_ns <= deadline_ns!
    let ep_early = make_record("ep-early", (0, 200), None, Some((100, 120)), Some((70, 90)))?;
    let ep_ambig = make_record(
        "ep-ambig",
        (0, 200),
        None,
        Some((100, 120)),
        Some((110, 130)),
    )?;
    let rep_order = evaluate_detectability_delays(&[ep_early, ep_ambig], 100, true, &|| false)?;
    rep_order.verify_digest()?;
    assert_eq!(rep_order.early_candidate_count, 1);
    assert_eq!(rep_order.ambiguous_order_count, 1);
    assert_eq!(rep_order.deadline_lower_support, 0);
    assert_eq!(rep_order.deadline_upper_support, 1); // AmbiguousOrder only; EarlyCandidate is false!
    for r in &rep_order.rows {
        assert!(!r.guaranteed_within_deadline);
    }

    // Mutating observation_policy_id or clock_basis MUST change report_digest!
    let ep_b1 = make_record(
        "ep-basis",
        (0, 200),
        None,
        Some((100, 100)),
        Some((120, 120)),
    )?;
    let mut ep_b2 = ep_b1.clone();
    ep_b2.onset.observation_policy_id = "obs-pol-v2".to_owned();
    let mut ep_b3 = ep_b1.clone();
    ep_b3.onset.clock_basis.clock_generation = 9;
    if let Some(ref mut det) = ep_b3.candidate_detection {
        det.clock_basis.clock_generation = 9;
    }
    let d1 = evaluate_detectability_delays(&[ep_b1], 60, true, &|| false)?.report_digest;
    let d2 = evaluate_detectability_delays(&[ep_b2], 60, true, &|| false)?.report_digest;
    let d3 = evaluate_detectability_delays(&[ep_b3], 60, true, &|| false)?.report_digest;
    assert_ne!(d1, d2);
    assert_ne!(d1, d3);
    assert_ne!(d2, d3);
    Ok(())
}
