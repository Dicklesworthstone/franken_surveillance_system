#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `RC-T74` Independent Proof Suite for `RC-81`: Eligible Property-Time Deduplication,
//! Differential Exhaustive Tick Oracle, 1000->2000 Clip-Flip Reproduction, Clock-Uncertainty
//! Bounds, Partition Separation, Forged-Rate Rejection, and Privacy/Cancel/Work Guards.

use std::collections::BTreeSet;

use fss_core::ContentDigest;
use fss_reference::evaluation::property_exposure::{
    BudgetCellVerdict, EpisodeLabelStatus, EvaluationPartition, ExactRational, FieldAlertEpisode,
    FieldExposureError, PropertyCoverageSpan, PropertyObservabilityRule,
    SealedFieldEvaluationBasis, SpanCoverageState, evaluate_field_exposure,
    exhaustive_tick_oracle_eligible_ticks,
};
use fss_reference::evaluation::{
    CandidateSet, ClosedIntervalNs, EvaluationIdentity, EvaluationPolicy, EventCandidate,
    FalseAlertBudget, LabelSet, LabeledClip, OperatingPoint, TruthEvent, evaluate,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn make_span(
    clip_id: &str,
    property_id: &str,
    session_id: &str,
    camera_id: &str,
    zone_id: Option<&str>,
    source_tag: &str,
    partition: EvaluationPartition,
    start_tick: i64,
    end_tick: i64,
    clock_uncertainty_ticks: u64,
    coverage_state: SpanCoverageState,
) -> PropertyCoverageSpan {
    PropertyCoverageSpan {
        clip_id: clip_id.to_owned(),
        property_id: property_id.to_owned(),
        session_id: session_id.to_owned(),
        camera_id: camera_id.to_owned(),
        zone_id: zone_id.map(str::to_owned),
        source_digest: ContentDigest::sha256(source_tag.as_bytes()),
        partition,
        start_tick,
        end_tick,
        clock_uncertainty_ticks,
        coverage_state,
    }
}

fn default_holdout_basis(ticks_per_day: u64) -> SealedFieldEvaluationBasis {
    SealedFieldEvaluationBasis {
        partition: EvaluationPartition::HoldoutField,
        sealed_before_holdout: true,
        unbound_caller_declaration: false,
        candidate_threshold_ppm: 800_000,
        incumbent_threshold_ppm: Some(750_000),
        observability_rule: PropertyObservabilityRule::AnyCameraCovers,
        required_zones: BTreeSet::new(),
        ticks_per_property_day: ticks_per_day,
        claim_field_qualification: true,
        privacy_grant_active: true,
    }
}

#[test]
fn case_1_reproduces_v1_clip_flip_while_rc81_keeps_field_exposure_fixed() -> TestResult {
    // 1. Reproduce legacy v1 clip-time flip: 1 TP + 1 FP in 1000ns exceeds 1 false / 1500ns;
    //    appending an empty duplicate clip turns observed_ns from 1000 -> 2000 and flips v1 verdict!
    let identity = EvaluationIdentity {
        pipeline_generation: "pipe-v1".to_owned(),
        model_generation: "mod-v1".to_owned(),
        policy_generation: "pol-v1".to_owned(),
    };
    let policy = EvaluationPolicy {
        early_tolerance_ns: 0,
        late_tolerance_ns: 0,
        false_alert_budget: FalseAlertBudget {
            max_false_alerts: 1,
            per_observed_ns: 1_500,
        },
    };
    let single_labels = LabelSet {
        clips: vec![LabeledClip {
            clip_id: "clip-1".to_owned(),
            duration_ns: 1_000,
            not_observable: vec![],
        }],
        events: vec![TruthEvent {
            event_id: "ev-1".to_owned(),
            clip_id: "clip-1".to_owned(),
            class: "person".to_owned(),
            zone: None,
            interval: ClosedIntervalNs::new(100, 200),
        }],
    };
    let cands = CandidateSet {
        candidates: vec![
            EventCandidate {
                candidate_id: "tp-1".to_owned(),
                clip_id: "clip-1".to_owned(),
                class: "person".to_owned(),
                zone: None,
                detect_ns: 150,
                score_ppm: 800_000,
            },
            EventCandidate {
                candidate_id: "fp-1".to_owned(),
                clip_id: "clip-1".to_owned(),
                class: "person".to_owned(),
                zone: None,
                detect_ns: 700,
                score_ppm: 800_000,
            },
        ],
    };
    let rep_single = evaluate(&identity, &policy, &single_labels, &cands)?;
    assert_eq!(rep_single.durations.observed_ns, 1_000);
    assert!(matches!(
        rep_single.operating_point,
        OperatingPoint::NoThresholdWithinBudget { .. }
    ));

    let mut dup_labels = single_labels;
    dup_labels.clips.push(LabeledClip {
        clip_id: "clip-1-alias".to_owned(),
        duration_ns: 1_000,
        not_observable: vec![],
    });
    let rep_dup = evaluate(&identity, &policy, &dup_labels, &cands)?;
    assert_eq!(rep_dup.durations.observed_ns, 2_000);
    assert!(matches!(
        rep_dup.operating_point,
        OperatingPoint::WithinBudget { .. }
    ));

    // 2. Now score the EXACT same 5 canonical exposure examples under RC-81:
    //    [0, 1000) -> 1000, duplicate alias -> 1000, half-overlap [500, 1500) -> 1500,
    //    independent property -> 2000, 300-tick blind gap -> 700!
    let basis = default_holdout_basis(1_500);
    let never = || false;

    let base_span = make_span(
        "clip-1", "prop-a", "sess-1", "cam-1", None, "src-a",
        EvaluationPartition::HoldoutField, 0, 1_000, 0, SpanCoverageState::Full,
    );
    let dup_alias_span = make_span(
        "clip-1-alias", "prop-a", "sess-1", "cam-1", None, "src-a",
        EvaluationPartition::HoldoutField, 0, 1_000, 0, SpanCoverageState::Full,
    );
    let simultaneous_cam2 = make_span(
        "clip-cam2", "prop-a", "sess-1", "cam-2", None, "src-cam2",
        EvaluationPartition::HoldoutField, 0, 1_000, 0, SpanCoverageState::Full,
    );
    let half_overlap = make_span(
        "clip-half", "prop-a", "sess-1", "cam-2", None, "src-cam2-half",
        EvaluationPartition::HoldoutField, 500, 1_500, 0, SpanCoverageState::Full,
    );
    let second_prop = make_span(
        "clip-b1", "prop-b", "sess-b1", "cam-b1", None, "src-b",
        EvaluationPartition::HoldoutField, 0, 1_000, 0, SpanCoverageState::Full,
    );
    let blind_gap_300 = make_span(
        "clip-gap", "prop-a", "sess-1", "cam-1", None, "src-gap",
        EvaluationPartition::HoldoutField, 200, 500, 0, SpanCoverageState::MissingGap,
    );

    let r1 = evaluate_field_exposure(&basis, std::slice::from_ref(&base_span), &[], &never)?;
    assert_eq!(r1.total_eligible_ticks_nominal, 1_000);

    let r2 = evaluate_field_exposure(
        &basis,
        &[base_span.clone(), dup_alias_span, simultaneous_cam2],
        &[],
        &never,
    )?;
    assert_eq!(r2.total_eligible_ticks_nominal, 1_000);
    assert_eq!(r2.properties[0].duplicate_alias_spans_collapsed, 1);

    let r3 = evaluate_field_exposure(&basis, &[base_span.clone(), half_overlap], &[], &never)?;
    assert_eq!(r3.total_eligible_ticks_nominal, 1_500);

    let r4 = evaluate_field_exposure(&basis, &[base_span.clone(), second_prop], &[], &never)?;
    assert_eq!(r4.total_eligible_ticks_nominal, 2_000);

    let r5 = evaluate_field_exposure(&basis, &[base_span, blind_gap_300], &[], &never)?;
    assert_eq!(r5.total_eligible_ticks_nominal, 700);
    assert_eq!(r5.properties[0].missing_gap_ticks, 300);

    Ok(())
}

#[test]
fn case_2_differential_sweep_matches_exhaustive_tick_oracle_and_permutations() -> TestResult {
    let required_zones: BTreeSet<String> = ["driveway".to_owned(), "porch".to_owned()]
        .into_iter()
        .collect();
    let spans = vec![
        // Touching endpoints, nested spans, partial & gap slabs across two zones.
        make_span("c1", "p1", "s1", "cam1", Some("driveway"), "d1", EvaluationPartition::HoldoutField, 0, 40, 0, SpanCoverageState::Full),
        make_span("c2", "p1", "s1", "cam1", Some("driveway"), "d2", EvaluationPartition::HoldoutField, 40, 80, 0, SpanCoverageState::Full),
        make_span("c3", "p1", "s1", "cam2", Some("porch"), "d3", EvaluationPartition::HoldoutField, 10, 60, 0, SpanCoverageState::Full),
        make_span("c4", "p1", "s1", "cam2", Some("porch"), "d4", EvaluationPartition::HoldoutField, 20, 30, 0, SpanCoverageState::MissingGap),
        make_span("c5", "p1", "s1", "cam3", Some("porch"), "d5", EvaluationPartition::HoldoutField, 70, 95, 0, SpanCoverageState::Partial),
    ];

    for rule in [
        PropertyObservabilityRule::AnyCameraCovers,
        PropertyObservabilityRule::MinimumCameras(2),
        PropertyObservabilityRule::AllRequiredZonesCovered,
    ] {
        let mut basis = default_holdout_basis(100);
        basis.observability_rule = rule;
        basis.required_zones = required_zones.clone();

        let oracle = exhaustive_tick_oracle_eligible_ticks(&spans, "p1", rule, &required_zones);
        let rep_fwd = evaluate_field_exposure(&basis, &spans, &[], &|| false)?;
        let mut reversed = spans.clone();
        reversed.reverse();
        let rep_rev = evaluate_field_exposure(&basis, &reversed, &[], &|| false)?;

        assert_eq!(rep_fwd.total_eligible_ticks_nominal, oracle);
        if rule == PropertyObservabilityRule::AllRequiredZonesCovered {
            // cam2 covers porch [10, 60) but has MissingGap [20, 30) -> porch is NOT cleanly covered
            // during [20, 30), so AllRequiredZonesCovered MUST equal 40 ticks (not 50)!
            assert_eq!(oracle, 40);
        }
        assert_eq!(rep_fwd.report_digest, rep_rev.report_digest);
        rep_fwd.verify_integrity()?;
    }

    // Conflicting duplicate-source claims on identical (source_digest, start, end) MUST become
    // Conflicting (never silently eligible)!
    let conflict_a = make_span("ca", "p1", "s1", "cam1", None, "same-src", EvaluationPartition::HoldoutField, 0, 100, 0, SpanCoverageState::Full);
    let conflict_b = make_span("cb", "p1", "s1", "cam1", None, "same-src", EvaluationPartition::HoldoutField, 0, 100, 0, SpanCoverageState::MissingGap);
    let basis = default_holdout_basis(100);
    let rep_conflict = evaluate_field_exposure(&basis, &[conflict_a.clone(), conflict_b.clone()], &[], &|| false)?;
    assert_eq!(rep_conflict.total_eligible_ticks_nominal, 0);
    assert_eq!(rep_conflict.properties[0].conflicting_coverage_ticks, 100);
    assert_eq!(
        exhaustive_tick_oracle_eligible_ticks(&[conflict_a, conflict_b], "p1", PropertyObservabilityRule::AnyCameraCovers, &BTreeSet::new()),
        0
    );

    // Exact 256-bit rational boundary test (overflow-safe equality and zero-denominator refusal).
    let giant = u128::MAX / 2;
    assert!(ExactRational { numerator: giant, denominator: giant }.le_micro_budget(1_000_000));
    assert!(!ExactRational { numerator: giant, denominator: giant }.le_micro_budget(999_999));
    assert!(!ExactRational { numerator: 0, denominator: 0 }.le_micro_budget(1_000_000));
    Ok(())
}

#[test]
fn case_3_adversarial_refusals_clock_uncertainty_episodes_and_forged_rate() -> TestResult {
    let never = || false;
    let span = make_span(
        "c1", "p1", "s1", "cam1", None, "d1",
        EvaluationPartition::HoldoutField, 0, 1_000, 100, SpanCoverageState::Full,
    );

    // 3a. Clock uncertainty shrinks inner [100, 900) = 800 and expands outer [-100, 1100) = 1200!
    let basis = default_holdout_basis(1_000);
    let ep = FieldAlertEpisode {
        episode_id: "ep-1".to_owned(),
        property_id: "p1".to_owned(),
        session_id: "s1".to_owned(),
        partition: EvaluationPartition::HoldoutField,
        score_ppm: 900_000,
        label_status: EpisodeLabelStatus::ConfirmedFalseAlert,
        detector_match_count: 5,
        dispatch_attempt_count: 4,
        delivered_interruption_count: 1,
    };
    let rep = evaluate_field_exposure(&basis, std::slice::from_ref(&span), std::slice::from_ref(&ep), &never)?;
    assert_eq!(rep.total_eligible_ticks_lower, 800);
    assert_eq!(rep.total_eligible_ticks_nominal, 1_000);
    assert_eq!(rep.total_eligible_ticks_upper, 1_200);
    // Distinct accounting: 1 episode != 5 detector matches != 4 dispatch attempts!
    assert_eq!(rep.total_confirmed_false_episodes, 1);
    assert_eq!(rep.total_detector_matches, 5);
    assert_eq!(rep.total_dispatch_attempts, 4);
    assert_eq!(rep.total_delivered_interruptions, 1);
    // At 1.0 false alert / property-day (1_000_000 micro), rate interval is [1000/1200, 1000/800] = [0.833, 1.25],
    // which OVERLAPS 1.0 -> MUST be InconclusiveOverlapsThreshold (NO threshold win!).
    let cell_1_0 = rep
        .budget_cells
        .iter()
        .find(|c| c.budget_micro_per_day == 1_000_000)
        .ok_or("missing 1.0 cell")?;
    assert_eq!(cell_1_0.verdict, BudgetCellVerdict::InconclusiveOverlapsThreshold);

    // 3b. Forged passing rate (and tampered aggregate sums) MUST fail verify_integrity!
    let mut forged = rep.clone();
    for c in &mut forged.budget_cells {
        c.verdict = BudgetCellVerdict::CertifiedWithinBudget;
    }
    forged.report_digest = forged.compute_digest();
    assert!(matches!(
        forged.verify_integrity(),
        Err(FieldExposureError::ForgedOrInconsistentReport(_))
    ));

    let mut tampered_sum = rep.clone();
    tampered_sum.total_eligible_ticks_lower = 999_999;
    tampered_sum.report_digest = tampered_sum.compute_digest();
    assert!(matches!(
        tampered_sum.verify_integrity(),
        Err(FieldExposureError::ForgedOrInconsistentReport(_))
    ));

    // 3c. Reversed clock, cross-partition reuse, contradictory duplicate episode, unbound caller,
    //     synthetic promotion, privacy denial, and cancellation ALL fail closed!
    let reversed_clock = make_span("bad", "p1", "s1", "cam1", None, "d2", EvaluationPartition::HoldoutField, 500, 500, 0, SpanCoverageState::Full);
    assert!(matches!(
        evaluate_field_exposure(&basis, &[reversed_clock], &[], &never),
        Err(FieldExposureError::InvalidClockSpan { .. })
    ));

    let cross_part = make_span("xpart", "p1", "s1", "cam1", None, "d3", EvaluationPartition::Development, 0, 100, 0, SpanCoverageState::Full);
    assert!(matches!(
        evaluate_field_exposure(&basis, &[cross_part], &[], &never),
        Err(FieldExposureError::CrossPartitionReuse { .. })
    ));

    let mut ep_conflict = ep.clone();
    ep_conflict.label_status = EpisodeLabelStatus::ConfirmedTrueAlert;
    assert!(matches!(
        evaluate_field_exposure(&basis, std::slice::from_ref(&span), &[ep, ep_conflict], &never),
        Err(FieldExposureError::ContradictoryDuplicateEpisode { .. })
    ));

    let mut unbound = basis.clone();
    unbound.unbound_caller_declaration = true;
    assert_eq!(
        evaluate_field_exposure(&unbound, std::slice::from_ref(&span), &[], &never),
        Err(FieldExposureError::UnboundCallerDeclarationRefused)
    );

    let mut synth = basis.clone();
    synth.partition = EvaluationPartition::SyntheticControl;
    assert!(matches!(
        evaluate_field_exposure(&synth, &[], &[], &never),
        Err(FieldExposureError::NonHoldoutFieldClaimRefused { .. })
    ));

    let mut no_priv = basis.clone();
    no_priv.privacy_grant_active = false;
    assert_eq!(
        evaluate_field_exposure(&no_priv, &[], &[], &never),
        Err(FieldExposureError::PrivacyDenied)
    );

    assert_eq!(
        evaluate_field_exposure(&basis, std::slice::from_ref(&span), &[], &|| true),
        Err(FieldExposureError::Cancelled)
    );

    Ok(())
}
