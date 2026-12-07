#![forbid(unsafe_code)]
//! A benign model classification cannot certify absence across missing effective coverage.

use fss_core::{
    CanonicalEncode, CaptureInterval, ContentDigest, EventId, EventState, EvidenceEdgeRelation,
    ProbabilityInterval, SensorId, TimestampNs,
};
use fss_fusion::{Calibration, Coverage, Decision, FusionPolicy, LlrInterval, Severity};
use fss_reference::{
    CalibratedModelObservation, CalibratedPolicyDecision, MockModelOutcome, MockModelResult,
    MockSemanticLabel, ReferenceModelObservation, ReferencePolicyAction, evaluate_unknown_presence,
    evaluate_unknown_presence_calibrated,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const COVERAGE_FLOOR: &str = "incomplete_coverage_cannot_reject_unknown_presence";

fn policy() -> FusionPolicy {
    FusionPolicy {
        generation: "policy:coverage-floor:v1".to_owned(),
        alert_threshold: 1_500,
        retain_threshold: 0,
        reject_threshold: -1_000,
        min_independent_support: 2,
        urgent_single_domain_threshold: None,
        max_wait_ns: 0,
        look_penalty_per_doubling: 0,
        operator_confirmation_available: false,
    }
}

fn incomplete_coverage() -> [Coverage; 2] {
    [
        Coverage::Gap {
            reason: "camera_missing_between_observations".to_owned(),
        },
        Coverage::Degraded {
            reason: "lens_obstructed_in_part_of_protected_zone".to_owned(),
        },
    ]
}

fn finding(sensor: &str, label: MockSemanticLabel) -> TestResult<ReferenceModelObservation> {
    observation(
        sensor,
        MockModelOutcome::Finding {
            label,
            probability: ProbabilityInterval::new(0.85, 0.95)?,
        },
    )
}

fn observation(sensor: &str, outcome: MockModelOutcome) -> TestResult<ReferenceModelObservation> {
    Ok(ReferenceModelObservation::new(
        MockModelResult {
            generation_id: "det:coverage-floor:v1".to_owned(),
            sensor_id: SensorId::parse(format!("sensor:{sensor}"))?,
            model_spec_digest: ContentDigest::sha256(b"spec:coverage-floor:v1"),
            input_capture_root: ContentDigest::sha256(format!("capture:{sensor}").as_bytes()),
            continuity_digest: ContentDigest::sha256(format!("continuity:{sensor}").as_bytes()),
            outcome,
        },
        format!("domain:{sensor}"),
        CaptureInterval::new(TimestampNs(100), TimestampNs(200))?,
    )?)
}

fn calibrated(
    observation: ReferenceModelObservation,
    lo: i64,
    hi: i64,
) -> TestResult<CalibratedModelObservation> {
    Ok(CalibratedModelObservation::calibrated(
        observation,
        "cal:coverage-floor:v1",
        LlrInterval::new(lo, hi)?,
    ))
}

fn evaluate(
    observations: Vec<CalibratedModelObservation>,
    coverage: Coverage,
    policy: FusionPolicy,
) -> TestResult<CalibratedPolicyDecision> {
    Ok(evaluate_unknown_presence_calibrated(
        EventId::parse("event:coverage-floor")?,
        observations,
        LlrInterval::new(-200, 0)?,
        policy,
        coverage,
        Severity {
            expected_harm: 1_000,
            false_alert_cost: 100,
            delay_cost_per_second: 10,
            reversible: true,
        },
        1,
        300,
    )?)
}

#[test]
fn calibrated_benign_classification_preserves_unknown_presence_across_coverage_loss() -> TestResult
{
    let observation = calibrated(
        finding("front", MockSemanticLabel::AnimalLike)?,
        -2_500,
        -2_000,
    )?;
    let complete = evaluate(vec![observation.clone()], Coverage::Complete, policy())?;
    assert_eq!(complete.fusion.decision, Decision::Reject);
    assert_eq!(complete.decision.event.state, EventState::Rejected);
    assert!(complete.decision.event.uncertainty_reason.is_none());
    assert_eq!(
        complete.decision.event.decision_path.policy_generation,
        ContentDigest::sha256(b"fss.reference_calibrated_unknown_presence_policy.v2")
    );

    for coverage in incomplete_coverage() {
        let result = evaluate(vec![observation.clone()], coverage.clone(), policy())?;
        assert!(result.calibrated);
        assert_eq!(result.fusion.decision, Decision::RetainSilently);
        assert_eq!(result.decision.event.state, EventState::Indeterminate);
        assert_eq!(result.decision.action, ReferencePolicyAction::Hold);
        let reason = result
            .decision
            .event
            .uncertainty_reason
            .as_deref()
            .unwrap_or("");
        assert!(
            reason.contains("calibrated_fusion_held:retain_silently"),
            "{reason}"
        );
        assert!(reason.contains(COVERAGE_FLOOR), "{reason}");

        // Keep the measured classification and likelihood as evidence. Neither is a
        // certificate for the part of the candidate interval the camera could not observe.
        assert_eq!(
            result.decision.event.evidence,
            complete.decision.event.evidence
        );
        assert_eq!(
            result.decision.event.model_receipts,
            complete.decision.event.model_receipts
        );
        assert_eq!(
            result.decision.event.probability,
            complete.decision.event.probability
        );
        assert_eq!(
            result.fusion.probability_ppm,
            complete.fusion.probability_ppm
        );
        assert_eq!(
            result.decision.event.evidence[0].relation,
            EvidenceEdgeRelation::Contradicts
        );
        assert_ne!(
            result.decision.event.decision_path.fingerprint,
            complete.decision.event.decision_path.fingerprint
        );

        // The corrected state must be sealed, and repeated/replayed input is deterministic.
        let repeated = evaluate(vec![observation.clone()], coverage, policy())?;
        assert_eq!(result.decision.event, repeated.decision.event);
        assert_eq!(
            result.decision.event.canonical_bytes(),
            repeated.decision.event.canonical_bytes()
        );
    }
    Ok(())
}

#[test]
fn uncalibrated_and_mixed_benign_observations_cannot_bypass_the_coverage_floor() -> TestResult {
    let raw = finding("front", MockSemanticLabel::AnimalLike)?;
    let mut explicitly_uncalibrated = CalibratedModelObservation::uncalibrated(raw.clone());
    explicitly_uncalibrated.calibration = Some(Calibration::Uncalibrated {
        reason: "generation_has_no_admitted_calibration".to_owned(),
    });
    let alternatives = [
        vec![CalibratedModelObservation::uncalibrated(raw.clone())],
        vec![explicitly_uncalibrated],
        vec![
            calibrated(raw, -2_500, -2_000)?,
            CalibratedModelObservation::uncalibrated(finding(
                "side",
                MockSemanticLabel::AnimalLike,
            )?),
        ],
    ];

    for observations in alternatives {
        for coverage in incomplete_coverage() {
            let result = evaluate(observations.clone(), coverage, policy())?;
            assert_eq!(result.decision.event.state, EventState::Indeterminate);
            assert_eq!(result.decision.action, ReferencePolicyAction::Hold);
            let reason = result
                .decision
                .event
                .uncertainty_reason
                .as_deref()
                .unwrap_or("");
            assert!(reason.contains(COVERAGE_FLOOR), "{reason}");
            assert_ne!(result.fusion.decision, Decision::Reject);
            assert_eq!(result.decision.event.evidence.len(), observations.len());
            if !result.calibrated {
                assert_eq!(
                    result.decision.event.probability,
                    ProbabilityInterval::new(0.0, 1.0)?
                );
                assert!(result.decision.event.decision_path.abstained);
                assert!(
                    reason.contains("uncalibrated_observations_failed_closed_to_unit_interval")
                );
                assert_eq!(
                    result
                        .decision
                        .event
                        .decision_path
                        .abstention_reason
                        .as_deref(),
                    Some("uncalibrated_observations")
                );
            }
        }
    }
    Ok(())
}

#[test]
fn every_reachable_fusion_hold_path_respects_incomplete_coverage() -> TestResult {
    let mut operator_policy = policy();
    operator_policy.operator_confirmation_available = true;
    let mut urgent_policy = policy();
    urgent_policy.urgent_single_domain_threshold = Some(1_500);
    let cases = [
        (-2_500, -2_000, policy(), Decision::RetainSilently),
        (-100, 100, policy(), Decision::HoldIndeterminate),
        (
            -100,
            100,
            operator_policy,
            Decision::RequestOperatorConfirmation,
        ),
        (
            2_000,
            2_200,
            urgent_policy,
            Decision::AlertSingleDomainUnconfirmed,
        ),
    ];

    for (lo, hi, chosen_policy, expected) in cases {
        for coverage in incomplete_coverage() {
            // Even a disagreement between the class and calibrated likelihood must not
            // turn a fusion hold/escalation into a rejected presence hypothesis.
            let result = evaluate(
                vec![calibrated(
                    finding("front", MockSemanticLabel::AnimalLike)?,
                    lo,
                    hi,
                )?],
                coverage,
                chosen_policy.clone(),
            )?;
            assert_eq!(result.fusion.decision, expected);
            assert_eq!(result.decision.event.state, EventState::Indeterminate);
            assert_eq!(result.decision.action, ReferencePolicyAction::Hold);
            assert!(
                result
                    .decision
                    .event
                    .uncertainty_reason
                    .as_deref()
                    .unwrap_or("")
                    .contains(COVERAGE_FLOOR)
            );
        }
    }
    Ok(())
}

#[test]
fn coverage_loss_preserves_witnessed_and_corroborated_positive_observations() -> TestResult {
    let front = finding("front", MockSemanticLabel::PersonLike)?;
    let side = finding("side", MockSemanticLabel::PersonLike)?;
    for coverage in incomplete_coverage() {
        let one = evaluate(
            vec![calibrated(front.clone(), 2_000, 2_200)?],
            coverage.clone(),
            policy(),
        )?;
        assert_eq!(one.decision.event.state, EventState::Witnessed);
        assert_eq!(one.decision.action, ReferencePolicyAction::Hold);

        let observations = vec![
            calibrated(front.clone(), 1_200, 1_400)?,
            calibrated(side.clone(), 1_200, 1_400)?,
        ];
        let two = evaluate(observations.clone(), coverage.clone(), policy())?;
        assert_eq!(two.fusion.decision, Decision::AlertDegradedCoverage);
        assert_eq!(two.decision.event.state, EventState::Corroborated);
        assert_eq!(two.decision.action, ReferencePolicyAction::PrepareAlert);
        assert_eq!(
            two.decision.event.uncertainty_reason.as_deref(),
            Some("calibrated_corroboration_under_degraded_or_gapped_coverage")
        );
        let mut reversed = observations;
        reversed.reverse();
        assert_eq!(
            two.decision.event,
            evaluate(reversed, coverage.clone(), policy())?
                .decision
                .event
        );

        let uncalibrated = evaluate(
            vec![
                CalibratedModelObservation::uncalibrated(front.clone()),
                CalibratedModelObservation::uncalibrated(side.clone()),
            ],
            coverage,
            policy(),
        )?;
        assert_eq!(uncalibrated.decision.event.state, EventState::Corroborated);
        assert_eq!(uncalibrated.decision.action, ReferencePolicyAction::Hold);
        assert_eq!(
            uncalibrated.decision.event.probability,
            ProbabilityInterval::new(0.0, 1.0)?
        );
    }
    Ok(())
}

#[test]
fn missing_detection_and_conflicting_classifications_remain_indeterminate() -> TestResult {
    let no_finding = observation(
        "front",
        MockModelOutcome::NothingFound {
            analysed_capsule: ContentDigest::sha256(b"analysed:front"),
        },
    )?;
    let cases = [
        vec![calibrated(no_finding.clone(), -2_500, -2_000)?],
        vec![
            calibrated(
                finding("front", MockSemanticLabel::PersonLike)?,
                2_000,
                2_200,
            )?,
            calibrated(
                finding("side", MockSemanticLabel::AnimalLike)?,
                -2_500,
                -2_000,
            )?,
        ],
    ];
    for observations in cases {
        let raw = observations
            .iter()
            .map(|entry| entry.observation.clone())
            .collect();
        assert_eq!(
            evaluate_unknown_presence(EventId::parse("event:coverage-floor")?, raw)?
                .event
                .state,
            EventState::Indeterminate
        );
        for coverage in incomplete_coverage() {
            let result = evaluate(observations.clone(), coverage, policy())?;
            assert_eq!(result.decision.event.state, EventState::Indeterminate);
            assert_eq!(result.decision.action, ReferencePolicyAction::Hold);
            assert_ne!(result.fusion.decision, Decision::Reject);
        }
    }

    // Complete coverage with admitted negative likelihood retains its rejection semantics.
    let complete = evaluate(
        vec![calibrated(no_finding, -2_500, -2_000)?],
        Coverage::Complete,
        policy(),
    )?;
    assert_eq!(complete.fusion.decision, Decision::Reject);
    assert_eq!(complete.decision.event.state, EventState::Rejected);
    assert_eq!(complete.decision.action, ReferencePolicyAction::Hold);
    Ok(())
}

#[test]
fn complete_coverage_does_not_override_uncalibrated_or_undecided_fusion() -> TestResult {
    let raw = finding("front", MockSemanticLabel::AnimalLike)?;
    let mut explicitly_uncalibrated = CalibratedModelObservation::uncalibrated(raw.clone());
    explicitly_uncalibrated.calibration = Some(Calibration::Uncalibrated {
        reason: "calibration_not_admitted".to_owned(),
    });
    let mut operator_policy = policy();
    operator_policy.operator_confirmation_available = true;
    let cases = [
        (
            vec![CalibratedModelObservation::uncalibrated(raw.clone())],
            policy(),
            Decision::HoldIndeterminate,
        ),
        (
            vec![explicitly_uncalibrated],
            policy(),
            Decision::HoldIndeterminate,
        ),
        (
            vec![
                calibrated(raw.clone(), -2_500, -2_000)?,
                CalibratedModelObservation::uncalibrated(finding(
                    "side",
                    MockSemanticLabel::AnimalLike,
                )?),
            ],
            policy(),
            Decision::RetainSilently,
        ),
        (
            vec![calibrated(raw.clone(), -100, 100)?],
            policy(),
            Decision::HoldIndeterminate,
        ),
        (
            vec![calibrated(raw, -100, 100)?],
            operator_policy,
            Decision::RequestOperatorConfirmation,
        ),
    ];
    for (observations, chosen_policy, expected) in cases {
        let result = evaluate(
            observations.clone(),
            Coverage::Complete,
            chosen_policy.clone(),
        )?;
        assert_eq!(result.fusion.decision, expected);
        assert_eq!(result.decision.event.state, EventState::Indeterminate);
        assert_eq!(result.decision.action, ReferencePolicyAction::Hold);
        let reason = result
            .decision
            .event
            .uncertainty_reason
            .as_deref()
            .unwrap_or("");
        assert!(
            reason.contains("uncertified_fusion_cannot_reject_unknown_presence"),
            "{reason}"
        );
        assert!(!reason.contains(COVERAGE_FLOOR), "{reason}");
        assert_eq!(result.decision.event.evidence.len(), observations.len());
        if result.calibrated {
            assert!(reason.contains("calibrated_fusion_held:"), "{reason}");
        } else {
            assert_eq!(
                result.decision.event.probability,
                ProbabilityInterval::new(0.0, 1.0)?
            );
            assert!(result.decision.event.decision_path.abstained);
            assert!(reason.contains("uncalibrated_observations_failed_closed_to_unit_interval"));
        }
        assert_eq!(
            result.decision.event,
            evaluate(observations, Coverage::Complete, chosen_policy)?
                .decision
                .event
        );
    }
    Ok(())
}
