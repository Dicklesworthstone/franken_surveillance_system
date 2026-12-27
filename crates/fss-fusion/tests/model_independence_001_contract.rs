#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Comprehensive verification suite for `MODEL-INDEPENDENCE-001` (`fss-x4a.16.10`):
//! - Same-family model sizes / prompts -> `CorrelatedModelOrPreprocess` (collapses to 1 cluster)
//! - Shared training corpus or preprocessing program -> `CorrelatedModelOrPreprocess`
//! - Two cameras on one PoE switch / NTP clock -> `SharedSensorOrInfrastructure`
//! - Independent geometry + vision with sealed slice evidence -> `MeasuredIndependent`
//! - Disjoint names WITHOUT sealed slice measurement -> `DisjointUnmeasured` (stays coupled!)
//! - Empirical joint-failure excess -> `EmpiricallyCorrelated` (stays coupled!)
//! - Modality disagreement preserves contradiction without fabricating confirmation
//! - Regime drift & missing lineage -> `UnknownLineageOrRegimeDrift` (stays coupled!)
//! - End-to-end immutable `EventHypothesis` revision advances ONLY on genuinely independent
//!   corroboration while correlated double detections remain unconfirmed (`RetainSilently` / `Wait`)
//! - Cooperative cancellation, malformed inputs, and slice ceiling limits fail closed.

use std::collections::BTreeSet;
use std::error::Error;

use fss_core::{
    CaptureInterval, ContentDigest, DecisionPath, EventEvidence, EventHypothesis, EventId,
    EventKind, EventState, EvidenceClass, EvidenceEdgeRelation, ProbabilityInterval, TimestampNs,
};
use fss_fusion::{
    Calibration, Coverage, Decision, EvidenceItem, FusionPolicy, FusionQuery, IndependenceClass,
    IndependenceError, IndependencePolicy, LlrInterval, MAX_INDEPENDENCE_SLICES, Observability,
    SealedJointErrorEvidence, Severity, SliceFailureRecord, VerifierLineage,
    assess_verifier_independence, fuse,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn policy() -> IndependencePolicy {
    IndependencePolicy {
        policy_generation: "policy:model-independence:v1".to_owned(),
        active_regime_generation: "regime:driveway-winter-2026:v1".to_owned(),
        min_trials_per_slice: 100,
        max_excess_correlation_ppm: 5_000,
        max_observed_joint_error_ppm: 15_000,
    }
}

fn fusion_policy() -> FusionPolicy {
    FusionPolicy {
        generation: "policy:fusion-indep:v1".to_owned(),
        alert_threshold: 1_200,
        retain_threshold: 0,
        reject_threshold: -1_000,
        min_independent_support: 2,
        urgent_single_domain_threshold: None,
        max_wait_ns: 5_000_000_000,
        look_penalty_per_doubling: 301,
        operator_confirmation_available: true,
    }
}

fn severity() -> Severity {
    Severity {
        expected_harm: 10_000,
        false_alert_cost: 4_000,
        delay_cost_per_second: 500,
        reversible: true,
    }
}

fn rgb_detector_small() -> VerifierLineage {
    VerifierLineage {
        verifier_id: "verifier:vlm-small-7b".to_owned(),
        training_data_lineage: Some("corpus:open-vision-2025".to_owned()),
        checkpoint_family: Some("family:vlm-alpha".to_owned()),
        architecture_family: Some("arch:vit-transformer".to_owned()),
        preprocessing_program: Some("prep:rgb-letterbox-416:v1".to_owned()),
        modality: Some("rgb-vision".to_owned()),
        sensor_id: Some("cam:north".to_owned()),
        clock_network_domain: Some("net:poe-switch-a".to_owned()),
        calibration_generation: Some("cal:vlm-small:v1".to_owned()),
        regime_generation: Some("regime:driveway-winter-2026:v1".to_owned()),
    }
}

fn independent_geometry_verifier() -> VerifierLineage {
    VerifierLineage {
        verifier_id: "verifier:geometry-triangulation-3d".to_owned(),
        training_data_lineage: Some("deterministic-epipolar-physics".to_owned()),
        checkpoint_family: Some("family:deterministic-geometry:v1".to_owned()),
        architecture_family: Some("arch:bundle-triangulation".to_owned()),
        preprocessing_program: Some("prep:calibrated-ray-projection:v1".to_owned()),
        modality: Some("geometry-3d".to_owned()),
        sensor_id: Some("cam:east-lidar-aux".to_owned()),
        clock_network_domain: Some("net:poe-switch-b-ptp".to_owned()),
        calibration_generation: Some("cal:geom-3d:v1".to_owned()),
        regime_generation: Some("regime:driveway-winter-2026:v1".to_owned()),
    }
}

fn passing_measurement() -> SealedJointErrorEvidence {
    SealedJointErrorEvidence {
        corpus_digest: ContentDigest::sha256(b"sealed-eval-corpus-driveway-winter-2026"),
        regime_generation: "regime:driveway-winter-2026:v1".to_owned(),
        slices: vec![
            SliceFailureRecord {
                tactic: "camouflage_slow".to_owned(),
                observability_slice: "day_clear".to_owned(),
                total_trials: 1_000,
                verifier_a_errors: 40, // 40_000 ppm (4%)
                verifier_b_errors: 50, // 50_000 ppm (5%)
                joint_errors: 2,       // 2_000 ppm == expected 2_000 ppm (0 excess!)
            },
            SliceFailureRecord {
                tactic: "night_glare".to_owned(),
                observability_slice: "night_ir".to_owned(),
                total_trials: 1_000,
                verifier_a_errors: 80, // 80_000 ppm
                verifier_b_errors: 70, // 70_000 ppm
                joint_errors: 6,       // 6_000 ppm vs expected 5_600 ppm (400 ppm excess <= 5_000)
            },
        ],
    }
}

fn fuse_pair(
    a: &VerifierLineage,
    b: &VerifierLineage,
    llr_a: LlrInterval,
    llr_b: LlrInterval,
    coupling: &BTreeSet<String>,
) -> TestResult<fss_fusion::FusionOutcome> {
    let mut dom_a = coupling.clone();
    dom_a.insert(format!("verifier:{}", a.verifier_id));
    let mut dom_b = coupling.clone();
    dom_b.insert(format!("verifier:{}", b.verifier_id));

    let query = FusionQuery {
        hypothesis: "hyp:driveway-intrusion-001".to_owned(),
        kind: "person_entry".to_owned(),
        prior: LlrInterval::new(-500, -300)?,
        evidence: vec![
            EvidenceItem {
                id: format!("ev:{}", a.verifier_id),
                sensor: a
                    .sensor_id
                    .clone()
                    .unwrap_or_else(|| "cam:unknown-a".to_owned()),
                failure_domains: dom_a,
                calibration: Calibration::Calibrated {
                    generation: a
                        .calibration_generation
                        .clone()
                        .unwrap_or_else(|| "cal:unknown".to_owned()),
                    llr: llr_a,
                },
                observability: Observability::Observed,
            },
            EvidenceItem {
                id: format!("ev:{}", b.verifier_id),
                sensor: b
                    .sensor_id
                    .clone()
                    .unwrap_or_else(|| "cam:unknown-b".to_owned()),
                failure_domains: dom_b,
                calibration: Calibration::Calibrated {
                    generation: b
                        .calibration_generation
                        .clone()
                        .unwrap_or_else(|| "cal:unknown".to_owned()),
                    llr: llr_b,
                },
                observability: Observability::Observed,
            },
        ],
        coverage: Coverage::Complete,
        opportunities: Vec::new(),
        probes: Vec::new(),
        severity: severity(),
        policy: fusion_policy(),
        looks: 1,
        now_ns: 1_000_000_000,
    };
    Ok(fuse(&query)?)
}

#[test]
fn same_family_sizes_shared_preprocess_and_shared_network_collapse_to_single_domain() -> TestResult
{
    let a = rgb_detector_small();
    let pol = policy();
    let meas = passing_measurement();

    // Case 1: Two sizes/prompts of the SAME VLM family on distinct cameras/networks.
    let mut same_family_large = independent_geometry_verifier();
    same_family_large.verifier_id = "verifier:vlm-large-70b".to_owned();
    same_family_large.checkpoint_family = a.checkpoint_family.clone();
    let assess_family =
        assess_verifier_independence(&a, &same_family_large, &pol, Some(&meas), &|| false)?;
    assert_eq!(
        assess_family.class,
        IndependenceClass::CorrelatedModelOrPreprocess
    );
    assert!(!assess_family.class.admits_independent_corroboration());
    assert!(!assess_family.grants_effect_authority);
    assert!(
        assess_family
            .shared_domains
            .contains("checkpoint_family:family:vlm-alpha")
    );
    let outcome_family = fuse_pair(
        &a,
        &same_family_large,
        LlrInterval::new(1_000, 1_200)?,
        LlrInterval::new(1_100, 1_300)?,
        &assess_family.coupling_domains_for_fusion,
    )?;
    assert_eq!(outcome_family.clusters.len(), 1);
    assert!(!matches!(outcome_family.decision, Decision::Alert));

    // Case 2: Distinct model families sharing training corpus & preprocessing program.
    let mut shared_prep = independent_geometry_verifier();
    shared_prep.verifier_id = "verifier:detector-b-shared-prep".to_owned();
    shared_prep.training_data_lineage = a.training_data_lineage.clone();
    shared_prep.preprocessing_program = a.preprocessing_program.clone();
    let assess_prep = assess_verifier_independence(&a, &shared_prep, &pol, Some(&meas), &|| false)?;
    assert_eq!(
        assess_prep.class,
        IndependenceClass::CorrelatedModelOrPreprocess
    );
    assert!(
        assess_prep
            .shared_domains
            .contains("training_data:corpus:open-vision-2025")
    );
    assert!(
        assess_prep
            .shared_domains
            .contains("preprocess:prep:rgb-letterbox-416:v1")
    );

    // Case 3: Two distinct cameras/models sharing ONE PoE switch / NTP clock domain.
    let mut shared_net = independent_geometry_verifier();
    shared_net.verifier_id = "verifier:cam-south-alt-model".to_owned();
    shared_net.clock_network_domain = a.clock_network_domain.clone();
    let assess_net = assess_verifier_independence(&a, &shared_net, &pol, Some(&meas), &|| false)?;
    assert_eq!(
        assess_net.class,
        IndependenceClass::SharedSensorOrInfrastructure
    );
    assert!(
        assess_net
            .shared_domains
            .contains("clock_network:net:poe-switch-a")
    );
    let outcome_net = fuse_pair(
        &a,
        &shared_net,
        LlrInterval::new(1_000, 1_200)?,
        LlrInterval::new(1_000, 1_200)?,
        &assess_net.coupling_domains_for_fusion,
    )?;
    assert_eq!(outcome_net.clusters.len(), 1);
    assert!(!matches!(outcome_net.decision, Decision::Alert));
    Ok(())
}

#[test]
fn missing_lineage_regime_drift_unmeasured_and_empirical_correlation_fail_closed() -> TestResult {
    let a = rgb_detector_small();
    let b = independent_geometry_verifier();
    let pol = policy();
    let meas = passing_measurement();

    // Case 4: Missing lineage on one verifier -> UnknownLineageOrRegimeDrift.
    let mut missing = b.clone();
    missing.training_data_lineage = None;
    let assess_missing = assess_verifier_independence(&a, &missing, &pol, Some(&meas), &|| false)?;
    assert_eq!(
        assess_missing.class,
        IndependenceClass::UnknownLineageOrRegimeDrift
    );
    assert!(
        assess_missing
            .coupling_domains_for_fusion
            .contains("unknown_lineage:training_data_lineage")
    );

    // Case 5: Regime drift (verifier calibrated for summer regime while active is winter).
    let mut drifted = b.clone();
    drifted.regime_generation = Some("regime:driveway-summer-2025:v1".to_owned());
    let assess_drift = assess_verifier_independence(&a, &drifted, &pol, Some(&meas), &|| false)?;
    assert_eq!(
        assess_drift.class,
        IndependenceClass::UnknownLineageOrRegimeDrift
    );
    assert!(
        assess_drift
            .invalidators
            .iter()
            .any(|s| s.starts_with("regime_drift:"))
    );

    // Case 6: Completely disjoint names, ZERO sealed measurement -> DisjointUnmeasured (still coupled!).
    let assess_unmeasured = assess_verifier_independence(&a, &b, &pol, None, &|| false)?;
    assert_eq!(
        assess_unmeasured.class,
        IndependenceClass::DisjointUnmeasured
    );
    assert!(!assess_unmeasured.coupling_domains_for_fusion.is_empty());
    let outcome_unmeasured = fuse_pair(
        &a,
        &b,
        LlrInterval::new(1_000, 1_200)?,
        LlrInterval::new(1_000, 1_200)?,
        &assess_unmeasured.coupling_domains_for_fusion,
    )?;
    assert_eq!(
        outcome_unmeasured.clusters.len(),
        1,
        "disjoint names without sealed joint-error measurement MUST NOT form 2 clusters"
    );

    // Case 7: Disjoint names, but sealed measurement shows correlated joint failures on night_glare!
    let bad_meas = SealedJointErrorEvidence {
        corpus_digest: ContentDigest::sha256(b"sealed-eval-correlated"),
        regime_generation: pol.active_regime_generation.clone(),
        slices: vec![SliceFailureRecord {
            tactic: "night_glare".to_owned(),
            observability_slice: "night_ir".to_owned(),
            total_trials: 1_000,
            verifier_a_errors: 80,
            verifier_b_errors: 70,
            joint_errors: 50, // 50_000 ppm vs expected 5_600 ppm -> huge empirical correlation!
        }],
    };
    let assess_emp = assess_verifier_independence(&a, &b, &pol, Some(&bad_meas), &|| false)?;
    assert_eq!(assess_emp.class, IndependenceClass::EmpiricallyCorrelated);
    assert!(!assess_emp.class.admits_independent_corroboration());
    assert!(
        assess_emp
            .slice_summaries
            .first()
            .is_some_and(|s| !s.slice_passed && s.excess_correlation_ppm == 44_400)
    );
    Ok(())
}

#[test]
fn e2e_correlated_stays_unconfirmed_while_independent_geometry_advances_immutable_event_and_disagreement_holds()
-> TestResult {
    let a = rgb_detector_small();
    let b = independent_geometry_verifier();
    let pol = policy();
    let meas = passing_measurement();

    // Step 1: Independent vision + 3D geometry backed by sealed slice evidence -> MeasuredIndependent.
    let indep = assess_verifier_independence(&a, &b, &pol, Some(&meas), &|| false)?;
    assert_eq!(indep.class, IndependenceClass::MeasuredIndependent);
    assert!(indep.class.admits_independent_corroboration());
    assert!(indep.coupling_domains_for_fusion.is_empty());
    assert!(!indep.grants_effect_authority);
    assert_eq!(indep.slice_summaries.len(), 2);
    assert!(indep.slice_summaries.iter().all(|s| s.slice_passed));

    // Deterministic digest check across repeated evaluations.
    let indep_replay = assess_verifier_independence(&a, &b, &pol, Some(&meas), &|| false)?;
    assert_eq!(indep.assessment_digest, indep_replay.assessment_digest);

    // Step 2: Correlated pair (same family) keeps revision 1 in Hypothesized (unconfirmed).
    let mut correlated_b = b.clone();
    correlated_b.checkpoint_family = a.checkpoint_family.clone();
    let corr = assess_verifier_independence(&a, &correlated_b, &pol, Some(&meas), &|| false)?;
    let corr_outcome = fuse_pair(
        &a,
        &correlated_b,
        LlrInterval::new(1_000, 1_100)?,
        LlrInterval::new(1_000, 1_100)?,
        &corr.coupling_domains_for_fusion,
    )?;
    assert_eq!(corr_outcome.clusters.len(), 1);
    assert!(!matches!(corr_outcome.decision, Decision::Alert));

    let policy_dig = ContentDigest::sha256(b"policy:model-independence:v1");
    let rev1 = EventHypothesis {
        schema: EventHypothesis::SCHEMA.to_owned(),
        event_id: EventId::parse("evt:driveway:001")?,
        revision: 1,
        supersedes: None,
        state: EventState::Hypothesized,
        kind: EventKind::Unclassified,
        interval: CaptureInterval::new(TimestampNs(1_000), TimestampNs(2_000))?,
        uncertainty_reason: Some("single correlated model-family cluster only".to_owned()),
        zone_ids: vec!["zone:driveway".to_owned()],
        track_ids: vec![],
        evidence: vec![EventEvidence {
            digest: ContentDigest::sha256(b"ev:vlm-small-7b"),
            class: EvidenceClass::Observed,
            failure_domain: "checkpoint_family:family:vlm-alpha".to_owned(),
            supports: true,
            relation: EvidenceEdgeRelation::Supports,
            capsule_digest: None,
            identity_digest: None,
        }],
        model_receipts: vec![],
        probability: ProbabilityInterval {
            lower: 0.45,
            upper: 0.72,
            calibration_generation: Some(ContentDigest::sha256(b"cal:vlm-small:v1")),
        },
        decision_path: DecisionPath {
            policy_generation: policy_dig,
            fingerprint: corr.assessment_digest,
            abstained: false,
            abstention_reason: None,
        },
    };
    rev1.verify()?;
    let rev1_digest = rev1.revision_digest();
    assert_eq!(rev1.state, EventState::Hypothesized);

    // Step 3: Genuinely independent 3D geometry corroboration -> 2 disjoint clusters -> Alert ->
    // advances immutable EventHypothesis to revision 2 (Corroborated, supersedes=rev1_digest).
    let indep_outcome = fuse_pair(
        &a,
        &b,
        LlrInterval::new(1_000, 1_100)?,
        LlrInterval::new(950, 1_100)?,
        &indep.coupling_domains_for_fusion,
    )?;
    assert_eq!(indep_outcome.clusters.len(), 2);
    assert_eq!(indep_outcome.decision, Decision::Alert);

    let rev2 = EventHypothesis {
        revision: 2,
        supersedes: Some(rev1_digest),
        state: EventState::Corroborated,
        uncertainty_reason: None,
        evidence: vec![
            rev1.evidence[0].clone(),
            EventEvidence {
                digest: ContentDigest::sha256(b"ev:geometry-triangulation-3d"),
                class: EvidenceClass::Observed,
                failure_domain: "modality:geometry-3d".to_owned(),
                supports: true,
                relation: EvidenceEdgeRelation::Supports,
                capsule_digest: None,
                identity_digest: None,
            },
        ],
        probability: ProbabilityInterval {
            lower: 0.95,
            upper: 0.99,
            calibration_generation: Some(ContentDigest::sha256(b"cal:geom-3d:v1")),
        },
        decision_path: DecisionPath {
            policy_generation: policy_dig,
            fingerprint: indep.assessment_digest,
            abstained: false,
            abstention_reason: None,
        },
        ..rev1.clone()
    };
    rev2.verify()?;
    assert_eq!(rev2.supersedes, Some(rev1_digest));
    assert_ne!(rev2.revision_digest(), rev1_digest);
    assert_eq!(rev2.state, EventState::Corroborated);

    // Step 4: Modality disagreement (vision strongly supports, independent geometry contradicts)
    // refuses to alert and preserves both clusters without collapsing contradiction.
    let disagree_outcome = fuse_pair(
        &a,
        &b,
        LlrInterval::new(1_000, 1_100)?,
        LlrInterval::new(-1_200, -1_000)?,
        &indep.coupling_domains_for_fusion,
    )?;
    assert_eq!(disagree_outcome.clusters.len(), 2);
    assert!(
        !matches!(disagree_outcome.decision, Decision::Alert),
        "modality disagreement must never silently confirm an alert"
    );
    Ok(())
}

#[test]
fn cancellation_malformed_slices_and_slice_limit_fail_closed() -> TestResult {
    let a = rgb_detector_small();
    let b = independent_geometry_verifier();
    let pol = policy();
    let meas = passing_measurement();

    // Cooperative cancellation before start.
    assert_eq!(
        assess_verifier_independence(&a, &b, &pol, Some(&meas), &|| true).err(),
        Some(IndependenceError::Cancelled)
    );

    // Impossible joint error count (`joint_errors > min(a_errors, b_errors)`).
    let malformed = SealedJointErrorEvidence {
        corpus_digest: ContentDigest::sha256(b"malformed"),
        regime_generation: pol.active_regime_generation.clone(),
        slices: vec![SliceFailureRecord {
            tactic: "bad".to_owned(),
            observability_slice: "day".to_owned(),
            total_trials: 100,
            verifier_a_errors: 5,
            verifier_b_errors: 10,
            joint_errors: 6,
        }],
    };
    assert!(matches!(
        assess_verifier_independence(&a, &b, &pol, Some(&malformed), &|| false),
        Err(IndependenceError::InvalidInput(_))
    ));

    // Exceeding MAX_INDEPENDENCE_SLICES fails closed with LimitExceeded.
    let too_many = SealedJointErrorEvidence {
        corpus_digest: ContentDigest::sha256(b"too-many"),
        regime_generation: pol.active_regime_generation.clone(),
        slices: vec![meas.slices[0].clone(); MAX_INDEPENDENCE_SLICES + 1],
    };
    assert_eq!(
        assess_verifier_independence(&a, &b, &pol, Some(&too_many), &|| false).err(),
        Some(IndependenceError::LimitExceeded("MAX_INDEPENDENCE_SLICES"))
    );
    Ok(())
}
