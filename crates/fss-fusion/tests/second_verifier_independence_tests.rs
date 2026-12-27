#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Model-family failure-domain independence (`INV-055`) and Stage 6/8 false-positive suppression
//! tests for YOLOX-Nano (`model_family:yolox-nano-cspdarknet:v1`) paired with the second
//! independent local `.fmpk` crop verifier (`model_family:depthwise-separable-crop-verifier:v1`)
//! (`RC-20` / `RC-T09a`).

use std::collections::BTreeSet;
use std::error::Error;
use std::fs::OpenOptions;
use std::io::Write;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::ContentDigest;
use fss_fusion::{
    Calibration, ClusterDirection, Coverage, Decision, EvidenceItem, FusionPolicy, FusionQuery,
    LlrInterval, Observability, Reason, Severity, fuse,
};

const YOLOX_MODEL_FAMILY: &str = "model_family:yolox-nano-cspdarknet:v1";
const CROP_VERIFIER_MODEL_FAMILY: &str = "model_family:depthwise-separable-crop-verifier:v1";

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn domains(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn standard_policy() -> FusionPolicy {
    FusionPolicy {
        generation: "policy:rc20-corroboration:v1".to_owned(),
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

fn standard_severity() -> Severity {
    Severity {
        expected_harm: 10_000,
        false_alert_cost: 4_000,
        delay_cost_per_second: 500,
        reversible: true,
    }
}

fn emit_jsonl(
    test_name: &str,
    step_id: &str,
    latency_ms: f64,
    input_digest: ContentDigest,
    output_digest: ContentDigest,
    outcome: &str,
    detail: &str,
) {
    let Ok(dir) = std::env::var("FSS_TEST_LOG_DIR") else {
        return;
    };
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let path = std::path::Path::new(&dir).join("rc-t09a_second_verifier_independence.jsonl");
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        let escaped = detail.replace('"', "\\\"");
        let _ = writeln!(
            file,
            "{{\"ts_ms\":{ts_ms},\"bead_id\":\"RC-T09a\",\"test_name\":\"{test_name}\",\"step_id\":\"{step_id}\",\"correlation_id\":\"rc-t09a:{test_name}:{step_id}\",\"plane\":\"cognition\",\"seed\":0,\"latency_ms\":{latency_ms:.3},\"obligations_open\":0,\"input_digest\":\"{input_digest}\",\"output_digest\":\"{output_digest}\",\"outcome\":\"{outcome}\",\"error_code\":null,\"detail\":\"{escaped}\"}}"
        );
    }
}

#[test]
fn same_model_family_collapses_into_one_cluster_preventing_false_corroboration() -> TestResult {
    assert_ne!(
        YOLOX_MODEL_FAMILY, CROP_VERIFIER_MODEL_FAMILY,
        "INV-055 requires disjoint model_family_generation failure-domain IDs"
    );

    let started = Instant::now();
    // Two different cameras BOTH running ONLY YOLOX-Nano share the model-family failure domain.
    let query = FusionQuery {
        hypothesis: "hyp:driveway-person-001".to_owned(),
        kind: "person_entry".to_owned(),
        prior: LlrInterval::new(-500, -300)?,
        evidence: vec![
            EvidenceItem {
                id: "ev:yolox-nano:cam-north:001".to_owned(),
                sensor: "cam:north".to_owned(),
                failure_domains: domains(&[YOLOX_MODEL_FAMILY, "preprocess:letterbox-416"]),
                calibration: Calibration::Calibrated {
                    generation: "cal:yolox-nano:v1".to_owned(),
                    llr: LlrInterval::new(1_000, 1_200)?,
                },
                observability: Observability::Observed,
            },
            EvidenceItem {
                id: "ev:yolox-nano:cam-south:001".to_owned(),
                sensor: "cam:south".to_owned(),
                failure_domains: domains(&[YOLOX_MODEL_FAMILY, "preprocess:letterbox-416"]),
                calibration: Calibration::Calibrated {
                    generation: "cal:yolox-nano:v1".to_owned(),
                    llr: LlrInterval::new(1_050, 1_250)?,
                },
                observability: Observability::Observed,
            },
        ],
        coverage: Coverage::Complete,
        opportunities: Vec::new(),
        probes: Vec::new(),
        severity: standard_severity(),
        policy: standard_policy(),
        looks: 1,
        now_ns: 1_000_000_000,
    };

    let outcome = fuse(&query)?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1e3;

    // Shared YOLOX model_family MUST merge into 1 cluster (no double counting!).
    assert_eq!(
        outcome.clusters.len(),
        1,
        "shared model family must collapse to 1 cluster"
    );
    assert_eq!(outcome.supporting_clusters, 1);
    assert!(
        !matches!(
            outcome.decision,
            Decision::Alert
                | Decision::AlertDegradedCoverage
                | Decision::AlertSingleDomainUnconfirmed
        ),
        "single model family must never satisfy min_independent_support=2: got {:?}",
        outcome.decision
    );
    assert!(
        outcome
            .reasons
            .contains(&Reason::InsufficientIndependentSupport)
    );

    emit_jsonl(
        "same_model_family_collapses_into_one_cluster_preventing_false_corroboration",
        "single_family_collapse",
        elapsed_ms,
        outcome.query_digest,
        outcome.decision_digest,
        "pass",
        &format!(
            "clusters={} supporting={} decision={:?}",
            outcome.clusters.len(),
            outcome.supporting_clusters,
            outcome.decision
        ),
    );
    Ok(())
}

#[test]
fn disjoint_yolox_and_second_verifier_model_families_corroborate_independently() -> TestResult {
    let started = Instant::now();
    let query = FusionQuery {
        hypothesis: "hyp:driveway-person-002".to_owned(),
        kind: "person_entry".to_owned(),
        prior: LlrInterval::new(-500, -300)?,
        evidence: vec![
            EvidenceItem {
                id: "ev:yolox-nano:cam-north:002".to_owned(),
                sensor: "cam:north".to_owned(),
                failure_domains: domains(&[YOLOX_MODEL_FAMILY, "preprocess:letterbox-416"]),
                calibration: Calibration::Calibrated {
                    generation: "cal:yolox-nano:v1".to_owned(),
                    llr: LlrInterval::new(1_000, 1_200)?,
                },
                observability: Observability::Observed,
            },
            EvidenceItem {
                id: "ev:crop-verifier:cam-south:002".to_owned(),
                sensor: "cam:south".to_owned(),
                failure_domains: domains(&[CROP_VERIFIER_MODEL_FAMILY, "preprocess:roi-crop-64"]),
                calibration: Calibration::Calibrated {
                    generation: "cal:crop-verifier:v1".to_owned(),
                    llr: LlrInterval::new(900, 1_100)?,
                },
                observability: Observability::Observed,
            },
        ],
        coverage: Coverage::Complete,
        opportunities: Vec::new(),
        probes: Vec::new(),
        severity: standard_severity(),
        policy: standard_policy(),
        looks: 1,
        now_ns: 2_000_000_000,
    };

    let outcome = fuse(&query)?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1e3;

    assert_eq!(
        outcome.clusters.len(),
        2,
        "disjoint sensors + disjoint model families -> 2 clusters"
    );
    assert_eq!(outcome.supporting_clusters, 2);
    assert_eq!(outcome.decision, Decision::Alert);
    assert_eq!(outcome.counterfactuals.len(), 2);
    // Counterfactual check: removing EITHER independent cluster drops below Alert!
    for cf in &outcome.counterfactuals {
        assert_ne!(
            cf.decision,
            Decision::Alert,
            "removing independent cluster {} must prevent Alert",
            cf.removed_cluster
        );
    }

    emit_jsonl(
        "disjoint_yolox_and_second_verifier_model_families_corroborate_independently",
        "two_family_corroborate",
        elapsed_ms,
        outcome.query_digest,
        outcome.decision_digest,
        "pass",
        &format!(
            "clusters={} supporting={} decision={:?} posterior=[{},{}]",
            outcome.clusters.len(),
            outcome.supporting_clusters,
            outcome.decision,
            outcome.posterior.lo(),
            outcome.posterior.hi()
        ),
    );
    Ok(())
}

#[test]
fn second_verifier_disagreement_on_foliage_or_pet_suppresses_alert_and_preserves_evidence()
-> TestResult {
    let started = Instant::now();

    // Case 1: Same-sensor crop verification — YOLOX-Nano false-positives on windblown foliage/pet,
    // while our 2nd independent `.fmpk` crop verifier classifies it as benign foliage/pet (negative LLR).
    let same_sensor_query = FusionQuery {
        hypothesis: "hyp:foliage-false-positive-001".to_owned(),
        kind: "person_entry".to_owned(),
        prior: LlrInterval::new(-400, -200)?,
        evidence: vec![
            EvidenceItem {
                id: "ev:yolox-nano:foliage-crop-001".to_owned(),
                sensor: "cam:porch".to_owned(),
                failure_domains: domains(&[YOLOX_MODEL_FAMILY, "preprocess:letterbox-416"]),
                calibration: Calibration::Calibrated {
                    generation: "cal:yolox-nano:v1".to_owned(),
                    llr: LlrInterval::new(950, 1_150)?,
                },
                observability: Observability::Observed,
            },
            EvidenceItem {
                id: "ev:crop-verifier:foliage-crop-001".to_owned(),
                sensor: "cam:porch".to_owned(),
                failure_domains: domains(&[CROP_VERIFIER_MODEL_FAMILY, "preprocess:roi-crop-64"]),
                calibration: Calibration::Calibrated {
                    generation: "cal:crop-verifier:v1".to_owned(),
                    llr: LlrInterval::new(-950, -650)?,
                },
                observability: Observability::Observed,
            },
        ],
        coverage: Coverage::Complete,
        opportunities: Vec::new(),
        probes: Vec::new(),
        severity: standard_severity(),
        policy: standard_policy(),
        looks: 1,
        now_ns: 3_000_000_000,
    };

    let same_out = fuse(&same_sensor_query)?;
    assert!(
        !matches!(
            same_out.decision,
            Decision::Alert
                | Decision::AlertDegradedCoverage
                | Decision::AlertSingleDomainUnconfirmed
        ),
        "2nd verifier foliage disagreement must suppress false alert, got {:?}",
        same_out.decision
    );
    assert_eq!(same_out.knowledge_state, "conflicted");
    assert!(same_out.reasons.contains(&Reason::ConflictingEvidence));
    assert_eq!(same_out.clusters.len(), 1);
    assert_eq!(same_out.clusters[0].direction, ClusterDirection::Conflicted);
    // Raw evidence handles from BOTH models MUST remain preserved (never erased!).
    assert!(
        same_out.clusters[0]
            .members
            .contains(&"ev:yolox-nano:foliage-crop-001".to_owned())
    );
    assert!(
        same_out.clusters[0]
            .members
            .contains(&"ev:crop-verifier:foliage-crop-001".to_owned())
    );
    assert!(
        same_out.clusters[0]
            .failure_domains
            .contains(YOLOX_MODEL_FAMILY)
    );
    assert!(
        same_out.clusters[0]
            .failure_domains
            .contains(CROP_VERIFIER_MODEL_FAMILY)
    );

    // Case 2: Cross-sensor disagreement — cam:north YOLOX-Nano says person, cam:south 2nd verifier
    // sees benign pet/foliage -> 2 disjoint clusters with opposite directions, conflict preserved!
    let cross_sensor_query = FusionQuery {
        hypothesis: "hyp:pet-false-positive-002".to_owned(),
        kind: "person_entry".to_owned(),
        prior: LlrInterval::new(-400, -200)?,
        evidence: vec![
            EvidenceItem {
                id: "ev:yolox-nano:pet-002".to_owned(),
                sensor: "cam:north".to_owned(),
                failure_domains: domains(&[YOLOX_MODEL_FAMILY]),
                calibration: Calibration::Calibrated {
                    generation: "cal:yolox-nano:v1".to_owned(),
                    llr: LlrInterval::new(1_000, 1_150)?,
                },
                observability: Observability::Observed,
            },
            EvidenceItem {
                id: "ev:crop-verifier:pet-002".to_owned(),
                sensor: "cam:south".to_owned(),
                failure_domains: domains(&[CROP_VERIFIER_MODEL_FAMILY]),
                calibration: Calibration::Calibrated {
                    generation: "cal:crop-verifier:v1".to_owned(),
                    llr: LlrInterval::new(-900, -600)?,
                },
                observability: Observability::Observed,
            },
        ],
        coverage: Coverage::Complete,
        opportunities: Vec::new(),
        probes: Vec::new(),
        severity: standard_severity(),
        policy: standard_policy(),
        looks: 1,
        now_ns: 4_000_000_000,
    };

    let cross_out = fuse(&cross_sensor_query)?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1e3;

    assert!(
        !matches!(
            cross_out.decision,
            Decision::Alert
                | Decision::AlertDegradedCoverage
                | Decision::AlertSingleDomainUnconfirmed
        ),
        "cross-sensor 2nd verifier disagreement must suppress false alert, got {:?}",
        cross_out.decision
    );
    assert_eq!(cross_out.knowledge_state, "conflicted");
    assert_eq!(cross_out.clusters.len(), 2);
    assert_eq!(cross_out.supporting_clusters, 1);
    assert_eq!(cross_out.contradicting_clusters, 1);
    assert!(cross_out.reasons.contains(&Reason::ConflictingEvidence));

    let all_members: Vec<&str> = cross_out
        .clusters
        .iter()
        .flat_map(|c| c.members.iter().map(String::as_str))
        .collect();
    assert!(all_members.contains(&"ev:yolox-nano:pet-002"));
    assert!(all_members.contains(&"ev:crop-verifier:pet-002"));

    emit_jsonl(
        "second_verifier_disagreement_on_foliage_or_pet_suppresses_alert_and_preserves_evidence",
        "foliage_and_pet_suppression",
        elapsed_ms,
        cross_out.query_digest,
        cross_out.decision_digest,
        "pass",
        &format!(
            "same_sensor_decision={:?} cross_sensor_decision={:?} knowledge_state={} preserved_members={}",
            same_out.decision,
            cross_out.decision,
            cross_out.knowledge_state,
            all_members.len()
        ),
    );
    Ok(())
}

#[test]
fn uncalibrated_second_verifier_is_never_fused_silently() -> TestResult {
    let query = FusionQuery {
        hypothesis: "hyp:uncalibrated-check-003".to_owned(),
        kind: "person_entry".to_owned(),
        prior: LlrInterval::new(-500, -300)?,
        evidence: vec![
            EvidenceItem {
                id: "ev:yolox-nano:cam-north:003".to_owned(),
                sensor: "cam:north".to_owned(),
                failure_domains: domains(&[YOLOX_MODEL_FAMILY]),
                calibration: Calibration::Calibrated {
                    generation: "cal:yolox-nano:v1".to_owned(),
                    llr: LlrInterval::new(1_000, 1_200)?,
                },
                observability: Observability::Observed,
            },
            EvidenceItem {
                id: "ev:crop-verifier:uncalibrated:003".to_owned(),
                sensor: "cam:south".to_owned(),
                failure_domains: domains(&[CROP_VERIFIER_MODEL_FAMILY]),
                calibration: Calibration::Uncalibrated {
                    reason: "cal:uncalibrated:none".to_owned(),
                },
                observability: Observability::Observed,
            },
        ],
        coverage: Coverage::Complete,
        opportunities: Vec::new(),
        probes: Vec::new(),
        severity: standard_severity(),
        policy: standard_policy(),
        looks: 1,
        now_ns: 5_000_000_000,
    };
    let outcome = fuse(&query)?;
    assert_eq!(outcome.clusters.len(), 1);
    assert_eq!(
        outcome.uncalibrated,
        vec!["ev:crop-verifier:uncalibrated:003".to_owned()]
    );
    assert!(
        outcome
            .reasons
            .contains(&Reason::UncalibratedEvidenceIgnored)
    );
    assert_ne!(outcome.decision, Decision::Alert);
    Ok(())
}
