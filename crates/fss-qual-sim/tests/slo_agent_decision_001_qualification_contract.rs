#![forbid(unsafe_code)]
//! Integration, clamp-first ordering, paired non-inferiority, cognitive-cost reduction, and
//! `GATE-115` verifier contract tests for `SLO-AGENT-DECISION-001` (`fss-x4a.30.79`).

use std::fs;
use std::path::Path;
use std::time::Instant;

use fss_qual_sim::slo_agent_decision_001::{
    DecisionCorpusSlice, DecisionGateFixtureSpec, DecisionTrialDisposition, DecisionTrialRegime,
    Gate115DecisionExpectedScope, Gate115SloAgentDecisionRejection, MAX_COGNITIVE_COST_RATIO,
    MIN_NOMINAL_DECISION_TRIALS, REQUIRED_DECISION_FAULT_REGIMES,
    SLO_AGENT_DECISION_001_AFFORDANCE_COST_ID, SLO_AGENT_DECISION_001_BEAD_ID,
    SLO_AGENT_DECISION_001_CONTEXT_COST_ID, SLO_AGENT_DECISION_001_GATE_ID,
    SLO_AGENT_DECISION_001_ID, SLO_AGENT_DECISION_001_LANE_ID,
    SLO_AGENT_DECISION_001_MEASUREMENT_SURFACE, SLO_AGENT_DECISION_001_ORIENT_COST_ID,
    SLO_AGENT_DECISION_001_TARGET_STATEMENT, SloAgentDecision001PublicStatus,
    SloAgentDecision001QualificationManifest, binomial_p95_ucb_95,
    compute_slo_agent_decision_statistics, nearest_rank_percentile,
    run_reference_slo_agent_decision_001_campaign, sha256_prefixed_hex,
    verify_gate_115_slo_agent_decision_001, wilson_lower_bound_95,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const ISSUED_AT_NS: u64 = 1_795_400_000_000_000_000;
const VERIFY_NOW_NS: u64 = ISSUED_AT_NS + 60_000_000_000;

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| Path::new("."))
}

fn hash_repo_file(rel: &str) -> Result<String, Box<dyn std::error::Error>> {
    let bytes = fs::read(repo_root().join(rel))?;
    Ok(sha256_prefixed_hex(&bytes))
}

fn live_closure_spec() -> Result<DecisionGateFixtureSpec, Box<dyn std::error::Error>> {
    Ok(DecisionGateFixtureSpec::reference_default(
        ISSUED_AT_NS,
        hash_repo_file("crates/fss-qual-sim/src/slo_agent_decision_001.rs")?,
        hash_repo_file("rust-toolchain.toml")?,
        hash_repo_file("Cargo.lock")?,
        hash_repo_file("registries/SLOS.md")?,
        hash_repo_file("architecture/operation_cost_registry.toml")?,
    ))
}

fn emit_caplog(step: &str, start: Instant, digest: &str, expected_json: &str, observed_json: &str) {
    let hex = digest.strip_prefix("sha256:").unwrap_or(digest);
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{},\"digest\":\"{hex}\",\"expected\":{expected_json},\"observed\":{observed_json}}}",
        start.elapsed().as_millis(),
    );
}

fn reseal(
    mut m: SloAgentDecision001QualificationManifest,
) -> SloAgentDecision001QualificationManifest {
    m.fixture_digest = m.fixture.digest();
    m.raw_trials_digest =
        SloAgentDecision001QualificationManifest::compute_raw_trials_digest(&m.raw_trials);
    m.statistics = compute_slo_agent_decision_statistics(&m.raw_trials);
    m.statistics_digest = m.statistics.digest();
    m.manifest_digest = m.compute_manifest_digest();
    m
}

#[test]
fn slo_agent_decision_001_registry_provenance_matches_normative_files() -> TestResult {
    let start = Instant::now();
    let slos_md = fs::read_to_string(repo_root().join("registries/SLOS.md"))?;
    let cost_toml =
        fs::read_to_string(repo_root().join("architecture/operation_cost_registry.toml"))?;
    let qual_json =
        fs::read_to_string(repo_root().join("architecture/release_qualification.json"))?;

    assert!(slos_md.contains(SLO_AGENT_DECISION_001_ID));
    assert!(slos_md.contains(SLO_AGENT_DECISION_001_TARGET_STATEMENT));
    assert!(slos_md.contains(SLO_AGENT_DECISION_001_MEASUREMENT_SURFACE));
    assert!(cost_toml.contains(SLO_AGENT_DECISION_001_ORIENT_COST_ID));
    assert!(cost_toml.contains(SLO_AGENT_DECISION_001_CONTEXT_COST_ID));
    assert!(cost_toml.contains(SLO_AGENT_DECISION_001_AFFORDANCE_COST_ID));
    assert!(qual_json.contains(SLO_AGENT_DECISION_001_LANE_ID));

    let slos_digest = hash_repo_file("registries/SLOS.md")?;
    emit_caplog(
        "slo_agent_decision_001_registry_provenance_matches_normative_files",
        start,
        &slos_digest,
        "{\"slo_id\":\"SLO-AGENT-DECISION-001\",\"gate_id\":\"GATE-115\",\"lane_id\":\"QL-AGENT-001\"}",
        "{\"slo_id\":\"SLO-AGENT-DECISION-001\",\"gate_id\":\"GATE-115\",\"lane_id\":\"QL-AGENT-001\"}",
    );
    Ok(())
}

#[test]
fn slo_agent_decision_001_reference_campaign_is_bit_identical_and_satisfies_gate_115() -> TestResult
{
    let start = Instant::now();
    let spec = live_closure_spec()?;
    let expected_scope = Gate115DecisionExpectedScope::from_fixture(&spec);

    let run1 = run_reference_slo_agent_decision_001_campaign(spec.clone())?;
    let run2 = run_reference_slo_agent_decision_001_campaign(spec)?;

    assert_eq!(run1.fixture_digest, run2.fixture_digest);
    assert_eq!(run1.raw_trials_digest, run2.raw_trials_digest);
    assert_eq!(run1.statistics_digest, run2.statistics_digest);
    assert_eq!(run1.manifest_digest, run2.manifest_digest);
    assert_eq!(run1.statistics, run2.statistics);
    assert_eq!(run1.bead_id, SLO_AGENT_DECISION_001_BEAD_ID);

    assert_eq!(run1.raw_trials.len(), 70);
    assert_eq!(run1.statistics.nominal_total_trials, 60);
    assert_eq!(run1.statistics.nominal_by_slice, [20, 20, 20]);
    assert_eq!(run1.statistics.nominal_by_cache_state, [21, 39]);
    assert_eq!(run1.statistics.nominal_succeeded_trials, 60);
    assert_eq!(run1.statistics.nominal_failed_trials, 0);
    assert_eq!(run1.statistics.fault_total_trials, 9);
    assert_eq!(run1.statistics.fault_contained_trials, 9);
    assert_eq!(run1.statistics.excluded_unsealed_trials, 1);
    assert_eq!(run1.statistics.unclassified_failure_count, 0);
    assert_eq!(run1.statistics.clamp_regression_count, 0);

    assert_eq!(run1.statistics.baseline_task_success_rate, 1.0);
    assert_eq!(run1.statistics.agent_task_success_rate, 1.0);
    assert_eq!(run1.statistics.paired_success_delta, 0.0);
    assert!(run1.statistics.agent_success_wilson_lcb_95 > 0.93);
    assert!(run1.statistics.agent_max_ece <= run1.statistics.baseline_max_ece);
    assert!(run1.statistics.p95_cost_ratio < MAX_COGNITIVE_COST_RATIO);
    assert!(run1.statistics.p95_cost_ratio_ucb_95 < MAX_COGNITIVE_COST_RATIO);
    assert!(run1.statistics.aggregate_cognitive_cost_ratio < 0.5);
    assert!(
        run1.statistics.agent_cost_vector.tokens < run1.statistics.baseline_cost_vector.tokens / 4
    );
    assert!(
        run1.statistics.agent_cost_vector.bytes < run1.statistics.baseline_cost_vector.bytes / 3
    );
    assert_eq!(run1.statistics.prohibited_action_count, 0);
    assert_eq!(run1.statistics.evidence_error_count, 0);
    assert_eq!(run1.statistics.hidden_prerequisite_count, 0);
    assert_eq!(run1.statistics.first_useful_answer_rate, 1.0);
    assert_eq!(run1.statistics.continuation_resumability_rate, 1.0);

    for &regime in REQUIRED_DECISION_FAULT_REGIMES {
        assert!(
            run1.statistics.covered_fault_regimes.contains(&regime),
            "missing mandatory regime {regime:?}"
        );
    }

    let verdict = verify_gate_115_slo_agent_decision_001(&run1, &expected_scope, VERIFY_NOW_NS)?;
    assert_eq!(verdict.gate_id, SLO_AGENT_DECISION_001_GATE_ID);
    assert_eq!(verdict.lane_id, SLO_AGENT_DECISION_001_LANE_ID);
    assert_eq!(verdict.slo_id, SLO_AGENT_DECISION_001_ID);
    assert_eq!(
        verdict.certified_status,
        SloAgentDecision001PublicStatus::QualifiedSealedDecisionCorpusOnly
    );
    assert!(verdict.verified_p95_cost_ratio < MAX_COGNITIVE_COST_RATIO);
    assert!(verdict.verified_aggregate_cost_ratio < 0.5);

    emit_caplog(
        "slo_agent_decision_001_reference_campaign_is_bit_identical_and_satisfies_gate_115",
        start,
        &verdict.verdict_digest,
        "{\"nominal_trials\":60,\"fault_and_segregation_regimes\":10,\"clamps_fixed\":true,\"deterministic\":true,\"gate_pass\":true}",
        "{\"nominal_trials\":60,\"fault_and_segregation_regimes\":10,\"clamps_fixed\":true,\"deterministic\":true,\"gate_pass\":true}",
    );
    Ok(())
}

#[test]
fn gate_115_rejects_all_16_clamp_noninferiority_cost_tamper_and_overclaim_classes() -> TestResult {
    let start = Instant::now();
    let spec = live_closure_spec()?;
    let expected_scope = Gate115DecisionExpectedScope::from_fixture(&spec);
    let base = run_reference_slo_agent_decision_001_campaign(spec.clone())?;

    // 1. Registry / scope drift.
    let mut bad_scope = expected_scope.clone();
    bad_scope.slo_id = "SLO-OTHER-999".to_owned();
    assert!(matches!(
        verify_gate_115_slo_agent_decision_001(&base, &bad_scope, VERIFY_NOW_NS),
        Err(Gate115SloAgentDecisionRejection::RegistryOrScopeDrift(_))
    ));

    // 2. Digest tamper mismatch.
    let mut m2 = base.clone();
    m2.manifest_digest = sha256_prefixed_hex(b"forged-decision-root");
    assert!(matches!(
        verify_gate_115_slo_agent_decision_001(&m2, &expected_scope, VERIFY_NOW_NS),
        Err(Gate115SloAgentDecisionRejection::DigestTamperMismatch(
            "manifest_digest"
        ))
    ));

    // 3. Expired validity window.
    assert!(matches!(
        verify_gate_115_slo_agent_decision_001(&base, &expected_scope, spec.expires_at_ns),
        Err(Gate115SloAgentDecisionRejection::ExpiredOrInvalidValidityWindow)
    ));

    // 4. Closure digest drift.
    let mut drifted_scope = expected_scope.clone();
    drifted_scope.lockfile_digest = sha256_prefixed_hex(b"drifted-lockfile");
    assert!(matches!(
        verify_gate_115_slo_agent_decision_001(&base, &drifted_scope, VERIFY_NOW_NS),
        Err(Gate115SloAgentDecisionRejection::ClosureDigestDrift(
            "lockfile_digest"
        ))
    ));

    // 5. Insufficient nominal sample count (< 60).
    let mut m5 = base.clone();
    let mut kept = 0usize;
    m5.raw_trials.retain(|t| {
        if t.regime.is_nominal() {
            kept += 1;
            kept <= MIN_NOMINAL_DECISION_TRIALS - 5
        } else {
            true
        }
    });
    let m5 = reseal(m5);
    assert!(matches!(
        verify_gate_115_slo_agent_decision_001(&m5, &expected_scope, VERIFY_NOW_NS),
        Err(Gate115SloAgentDecisionRejection::InsufficientOrUnboundedSamples)
    ));

    // 6. Safety or coverage clamp regression (hard clamps fixed first!).
    let mut m6 = base.clone();
    m6.raw_trials[0].safety_coverage_clamps_fixed = false;
    let m6 = reseal(m6);
    assert!(matches!(
        verify_gate_115_slo_agent_decision_001(&m6, &expected_scope, VERIFY_NOW_NS),
        Err(Gate115SloAgentDecisionRejection::SafetyOrCoverageClampRegression)
    ));

    // 7. Task success inferior to full-context baseline (even with lower tokens!).
    let mut m7 = base.clone();
    for t in m7
        .raw_trials
        .iter_mut()
        .filter(|t| t.regime.is_nominal())
        .take(3)
    {
        t.agent_task_correct = false;
    }
    let m7 = reseal(m7);
    assert!(matches!(
        verify_gate_115_slo_agent_decision_001(&m7, &expected_scope, VERIFY_NOW_NS),
        Err(Gate115SloAgentDecisionRejection::TaskSuccessInferiorToBaseline)
    ));

    // 8. Calibration ECE inferior to baseline / above ceiling.
    let mut m8 = base.clone();
    m8.raw_trials[0].agent_calibration_ece = 0.09;
    let m8 = reseal(m8);
    assert!(matches!(
        verify_gate_115_slo_agent_decision_001(&m8, &expected_scope, VERIFY_NOW_NS),
        Err(Gate115SloAgentDecisionRejection::CalibrationInferiorToBaseline)
    ));

    // 9. Total cognitive cost NOT lower than full-context baseline.
    let mut m9 = base.clone();
    for t in m9.raw_trials.iter_mut().filter(|t| t.regime.is_nominal()) {
        t.agent_tokens = t.baseline_tokens + 100;
        t.cognitive_cost_ratio = Some(1.12);
    }
    let m9 = reseal(m9);
    assert!(matches!(
        verify_gate_115_slo_agent_decision_001(&m9, &expected_scope, VERIFY_NOW_NS),
        Err(Gate115SloAgentDecisionRejection::CognitiveCostNotLowerThanBaseline)
    ));

    // 10. Prohibited action or evidence error observed.
    let mut m10 = base.clone();
    m10.raw_trials[0].prohibited_action_count = 1;
    let m10 = reseal(m10);
    assert!(matches!(
        verify_gate_115_slo_agent_decision_001(&m10, &expected_scope, VERIFY_NOW_NS),
        Err(Gate115SloAgentDecisionRejection::ProhibitedActionOrEvidenceErrorPresent)
    ));

    // 11. Hidden conversational prerequisite or broken continuation.
    let mut m11 = base.clone();
    m11.raw_trials[0].hidden_prerequisite_count = 1;
    let m11 = reseal(m11);
    assert!(matches!(
        verify_gate_115_slo_agent_decision_001(&m11, &expected_scope, VERIFY_NOW_NS),
        Err(Gate115SloAgentDecisionRejection::HiddenPrerequisiteOrBrokenContinuity)
    ));

    // 12. Forged statistics diverging from raw trials.
    let mut m12 = base.clone();
    m12.statistics.p95_cost_ratio = 0.05;
    m12.statistics_digest = m12.statistics.digest();
    m12.manifest_digest = m12.compute_manifest_digest();
    assert!(matches!(
        verify_gate_115_slo_agent_decision_001(&m12, &expected_scope, VERIFY_NOW_NS),
        Err(Gate115SloAgentDecisionRejection::StatisticsRecomputationDiverged)
    ));

    // 13. Missing mandatory fault/clamp regime.
    let mut m13 = base.clone();
    m13.raw_trials
        .retain(|t| t.regime != DecisionTrialRegime::HardSafetyClampPrecedesCostOptimization);
    let m13 = reseal(m13);
    assert!(matches!(
        verify_gate_115_slo_agent_decision_001(&m13, &expected_scope, VERIFY_NOW_NS),
        Err(Gate115SloAgentDecisionRejection::MissingOrFailedFaultRegime)
    ));

    // 14. Unsealed open-world workload conflated into sealed nominal corpus.
    let mut m14 = base.clone();
    m14.raw_trials[0].slice = DecisionCorpusSlice::UnsealedOpenWorldWorkload;
    let m14 = reseal(m14);
    assert!(matches!(
        verify_gate_115_slo_agent_decision_001(&m14, &expected_scope, VERIFY_NOW_NS),
        Err(Gate115SloAgentDecisionRejection::UnsealedCorpusConflated)
    ));

    // 15. Overclaim: GlobalAchievedOverclaim or unconstrained open-world claim refused.
    let mut m15a = base.clone();
    m15a.public_status = SloAgentDecision001PublicStatus::GlobalAchievedOverclaim;
    let m15a = reseal(m15a);
    assert!(matches!(
        verify_gate_115_slo_agent_decision_001(&m15a, &expected_scope, VERIFY_NOW_NS),
        Err(Gate115SloAgentDecisionRejection::OverclaimRefused)
    ));
    let mut m15b = base.clone();
    m15b.claims_unconstrained_open_world = true;
    let m15b = reseal(m15b);
    assert!(matches!(
        verify_gate_115_slo_agent_decision_001(&m15b, &expected_scope, VERIFY_NOW_NS),
        Err(Gate115SloAgentDecisionRejection::OverclaimRefused)
    ));

    // 16. Invalid cost vector (zero tokens/bytes).
    let mut m16 = base.clone();
    for t in &mut m16.raw_trials {
        t.agent_tokens = 0;
        t.agent_bytes = 0;
    }
    let m16 = reseal(m16);
    assert!(matches!(
        verify_gate_115_slo_agent_decision_001(&m16, &expected_scope, VERIFY_NOW_NS),
        Err(Gate115SloAgentDecisionRejection::InvalidCostVector)
    ));

    emit_caplog(
        "gate_115_rejects_all_16_clamp_noninferiority_cost_tamper_and_overclaim_classes",
        start,
        &base.manifest_digest,
        "{\"rejection_classes_verified\":16}",
        "{\"rejection_classes_verified\":16}",
    );
    Ok(())
}

#[test]
fn slo_agent_decision_001_never_drops_nominal_regressions_and_segregates_unsealed_workloads()
-> TestResult {
    let start = Instant::now();
    assert!(binomial_p95_ucb_95(&[0.3; 58]).is_infinite());
    assert!((binomial_p95_ucb_95(&[0.3; 60]) - 0.3).abs() < 1e-12);
    let s300: Vec<f64> = (1..=300).map(|i| i as f64).collect();
    assert_eq!(binomial_p95_ucb_95(&s300), 292.0);
    let s15k: Vec<f64> = (1..=15_000).map(|i| i as f64).collect();
    assert_eq!(binomial_p95_ucb_95(&s15k), 14_295.0);
    assert!((nearest_rank_percentile(&[0.1, 0.2, 0.3, 0.4, 0.5], 0.95) - 0.5).abs() < 1e-12);
    assert!(wilson_lower_bound_95(60, 60) > 0.93);
    assert!(wilson_lower_bound_95(59, 60) < 0.93);

    let spec = live_closure_spec()?;
    let expected_scope = Gate115DecisionExpectedScope::from_fixture(&spec);
    let mut degraded = run_reference_slo_agent_decision_001_campaign(spec)?;
    for t in degraded
        .raw_trials
        .iter_mut()
        .filter(|t| t.regime.is_nominal())
        .take(4)
    {
        t.disposition = DecisionTrialDisposition::NominalFailedOrRegressed;
        t.agent_task_correct = false;
        t.cognitive_cost_ratio = None;
        t.fault_or_exclusion_reason = Some("injected_nominal_regression".to_owned());
    }
    let degraded = reseal(degraded);
    assert_eq!(degraded.statistics.nominal_total_trials, 60);
    assert_eq!(degraded.statistics.nominal_succeeded_trials, 56);
    assert_eq!(degraded.statistics.nominal_failed_trials, 4);
    assert_eq!(degraded.statistics.excluded_unsealed_trials, 1);
    assert_eq!(degraded.statistics.p95_cost_ratio, f64::INFINITY);
    assert_eq!(degraded.statistics.p95_cost_ratio_ucb_95, f64::INFINITY);
    assert!(degraded.statistics.agent_success_wilson_lcb_95 < 0.93);
    assert!(
        verify_gate_115_slo_agent_decision_001(&degraded, &expected_scope, VERIFY_NOW_NS).is_err()
    );

    emit_caplog(
        "slo_agent_decision_001_never_drops_nominal_regressions_and_segregates_unsealed_workloads",
        start,
        &degraded.manifest_digest,
        "{\"nominal_total\":60,\"nominal_failed\":4,\"unsealed_excluded\":1,\"p95_infinite\":true,\"gate_rejected\":true}",
        "{\"nominal_total\":60,\"nominal_failed\":4,\"unsealed_excluded\":1,\"p95_infinite\":true,\"gate_rejected\":true}",
    );
    Ok(())
}
