#![forbid(unsafe_code)]
//! Integration, storm-throttling, statistical-integrity, and `GATE-120` verifier contract tests
//! for `SLO-COST-001` (`fss-x4a.30.66`).

use std::fs;
use std::path::Path;
use std::time::Instant;

use fss_qual_sim::slo_cost_001::{
    CognitionCostGateFixtureSpec, CognitionCostTrialDisposition, CognitionCostTrialRegime,
    CognitionRoutingProfile, Gate120Cost001ExpectedScope, Gate120SloCost001Rejection,
    MIN_NOMINAL_COGNITION_COST_TRIALS, REQUIRED_COGNITION_COST_FAULT_REGIMES,
    SLO_COST_001_ANALYZE_COST_ID, SLO_COST_001_BEAD_ID, SLO_COST_001_DETECT_COST_ID,
    SLO_COST_001_GATE_ID, SLO_COST_001_ID, SLO_COST_001_LANE_ID,
    SLO_COST_001_MAX_BUDGET_UTILIZATION_RATIO, SLO_COST_001_MEASUREMENT_SURFACE,
    SLO_COST_001_TARGET_STATEMENT, SloCost001PublicStatus, SloCost001QualificationManifest,
    binomial_p95_ucb_95, compute_slo_cost_001_statistics, nearest_rank_percentile,
    run_reference_slo_cost_001_campaign, sha256_prefixed_hex, verify_gate_120_slo_cost_001,
    wilson_lower_bound_95,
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

fn live_closure_spec() -> Result<CognitionCostGateFixtureSpec, Box<dyn std::error::Error>> {
    Ok(CognitionCostGateFixtureSpec::reference_default(
        ISSUED_AT_NS,
        hash_repo_file("crates/fss-qual-sim/src/slo_cost_001.rs")?,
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

fn reseal(mut m: SloCost001QualificationManifest) -> SloCost001QualificationManifest {
    m.fixture_digest = m.fixture.digest();
    m.raw_trials_digest = SloCost001QualificationManifest::compute_raw_trials_digest(&m.raw_trials);
    m.statistics = compute_slo_cost_001_statistics(&m.raw_trials);
    m.statistics_digest = m.statistics.digest();
    m.manifest_digest = m.compute_manifest_digest();
    m
}

#[test]
fn slo_cost_001_registry_provenance_matches_normative_files() -> TestResult {
    let start = Instant::now();
    let slos_md = fs::read_to_string(repo_root().join("registries/SLOS.md"))?;
    let cost_toml =
        fs::read_to_string(repo_root().join("architecture/operation_cost_registry.toml"))?;
    let qual_json =
        fs::read_to_string(repo_root().join("architecture/release_qualification.json"))?;

    assert!(slos_md.contains(SLO_COST_001_ID));
    assert!(slos_md.contains(SLO_COST_001_TARGET_STATEMENT));
    assert!(slos_md.contains(SLO_COST_001_MEASUREMENT_SURFACE));
    assert!(cost_toml.contains(SLO_COST_001_DETECT_COST_ID));
    assert!(cost_toml.contains(SLO_COST_001_ANALYZE_COST_ID));
    assert!(cost_toml.contains(SLO_COST_001_ID));
    assert!(qual_json.contains(SLO_COST_001_LANE_ID));

    let slos_digest = hash_repo_file("registries/SLOS.md")?;
    emit_caplog(
        "slo_cost_001_registry_provenance_matches_normative_files",
        start,
        &slos_digest,
        "{\"slo_id\":\"SLO-COST-001\",\"gate_id\":\"GATE-120\",\"lane_id\":\"QL-MODEL-001\",\"cost_ids\":[\"COST-DETECT-001\",\"COST-ANALYZE-001\"]}",
        "{\"slo_id\":\"SLO-COST-001\",\"gate_id\":\"GATE-120\",\"lane_id\":\"QL-MODEL-001\",\"cost_ids\":[\"COST-DETECT-001\",\"COST-ANALYZE-001\"]}",
    );
    Ok(())
}

#[test]
fn slo_cost_001_reference_campaign_is_bit_identical_and_satisfies_gate_120() -> TestResult {
    let start = Instant::now();
    let spec = live_closure_spec()?;
    let expected_scope = Gate120Cost001ExpectedScope::from_fixture(&spec);

    let run1 = run_reference_slo_cost_001_campaign(spec.clone())?;
    let run2 = run_reference_slo_cost_001_campaign(spec)?;

    assert_eq!(run1.fixture_digest, run2.fixture_digest);
    assert_eq!(run1.raw_trials_digest, run2.raw_trials_digest);
    assert_eq!(run1.statistics_digest, run2.statistics_digest);
    assert_eq!(run1.manifest_digest, run2.manifest_digest);
    assert_eq!(run1.statistics, run2.statistics);
    assert_eq!(run1.bead_id, SLO_COST_001_BEAD_ID);

    assert_eq!(run1.raw_trials.len(), 70);
    assert_eq!(run1.statistics.nominal_total_trials, 60);
    assert_eq!(run1.statistics.nominal_by_profile, [20, 20, 20]);
    assert_eq!(run1.statistics.nominal_within_budget_trials, 60);
    assert_eq!(run1.statistics.nominal_breached_trials, 0);
    assert_eq!(run1.statistics.fault_total_trials, 9);
    assert_eq!(run1.statistics.fault_contained_trials, 9);
    assert_eq!(run1.statistics.excluded_unbounded_cloud_trials, 1);
    assert_eq!(run1.statistics.unclassified_failure_count, 0);
    assert!(run1.statistics.p95_utilization_ratio <= SLO_COST_001_MAX_BUDGET_UTILIZATION_RATIO);
    assert!(run1.statistics.p95_utilization_ucb_95 <= SLO_COST_001_MAX_BUDGET_UTILIZATION_RATIO);
    assert!(run1.statistics.compliance_wilson_lcb_95 >= run1.fixture.min_compliance_wilson_lcb_95);
    assert!(run1.statistics.total_nominal_cost_pico > 0);
    assert!(run1.statistics.all_manifest_provenance_verified);
    assert!(run1.statistics.all_semantic_non_regression_verified);
    assert!(run1.statistics.all_nominal_qualified_profile);

    for &regime in REQUIRED_COGNITION_COST_FAULT_REGIMES {
        assert!(
            run1.statistics.covered_fault_regimes.contains(&regime),
            "missing required fault/segregation regime {regime:?}"
        );
    }

    let verdict = verify_gate_120_slo_cost_001(&run1, &expected_scope, VERIFY_NOW_NS)?;
    assert_eq!(verdict.gate_id, SLO_COST_001_GATE_ID);
    assert_eq!(verdict.lane_id, SLO_COST_001_LANE_ID);
    assert_eq!(verdict.slo_id, SLO_COST_001_ID);
    assert_eq!(verdict.verified_nominal_workloads, 60);
    assert_eq!(
        verdict.certified_status,
        SloCost001PublicStatus::QualifiedDeclaredHardwareRoutingManifests
    );

    emit_caplog(
        "slo_cost_001_reference_campaign_is_bit_identical_and_satisfies_gate_120",
        start,
        &verdict.verdict_digest,
        "{\"nominal_workloads\":60,\"profiles\":3,\"fault_and_segregation_regimes\":10,\"deterministic\":true,\"gate_pass\":true}",
        "{\"nominal_workloads\":60,\"profiles\":3,\"fault_and_segregation_regimes\":10,\"deterministic\":true,\"gate_pass\":true}",
    );
    Ok(())
}

#[test]
fn gate_120_rejects_all_15_cognition_budget_drift_tamper_and_overclaim_classes() -> TestResult {
    let start = Instant::now();
    let spec = live_closure_spec()?;
    let expected_scope = Gate120Cost001ExpectedScope::from_fixture(&spec);
    let base = run_reference_slo_cost_001_campaign(spec.clone())?;

    // 1. Registry / scope drift.
    let mut bad_scope = expected_scope.clone();
    bad_scope.slo_id = "SLO-OTHER-999".to_owned();
    assert!(matches!(
        verify_gate_120_slo_cost_001(&base, &bad_scope, VERIFY_NOW_NS),
        Err(Gate120SloCost001Rejection::RegistryOrScopeDrift(_))
    ));

    // 2. Digest tamper mismatch.
    let mut m2 = base.clone();
    m2.manifest_digest = sha256_prefixed_hex(b"forged-cost-001");
    assert!(matches!(
        verify_gate_120_slo_cost_001(&m2, &expected_scope, VERIFY_NOW_NS),
        Err(Gate120SloCost001Rejection::DigestTamperMismatch(
            "manifest_digest"
        ))
    ));

    // 3. Expired validity window.
    assert!(matches!(
        verify_gate_120_slo_cost_001(&base, &expected_scope, spec.expires_at_ns),
        Err(Gate120SloCost001Rejection::ExpiredOrInvalidValidityWindow)
    ));

    // 4. Closure digest drift.
    let mut drifted_scope = expected_scope.clone();
    drifted_scope.toolchain_digest = sha256_prefixed_hex(b"drifted-toolchain");
    assert!(matches!(
        verify_gate_120_slo_cost_001(&base, &drifted_scope, VERIFY_NOW_NS),
        Err(Gate120SloCost001Rejection::ClosureDigestDrift(
            "toolchain_digest"
        ))
    ));

    // 5. Insufficient nominal sample count (< 60).
    let mut m5 = base.clone();
    let mut kept = 0usize;
    m5.raw_trials.retain(|t| {
        if t.regime.is_nominal() {
            kept += 1;
            kept <= MIN_NOMINAL_COGNITION_COST_TRIALS - 5
        } else {
            true
        }
    });
    let m5 = reseal(m5);
    assert!(matches!(
        verify_gate_120_slo_cost_001(&m5, &expected_scope, VERIFY_NOW_NS),
        Err(Gate120SloCost001Rejection::InsufficientOrUnboundedSamples)
    ));

    // 6. Deployment budget breached (ratio > 1.0).
    let mut m6 = base.clone();
    m6.raw_trials[0].budget_utilization_ratio = Some(1.28);
    let m6 = reseal(m6);
    assert!(matches!(
        verify_gate_120_slo_cost_001(&m6, &expected_scope, VERIFY_NOW_NS),
        Err(Gate120SloCost001Rejection::DeploymentBudgetBreached)
    ));

    // 7. Compliance Wilson 95% LCB floor breached.
    let mut m7 = base.clone();
    m7.fixture.min_compliance_wilson_lcb_95 = 0.99;
    let m7 = reseal(m7);
    assert!(matches!(
        verify_gate_120_slo_cost_001(&m7, &expected_scope, VERIFY_NOW_NS),
        Err(Gate120SloCost001Rejection::ComplianceConfidenceBelowFloor)
    ));

    // 8. Manifest provenance unverified.
    let mut m8 = base.clone();
    m8.raw_trials[0].manifest_provenance_verified = false;
    let m8 = reseal(m8);
    assert!(matches!(
        verify_gate_120_slo_cost_001(&m8, &expected_scope, VERIFY_NOW_NS),
        Err(Gate120SloCost001Rejection::ManifestProvenanceUnverified)
    ));

    // 9. Semantic non-regression violated.
    let mut m9 = base.clone();
    m9.raw_trials[0].semantic_non_regression_verified = false;
    let m9 = reseal(m9);
    assert!(matches!(
        verify_gate_120_slo_cost_001(&m9, &expected_scope, VERIFY_NOW_NS),
        Err(Gate120SloCost001Rejection::SemanticNonRegressionViolated)
    ));

    // 10. Forged statistics diverging from raw trials.
    let mut m10 = base.clone();
    m10.statistics.p95_utilization_ratio = 0.01;
    m10.statistics_digest = m10.statistics.digest();
    m10.manifest_digest = m10.compute_manifest_digest();
    assert!(matches!(
        verify_gate_120_slo_cost_001(&m10, &expected_scope, VERIFY_NOW_NS),
        Err(Gate120SloCost001Rejection::StatisticsRecomputationDiverged)
    ));

    // 11. Missing mandatory fault regime.
    let mut m11 = base.clone();
    m11.raw_trials
        .retain(|t| t.regime != CognitionCostTrialRegime::ExpiredTariffManifestRefused);
    let m11 = reseal(m11);
    assert!(matches!(
        verify_gate_120_slo_cost_001(&m11, &expected_scope, VERIFY_NOW_NS),
        Err(Gate120SloCost001Rejection::MissingOrFailedFaultRegime)
    ));

    // 12. Unbounded cloud VLM escalation conflated into qualified nominal denominator.
    let mut m12 = base.clone();
    m12.raw_trials[0].profile = CognitionRoutingProfile::UnboundedCloudVlmEscalation;
    let m12 = reseal(m12);
    assert!(matches!(
        verify_gate_120_slo_cost_001(&m12, &expected_scope, VERIFY_NOW_NS),
        Err(Gate120SloCost001Rejection::UnboundedCloudEscalationConflated)
    ));

    // 13. Overclaim: GlobalAchievedOverclaim or live utility-meter claim refused.
    let mut m13a = base.clone();
    m13a.public_status = SloCost001PublicStatus::GlobalAchievedOverclaim;
    let m13a = reseal(m13a);
    assert!(matches!(
        verify_gate_120_slo_cost_001(&m13a, &expected_scope, VERIFY_NOW_NS),
        Err(Gate120SloCost001Rejection::OverclaimRefused)
    ));
    let mut m13b = base.clone();
    m13b.claims_live_utility_meter_reconciliation = true;
    let m13b = reseal(m13b);
    assert!(matches!(
        verify_gate_120_slo_cost_001(&m13b, &expected_scope, VERIFY_NOW_NS),
        Err(Gate120SloCost001Rejection::OverclaimRefused)
    ));

    // 14. Invalid cost vector (zero model calls & energy).
    let mut m14 = base.clone();
    for t in &mut m14.raw_trials {
        t.detector_batches = 0;
        t.cascade_windows = 0;
        t.vlm_escalation_calls = 0;
        t.total_energy_joules = 0;
    }
    let m14 = reseal(m14);
    assert!(matches!(
        verify_gate_120_slo_cost_001(&m14, &expected_scope, VERIFY_NOW_NS),
        Err(Gate120SloCost001Rejection::InvalidCostVector)
    ));

    // 15. Unclassified failure present.
    let mut m15 = base.clone();
    m15.raw_trials[0].disposition = CognitionCostTrialDisposition::UnclassifiedFailure;
    let m15 = reseal(m15);
    assert!(matches!(
        verify_gate_120_slo_cost_001(&m15, &expected_scope, VERIFY_NOW_NS),
        Err(Gate120SloCost001Rejection::UnclassifiedFailurePresent)
    ));

    emit_caplog(
        "gate_120_rejects_all_15_cognition_budget_drift_tamper_and_overclaim_classes",
        start,
        &base.manifest_digest,
        "{\"rejection_classes_verified\":15}",
        "{\"rejection_classes_verified\":15}",
    );
    Ok(())
}

#[test]
fn slo_cost_001_never_drops_budget_breaches_and_segregates_unbounded_vlm_escalation() -> TestResult
{
    let start = Instant::now();
    assert!(binomial_p95_ucb_95(&[0.5; 58]).is_infinite());
    assert!((binomial_p95_ucb_95(&[0.5; 60]) - 0.5).abs() < 1e-12);
    let s300: Vec<f64> = (1..=300).map(|i| i as f64).collect();
    assert_eq!(binomial_p95_ucb_95(&s300), 292.0);
    let s15k: Vec<f64> = (1..=15_000).map(|i| i as f64).collect();
    assert_eq!(binomial_p95_ucb_95(&s15k), 14_295.0);
    assert!((nearest_rank_percentile(&[0.1, 0.2, 0.3, 0.4, 0.5], 0.95) - 0.5).abs() < 1e-12);
    assert!(wilson_lower_bound_95(60, 60) > 0.93);
    assert!(wilson_lower_bound_95(59, 60) < 0.93);

    let spec = live_closure_spec()?;
    let expected_scope = Gate120Cost001ExpectedScope::from_fixture(&spec);
    let mut degraded = run_reference_slo_cost_001_campaign(spec)?;
    for t in degraded
        .raw_trials
        .iter_mut()
        .filter(|t| t.regime.is_nominal())
        .take(4)
    {
        t.disposition = CognitionCostTrialDisposition::BudgetBreachedOrFailed;
        t.budget_utilization_ratio = Some(1.45);
    }
    let degraded = reseal(degraded);

    assert_eq!(degraded.statistics.nominal_total_trials, 60);
    assert_eq!(degraded.statistics.nominal_breached_trials, 4);
    assert_eq!(degraded.statistics.excluded_unbounded_cloud_trials, 1);
    assert!(degraded.statistics.p95_utilization_ratio > 1.0);
    assert!(verify_gate_120_slo_cost_001(&degraded, &expected_scope, VERIFY_NOW_NS).is_err());

    emit_caplog(
        "slo_cost_001_never_drops_budget_breaches_and_segregates_unbounded_vlm_escalation",
        start,
        &degraded.manifest_digest,
        "{\"nominal_total\":60,\"nominal_breached\":4,\"unbounded_vlm_excluded\":1,\"p95_over_budget\":true,\"gate_rejected\":true}",
        "{\"nominal_total\":60,\"nominal_breached\":4,\"unbounded_vlm_excluded\":1,\"p95_over_budget\":true,\"gate_rejected\":true}",
    );
    Ok(())
}
