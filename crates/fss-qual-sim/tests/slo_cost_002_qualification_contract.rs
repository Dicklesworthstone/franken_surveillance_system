#![forbid(unsafe_code)]
//! Integration, fault-conditioned regime, statistical-integrity, and `GATE-040` verifier contract
//! tests for `SLO-COST-002` (`fss-x4a.30.67`).

use std::fs;
use std::path::Path;
use std::time::Instant;

use fss_qual_sim::slo_cost_002::{
    ArchiveCostGateFixtureSpec, ArchiveCostTrialDisposition, ArchiveCostTrialRegime,
    Gate040Cost002ExpectedScope, Gate040SloCost002Rejection, MIN_NOMINAL_ARCHIVE_COST_TRIALS,
    REQUIRED_ARCHIVE_COST_FAULT_REGIMES, SLO_COST_002_ARCHIVE_COST_ID, SLO_COST_002_BEAD_ID,
    SLO_COST_002_COST_ID, SLO_COST_002_GATE_ID, SLO_COST_002_ID, SLO_COST_002_LANE_ID,
    SLO_COST_002_MAX_BUDGET_UTILIZATION_RATIO, SLO_COST_002_MEASUREMENT_SURFACE,
    SLO_COST_002_TARGET_STATEMENT, SloCost002PublicStatus, SloCost002QualificationManifest,
    binomial_p95_ucb_95, compute_slo_cost_002_statistics, nearest_rank_percentile,
    run_reference_slo_cost_002_campaign, sha256_prefixed_hex, verify_gate_040_slo_cost_002,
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

fn live_closure_spec() -> Result<ArchiveCostGateFixtureSpec, Box<dyn std::error::Error>> {
    Ok(ArchiveCostGateFixtureSpec::reference_default(
        ISSUED_AT_NS,
        hash_repo_file("crates/fss-qual-sim/src/slo_cost_002.rs")?,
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

fn reseal(mut m: SloCost002QualificationManifest) -> SloCost002QualificationManifest {
    m.fixture_digest = m.fixture.digest();
    m.raw_trials_digest = SloCost002QualificationManifest::compute_raw_trials_digest(&m.raw_trials);
    m.statistics = compute_slo_cost_002_statistics(&m.raw_trials);
    m.statistics_digest = m.statistics.digest();
    m.manifest_digest = m.compute_manifest_digest();
    m
}

#[test]
fn slo_cost_002_registry_provenance_matches_normative_files() -> TestResult {
    let start = Instant::now();
    let slos_md = fs::read_to_string(repo_root().join("registries/SLOS.md"))?;
    let cost_toml =
        fs::read_to_string(repo_root().join("architecture/operation_cost_registry.toml"))?;
    let qual_json =
        fs::read_to_string(repo_root().join("architecture/release_qualification.json"))?;

    assert!(slos_md.contains(SLO_COST_002_ID));
    assert!(slos_md.contains(SLO_COST_002_TARGET_STATEMENT));
    assert!(slos_md.contains(SLO_COST_002_MEASUREMENT_SURFACE));
    assert!(cost_toml.contains(SLO_COST_002_COST_ID));
    assert!(cost_toml.contains(SLO_COST_002_ARCHIVE_COST_ID));
    assert!(cost_toml.contains(SLO_COST_002_ID));
    assert!(qual_json.contains(SLO_COST_002_LANE_ID));

    let slos_digest = hash_repo_file("registries/SLOS.md")?;
    emit_caplog(
        "slo_cost_002_registry_provenance_matches_normative_files",
        start,
        &slos_digest,
        "{\"slo_id\":\"SLO-COST-002\",\"gate_id\":\"GATE-040\",\"lane_id\":\"QL-ARCHIVE-001\",\"cost_id\":\"COST-PRICING-LOOKUP-001\"}",
        "{\"slo_id\":\"SLO-COST-002\",\"gate_id\":\"GATE-040\",\"lane_id\":\"QL-ARCHIVE-001\",\"cost_id\":\"COST-PRICING-LOOKUP-001\"}",
    );
    Ok(())
}

#[test]
fn slo_cost_002_reference_campaign_is_bit_identical_and_satisfies_gate_040() -> TestResult {
    let start = Instant::now();
    let spec = live_closure_spec()?;
    let expected_scope = Gate040Cost002ExpectedScope::from_fixture(&spec);

    let run1 = run_reference_slo_cost_002_campaign(spec.clone())?;
    let run2 = run_reference_slo_cost_002_campaign(spec)?;

    // Exact bit-for-bit determinism across independent clean runs.
    assert_eq!(run1.fixture_digest, run2.fixture_digest);
    assert_eq!(run1.raw_trials_digest, run2.raw_trials_digest);
    assert_eq!(run1.statistics_digest, run2.statistics_digest);
    assert_eq!(run1.manifest_digest, run2.manifest_digest);
    assert_eq!(run1.statistics, run2.statistics);
    assert_eq!(run1.bead_id, SLO_COST_002_BEAD_ID);

    assert_eq!(run1.raw_trials.len(), 70);
    assert_eq!(run1.statistics.nominal_total_trials, 60);
    assert_eq!(run1.statistics.nominal_by_provider, [20, 20, 20]);
    assert_eq!(run1.statistics.nominal_cold_trials, 15);
    assert_eq!(run1.statistics.nominal_warm_trials, 45);
    assert_eq!(run1.statistics.nominal_within_budget_trials, 60);
    assert_eq!(run1.statistics.nominal_breach_or_failed_trials, 0);
    assert_eq!(run1.statistics.per_op_budget_breach_count, 0);
    assert_eq!(run1.statistics.fault_total_trials, 10);
    assert_eq!(run1.statistics.fault_contained_trials, 10);
    assert_eq!(run1.statistics.unclassified_failure_count, 0);

    assert!(run1.statistics.p95_utilization_ratio <= SLO_COST_002_MAX_BUDGET_UTILIZATION_RATIO);
    assert!(run1.statistics.p95_utilization_ucb_95 <= SLO_COST_002_MAX_BUDGET_UTILIZATION_RATIO);
    assert!(run1.statistics.max_utilization_ratio <= SLO_COST_002_MAX_BUDGET_UTILIZATION_RATIO);
    assert!(run1.statistics.compliance_wilson_lcb_95 >= run1.fixture.min_compliance_wilson_lcb_95);
    assert!(run1.statistics.total_nominal_cost_pico > 0);
    assert!(run1.statistics.all_manifest_provenance_verified);
    assert!(run1.statistics.all_semantic_non_regression_verified);
    assert!(run1.statistics.cost_vector.bytes > 0);
    assert!(run1.statistics.cost_vector.storage_operations > 0);
    assert_eq!(run1.statistics.cost_vector.model_calls, 0);
    assert_eq!(run1.statistics.cost_vector.privacy_exposure, 0.0);

    for &regime in REQUIRED_ARCHIVE_COST_FAULT_REGIMES {
        assert!(
            run1.statistics.covered_fault_regimes.contains(&regime),
            "missing required fault regime {regime:?}"
        );
    }

    let verdict = verify_gate_040_slo_cost_002(&run1, &expected_scope, VERIFY_NOW_NS)?;
    assert_eq!(verdict.gate_id, SLO_COST_002_GATE_ID);
    assert_eq!(verdict.lane_id, SLO_COST_002_LANE_ID);
    assert_eq!(verdict.slo_id, SLO_COST_002_ID);
    assert_eq!(
        verdict.certified_status,
        SloCost002PublicStatus::QualifiedDatedManifestReferenceProfile
    );
    assert!(verdict.verified_p95_utilization_ratio <= SLO_COST_002_MAX_BUDGET_UTILIZATION_RATIO);
    assert!(verdict.verified_p95_utilization_ucb_95 <= SLO_COST_002_MAX_BUDGET_UTILIZATION_RATIO);

    emit_caplog(
        "slo_cost_002_reference_campaign_is_bit_identical_and_satisfies_gate_040",
        start,
        &verdict.verdict_digest,
        "{\"nominal_trials\":60,\"providers\":3,\"fault_regimes\":10,\"deterministic\":true,\"gate_pass\":true}",
        "{\"nominal_trials\":60,\"providers\":3,\"fault_regimes\":10,\"deterministic\":true,\"gate_pass\":true}",
    );
    Ok(())
}

#[test]
fn gate_040_rejects_all_15_breach_tamper_expiry_drift_and_overclaim_classes() -> TestResult {
    let start = Instant::now();
    let spec = live_closure_spec()?;
    let expected_scope = Gate040Cost002ExpectedScope::from_fixture(&spec);
    let base = run_reference_slo_cost_002_campaign(spec.clone())?;

    // 1. Registry / scope drift.
    let mut bad_scope = expected_scope.clone();
    bad_scope.slo_id = "SLO-OTHER-999".to_owned();
    assert!(matches!(
        verify_gate_040_slo_cost_002(&base, &bad_scope, VERIFY_NOW_NS),
        Err(Gate040SloCost002Rejection::RegistryOrScopeDrift(_))
    ));

    // 2. Tampered manifest digest.
    let mut m2 = base.clone();
    m2.manifest_digest = sha256_prefixed_hex(b"forged-cost-root");
    assert!(matches!(
        verify_gate_040_slo_cost_002(&m2, &expected_scope, VERIFY_NOW_NS),
        Err(Gate040SloCost002Rejection::DigestTamperMismatch(
            "manifest_digest"
        ))
    ));

    // 3. Expired validity window.
    assert!(matches!(
        verify_gate_040_slo_cost_002(&base, &expected_scope, spec.expires_at_ns),
        Err(Gate040SloCost002Rejection::ExpiredOrInvalidValidityWindow)
    ));

    // 4. Closure digest drift.
    let mut drifted_scope = expected_scope.clone();
    drifted_scope.lockfile_digest = sha256_prefixed_hex(b"drifted-lockfile");
    assert!(matches!(
        verify_gate_040_slo_cost_002(&base, &drifted_scope, VERIFY_NOW_NS),
        Err(Gate040SloCost002Rejection::ClosureDigestDrift(
            "lockfile_digest"
        ))
    ));

    // 5. Insufficient nominal sample count (< 60 -> binomial 95% UCB undefined).
    let mut m5 = base.clone();
    let mut kept = 0usize;
    m5.raw_trials.retain(|t| {
        if t.regime.is_nominal() {
            kept += 1;
            kept <= MIN_NOMINAL_ARCHIVE_COST_TRIALS - 5
        } else {
            true
        }
    });
    let m5 = reseal(m5);
    assert!(matches!(
        verify_gate_040_slo_cost_002(&m5, &expected_scope, VERIFY_NOW_NS),
        Err(Gate040SloCost002Rejection::InsufficientOrUnboundedSamples)
    ));

    // 6. Monthly budget utilization ratio breached (> 1.0).
    let mut m6 = base.clone();
    m6.raw_trials[0].budget_utilization_ratio = Some(1.05);
    let m6 = reseal(m6);
    assert!(matches!(
        verify_gate_040_slo_cost_002(&m6, &expected_scope, VERIFY_NOW_NS),
        Err(Gate040SloCost002Rejection::BudgetUtilizationBreached)
    ));

    // 7. Per-object-operation budget breached.
    let mut m7 = base.clone();
    m7.raw_trials[0].cost_per_object_op_pico = Some(m7.raw_trials[0].per_op_budget_pico + 1);
    let m7 = reseal(m7);
    assert!(matches!(
        verify_gate_040_slo_cost_002(&m7, &expected_scope, VERIFY_NOW_NS),
        Err(Gate040SloCost002Rejection::PerOperationBudgetBreached)
    ));

    // 8. Compliance confidence below floor (tightened floor on degraded manifest).
    let mut m8 = base.clone();
    m8.fixture.min_compliance_wilson_lcb_95 = 0.99;
    let m8 = reseal(m8);
    assert!(matches!(
        verify_gate_040_slo_cost_002(&m8, &expected_scope, VERIFY_NOW_NS),
        Err(Gate040SloCost002Rejection::ComplianceConfidenceBelowFloor)
    ));

    // 9. Forged statistics disagreeing with raw trials.
    let mut m9 = base.clone();
    m9.statistics.p95_utilization_ratio = 0.01;
    m9.statistics_digest = m9.statistics.digest();
    m9.manifest_digest = m9.compute_manifest_digest();
    assert!(matches!(
        verify_gate_040_slo_cost_002(&m9, &expected_scope, VERIFY_NOW_NS),
        Err(Gate040SloCost002Rejection::StatisticsRecomputationDiverged)
    ));

    // 10. Missing required fault regime (dropping ArithmeticOverflowContained).
    let mut m10 = base.clone();
    m10.raw_trials
        .retain(|t| t.regime != ArchiveCostTrialRegime::ArithmeticOverflowContained);
    let m10 = reseal(m10);
    assert!(matches!(
        verify_gate_040_slo_cost_002(&m10, &expected_scope, VERIFY_NOW_NS),
        Err(Gate040SloCost002Rejection::MissingOrFailedFaultRegime)
    ));

    // 11. Unverified manifest provenance/digest.
    let mut m11 = base.clone();
    m11.raw_trials[0].manifest_provenance_verified = false;
    let m11 = reseal(m11);
    assert!(matches!(
        verify_gate_040_slo_cost_002(&m11, &expected_scope, VERIFY_NOW_NS),
        Err(Gate040SloCost002Rejection::UnverifiedManifestProvenanceOrDigest)
    ));

    // 12. Semantic non-regression violation.
    let mut m12 = base.clone();
    m12.raw_trials[0].semantic_non_regression_verified = false;
    let m12 = reseal(m12);
    assert!(matches!(
        verify_gate_040_slo_cost_002(&m12, &expected_scope, VERIFY_NOW_NS),
        Err(Gate040SloCost002Rejection::SemanticNonRegressionViolated)
    ));

    // 13. Overclaim: GlobalAchievedOverclaim OR live invoice claim refused.
    let mut m13a = base.clone();
    m13a.public_status = SloCost002PublicStatus::GlobalAchievedOverclaim;
    let m13a = reseal(m13a);
    assert!(matches!(
        verify_gate_040_slo_cost_002(&m13a, &expected_scope, VERIFY_NOW_NS),
        Err(Gate040SloCost002Rejection::OverclaimRefused)
    ));
    let mut m13b = base.clone();
    m13b.claims_live_provider_billing_invoice = true;
    let m13b = reseal(m13b);
    assert!(matches!(
        verify_gate_040_slo_cost_002(&m13b, &expected_scope, VERIFY_NOW_NS),
        Err(Gate040SloCost002Rejection::OverclaimRefused)
    ));

    // 14. Invalid cost vector (zero canonical bytes).
    let mut m14 = base.clone();
    for t in &mut m14.raw_trials {
        t.manifest_canonical_bytes = 0;
    }
    let m14 = reseal(m14);
    assert!(matches!(
        verify_gate_040_slo_cost_002(&m14, &expected_scope, VERIFY_NOW_NS),
        Err(Gate040SloCost002Rejection::InvalidCostVector)
    ));

    // 15. Unclassified failure present.
    let mut m15 = base.clone();
    if let Some(t) = m15
        .raw_trials
        .iter_mut()
        .find(|t| t.regime == ArchiveCostTrialRegime::UnmappedOperationRefused)
    {
        t.disposition = ArchiveCostTrialDisposition::UnclassifiedFailure;
    }
    let m15 = reseal(m15);
    assert!(matches!(
        verify_gate_040_slo_cost_002(&m15, &expected_scope, VERIFY_NOW_NS),
        Err(Gate040SloCost002Rejection::UnclassifiedFailurePresent)
    ));

    let neg_digest = sha256_prefixed_hex(b"gate-040-slo-cost-002-15-rejection-classes-verified");
    emit_caplog(
        "gate_040_rejects_all_15_breach_tamper_expiry_drift_and_overclaim_classes",
        start,
        &neg_digest,
        "{\"rejection_classes_verified\":15}",
        "{\"rejection_classes_verified\":15}",
    );
    Ok(())
}

#[test]
fn slo_cost_002_never_drops_nominal_breaches_or_failures_from_denominator() -> TestResult {
    let start = Instant::now();
    let spec = live_closure_spec()?;
    let expected_scope = Gate040Cost002ExpectedScope::from_fixture(&spec);
    let base = run_reference_slo_cost_002_campaign(spec)?;

    // Inject 4 nominal budget breaches / lookup failures (out of 60 -> > 5% tail) and prove they stay in denominator!
    let mut degraded = base.clone();
    let mut injected = 0usize;
    for t in &mut degraded.raw_trials {
        if t.regime.is_nominal() && injected < 4 {
            t.disposition = ArchiveCostTrialDisposition::NominalBudgetBreachOrFailure;
            t.total_cost_pico = None;
            t.cost_per_object_op_pico = None;
            t.budget_utilization_ratio = None;
            t.fault_or_exclusion_reason = Some("injected_nominal_price_lookup_failure".to_owned());
            injected += 1;
        }
    }
    assert_eq!(injected, 4);

    let degraded = reseal(degraded);
    assert_eq!(degraded.statistics.nominal_total_trials, 60);
    assert_eq!(degraded.statistics.nominal_within_budget_trials, 56);
    assert_eq!(degraded.statistics.nominal_breach_or_failed_trials, 4);
    assert_eq!(degraded.statistics.p95_utilization_ratio, f64::INFINITY);
    assert_eq!(degraded.statistics.p95_utilization_ucb_95, f64::INFINITY);
    assert_eq!(
        degraded.statistics.compliance_wilson_lcb_95,
        wilson_lower_bound_95(56, 60)
    );
    assert!(degraded.statistics.compliance_wilson_lcb_95 < 0.93);

    // Confirm binomial_p95_ucb_95 returns INFINITY below statistical floor (n=58), finite at n=60,
    // exact log-space bounds at n=300 and n=15_000 (no underflow fail-open), and fails closed on NaN/neg.
    assert_eq!(binomial_p95_ucb_95(&vec![0.5; 58]), f64::INFINITY);
    assert_eq!(binomial_p95_ucb_95(&vec![0.5; 60]), 0.5);
    let s300: Vec<f64> = (1..=300).map(|i| i as f64).collect();
    assert_eq!(binomial_p95_ucb_95(&s300), 292.0);
    let s15k: Vec<f64> = (1..=15_000).map(|i| i as f64).collect();
    assert_eq!(binomial_p95_ucb_95(&s15k), 14_295.0);
    let mut with_nan = vec![0.5; 100];
    with_nan[99] = f64::NAN;
    assert_eq!(binomial_p95_ucb_95(&with_nan), f64::INFINITY);
    assert_eq!(nearest_rank_percentile(&with_nan, 0.95), f64::INFINITY);
    assert_eq!(wilson_lower_bound_95(61, 60), 0.0);
    assert_eq!(
        nearest_rank_percentile(&[0.2, 0.4, f64::INFINITY], 0.95),
        f64::INFINITY
    );

    assert!(verify_gate_040_slo_cost_002(&degraded, &expected_scope, VERIFY_NOW_NS).is_err());

    emit_caplog(
        "slo_cost_002_never_drops_nominal_breaches_or_failures_from_denominator",
        start,
        &degraded.manifest_digest,
        "{\"nominal_total\":60,\"nominal_breached\":4,\"p95_infinite\":true,\"gate_rejected\":true}",
        "{\"nominal_total\":60,\"nominal_breached\":4,\"p95_infinite\":true,\"gate_rejected\":true}",
    );
    Ok(())
}
